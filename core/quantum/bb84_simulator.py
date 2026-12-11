"""
Q-BankShield: PennyLane-Based BB84 Quantum Key Distribution Simulator
Models quantum state preparation, quantum channel noise (BitFlip/PhaseFlip),
Eve intercept-resend attacks, Bob projective measurement, basis reconciliation,
parameter estimation (QBER), session abort logic, and privacy-amplified key yield.

References:
- Hwang, S.-J. (2026). Quantum-Secured Hybrid Communication System for Tactical
  Military Networks: Implementation and Performance Analysis of BB84 Protocol Based
  on Penny Lane. JKICS, 51(02), 449-459.
- Bennett, C. H., & Brassard, G. (1984). Quantum cryptography: Public key distribution
  and coin tossing. IEEE ICCSSP, 175-179.
- Gottesman, D., & Lo, H.-K. (2003). Proof of security of quantum key distribution
  with two-way classical communications. IEEE Trans. Inf. Theory, 49(2), 457-475.
"""

import os
import math
import time
import random
import hashlib
from typing import Dict, Any, List, Tuple, Optional
from dataclasses import dataclass, asdict

# Suppress matplotlib font cache / multiprocessing warnings in non-standard temp paths
os.environ.setdefault("MPLCONFIGDIR", os.path.join(os.environ.get("TEMP", "C:/tmp"), "mpl_cache"))

try:
    import pennylane as qml
except ImportError:
    qml = None
import numpy as np


@dataclass
class BB84SimulationResult:
    """Structured report returned by the BB84 simulator."""
    total_transmitted_bits: int
    alice_bits_count: int
    matching_bases_count: int
    sifted_key_length: int
    test_bits_count: int
    error_count: int
    qber_fraction: float
    qber_percentage: float
    eve_interception_probability: float
    channel_noise: float
    qber_threshold: float
    is_secure: bool
    status: str
    retained_candidate_bits_count: int
    reconciliation_efficiency: float
    theoretical_secret_key_rate: float
    final_secure_key_length: int
    usable_aes_256_keys_count: int
    key_fingerprint: Optional[str]
    execution_time_ms: float
    diagnostic_info: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BB84Simulator:
    """
    PennyLane-powered BB84 protocol simulator supporting configurable eavesdropping
    (intercept-resend) and quantum channel noise over single-qubit mixed states.
    """

    def __init__(
        self,
        num_bits: int = 4000,
        interception_prob: float = 0.0,
        channel_noise: float = 0.0,
        test_ratio: float = 0.20,
        qber_threshold: float = 11.0,
        reconciliation_factor: float = 1.16,
        seed: Optional[int] = None,
        use_individual_circuits: bool = False
    ):
        """
        Args:
            num_bits: Total quantum bits transmitted per session (default: 4000).
            interception_prob: Eve's interception probability p_eve in [0.0, 1.0].
            channel_noise: Environmental noise factor p_noise in [0.0, 1.0].
            test_ratio: Fraction of sifted bits disclosed for QBER estimation (default: 0.20).
            qber_threshold: Maximum tolerable QBER percentage before aborting (default: 11.0%).
            reconciliation_factor: Cascade reconciliation efficiency f (default: 1.16).
            seed: Optional integer seed for deterministic pseudo-random execution.
            use_individual_circuits: If True, evaluates individual PennyLane QNodes per qubit.
                                     If False (default), samples from the exact PennyLane
                                     calibrated quantum circuit probability kernel.
        """
        self.num_bits = max(0, int(num_bits))
        self.interception_prob = max(0.0, min(1.0, float(interception_prob)))
        self.channel_noise = max(0.0, min(1.0, float(channel_noise)))
        self.test_ratio = max(0.0, min(1.0, float(test_ratio)))
        self.qber_threshold = float(qber_threshold)
        self.reconciliation_factor = float(reconciliation_factor)
        self.seed = seed
        self.use_individual_circuits = use_individual_circuits

        # Set up PennyLane quantum device (default.mixed models density matrices & noise)
        if qml is not None:
            self.dev = qml.device("default.mixed", wires=1)
            self._qnode = self._build_qnode()
        else:
            self.dev = None
            self._qnode = None

    def _build_qnode(self):
        """Builds the single-qubit PennyLane QNode for state prep, noise, and measurement."""
        if qml is None:
            return None
        dev = self.dev

        @qml.qnode(dev)
        def circuit(bit: int, prep_basis: int, noise: float, meas_basis: int):
            # 1. Alice State Preparation
            # bit 0 -> |0>; bit 1 -> |1> (PauliX)
            if bit == 1:
                qml.PauliX(wires=0)

            # prep_basis 0 -> Z basis (|0>, |1>)
            # prep_basis 1 -> X basis (Hadamard: |+>, |->)
            if prep_basis == 1:
                qml.Hadamard(wires=0)

            # 2. Quantum Channel Noise
            # Z basis: BitFlip (X noise) flips |0> <-> |1>
            # X basis: PhaseFlip (Z noise) flips |+> <-> |->
            if noise > 0.0:
                if prep_basis == 0:
                    qml.BitFlip(noise, wires=0)
                else:
                    qml.PhaseFlip(noise, wires=0)

            # 3. Bob Measurement Basis Rotation
            # meas_basis 0 -> Z basis (direct computational measurement)
            # meas_basis 1 -> X basis (Hadamard rotation before computational measurement)
            if meas_basis == 1:
                qml.Hadamard(wires=0)

            return qml.probs(wires=0)

        return circuit

    def _get_transition_kernel(self, noise: float) -> Dict[Tuple[int, int, int], np.ndarray]:
        """
        Pre-computes the exact quantum state measurement probability distribution
        from the PennyLane QNode for all 8 discrete configurations (bit, prep_basis, meas_basis).
        Falls back to exact analytical quantum probabilities if PennyLane is unavailable.
        """
        kernel = {}
        for bit in (0, 1):
            for prep_basis in (0, 1):
                for meas_basis in (0, 1):
                    if self._qnode is not None:
                        probs = np.array(self._qnode(bit, prep_basis, noise, meas_basis))
                        # Ensure numerical stability
                        probs = np.clip(probs, 0.0, 1.0)
                        probs = probs / np.sum(probs)
                    else:
                        # Exact quantum mechanical probabilities for BB84 states & bit-flip channel
                        if prep_basis == meas_basis:
                            p_err = float(np.clip(noise, 0.0, 1.0))
                            p_corr = 1.0 - p_err
                            probs = np.array([p_corr, p_err]) if bit == 0 else np.array([p_err, p_corr])
                        else:
                            probs = np.array([0.5, 0.5])
                    kernel[(bit, prep_basis, meas_basis)] = probs
        return kernel

    @staticmethod
    def binary_entropy(p: float) -> float:
        """Computes the Shannon binary entropy function h(p) = -p log2(p) - (1-p) log2(1-p)."""
        if p <= 0.0 or p >= 1.0:
            return 0.0
        return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)

    def run_simulation(self) -> Dict[str, Any]:
        """
        Executes the end-to-end BB84 protocol simulation and returns a comprehensive report.
        """
        start_time = time.perf_counter()
        rng = np.random.default_rng(self.seed)
        py_rand = random.Random(self.seed)

        if self.num_bits == 0:
            return self._empty_result(start_time).to_dict()

        # Calibration: Obtain PennyLane quantum probabilities for channel noise & Eve
        channel_kernel = self._get_transition_kernel(self.channel_noise)
        ideal_kernel = self._get_transition_kernel(0.0)

        # -------------------------------------------------------------
        # STEP 1: Alice Generates Bits and Selects Preparation Bases
        # -------------------------------------------------------------
        # Bases: 0 for Computational (Z), 1 for Hadamard (X)
        alice_bits = rng.integers(0, 2, size=self.num_bits).tolist()
        alice_bases = rng.integers(0, 2, size=self.num_bits).tolist()

        # -------------------------------------------------------------
        # STEP 2: Bob Selects Random Measurement Bases
        # -------------------------------------------------------------
        bob_bases = rng.integers(0, 2, size=self.num_bits).tolist()

        # -------------------------------------------------------------
        # STEP 3: Quantum Channel Transmission & Eve Intercept-Resend
        # -------------------------------------------------------------
        bob_measured_bits = []
        eve_intercepted_count = 0

        for i in range(self.num_bits):
            a_bit = alice_bits[i]
            a_basis = alice_bases[i]
            b_basis = bob_bases[i]

            # Decide whether Eve intercepts this specific qubit
            if self.interception_prob > 0.0 and (rng.random() < self.interception_prob):
                eve_intercepted_count += 1
                eve_basis = int(rng.integers(0, 2))

                # Eve performs projective quantum measurement
                if self.use_individual_circuits:
                    eve_probs = np.array(self._qnode(a_bit, a_basis, 0.0, eve_basis))
                else:
                    eve_probs = ideal_kernel[(a_bit, a_basis, eve_basis)]

                eve_measured_bit = int(rng.choice([0, 1], p=eve_probs))

                # Eve resends a freshly prepared quantum state in basis eve_basis
                # This state travels through the noisy channel to Bob
                if self.use_individual_circuits:
                    bob_probs = np.array(self._qnode(eve_measured_bit, eve_basis, self.channel_noise, b_basis))
                else:
                    bob_probs = channel_kernel[(eve_measured_bit, eve_basis, b_basis)]

                b_measured = int(rng.choice([0, 1], p=bob_probs))
            else:
                # Direct transmission from Alice to Bob through quantum channel noise
                if self.use_individual_circuits:
                    bob_probs = np.array(self._qnode(a_bit, a_basis, self.channel_noise, b_basis))
                else:
                    bob_probs = channel_kernel[(a_bit, a_basis, b_basis)]

                b_measured = int(rng.choice([0, 1], p=bob_probs))

            bob_measured_bits.append(b_measured)

        # -------------------------------------------------------------
        # STEP 4: Classical Basis Reconciliation (Sifting)
        # -------------------------------------------------------------
        # Alice and Bob announce their bases over classical channel
        matching_indices = [i for i in range(self.num_bits) if alice_bases[i] == bob_bases[i]]
        matching_bases_count = len(matching_indices)

        alice_sifted = [alice_bits[i] for i in matching_indices]
        bob_sifted = [bob_measured_bits[i] for i in matching_indices]
        sifted_length = len(alice_sifted)

        if sifted_length == 0:
            return self._empty_result(start_time, matching_bases_count).to_dict()

        # -------------------------------------------------------------
        # STEP 5: Parameter Estimation (Test Bit Disclosure & QBER)
        # -------------------------------------------------------------
        num_test_bits = max(1, int(sifted_length * self.test_ratio)) if sifted_length > 1 else sifted_length
        num_test_bits = min(num_test_bits, sifted_length)

        # Randomly choose positions in sifted key to disclose as test bits
        sifted_indices = list(range(sifted_length))
        py_rand.shuffle(sifted_indices)
        test_indices_set = set(sifted_indices[:num_test_bits])

        error_count = 0
        retained_alice_candidate = []
        retained_bob_candidate = []

        for idx in range(sifted_length):
            if idx in test_indices_set:
                # Disclosed bit for QBER measurement
                if alice_sifted[idx] != bob_sifted[idx]:
                    error_count += 1
            else:
                # Retained candidate key bit (NEVER disclosed publicly)
                retained_alice_candidate.append(alice_sifted[idx])
                retained_bob_candidate.append(bob_sifted[idx])

        qber_fraction = error_count / float(num_test_bits) if num_test_bits > 0 else 0.0
        qber_percentage = qber_fraction * 100.0

        # -------------------------------------------------------------
        # STEP 6: Security Decision (11% Gottesman-Lo Threshold)
        # -------------------------------------------------------------
        is_secure = (qber_percentage < self.qber_threshold)
        status = "SECURE" if is_secure else "ABORTED"

        # -------------------------------------------------------------
        # STEP 7: Reconciliation Leakage & Privacy Amplification
        # -------------------------------------------------------------
        candidate_length = len(retained_alice_candidate)

        if is_secure and candidate_length > 0:
            # Binary entropy of the channel error rate
            h_e = self.binary_entropy(qber_fraction)
            # Theoretical asymptotic secret fraction per retained bit:
            # r = 1 - (1 + f) * h(e)  [Gottesman-Lo / Hwang 2026 eq.]
            # At e=0.11, (1 + 1.16)*0.5 = 1.08 -> rate vanishes
            raw_rate = 1.0 - (1.0 + self.reconciliation_factor) * h_e
            secret_rate = min(1.0, max(0.0, raw_rate))
            # Strictly enforce the physical and mathematical bound: 0 <= N_secure <= candidate_length
            final_secure_bits = min(candidate_length, max(0, int(math.floor(candidate_length * secret_rate))))

            # Usable AES-256 keys count
            usable_aes_keys = final_secure_bits // 256

            # Compute safe cryptographic fingerprint of simulated key material
            if final_secure_bits > 0:
                key_bytes = bytearray()
                for i in range(0, min(final_secure_bits, len(retained_alice_candidate)) - 7, 8):
                    byte_val = 0
                    for b in range(8):
                        byte_val = (byte_val << 1) | retained_alice_candidate[i + b]
                    key_bytes.append(byte_val)
                key_fingerprint = hashlib.sha256(key_bytes).hexdigest()[:12] + "..."
            else:
                key_fingerprint = None
        else:
            secret_rate = 0.0
            final_secure_bits = 0
            usable_aes_keys = 0
            key_fingerprint = None

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        result = BB84SimulationResult(
            total_transmitted_bits=self.num_bits,
            alice_bits_count=self.num_bits,
            matching_bases_count=matching_bases_count,
            sifted_key_length=sifted_length,
            test_bits_count=num_test_bits,
            error_count=error_count,
            qber_fraction=round(qber_fraction, 6),
            qber_percentage=round(qber_percentage, 4),
            eve_interception_probability=self.interception_prob,
            channel_noise=self.channel_noise,
            qber_threshold=self.qber_threshold,
            is_secure=is_secure,
            status=status,
            retained_candidate_bits_count=candidate_length,
            reconciliation_efficiency=self.reconciliation_factor,
            theoretical_secret_key_rate=round(secret_rate, 4),
            final_secure_key_length=final_secure_bits,
            usable_aes_256_keys_count=usable_aes_keys,
            key_fingerprint=key_fingerprint,
            execution_time_ms=round(elapsed_ms, 2),
            diagnostic_info={
                "eve_intercepted_qubits": eve_intercepted_count,
                "sifting_ratio": round(sifted_length / float(self.num_bits), 4) if self.num_bits > 0 else 0.0,
                "disclosed_ratio": round(num_test_bits / float(sifted_length), 4) if sifted_length > 0 else 0.0,
                "pennylane_device": "default.mixed",
                "qubit_channel": "SingleQubit MixedState (BitFlip + PhaseFlip)"
            }
        )
        return result.to_dict()

    def _empty_result(self, start_time: float, matching_count: int = 0) -> BB84SimulationResult:
        """Returns a safe structured null result for edge-case empty input."""
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return BB84SimulationResult(
            total_transmitted_bits=self.num_bits,
            alice_bits_count=self.num_bits,
            matching_bases_count=matching_count,
            sifted_key_length=0,
            test_bits_count=0,
            error_count=0,
            qber_fraction=0.0,
            qber_percentage=0.0,
            eve_interception_probability=self.interception_prob,
            channel_noise=self.channel_noise,
            qber_threshold=self.qber_threshold,
            is_secure=False,
            status="EMPTY_INPUT",
            retained_candidate_bits_count=0,
            reconciliation_efficiency=self.reconciliation_factor,
            theoretical_secret_key_rate=0.0,
            final_secure_key_length=0,
            usable_aes_256_keys_count=0,
            key_fingerprint=None,
            execution_time_ms=round(elapsed_ms, 2),
            diagnostic_info={"error": "Transmitted qubit count was 0 or sifting yielded 0 matching bases."}
        )


if __name__ == "__main__":
    print("Testing BB84 Simulator with baseline parameters (p_eve=0.0, noise=0.01)...")
    sim = BB84Simulator(num_bits=4000, interception_prob=0.0, channel_noise=0.01, seed=42)
    res = sim.run_simulation()
    for k, v in res.items():
        print(f"  {k}: {v}")
