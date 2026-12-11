"""
Unit and statistical tests for the PennyLane-based BB84 Simulator.
Verifies basis reconciliation, zero-noise baseline, intercept-resend eavesdropping,
channel noise scaling, test bit exclusion, QBER unit tracking, and session abort logic.
"""

import pytest
import numpy as np
from core.quantum.bb84_simulator import BB84Simulator, BB84SimulationResult


class TestBB84Simulator:
    def test_zero_noise_no_eve_baseline(self):
        """Under zero noise and no eavesdropping, QBER must be virtually 0.0%."""
        sim = BB84Simulator(num_bits=2000, interception_prob=0.0, channel_noise=0.0, seed=123)
        res = sim.run_simulation()

        assert res["total_transmitted_bits"] == 2000
        assert res["sifted_key_length"] > 800  # Expected ~1000 bits (~50%)
        assert res["error_count"] == 0
        assert res["qber_fraction"] == 0.0
        assert res["qber_percentage"] == 0.0
        assert res["is_secure"] is True
        assert res["status"] == "SECURE"
        assert res["final_secure_key_length"] > 0
        assert res["usable_aes_256_keys_count"] >= 1

    def test_basis_reconciliation_ratio(self):
        """Basis reconciliation should retain approximately 50% of transmitted qubits."""
        sim = BB84Simulator(num_bits=4000, seed=42)
        res = sim.run_simulation()

        sifting_ratio = res["sifted_key_length"] / res["total_transmitted_bits"]
        # Expected 50% +/- 5% tolerance for 4000 Bernoulli trials
        assert 0.45 <= sifting_ratio <= 0.55

    def test_test_bits_excluded_from_retained_key(self):
        """Disclosed test bits must strictly be subtracted from candidate key."""
        sim = BB84Simulator(num_bits=1000, test_ratio=0.20, seed=99)
        res = sim.run_simulation()

        assert res["sifted_key_length"] == res["test_bits_count"] + res["retained_candidate_bits_count"]
        # Ratio of test bits should be approximately 20%
        ratio = res["test_bits_count"] / float(res["sifted_key_length"])
        assert 0.18 <= ratio <= 0.22

    def test_qber_units_consistency(self):
        """QBER percentage must always equal QBER fraction * 100."""
        sim = BB84Simulator(num_bits=1000, channel_noise=0.03, seed=77)
        res = sim.run_simulation()

        assert pytest.approx(res["qber_fraction"] * 100.0, abs=1e-4) == res["qber_percentage"]

    def test_full_eavesdropping_intercept_resend(self):
        """When Eve intercepts 100% of qubits, theoretical QBER is ~25%."""
        # Under complete intercept-resend, Eve introduces 25% error on sifted positions
        sim = BB84Simulator(num_bits=4000, interception_prob=1.0, channel_noise=0.0, seed=2026)
        res = sim.run_simulation()

        # Expected QBER is ~25% (+/- 4% statistical confidence bound)
        assert 20.0 <= res["qber_percentage"] <= 30.0
        assert res["is_secure"] is False
        assert res["status"] == "ABORTED"
        assert res["final_secure_key_length"] == 0
        assert res["usable_aes_256_keys_count"] == 0

    def test_increasing_channel_noise_monotonicity(self):
        """Average QBER should increase as channel noise increases."""
        qber_low = BB84Simulator(num_bits=3000, channel_noise=0.005, seed=10).run_simulation()["qber_percentage"]
        qber_high = BB84Simulator(num_bits=3000, channel_noise=0.040, seed=10).run_simulation()["qber_percentage"]

        assert qber_high > qber_low

    def test_increasing_eve_probability_increases_qber(self):
        """Increasing Eve probability from 0.0 to 0.4 increases QBER toward threshold."""
        res_benign = BB84Simulator(num_bits=3000, interception_prob=0.0, channel_noise=0.01, seed=55).run_simulation()
        res_attack = BB84Simulator(num_bits=3000, interception_prob=0.4, channel_noise=0.01, seed=55).run_simulation()

        assert res_attack["qber_percentage"] > res_benign["qber_percentage"]
        # Eve=0.4 adds ~0.25 * 0.4 = 10% error
        assert res_attack["qber_percentage"] >= 8.0

    def test_security_abort_threshold(self):
        """Any QBER above the 11% threshold must abort session immediately."""
        # Force high QBER with high Eve interception
        sim_abort = BB84Simulator(num_bits=2000, interception_prob=0.6, qber_threshold=11.0, seed=42)
        res_abort = sim_abort.run_simulation()

        assert res_abort["qber_percentage"] >= 11.0
        assert res_abort["is_secure"] is False
        assert res_abort["status"] == "ABORTED"
        assert res_abort["final_secure_key_length"] == 0

    def test_reproducibility_with_fixed_seed(self):
        """Two runs with the identical seed must return bit-for-bit identical results."""
        sim1 = BB84Simulator(num_bits=1500, interception_prob=0.2, channel_noise=0.01, seed=999)
        sim2 = BB84Simulator(num_bits=1500, interception_prob=0.2, channel_noise=0.01, seed=999)

        res1 = sim1.run_simulation()
        res2 = sim2.run_simulation()

        assert res1["matching_bases_count"] == res2["matching_bases_count"]
        assert res1["sifted_key_length"] == res2["sifted_key_length"]
        assert res1["error_count"] == res2["error_count"]
        assert res1["qber_percentage"] == res2["qber_percentage"]
        assert res1["final_secure_key_length"] == res2["final_secure_key_length"]
        assert res1["key_fingerprint"] == res2["key_fingerprint"]

    def test_empty_and_small_input_handling(self):
        """Simulator must gracefully handle 0 bits and very small qubit numbers without crashing."""
        sim_zero = BB84Simulator(num_bits=0)
        res_zero = sim_zero.run_simulation()
        assert res_zero["status"] == "EMPTY_INPUT"
        assert res_zero["final_secure_key_length"] == 0

        sim_small = BB84Simulator(num_bits=5, seed=1)
        res_small = sim_small.run_simulation()
        assert res_small["total_transmitted_bits"] == 5
        assert isinstance(res_small["sifted_key_length"], int)

    def test_secure_key_never_exceeds_retained_candidate_bits(self):
        """Mathematically verifies 0 <= final_secure_key_length <= retained_candidate_bits_count under all regimes."""
        test_conditions = [
            {"num_bits": 4000, "interception_prob": 0.0, "channel_noise": 0.0},
            {"num_bits": 4000, "interception_prob": 0.0, "channel_noise": 0.01},
            {"num_bits": 4000, "interception_prob": 0.1, "channel_noise": 0.005},
            {"num_bits": 4000, "interception_prob": 0.3, "channel_noise": 0.02},
            {"num_bits": 4000, "interception_prob": 0.5, "channel_noise": 0.02},
        ]
        for cond in test_conditions:
            sim = BB84Simulator(**cond, seed=42)
            res = sim.run_simulation()
            sec_len = res["final_secure_key_length"]
            cand_len = res["retained_candidate_bits_count"]
            assert 0 <= sec_len <= cand_len, f"Failed for {cond}: {sec_len} > {cand_len}"
