"""
Q-BankShield: Comprehensive BB84 Quantum Channel Experiment Runner
Executes parameter sweeps matching Hwang (2026) Table 1 & Table 2:
- Transmitted qubits: 4000 per session
- Eavesdropping probability: 0.0 to 0.5 (step 0.1)
- Channel noise rate: 0.000, 0.005, 0.010, 0.020
- 10 repeated trials per scenario (24 distinct scenarios, 240 total sessions)
- Fixed deterministic seeds for exact scientific reproducibility
- Outputs raw and summary CSV datasets to data/ directory
"""

import os
import sys
import time
import argparse
from typing import List, Dict, Any

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pandas as pd
import numpy as np
from core.quantum.bb84_simulator import BB84Simulator


def run_hwang_benchmark_sweep(
    num_bits: int = 4000,
    num_trials: int = 10,
    p_eve_list: List[float] = None,
    p_noise_list: List[float] = None,
    output_dir: str = "data"
) -> TupleData:
    if p_eve_list is None:
        p_eve_list = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]
    if p_noise_list is None:
        p_noise_list = [0.000, 0.005, 0.010, 0.020]

    os.makedirs(output_dir, exist_ok=True)
    raw_records = []
    summary_records = []

    total_scenarios = len(p_eve_list) * len(p_noise_list)
    scenario_idx = 0
    start_total_time = time.time()

    print("=" * 70)
    print("Q-BANKSHIELD: BB84 BENCHMARK EXPERIMENT SUITE")
    print(f"Total Scenarios: {total_scenarios} | Trials per Scenario: {num_trials} | Qubits: {num_bits}")
    print("=" * 70)

    for p_eve in p_eve_list:
        for p_noise in p_noise_list:
            scenario_idx += 1
            print(f"[{scenario_idx:02d}/{total_scenarios}] Running p_eve={p_eve:.1f}, noise={p_noise:.3f} ...", end="", flush=True)
            
            scenario_qbers = []
            scenario_sifted = []
            scenario_raw = []
            scenario_secure = []
            scenario_aborts = 0
            scenario_times = []

            for trial in range(num_trials):
                # Deterministic seed per scenario and trial for exact reproducibility
                seed = int(100000 * p_eve + 1000 * p_noise + trial + 42)
                sim = BB84Simulator(
                    num_bits=num_bits,
                    interception_prob=p_eve,
                    channel_noise=p_noise,
                    test_ratio=0.20,
                    qber_threshold=11.0,
                    reconciliation_factor=1.16,
                    seed=seed
                )
                res = sim.run_simulation()

                is_aborted = (not res["is_secure"])
                if is_aborted:
                    scenario_aborts += 1

                scenario_qbers.append(res["qber_percentage"])
                scenario_sifted.append(res["sifted_key_length"])
                scenario_raw.append(res["retained_candidate_bits_count"])
                scenario_secure.append(res["final_secure_key_length"])
                scenario_times.append(res["execution_time_ms"])

                # Record raw trial data
                raw_records.append({
                    "scenario_id": f"eve_{p_eve:.1f}_noise_{p_noise:.3f}",
                    "trial": trial + 1,
                    "p_eve": p_eve,
                    "channel_noise": p_noise,
                    "total_qubits": num_bits,
                    "sifted_bits": res["sifted_key_length"],
                    "test_bits": res["test_bits_count"],
                    "error_count": res["error_count"],
                    "qber_percentage": res["qber_percentage"],
                    "qber_fraction": res["qber_fraction"],
                    "status": res["status"],
                    "is_secure": res["is_secure"],
                    "candidate_bits": res["retained_candidate_bits_count"],
                    "secure_key_bits": res["final_secure_key_length"],
                    "aes_256_keys": res["usable_aes_256_keys_count"],
                    "execution_time_ms": res["execution_time_ms"]
                })

            mean_qber = float(np.mean(scenario_qbers))
            std_qber = float(np.std(scenario_qbers))
            mean_sifted = float(np.mean(scenario_sifted))
            mean_raw = float(np.mean(scenario_raw))
            mean_secure = float(np.mean(scenario_secure))
            abort_rate = scenario_aborts / float(num_trials)
            aes_keys_mean = int(mean_secure // 256)

            summary_records.append({
                "p_eve": p_eve,
                "noise": p_noise,
                "mean_qber_pct": round(mean_qber, 2),
                "std_qber_pct": round(std_qber, 2),
                "mean_sifted_bits": round(mean_sifted, 1),
                "mean_raw_bits": round(mean_raw, 1),
                "mean_secure_bits": round(mean_secure, 1),
                "abort_rate": round(abort_rate, 2),
                "aes_256_keys": aes_keys_mean,
                "avg_execution_ms": round(float(np.mean(scenario_times)), 1)
            })

            print(f" Done. (Mean QBER: {mean_qber:5.2f}% | Abort Rate: {abort_rate:4.2f} | Secure Bits: {mean_secure:6.1f})")

    # Transmitted qubits scaling study
    print("\nRunning qubit transmission scaling sweep (500 to 5000 qubits)...")
    qubit_counts = [500, 1000, 2000, 3000, 4000, 5000]
    qubit_scaling_records = []
    for q in qubit_counts:
        sim = BB84Simulator(num_bits=q, interception_prob=0.0, channel_noise=0.01, seed=42)
        r = sim.run_simulation()
        qubit_scaling_records.append({
            "transmitted_qubits": q,
            "sifted_bits": r["sifted_key_length"],
            "sifting_efficiency": r["sifted_key_length"] / float(q),
            "candidate_bits": r["retained_candidate_bits_count"],
            "secure_bits": r["final_secure_key_length"]
        })

    # Save to CSV
    raw_df = pd.DataFrame(raw_records)
    summary_df = pd.DataFrame(summary_records)
    scaling_df = pd.DataFrame(qubit_scaling_records)

    raw_path = os.path.join(output_dir, "bb84_simulation_raw_trials.csv")
    summary_path = os.path.join(output_dir, "bb84_simulation_scenario_summary.csv")
    scaling_path = os.path.join(output_dir, "bb84_qubit_scaling.csv")

    raw_df.to_csv(raw_path, index=False)
    summary_df.to_csv(summary_path, index=False)
    scaling_df.to_csv(scaling_path, index=False)

    total_duration = time.time() - start_total_time
    print("=" * 70)
    print(f"BENCHMARK COMPLETE in {total_duration:.2f} seconds.")
    print(f"Raw Trials Saved:    {raw_path}")
    print(f"Summary Table Saved: {summary_path}")
    print(f"Qubit Scaling Saved: {scaling_path}")
    print("=" * 70)

    return raw_df, summary_df, scaling_df


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run BB84 benchmark experiments")
    parser.add_argument("--qubits", type=int, default=4000, help="Number of qubits per session")
    parser.add_argument("--trials", type=int, default=10, help="Number of trials per scenario")
    args = parser.parse_args()

    run_hwang_benchmark_sweep(num_bits=args.qubits, num_trials=args.trials)
