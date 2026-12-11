"""
Q-BankShield: Comprehensive Cryptographic Benchmarking Suite (Mode A vs Mode B)
Measures and compares:
- Mode A: AES-256-GCM with LocalKeyManager key retrieval.
- Mode B: Authenticated Ephemeral ECDH (NIST P-256) + ECDSA Signatures + HKDF-SHA256 + AES-256-GCM.

Payload sizes: 256 B, 1 KB (1024 B), 4 KB (4096 B), 16 KB (16384 B), 64 KB (65536 B).
Measurements isolated via high-resolution timers (time.perf_counter_ns):
- Ephemeral Keypair Generation
- Digital Signature Generation (ECDSA P-256 / SHA-256)
- Digital Signature Mutual Verification
- ECDH Shared Secret Computation
- HKDF-SHA256 Key Derivation
- Key Establishment Handshake Subtotal
- CSPRNG 96-bit Nonce Generation
- AES-256-GCM Encryption
- AES-256-GCM Decryption and Authentication Tag Verification
- Symmetric Processing Subtotal
- End-to-End Latency & Throughput (MB/s)

Outputs:
- data/crypto_benchmark_raw.csv
- data/crypto_benchmark_summary.csv
- experiments/plots/fig6_crypto_execution_time_comparison.png
- experiments/plots/fig7_crypto_throughput_comparison.png
- experiments/plots/fig8_mode_b_breakdown.png
"""

import os
import sys
import time
import secrets
import tempfile
from typing import Dict, Any, List, Tuple

os.environ["MPLCONFIGDIR"] = os.path.join(tempfile.gettempdir(), "qbs_mpl_crypto_cache")

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.crypto.key_manager import LocalKeyManager
from core.crypto.crypto_modes import CryptoModes, BankIdentity


PAYLOAD_SIZES = {
    "256 B": 256,
    "1 KB": 1024,
    "4 KB": 4096,
    "16 KB": 16384,
    "64 KB": 65536
}


def run_crypto_benchmarks(
    num_trials: int = 100,
    warmup_trials: int = 10,
    output_dir: str = "data"
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Executes isolated high-resolution timing benchmarks comparing Mode A and Mode B
    across five standardized payload sizes with warmup priming and full component isolation.
    """
    os.makedirs(output_dir, exist_ok=True)
    km = LocalKeyManager()
    active_key_id = km.get_active_key_id()

    sender_bank = BankIdentity("BenchmarkSenderAlice")
    receiver_bank = BankIdentity("BenchmarkReceiverBob")

    raw_records = []
    summary_records = []

    print("=" * 75)
    print("Q-BANKSHIELD: ISOLATED CRYPTOGRAPHIC BENCHMARK (MODE A vs. MODE B)")
    print(f"Trials per payload: {num_trials} (Warmup: {warmup_trials}) | High-Res Nanosecond Timers")
    print("=" * 75)

    # -------------------------------------------------------------
    # Warmup Phase (prime CPU frequency, memory caches, and OpenSSL engine)
    # -------------------------------------------------------------
    print(f"Executing {warmup_trials} warmup iterations across cryptographic primitives...")
    for _ in range(warmup_trials):
        dummy_p = b"W" * 1024
        dummy_aad = b"WARMUP_HEADER"
        # Mode A warmup
        k = km.get_key(active_key_id)
        n = secrets.token_bytes(12)
        ag = AESGCM(k)
        c = ag.encrypt(n, dummy_p, dummy_aad)
        _ = ag.decrypt(n, c, dummy_aad)
        # Mode B warmup
        _, _, _ = CryptoModes.execute_authenticated_ecdh(sender_bank, receiver_bank)

    # -------------------------------------------------------------
    # Main Benchmark Loop
    # -------------------------------------------------------------
    for label, size_bytes in PAYLOAD_SIZES.items():
        print(f"\n[Benchmarking Payload: {label} ({size_bytes:,} bytes)]")
        payload = b"Q" * size_bytes
        aad = b"TX-BENCHMARK-METADATA-2026-VERIFIED"

        mode_a_e2e_list = []
        mode_a_enc_list = []
        mode_a_dec_list = []
        mode_a_key_list = []
        mode_a_sym_tp_list = []
        mode_a_e2e_tp_list = []

        mode_b_e2e_list = []
        mode_b_handshake_list = []
        mode_b_keygen_list = []
        mode_b_sign_list = []
        mode_b_verify_list = []
        mode_b_ecdh_list = []
        mode_b_hkdf_list = []
        mode_b_enc_list = []
        mode_b_dec_list = []
        mode_b_sym_tp_list = []
        mode_b_e2e_tp_list = []

        # =========================================================
        # 1. MODE A: Pre-Shared Key AES-256-GCM
        # =========================================================
        for trial in range(num_trials):
            # Step 1: Key retrieval from local key manager
            t0 = time.perf_counter_ns()
            key_bytes = km.get_key(active_key_id)
            t_key_retrieval_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 2: CSPRNG Nonce generation
            t0 = time.perf_counter_ns()
            nonce_a = secrets.token_bytes(12)
            t_nonce_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 3: AES-256-GCM Encryption
            aesgcm_a = AESGCM(key_bytes)
            t0 = time.perf_counter_ns()
            combined_a = aesgcm_a.encrypt(nonce_a, payload, aad)
            t_enc_a_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 4: AES-256-GCM Decryption & Tag Verification
            t0 = time.perf_counter_ns()
            decrypted_a = aesgcm_a.decrypt(nonce_a, combined_a, aad)
            t_dec_a_ms = (time.perf_counter_ns() - t0) / 1e6

            assert decrypted_a == payload, "Mode A plaintext verification failed."

            t_total_a_ms = t_key_retrieval_ms + t_nonce_ms + t_enc_a_ms + t_dec_a_ms
            sym_tp_a = (size_bytes / (1024 * 1024)) / (t_enc_a_ms / 1000.0) if t_enc_a_ms > 0 else 0.0
            e2e_tp_a = (size_bytes / (1024 * 1024)) / (t_total_a_ms / 1000.0) if t_total_a_ms > 0 else 0.0

            mode_a_e2e_list.append(t_total_a_ms)
            mode_a_enc_list.append(t_enc_a_ms)
            mode_a_dec_list.append(t_dec_a_ms)
            mode_a_key_list.append(t_key_retrieval_ms)
            mode_a_sym_tp_list.append(sym_tp_a)
            mode_a_e2e_tp_list.append(e2e_tp_a)

            raw_records.append({
                "mode": "Mode A",
                "payload_label": label,
                "payload_bytes": size_bytes,
                "trial": trial + 1,
                "key_retrieval_ms": t_key_retrieval_ms,
                "eph_keygen_ms": 0.0,
                "ecdsa_sign_ms": 0.0,
                "ecdsa_verify_ms": 0.0,
                "ecdh_exchange_ms": 0.0,
                "hkdf_ms": 0.0,
                "handshake_total_ms": t_key_retrieval_ms,
                "nonce_gen_ms": t_nonce_ms,
                "aes_gcm_enc_ms": t_enc_a_ms,
                "aes_gcm_dec_ms": t_dec_a_ms,
                "symmetric_total_ms": t_nonce_ms + t_enc_a_ms + t_dec_a_ms,
                "total_e2e_ms": t_total_a_ms,
                "sym_throughput_mb_s": sym_tp_a,
                "e2e_throughput_mb_s": e2e_tp_a
            })

        # =========================================================
        # 2. MODE B: Authenticated Ephemeral ECDH + HKDF + AES-256-GCM
        # =========================================================
        for trial in range(num_trials):
            # Step 1: Ephemeral Keypair Generation (Alice & Bob)
            t0 = time.perf_counter_ns()
            s_priv = ec.generate_private_key(ec.SECP256R1())
            s_pub = s_priv.public_key()
            r_priv = ec.generate_private_key(ec.SECP256R1())
            r_pub = r_priv.public_key()
            t_keygen_ms = (time.perf_counter_ns() - t0) / 1e6

            # Export DER public keys for transmission & signature
            s_pub_bytes = s_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            r_pub_bytes = r_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

            # Step 2: Digital Signatures (Alice signs s_pub, Bob signs r_pub)
            t0 = time.perf_counter_ns()
            sig_s = sender_bank.sign(s_pub_bytes)
            sig_r = receiver_bank.sign(r_pub_bytes)
            t_sign_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 3: Mutual Signature Verification
            t0 = time.perf_counter_ns()
            sender_bank.verify(sig_s, s_pub_bytes)
            receiver_bank.verify(sig_r, r_pub_bytes)
            t_verify_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 4: ECDH Shared Secret Computation
            t0 = time.perf_counter_ns()
            shared_s = s_priv.exchange(ec.ECDH(), r_pub)
            shared_r = r_priv.exchange(ec.ECDH(), s_pub)
            assert shared_s == shared_r, "Mode B ECDH shared secrets must agree."
            t_ecdh_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 5: HKDF-SHA256 Session Key Derivation
            t0 = time.perf_counter_ns()
            hkdf_s = HKDF(algorithm=hashes.SHA256(), length=32, salt=CryptoModes.MODE_B_SALT, info=CryptoModes.MODE_B_INFO)
            session_key_s = hkdf_s.derive(shared_s)
            hkdf_r = HKDF(algorithm=hashes.SHA256(), length=32, salt=CryptoModes.MODE_B_SALT, info=CryptoModes.MODE_B_INFO)
            session_key_r = hkdf_r.derive(shared_r)
            t_hkdf_ms = (time.perf_counter_ns() - t0) / 1e6

            t_handshake_b_ms = t_keygen_ms + t_sign_ms + t_verify_ms + t_ecdh_ms + t_hkdf_ms

            # Step 6: CSPRNG Nonce generation
            t0 = time.perf_counter_ns()
            nonce_b = secrets.token_bytes(12)
            t_nonce_b_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 7: AES-256-GCM Encryption
            aesgcm_b_s = AESGCM(session_key_s)
            t0 = time.perf_counter_ns()
            combined_b = aesgcm_b_s.encrypt(nonce_b, payload, aad)
            t_enc_b_ms = (time.perf_counter_ns() - t0) / 1e6

            # Step 8: AES-256-GCM Decryption & Tag Verification
            aesgcm_b_r = AESGCM(session_key_r)
            t0 = time.perf_counter_ns()
            decrypted_b = aesgcm_b_r.decrypt(nonce_b, combined_b, aad)
            t_dec_b_ms = (time.perf_counter_ns() - t0) / 1e6

            assert decrypted_b == payload, "Mode B plaintext verification failed."

            t_sym_b_ms = t_nonce_b_ms + t_enc_b_ms + t_dec_b_ms
            t_total_b_ms = t_handshake_b_ms + t_sym_b_ms

            sym_tp_b = (size_bytes / (1024 * 1024)) / (t_enc_b_ms / 1000.0) if t_enc_b_ms > 0 else 0.0
            e2e_tp_b = (size_bytes / (1024 * 1024)) / (t_total_b_ms / 1000.0) if t_total_b_ms > 0 else 0.0

            mode_b_e2e_list.append(t_total_b_ms)
            mode_b_handshake_list.append(t_handshake_b_ms)
            mode_b_keygen_list.append(t_keygen_ms)
            mode_b_sign_list.append(t_sign_ms)
            mode_b_verify_list.append(t_verify_ms)
            mode_b_ecdh_list.append(t_ecdh_ms)
            mode_b_hkdf_list.append(t_hkdf_ms)
            mode_b_enc_list.append(t_enc_b_ms)
            mode_b_dec_list.append(t_dec_b_ms)
            mode_b_sym_tp_list.append(sym_tp_b)
            mode_b_e2e_tp_list.append(e2e_tp_b)

            raw_records.append({
                "mode": "Mode B",
                "payload_label": label,
                "payload_bytes": size_bytes,
                "trial": trial + 1,
                "key_retrieval_ms": 0.0,
                "eph_keygen_ms": t_keygen_ms,
                "ecdsa_sign_ms": t_sign_ms,
                "ecdsa_verify_ms": t_verify_ms,
                "ecdh_exchange_ms": t_ecdh_ms,
                "hkdf_ms": t_hkdf_ms,
                "handshake_total_ms": t_handshake_b_ms,
                "nonce_gen_ms": t_nonce_b_ms,
                "aes_gcm_enc_ms": t_enc_b_ms,
                "aes_gcm_dec_ms": t_dec_b_ms,
                "symmetric_total_ms": t_sym_b_ms,
                "total_e2e_ms": t_total_b_ms,
                "sym_throughput_mb_s": sym_tp_b,
                "e2e_throughput_mb_s": e2e_tp_b
            })

        # Calculate robust statistical summaries
        summary_records.append({
            "payload_label": label,
            "payload_bytes": size_bytes,
            # Mode A Stats
            "mode_a_e2e_mean_ms": round(float(np.mean(mode_a_e2e_list)), 4),
            "mode_a_e2e_median_ms": round(float(np.median(mode_a_e2e_list)), 4),
            "mode_a_e2e_std_ms": round(float(np.std(mode_a_e2e_list)), 4),
            "mode_a_e2e_min_ms": round(float(np.min(mode_a_e2e_list)), 4),
            "mode_a_e2e_max_ms": round(float(np.max(mode_a_e2e_list)), 4),
            "mode_a_enc_mean_ms": round(float(np.mean(mode_a_enc_list)), 4),
            "mode_a_dec_mean_ms": round(float(np.mean(mode_a_dec_list)), 4),
            "mode_a_key_mean_ms": round(float(np.mean(mode_a_key_list)), 4),
            "mode_a_sym_throughput_mb_s": round(float(np.mean(mode_a_sym_tp_list)), 2),
            "mode_a_e2e_throughput_mb_s": round(float(np.mean(mode_a_e2e_tp_list)), 2),
            # Mode B Stats
            "mode_b_e2e_mean_ms": round(float(np.mean(mode_b_e2e_list)), 4),
            "mode_b_e2e_median_ms": round(float(np.median(mode_b_e2e_list)), 4),
            "mode_b_e2e_std_ms": round(float(np.std(mode_b_e2e_list)), 4),
            "mode_b_e2e_min_ms": round(float(np.min(mode_b_e2e_list)), 4),
            "mode_b_e2e_max_ms": round(float(np.max(mode_b_e2e_list)), 4),
            "mode_b_handshake_mean_ms": round(float(np.mean(mode_b_handshake_list)), 4),
            "mode_b_keygen_mean_ms": round(float(np.mean(mode_b_keygen_list)), 4),
            "mode_b_sign_mean_ms": round(float(np.mean(mode_b_sign_list)), 4),
            "mode_b_verify_mean_ms": round(float(np.mean(mode_b_verify_list)), 4),
            "mode_b_ecdh_mean_ms": round(float(np.mean(mode_b_ecdh_list)), 4),
            "mode_b_hkdf_mean_ms": round(float(np.mean(mode_b_hkdf_list)), 4),
            "mode_b_enc_mean_ms": round(float(np.mean(mode_b_enc_list)), 4),
            "mode_b_dec_mean_ms": round(float(np.mean(mode_b_dec_list)), 4),
            "mode_b_sym_throughput_mb_s": round(float(np.mean(mode_b_sym_tp_list)), 2),
            "mode_b_e2e_throughput_mb_s": round(float(np.mean(mode_b_e2e_tp_list)), 2),
            # Comparative Metrics
            "e2e_overhead_ratio_b_to_a": round(float(np.mean(mode_b_e2e_list) / np.mean(mode_a_e2e_list)), 1),
            "symmetric_parity_ratio_b_to_a": round(float(np.mean(mode_b_enc_list) / np.mean(mode_a_enc_list)), 2)
        })

        print(f"  Mode A E2E Mean: {np.mean(mode_a_e2e_list):.4f} ms | Mode B E2E Mean: {np.mean(mode_b_e2e_list):.4f} ms (Handshake: {np.mean(mode_b_handshake_list):.4f} ms)")
        print(f"  Symmetric Enc Parity: Mode A = {np.mean(mode_a_enc_list):.4f} ms vs Mode B = {np.mean(mode_b_enc_list):.4f} ms")

    raw_df = pd.DataFrame(raw_records)
    summary_df = pd.DataFrame(summary_records)

    raw_path = os.path.join(output_dir, "crypto_benchmark_raw.csv")
    summary_path = os.path.join(output_dir, "crypto_benchmark_summary.csv")

    raw_df.to_csv(raw_path, index=False)
    summary_df.to_csv(summary_path, index=False)

    print(f"\nSaved Raw Benchmark Observations: {raw_path}")
    print(f"Saved Summary Benchmark Statistics:   {summary_path}")

    return raw_df, summary_df


def plot_crypto_benchmarks(summary_df: pd.DataFrame, plots_dir: str = "experiments/plots"):
    """Generates publication-quality benchmark visualization figures."""
    os.makedirs(plots_dir, exist_ok=True)
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    labels = summary_df["payload_label"].tolist()
    x = np.arange(len(labels))
    width = 0.35

    # -------------------------------------------------------------------------
    # FIGURE 6: Execution-Time Comparison (Two-Panel: E2E Total vs Symmetric Only)
    # -------------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5), dpi=300)

    # Panel A: Total End-to-End Latency
    rects1 = ax1.bar(x - width/2, summary_df["mode_a_e2e_mean_ms"], width, label="Mode A (AES-256-GCM)", color="#2ca02c")
    rects2 = ax1.bar(x + width/2, summary_df["mode_b_e2e_mean_ms"], width, label="Mode B (ECDH + Sign + AES)", color="#1f77b4")

    ax1.set_ylabel("Total Latency (ms)", fontsize=11, fontweight="bold")
    ax1.set_title("(a) End-to-End Latency (Handshake + Cipher)", fontsize=12, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=10)
    ax1.legend(frameon=True, loc="upper left")
    ax1.set_yscale("log")
    ax1.grid(True, which="both", ls="--", alpha=0.5)

    for i, ratio in enumerate(summary_df["e2e_overhead_ratio_b_to_a"]):
        val = summary_df["mode_b_e2e_mean_ms"].iloc[i]
        ax1.annotate(f"{ratio:.0f}x",
                     xy=(x[i] + width/2, val), xytext=(0, 4),
                     textcoords="offset points", ha='center', va='bottom',
                     fontsize=9, fontweight="bold", color="#d62728")

    # Panel B: Pure Symmetric Encryption Latency (Demonstrating Parity)
    rects3 = ax2.bar(x - width/2, summary_df["mode_a_enc_mean_ms"], width, label="Mode A Symmetric Enc", color="#2ca02c")
    rects4 = ax2.bar(x + width/2, summary_df["mode_b_enc_mean_ms"], width, label="Mode B Symmetric Enc", color="#ff7f0e")

    ax2.set_ylabel("Encryption Time (ms)", fontsize=11, fontweight="bold")
    ax2.set_title("(b) Pure Symmetric Encryption Time (AES-256-GCM Only)", fontsize=12, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=10)
    ax2.legend(frameon=True, loc="upper left")
    ax2.grid(True, which="both", ls="--", alpha=0.5)

    fig.suptitle("Cryptographic Execution Time Comparison: Mode A vs. Mode B", fontsize=14, fontweight="bold", y=0.98)
    fig.tight_layout()
    fig6_path = os.path.join(plots_dir, "fig6_crypto_execution_time_comparison.png")
    fig.savefig(fig6_path)
    plt.close(fig)
    print(f"Generated Figure 6: {fig6_path}")

    # -------------------------------------------------------------------------
    # FIGURE 7: Throughput Comparison (Symmetric vs End-to-End)
    # -------------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5), dpi=300)

    # Panel A: Symmetric Cipher Throughput
    ax1.plot(labels, summary_df["mode_a_sym_throughput_mb_s"], marker="o", color="#2ca02c", linewidth=2.5, label="Mode A (AES-256-GCM)")
    ax1.plot(labels, summary_df["mode_b_sym_throughput_mb_s"], marker="s", color="#ff7f0e", linewidth=2.5, linestyle="--", label="Mode B (AES-256-GCM Phase)")
    ax1.set_ylabel("Throughput (MB/s)", fontsize=11, fontweight="bold")
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax1.set_title("(a) Symmetric Encryption Throughput", fontsize=12, fontweight="bold")
    ax1.legend(frameon=True, loc="upper left")
    ax1.grid(True, ls="--", alpha=0.5)

    # Panel B: End-to-End Transaction Throughput (Illustrates Handshake Amortization)
    ax2.plot(labels, summary_df["mode_a_e2e_throughput_mb_s"], marker="o", color="#2ca02c", linewidth=2.5, label="Mode A (No Handshake)")
    ax2.plot(labels, summary_df["mode_b_e2e_throughput_mb_s"], marker="^", color="#1f77b4", linewidth=2.5, label="Mode B (Includes Handshake)")
    ax2.set_ylabel("Throughput (MB/s)", fontsize=11, fontweight="bold")
    ax2.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax2.set_title("(b) End-to-End Transaction Throughput (Amortization)", fontsize=12, fontweight="bold")
    ax2.legend(frameon=True, loc="upper left")
    ax2.grid(True, ls="--", alpha=0.5)

    fig.suptitle("Data Throughput Analysis across Transaction Payload Sizes", fontsize=14, fontweight="bold", y=0.98)
    fig.tight_layout()
    fig7_path = os.path.join(plots_dir, "fig7_crypto_throughput_comparison.png")
    fig.savefig(fig7_path)
    plt.close(fig)
    print(f"Generated Figure 7: {fig7_path}")

    # -------------------------------------------------------------------------
    # FIGURE 8: Mode B Cryptographic Breakdown (Handshake vs Symmetric)
    # -------------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5), dpi=300)

    # Panel A: Stacked Bar Chart across Payload Sizes
    key_gen = summary_df["mode_b_keygen_mean_ms"]
    sign = summary_df["mode_b_sign_mean_ms"]
    verify = summary_df["mode_b_verify_mean_ms"]
    ecdh = summary_df["mode_b_ecdh_mean_ms"]
    hkdf = summary_df["mode_b_hkdf_mean_ms"]
    sym = summary_df["mode_b_enc_mean_ms"] + summary_df["mode_b_dec_mean_ms"]

    b1 = ax1.bar(labels, key_gen, label="Ephemeral KeyGen (P-256)", color="#4c72b0")
    b2 = ax1.bar(labels, sign, bottom=key_gen, label="ECDSA Sign (Sender+Receiver)", color="#55a868")
    b3 = ax1.bar(labels, verify, bottom=key_gen + sign, label="ECDSA Verify (Mutual)", color="#c44e52")
    b4 = ax1.bar(labels, ecdh, bottom=key_gen + sign + verify, label="ECDH Exchange (Shared Z)", color="#8172b3")
    b5 = ax1.bar(labels, hkdf, bottom=key_gen + sign + verify + ecdh, label="HKDF-SHA256 Derivation", color="#ccb974")
    b6 = ax1.bar(labels, sym, bottom=key_gen + sign + verify + ecdh + hkdf, label="AES-256-GCM Enc+Dec", color="#64b5cd")

    ax1.set_ylabel("Processing Time (ms)", fontsize=11, fontweight="bold")
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax1.set_title("(a) Mode B Latency Composition by Payload", fontsize=12, fontweight="bold")
    ax1.legend(frameon=True, loc="upper right", fontsize=9)
    ax1.grid(True, ls="--", alpha=0.5)

    # Panel B: Average Handshake Percentage Distribution (Pie Chart)
    # Average across all payload sizes (since handshake is payload-independent)
    mean_kg = float(np.mean(key_gen))
    mean_sg = float(np.mean(sign))
    mean_vr = float(np.mean(verify))
    mean_dh = float(np.mean(ecdh))
    mean_hk = float(np.mean(hkdf))

    pie_labels = [
        f"Ephemeral KeyGen\n({mean_kg:.2f} ms)",
        f"ECDSA Sign\n({mean_sg:.2f} ms)",
        f"ECDSA Verify\n({mean_vr:.2f} ms)",
        f"ECDH Exchange\n({mean_dh:.2f} ms)",
        f"HKDF-SHA256\n({mean_hk:.2f} ms)"
    ]
    pie_sizes = [mean_kg, mean_sg, mean_vr, mean_dh, mean_hk]
    pie_colors = ["#4c72b0", "#55a868", "#c44e52", "#8172b3", "#ccb974"]

    ax2.pie(pie_sizes, labels=pie_labels, colors=pie_colors, autopct="%1.1f%%", startangle=140,
            textprops={"fontsize": 10, "fontweight": "bold"})
    ax2.set_title(f"(b) Handshake Primitive Share (Mean: {sum(pie_sizes):.2f} ms)", fontsize=12, fontweight="bold")

    fig.suptitle("Mode B Authenticated Key Agreement & Symmetric Latency Decomposition", fontsize=14, fontweight="bold", y=0.98)
    fig.tight_layout()
    fig8_path = os.path.join(plots_dir, "fig8_mode_b_breakdown.png")
    fig.savefig(fig8_path)
    plt.close(fig)
    print(f"Generated Figure 8: {fig8_path}")


def main():
    raw_df, summary_df = run_crypto_benchmarks(num_trials=100, warmup_trials=10)
    plot_crypto_benchmarks(summary_df)
    print("\nCryptographic benchmarking and visualization complete.")


if __name__ == "__main__":
    main()
