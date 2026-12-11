"""
Q-BankShield: Main Demonstration Console
Provides interactive demonstration of:
1. User Authentication & Email OTP MFA
2. Comparative Banking Transaction Execution (Mode A: AES vs Mode B: ECDH)
3. Active Tampering Detection (GCM Authentication Tag verification)
4. Replay Attack Prevention (Duplicate Transaction ID check)
5. Independent BB84 Quantum Channel Assessment (QBER & Session Abort)
6. Optional Mode C Experimental Quantum-Hybrid demonstration
7. Mode A Key Rotation
"""

import os
import sys

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from core.banking_engine import BankingEngine


def print_header():
    print("=" * 65)
    print("         WELCOME TO Q-BANKSHIELD SECURITY SUITE          ")
    print("  Quantum & Classical Hybrid Banking Simulation Platform ")
    print("=" * 65)


def run_interactive_demo():
    print_header()
    engine = BankingEngine()

    demo_user = os.getenv("QBS_DEMO_USER", "student_team")
    demo_pass = os.getenv("QBS_DEMO_PASSWORD", "Quantum2026!")

    print(f"\n[LOGIN] Authenticating user: '{demo_user}'")
    if not engine.otp_manager.authenticate_user(demo_user, demo_pass):
        print("[ERROR] Login failed: Invalid credentials.")
        return

    # Trigger OTP dispatch
    print("[MFA] Dispatching 6-digit verification OTP...")
    generated_otp = engine.otp_manager.generate_otp(demo_user)

    entered_otp = input("\nEnter the 6-digit OTP received (or displayed in simulated inbox): ").strip()
    otp_ok, otp_msg = engine.otp_manager.verify_otp(demo_user, entered_otp)
    if not otp_ok:
        print(f"[ERROR] Authentication Aborted: {otp_msg}")
        return

    print(f"[AUTH SUCCESS] {otp_msg}\n")

    latest_tx = None

    while True:
        print("\n" + "-" * 50)
        print("Q-BANKSHIELD INTERACTIVE OPERATIONS MENU")
        print("-" * 50)
        print("1. Process Secure Transaction (Compare Mode A vs. Mode B)")
        print("2. Test Active Data Tampering Attack")
        print("3. Test Replay Attack Prevention (Duplicate TxID)")
        print("4. Run Independent BB84 Quantum Channel Simulation")
        print("5. Run Optional Mode C (Experimental Quantum Hybrid)")
        print("6. Rotate Mode A AES Key")
        print("7. Exit")
        choice = input("\nEnter choice (1-7): ").strip()

        if choice == "1":
            tx_id = f"TX2026-{len(engine.transaction_ledger) + 1:03d}"
            sender = input("Enter Sender Name [default: Alice]: ").strip() or "Alice"
            receiver = input("Enter Receiver Name [default: Merchant Store]: ").strip() or "Merchant Store"
            amount_str = input("Enter Transfer Amount INR [default: 25000]: ").strip() or "25000"
            amount = float(amount_str)

            # Re-generate OTP for transaction approval
            engine.otp_manager.generate_otp(demo_user)
            tx_otp = input("Enter transaction confirmation OTP: ").strip()

            res = engine.execute_banking_transaction(
                username=demo_user,
                password=demo_pass,
                otp_entered=tx_otp,
                tx_id=tx_id,
                sender=sender,
                receiver=receiver,
                amount=amount
            )

            if res.get("status") == "SUCCESS":
                latest_tx = res
                print("\n[TRANSACTION EXECUTED SUCCESSFULLY]")
                print(f"Transaction ID:    {res['transaction_id']}")
                print(f"Mode A Latency:    {res['mode_a']['execution_time_ms']} ms (AES-256-GCM)")
                print(f"Mode B Latency:    {res['mode_b']['total_time_ms']} ms (Handshake: {res['mode_b']['handshake_time_ms']} ms)")
                print(f"Mode A Verified:   {res['mode_a']['decryption_verified']}")
                print(f"Mode B Verified:   {res['mode_b']['decryption_verified']}")
            else:
                print(f"\n[TRANSACTION FAILED] Reason: {res.get('reason')}")

        elif choice == "2":
            if not latest_tx:
                print("[WARNING] Please execute at least one transaction first (Option 1).")
                continue
            print("\n[ATTACK LAB] Simulating adversary tampering with ciphertext bits...")
            tamper_res = engine.simulate_tampering_test(latest_tx)
            print(f"Mode A Tampering Detected: {tamper_res['mode_a_tampering_detected']} (InvalidTag caught)")
            print(f"Mode B Tampering Detected: {tamper_res['mode_b_tampering_detected']} (InvalidTag caught)")

        elif choice == "3":
            if not latest_tx:
                print("[WARNING] Please execute at least one transaction first (Option 1).")
                continue
            duplicate_id = latest_tx["transaction_id"]
            print(f"\n[REPLAY ATTACK] Re-submitting existing Transaction ID: '{duplicate_id}'...")
            engine.otp_manager.generate_otp(demo_user)
            tx_otp = input("Enter transaction confirmation OTP: ").strip()
            replay_res = engine.execute_banking_transaction(
                username=demo_user,
                password=demo_pass,
                otp_entered=tx_otp,
                tx_id=duplicate_id,
                sender="Attacker",
                receiver="RogueAccount",
                amount=999999
            )
            print(f"Result: {replay_res['status']} - {replay_res.get('reason')}")

        elif choice == "4":
            print("\n[BB84 QUANTUM CHANNEL SIMULATION]")
            p_eve_str = input("Enter Eve Interception Probability [0.0 - 0.5, default: 0.1]: ").strip() or "0.1"
            noise_str = input("Enter Channel Noise Rate [0.000 - 0.020, default: 0.010]: ").strip() or "0.010"
            q_res = engine.run_quantum_assessment(
                num_qubits=4000,
                interception_prob=float(p_eve_str),
                channel_noise=float(noise_str)
            )
            print("\n--- BB84 Simulation Results ---")
            print(f"Transmitted Qubits:  {q_res['total_transmitted_bits']}")
            print(f"Sifted Key Length:   {q_res['sifted_key_length']} bits")
            print(f"Estimated QBER:      {q_res['qber_percentage']}% (Threshold: 11.0%)")
            print(f"Channel Status:      {q_res['status']}")
            print(f"Usable AES-256 Keys: {q_res['usable_aes_256_keys_count']}")

        elif choice == "5":
            print("\n[OPTIONAL MODE C: EXPERIMENTAL QUANTUM-HYBRID]")
            c_res = engine.execute_experimental_mode_c(
                tx_id=f"TX-HYBRID-{len(engine.transaction_ledger) + 1}",
                sender="Alice",
                receiver="Bob",
                amount=50000
            )
            for k, v in c_res.items():
                print(f"  {k}: {v}")

        elif choice == "6":
            old_key = engine.key_manager.get_active_key_id()
            new_key = engine.key_manager.rotate_key()
            print(f"[KEY MANAGEMENT] Rotated Mode A Key from '{old_key}' -> '{new_key}'.")

        elif choice == "7":
            print("Exiting Q-BankShield. Goodbye!")
            break


if __name__ == "__main__":
    run_interactive_demo()
