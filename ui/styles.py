"""
Q-BankShield: Shared UI Styling, Components & Explanatory Glossary
Provides responsive cybersecurity and banking aesthetics, disclaimers,
stage progress tracking, and accessible terminology definitions.
"""

import streamlit as st

# -----------------------------------------------------------------------------
# TERMINOLOGY GLOSSARY (REQUIREMENT 5)
# -----------------------------------------------------------------------------
GLOSSARY = {
    "AES-256-GCM": "A method for encrypting information and detecting modifications",
    "ECDH": "A method for two parties to establish a shared secret key",
    "BB84": "A quantum key distribution protocol",
    "QBER": "The percentage of errors in the tested quantum bits",
    "Sifted Key": "Bits retained after matching measurement bases",
    "OTP": "A temporary verification code",
    "Ciphertext": "Encrypted, unreadable information",
    "AAD": "Additional information authenticated along with encrypted data",
    "HKDF": "A method for deriving a cryptographic key",
    "ECDSA": "A digital signature method",
    "Argon2id": "A memory-hard algorithm used to safely store and verify passwords against hardware cracking",
    "Forward Secrecy": "Ensures past session keys remain safe even if long-term credentials are compromised in the future",
}


def get_glossary_help(term: str) -> str:
    """Returns simple English definition for technical tooltip."""
    return GLOSSARY.get(term, f"Technical term: {term}")


def render_glossary_term(term: str) -> str:
    """Returns HTML snippet with dotted underline and hover definition."""
    definition = GLOSSARY.get(term, "")
    return f'<span title="{definition}" style="cursor:help; border-bottom:1px dotted #2563eb; font-weight:600; color:#1e40af;">{term} ℹ️</span>'


# -----------------------------------------------------------------------------
# CUSTOM CSS STYLING
# -----------------------------------------------------------------------------
def apply_custom_css():
    """Applies modern, clean banking security styling with a navy/blue palette."""
    st.markdown("""
        <style>
        /* Base typography & palette */
        :root {
            --primary-navy: #1e3a8a;
            --accent-blue: #2563eb;
            --text-slate: #1e293b;
            --bg-muted: #f8fafc;
            --border-slate: #e2e8f0;
            --card-border: #cbd5e1;
        }

        /* Clean Page Header */
        .main-header {
            font-size: 1.95rem;
            font-weight: 700;
            color: #0f172a;
            margin-bottom: 0.25rem;
            letter-spacing: -0.02em;
        }
        .sub-header {
            font-size: 1.0rem;
            color: #475569;
            margin-bottom: 1.25rem;
            line-height: 1.5;
        }

        /* Badges */
        .security-badge {
            display: inline-block;
            padding: 0.25rem 0.65rem;
            font-size: 0.78rem;
            font-weight: 600;
            border-radius: 6px;
            background-color: #eff6ff;
            color: #1d4ed8;
            border: 1px solid #bfdbfe;
            margin-bottom: 0.5rem;
        }
        .security-badge-quantum {
            background-color: #f5f3ff;
            color: #6d28d9;
            border: 1px solid #ddd6fe;
        }
        .security-badge-success {
            background-color: #f0fdf4;
            color: #15803d;
            border: 1px solid #bbf7d0;
        }
        .security-badge-warn {
            background-color: #fffbeb;
            color: #b45309;
            border: 1px solid #fde68a;
        }
        .security-badge-danger {
            background-color: #fef2f2;
            color: #b91c1c;
            border: 1px solid #fecaca;
        }

        /* Polished Feature Cards */
        .feature-card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
            padding: 1.1rem;
            box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
            margin-bottom: 1rem;
            height: 100%;
        }
        .feature-card h4 {
            color: #1e3a8a;
            margin-top: 0;
            margin-bottom: 0.4rem;
            font-size: 1.05rem;
        }
        .feature-card p {
            color: #475569;
            font-size: 0.9rem;
            margin-bottom: 0;
            line-height: 1.45;
        }

        /* Guided Walkthrough Stage Stepper */
        .stage-stepper {
            display: flex;
            align-items: center;
            justify-content: space-between;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            padding: 0.6rem 0.8rem;
            margin-bottom: 1.2rem;
            overflow-x: auto;
        }
        .stage-step {
            display: flex;
            align-items: center;
            font-size: 0.82rem;
            font-weight: 500;
            color: #64748b;
            white-space: nowrap;
        }
        .stage-step.active {
            color: #1d4ed8;
            font-weight: 700;
        }
        .stage-step.completed {
            color: #15803d;
            font-weight: 600;
        }
        .stage-num {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 22px;
            height: 22px;
            border-radius: 50%;
            background: #e2e8f0;
            color: #475569;
            font-size: 0.75rem;
            margin-right: 0.4rem;
            font-weight: 700;
        }
        .stage-step.active .stage-num {
            background: #1d4ed8;
            color: #ffffff;
        }
        .stage-step.completed .stage-num {
            background: #15803d;
            color: #ffffff;
        }
        .stage-arrow {
            margin: 0 0.5rem;
            color: #cbd5e1;
            font-weight: bold;
        }

        /* Workflow Visual Bar */
        .workflow-bar {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            padding: 0.75rem 1rem;
            margin-bottom: 1.25rem;
            gap: 0.4rem;
        }
        .workflow-node {
            background: #ffffff;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            padding: 0.35rem 0.65rem;
            font-size: 0.82rem;
            font-weight: 600;
            color: #1e3a8a;
            box-shadow: 0 1px 2px rgba(0,0,0,0.03);
        }
        .workflow-sep {
            color: #94a3b8;
            font-weight: bold;
            font-size: 0.85rem;
        }

        /* Code / Hex Snippets */
        .hex-code {
            font-family: 'Consolas', 'Courier New', Courier, monospace;
            background-color: #f1f5f9;
            border: 1px solid #e2e8f0;
            border-radius: 4px;
            padding: 0.2rem 0.45rem;
            font-size: 0.84rem;
            word-break: break-all;
            color: #0f172a;
        }

        /* Receipt Card */
        .receipt-card {
            background: #ffffff;
            border: 2px solid #bbf7d0;
            border-radius: 10px;
            padding: 1.25rem;
            box-shadow: 0 2px 6px rgba(22, 101, 52, 0.08);
            margin-top: 0.75rem;
            margin-bottom: 1rem;
        }
        .receipt-title {
            font-size: 1.15rem;
            font-weight: 700;
            color: #15803d;
            margin-bottom: 0.5rem;
            display: flex;
            align-items: center;
            gap: 0.4rem;
        }

        /* Simple Result Highlight */
        .result-highlight {
            background: #f8fafc;
            border-left: 4px solid #2563eb;
            border-radius: 4px;
            padding: 0.75rem 1rem;
            margin: 0.75rem 0;
            font-size: 0.92rem;
            color: #1e293b;
        }

        /* Mode Selector Box in sidebar */
        .mode-indicator {
            background: #eff6ff;
            border: 1px solid #bfdbfe;
            border-radius: 6px;
            padding: 0.5rem 0.75rem;
            font-size: 0.82rem;
            color: #1e40af;
            font-weight: 600;
            margin-bottom: 0.8rem;
        }
        </style>
    """, unsafe_allow_html=True)


def render_header(title: str, subtitle: str, category: str = "Banking Security"):
    """Renders a standard clean page header."""
    st.markdown(f'<div class="security-badge">{category}</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="main-header">{title}</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="sub-header">{subtitle}</div>', unsafe_allow_html=True)


def render_guided_stage_tracker(current_stage: int, total_stages: int = 4):
    """
    Renders a 4-stage visual progress stepper for the simplified demonstration flow.
    Stages:
    1: Project Overview
    2: BB84 Simulation
    3: Secure Banking
    4: Results & Analysis
    """
    if total_stages == 4:
        stages = [
            (1, "Project Overview"),
            (2, "BB84 Simulation"),
            (3, "Secure Banking"),
            (4, "Results & Analysis")
        ]
    else:
        stages = [
            (1, "Understand Project"),
            (2, "User Authentication"),
            (3, "Quantum Security"),
            (4, "Message Encryption"),
            (5, "Banking Demo")
        ]

    html_parts = ['<div class="stage-stepper">']
    for idx, name in stages:
        if idx < current_stage:
            cls = "stage-step completed"
            icon = "✓"
        elif idx == current_stage:
            cls = "stage-step active"
            icon = str(idx)
        else:
            cls = "stage-step"
            icon = str(idx)

        html_parts.append(f'<div class="{cls}"><span class="stage-num">{icon}</span>{name}</div>')
        if idx < total_stages:
            html_parts.append('<div class="stage-arrow">→</div>')

    html_parts.append('</div>')
    st.markdown("".join(html_parts), unsafe_allow_html=True)

    # Progress bar
    progress_val = min(1.0, max(0.0, current_stage / total_stages))
    st.progress(progress_val, text=f"Guided Demonstration: Stage {current_stage} of {total_stages}")


def render_workflow_bar():
    """Renders the simple visual transaction workflow required on Home."""
    steps = [
        "1. User Login",
        "2. OTP Verification",
        "3. Select Encryption",
        "4. Secure Transaction",
        "5. Integrity Verification",
        "6. Transaction Receipt"
    ]
    html_parts = ['<div class="workflow-bar">']
    for i, step in enumerate(steps):
        html_parts.append(f'<div class="workflow-node">{step}</div>')
        if i < len(steps) - 1:
            html_parts.append('<div class="workflow-sep">➔</div>')
    html_parts.append('</div>')
    st.markdown("".join(html_parts), unsafe_allow_html=True)


def render_quantum_disclaimer():
    """Renders academic notice regarding quantum simulation boundaries."""
    st.info(
        "**Academic Notice — Quantum Simulation Boundary:**\n"
        "The BB84 module simulates single-qubit quantum states, channel noise, and projective measurements in software via **PennyLane**. "
        "It models protocol dynamics and theoretical key rates (11% Gottesman-Lo abort threshold), but does not replace physical optical QKD hardware.",
        icon="ℹ️"
    )


def render_p256_disclaimer():
    """Renders notice regarding classical forward secrecy vs quantum threats."""
    st.warning(
        "**Cryptographic Notice — Classical Forward Secrecy vs. Post-Quantum Security:**\n"
        "**Mode B** uses authenticated NIST P-256 ECDH. This provides forward secrecy against classical adversaries, "
        "but relies on elliptic curve discrete logarithms, which are theoretically vulnerable to Shor's algorithm on a cryptographically relevant quantum computer.",
        icon="⚠️"
    )
