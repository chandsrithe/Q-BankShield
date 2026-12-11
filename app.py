"""
Q-BankShield: Main Interactive Streamlit Application
A Simulation-Based BB84 and AES-256-GCM Framework for Secure Banking Transactions with Email OTP Authentication

End-Semester Project Evaluation — Amrita Vishwa Vidyapeetham
Clean 4-Section Architecture:
1. Project Overview
2. BB84 Simulation
3. Secure Banking Transaction
4. Results and Analysis
"""

import os
import sys
import streamlit as st

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from core.banking_engine import BankingEngine
from ui.styles import apply_custom_css
from ui.page_home import render_page_home
from ui.page_bb84 import render_page_bb84
from ui.page_banking import render_page_banking
from ui.page_analytics import render_page_analytics


# -----------------------------------------------------------------------------
# STREAMLIT CONFIGURATION
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="Q-BankShield — Secure Banking Demonstration",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

apply_custom_css()


# -----------------------------------------------------------------------------
# CACHED BANKING ENGINE SINGLETON
# -----------------------------------------------------------------------------
@st.cache_resource
def get_banking_engine() -> BankingEngine:
    """Initializes and caches the persistent banking engine and database connection."""
    return BankingEngine()


engine = get_banking_engine()


# -----------------------------------------------------------------------------
# PAGE WRAPPER FUNCTIONS (FOR st.Page)
# -----------------------------------------------------------------------------
def view_overview():
    render_page_home(engine)


def view_bb84():
    render_page_bb84(engine)


def view_banking():
    render_page_banking(engine)


def view_analytics():
    render_page_analytics(engine)


# -----------------------------------------------------------------------------
# SIDEBAR CONTROLS (CLEAN & MINIMAL)
# -----------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ Q-BankShield")
    st.caption("Quantum-Inspired Secure Banking Framework")

    # Session Authentication Badge
    logged_user = st.session_state.get("authenticated_user")
    if logged_user:
        st.success(f"User: **{logged_user}** (Authenticated)")
    else:
        st.info("User: **Guest** (Unauthenticated)")

    st.markdown("---")

    # Clean System Status
    with st.expander("⚙️ System Status", expanded=False):
        st.markdown("• **Database:** SQLite `data/qbankshield.db`")
        st.markdown(f"• **Active Mode A Key:** `{engine.key_manager.get_active_key_id()[:12]}...`")
        st.markdown("• **Mode B Identities:** Central Reserve / Commercial Bank")
        st.markdown("• **Quantum Simulator:** PennyLane Simulation")

    st.markdown("---")
    if st.button("🔄 Reset Session State", use_container_width=True):
        for k in list(st.session_state.keys()):
            del st.session_state[k]
        st.rerun()

    st.caption("Amrita Vishwa Vidyapeetham | Evaluation 2026")


# -----------------------------------------------------------------------------
# EXACTLY FOUR MAIN SECTIONS
# -----------------------------------------------------------------------------
p_overview = st.Page(
    view_overview,
    title="1. Project Overview",
    icon="🏠",
    default=True,
    url_path="overview"
)

p_bb84 = st.Page(
    view_bb84,
    title="2. BB84 Simulation",
    icon="⚛️",
    url_path="bb84"
)

p_banking = st.Page(
    view_banking,
    title="3. Secure Banking Transaction",
    icon="💳",
    url_path="banking"
)

p_analytics = st.Page(
    view_analytics,
    title="4. Results and Analysis",
    icon="📊",
    url_path="analysis"
)

pages = [
    p_overview,
    p_bb84,
    p_banking,
    p_analytics
]

# Run navigation
nav = st.navigation(pages)
nav.run()
