"""
Unit tests for the Q-BankShield Streamlit Dashboard:
- Verifies clean compilation and syntax of app.py and all ui/ components.
- Verifies that all 7 required dashboard page render functions are callable.
- Verifies that all required CSV datasets and publication figures exist and are non-empty.
- Verifies terminology glossary completeness for simple mode explanations.
"""

import os
import py_compile
import pandas as pd
import pytest

from core.banking_engine import BankingEngine
from ui.styles import (
    apply_custom_css,
    render_header,
    render_quantum_disclaimer,
    render_p256_disclaimer,
    GLOSSARY,
    get_glossary_help,
    render_glossary_term,
    render_guided_stage_tracker,
    render_workflow_bar
)
from ui.page_home import render_page_home
from ui.page_auth import render_page_auth
from ui.page_bb84 import render_page_bb84
from ui.page_crypto import render_page_crypto
from ui.page_attacks import render_page_attacks
from ui.page_banking import render_page_banking
from ui.page_analytics import render_page_analytics


class TestDashboardArchitecture:
    def test_app_py_syntax_and_compilation(self):
        """Ensures app.py compiles cleanly in memory without syntax errors."""
        app_path = os.path.join(os.path.dirname(__file__), "..", "app.py")
        assert os.path.exists(app_path)
        with open(app_path, "r", encoding="utf-8") as f:
            code = compile(f.read(), app_path, "exec")
        assert code is not None

    def test_all_ui_modules_compile(self):
        """Ensures all UI view modules compile cleanly in memory."""
        ui_dir = os.path.join(os.path.dirname(__file__), "..", "ui")
        for filename in os.listdir(ui_dir):
            if filename.endswith(".py"):
                path = os.path.join(ui_dir, filename)
                with open(path, "r", encoding="utf-8") as f:
                    code = compile(f.read(), path, "exec")
                assert code is not None

    def test_page_renderers_are_callable(self):
        """Verifies that all 7 page renderer functions exist and are callable."""
        renderers = [
            render_page_home,
            render_page_auth,
            render_page_bb84,
            render_page_crypto,
            render_page_attacks,
            render_page_banking,
            render_page_analytics
        ]
        for r in renderers:
            assert callable(r)

    def test_glossary_contains_all_required_technical_terms(self):
        """Ensures the glossary provides simple explanations for all required technical terms (Requirement 5)."""
        required_terms = [
            "AES-256-GCM",
            "ECDH",
            "BB84",
            "QBER",
            "Sifted Key",
            "OTP",
            "Ciphertext",
            "AAD",
            "HKDF",
            "ECDSA"
        ]
        for term in required_terms:
            assert term in GLOSSARY, f"Glossary missing required term: {term}"
            explanation = get_glossary_help(term)
            assert len(explanation) > 10, f"Explanation too short or empty for {term}: '{explanation}'"
            # Verify HTML tooltip generation
            html_snippet = render_glossary_term(term)
            assert term in html_snippet
            assert "title=" in html_snippet

    def test_analytics_datasets_exist_and_non_empty(self):
        """Ensures that the CSV files loaded by the analytics page exist and contain valid records."""
        data_dir = os.path.join(os.path.dirname(__file__), "..", "data")
        
        crypto_summary = os.path.join(data_dir, "crypto_benchmark_summary.csv")
        assert os.path.exists(crypto_summary), f"Missing {crypto_summary}"
        df_c = pd.read_csv(crypto_summary)
        assert len(df_c) == 5, f"Expected 5 payload sizes, got {len(df_c)}"
        assert "mode_a_e2e_mean_ms" in df_c.columns
        assert "mode_b_e2e_mean_ms" in df_c.columns

        bb84_summary = os.path.join(data_dir, "bb84_simulation_scenario_summary.csv")
        assert os.path.exists(bb84_summary), f"Missing {bb84_summary}"
        df_b = pd.read_csv(bb84_summary)
        assert len(df_b) == 24, f"Expected 24 scenarios, got {len(df_b)}"
        assert "mean_qber_pct" in df_b.columns
        assert "mean_secure_bits" in df_b.columns

        scaling_summary = os.path.join(data_dir, "bb84_qubit_scaling.csv")
        assert os.path.exists(scaling_summary)
        df_s = pd.read_csv(scaling_summary)
        assert len(df_s) >= 5

    def test_figures_exist_for_dashboard_display(self):
        """Ensures that publication-quality figures exist in experiments/plots/ for rendering."""
        plots_dir = os.path.join(os.path.dirname(__file__), "..", "experiments", "plots")
        expected_figs = [
            "fig1_qber_vs_eve.png",
            "fig2_qber_vs_noise.png",
            "fig3_abort_rate_vs_eve.png",
            "fig4_sifted_key_yield.png",
            "fig5_secure_key_length_vs_eve.png",
            "fig6_crypto_execution_time_comparison.png",
            "fig7_crypto_throughput_comparison.png",
            "fig8_mode_b_breakdown.png"
        ]
        for fig_name in expected_figs:
            fig_path = os.path.join(plots_dir, fig_name)
            assert os.path.exists(fig_path), f"Figure missing: {fig_path}"
            assert os.path.getsize(fig_path) > 10000, f"Figure too small or corrupted: {fig_path}"
