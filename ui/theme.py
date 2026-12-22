"""Custom CSS styling for a professional cybersecurity / DFIR dashboard."""

import streamlit as st

_DASHBOARD_CSS = """
<style>
/* Global canvas tuning */
.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2.5rem;
    max-width: 1400px;
}

/* Sidebar styling */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #090F1B 0%, #0E1729 100%);
    border-right: 1px solid #1E2D4A;
}

/* Hero Header */
.dfir-hero {
    background: linear-gradient(135deg, #0F1A2E 0%, #112240 60%, #0D1F35 100%);
    border: 1px solid #1F3559;
    border-left: 4px solid #00D4FF;
    border-radius: 10px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 1.25rem;
}
.dfir-hero-title {
    color: #F1F5F9;
    font-size: 1.45rem;
    font-weight: 700;
    letter-spacing: 0.01em;
    margin: 0;
}
.dfir-hero-sub {
    color: #94A3B8;
    font-size: 0.9rem;
    margin-top: 0.25rem;
    margin-bottom: 0;
}

/* KPI Metric Card */
.dfir-kpi {
    background: #111B2E;
    border: 1px solid #1E2D4A;
    border-radius: 10px;
    padding: 1rem 1.1rem;
    height: 100%;
    transition: border-color 0.2s ease;
}
.dfir-kpi:hover {
    border-color: #00D4FF66;
}
.dfir-kpi-label {
    color: #94A3B8;
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 0.35rem;
}
.dfir-kpi-value {
    font-size: 1.65rem;
    font-weight: 700;
    color: #F1F5F9;
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
}
.dfir-kpi-note {
    font-size: 0.78rem;
    color: #64748B;
    margin-top: 0.35rem;
}

/* Read-only forensic banner */
.dfir-readonly-banner {
    background: rgba(0, 212, 255, 0.07);
    border: 1px solid rgba(0, 212, 255, 0.30);
    border-radius: 8px;
    padding: 0.7rem 1rem;
    color: #BAE6FD;
    font-size: 0.85rem;
    margin-bottom: 1rem;
}

/* Status badges */
.dfir-badge {
    display: inline-block;
    padding: 0.2rem 0.65rem;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    border: 1px solid transparent;
}
.dfir-badge-verified, .dfir-badge-intact {
    background: rgba(16, 185, 129, 0.14);
    color: #34D399;
    border-color: rgba(16, 185, 129, 0.45);
}
.dfir-badge-modified, .dfir-badge-compromised, .dfir-badge-invalid {
    background: rgba(239, 68, 68, 0.14);
    color: #F87171;
    border-color: rgba(239, 68, 68, 0.45);
}
.dfir-badge-missing, .dfir-badge-attention {
    background: rgba(245, 158, 11, 0.14);
    color: #FBBF24;
    border-color: rgba(245, 158, 11, 0.45);
}
.dfir-badge-new {
    background: rgba(56, 189, 248, 0.14);
    color: #38BDF8;
    border-color: rgba(56, 189, 248, 0.45);
}
.dfir-badge-error {
    background: rgba(168, 85, 247, 0.14);
    color: #C084FC;
    border-color: rgba(168, 85, 247, 0.45);
}
.dfir-badge-neutral {
    background: rgba(148, 163, 184, 0.12);
    color: #CBD5E1;
    border-color: rgba(148, 163, 184, 0.35);
}

/* Integrity stacked bar */
.dfir-bar-track {
    width: 100%;
    height: 16px;
    background: #1E293B;
    border-radius: 999px;
    overflow: hidden;
    display: flex;
    border: 1px solid #2A3A57;
    margin: 0.5rem 0 0.75rem 0;
}
.dfir-bar-legend {
    display: flex;
    flex-wrap: wrap;
    gap: 1rem;
    font-size: 0.8rem;
    color: #CBD5E1;
}
.dfir-dot {
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 50%;
    margin-right: 0.35rem;
}

/* Section panel */
.dfir-section-title {
    font-size: 1.02rem;
    font-weight: 600;
    color: #E2E8F0;
    border-bottom: 1px solid #1E2D4A;
    padding-bottom: 0.4rem;
    margin: 1.1rem 0 0.75rem 0;
}
.dfir-mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.82rem;
    color: #7DD3FC;
    word-break: break-all;
}
</style>
"""


def inject_theme() -> None:
    """Inject custom DFIR dashboard CSS into the active Streamlit page."""
    st.markdown(_DASHBOARD_CSS, unsafe_allow_html=True)
