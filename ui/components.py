"""Reusable UI components for the Streamlit forensic dashboard."""

from __future__ import annotations

import html
import streamlit as st


def render_page_header(title: str, subtitle: str) -> None:
    safe_title = html.escape(title)
    safe_sub = html.escape(subtitle)
    st.markdown(
        f"""
        <div class="dfir-hero">
            <p class="dfir-hero-title">{safe_title}</p>
            <p class="dfir-hero-sub">{safe_sub}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_readonly_banner() -> None:
    st.markdown(
        """
        <div class="dfir-readonly-banner">
            <strong>READ-ONLY FORENSIC MODE &amp; EPHEMERAL CLOUD WORKSPACE</strong> &mdash;
            Evidence files are opened strictly in read-only binary mode (<code>'rb'</code>) and never modified.
            Uploaded files and generated reports are processed by the hosted server inside this session's
            temporary workspace. <strong>Download your JSON/CSV reports and manifests before closing</strong>,
            and do not upload confidential or real-world sensitive evidence to a public demo.
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, note: str = "", accent_color: str = "#F1F5F9") -> None:
    safe_label = html.escape(label)
    safe_value = html.escape(str(value))
    safe_note = html.escape(note)
    st.markdown(
        f"""
        <div class="dfir-kpi">
            <div class="dfir-kpi-label">{safe_label}</div>
            <div class="dfir-kpi-value" style="color: {accent_color};">{safe_value}</div>
            <div class="dfir-kpi-note">{safe_note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_status_badge(status: str) -> str:
    """Return safe HTML markup for a color-coded status pill."""
    upper = (status or "UNKNOWN").upper()
    css_map = {
        "VERIFIED": "dfir-badge-verified",
        "INTACT": "dfir-badge-intact",
        "OK": "dfir-badge-verified",
        "MODIFIED": "dfir-badge-modified",
        "COMPROMISED": "dfir-badge-compromised",
        "INVALID": "dfir-badge-invalid",
        "MISSING": "dfir-badge-missing",
        "ATTENTION_REQUIRED": "dfir-badge-attention",
        "NEW": "dfir-badge-new",
        "ERROR": "dfir-badge-error",
    }
    cls = css_map.get(upper, "dfir-badge-neutral")
    label = html.escape(upper.replace("_", " "))
    return f'<span class="dfir-badge {cls}">{label}</span>'


def render_section_title(title: str) -> None:
    st.markdown(f'<div class="dfir-section-title">{html.escape(title)}</div>', unsafe_allow_html=True)


def render_integrity_bar(
    verified: int,
    modified: int,
    missing: int,
    new_count: int,
    error_count: int,
) -> None:
    """Render a proportional horizontal integrity status distribution bar."""
    total = verified + modified + missing + new_count + error_count
    if total == 0:
        st.info("No integrity verification results recorded yet for this case.")
        return

    segments = [
        ("Verified", verified, "#10B981"),
        ("Modified", modified, "#EF4444"),
        ("Missing", missing, "#F59E0B"),
        ("New / Untracked", new_count, "#38BDF8"),
        ("Read Error", error_count, "#A855F7"),
    ]

    bar_html = []
    legend_html = []
    for label, count, color in segments:
        if count > 0:
            pct = (count / total) * 100.0
            bar_html.append(
                f'<div style="width:{pct:.2f}%;background:{color};height:100%;" '
                f'title="{html.escape(label)}: {count} ({pct:.1f}%)"></div>'
            )
        legend_html.append(
            f'<span><span class="dfir-dot" style="background:{color};"></span>'
            f'{html.escape(label)}: <strong>{count}</strong></span>'
        )

    st.markdown(
        f"""
        <div class="dfir-bar-track">{''.join(bar_html)}</div>
        <div class="dfir-bar-legend">{''.join(legend_html)}</div>
        """,
        unsafe_allow_html=True,
    )
