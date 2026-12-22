"""Overview Dashboard view: case posture, KPIs, and quick actions."""

from __future__ import annotations

import html
import pandas as pd
import streamlit as st

from core.exceptions import ForensicError
from core.metadata_extractor import format_bytes
from ui.components import (
    render_integrity_bar,
    render_kpi_card,
    render_page_header,
    render_readonly_banner,
    render_section_title,
    render_status_badge,
)
from ui.state import get_active_case_id, get_last_integrity_report, get_service


def render() -> None:
    render_page_header(
        "Digital Forensics & Evidence Integrity Overview",
        "Monitor evidence baselines, cryptographic integrity posture, chain of custody health, and audit trail status.",
    )
    render_readonly_banner()

    service = get_service()
    case_id = get_active_case_id()

    if not case_id:
        st.info(
            "No active forensic case in this session yet. Enable **DEMO MODE (Synthetic Sample)** in the sidebar "
            "for an instant walkthrough, or open **Evidence Acquisition** to upload evidence files and lock a SHA-256 baseline."
        )
        render_section_title("Recommended Workflow")
        w1, w2, w3, w4 = st.columns(4)
        with w1:
            render_kpi_card("Step 1", "Acquire", "Scan folder & generate SHA-256 baseline", "#00D4FF")
        with w2:
            render_kpi_card("Step 2", "Inspect", "Review metadata & magic-byte mismatches", "#38BDF8")
        with w3:
            render_kpi_card("Step 3", "Verify", "Detect modified, missing & new files", "#10B981")
        with w4:
            render_kpi_card("Step 4", "Report", "Track custody & export JSON/CSV reports", "#F59E0B")
        return

    try:
        manifest, records = service.load_baseline(case_id)
    except ForensicError as exc:
        st.warning(str(exc))
        return

    integrity_report = get_last_integrity_report(case_id)
    custody_valid, custody_msg, custody_count = service.verify_custody_chain(case_id)
    audit_valid, audit_msg, audit_count = service.verify_audit_chain(case_id)

    total_bytes = sum(r.size_bytes or 0 for r in records)
    mismatch_count = sum(
        1 for r in records if r.file_type and (r.file_type.extension_mismatch or r.file_type.double_extension_warning)
    )
    read_error_count = sum(1 for r in records if r.read_status == "ERROR")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Baseline Files", str(len(records)), f"Total: {format_bytes(total_bytes)}", "#00D4FF")
    with c2:
        if integrity_report:
            posture = integrity_report.overall_status
            color = "#10B981" if posture == "INTACT" else ("#EF4444" if posture == "COMPROMISED" else "#F59E0B")
            render_kpi_card("Integrity Posture", posture.replace("_", " "), f"Verified: {integrity_report.verified_count}", color)
        else:
            render_kpi_card("Integrity Posture", "PENDING", "Run Integrity Check to verify", "#94A3B8")
    with c3:
        color = "#F59E0B" if mismatch_count > 0 else "#10B981"
        render_kpi_card("Type Anomalies", str(mismatch_count), "Extension / double-ext alerts", color)
    with c4:
        color = "#10B981" if custody_valid else "#EF4444"
        render_kpi_card("Custody Chain", "INTACT" if custody_valid else "TAMPERED", f"{custody_count} ledger entries", color)
    with c5:
        color = "#10B981" if audit_valid else "#EF4444"
        render_kpi_card("Audit Trail", "INTACT" if audit_valid else "TAMPERED", f"{audit_count} signed events", color)

    render_section_title("Active Case Profile")
    meta_col1, meta_col2 = st.columns([2, 1])
    with meta_col1:
        st.markdown(
            f"""
            **Case ID:** `{html.escape(str(case_id))}`  
            **Source Directory:** `{html.escape(str(manifest.get('source_directory', 'N/A')))}`  
            **Baseline Created (UTC):** `{html.escape(str(manifest.get('created_at_utc', 'N/A')))}`  
            **Examiner:** `{html.escape(str(manifest.get('examiner') or 'Unspecified'))}`  
            **Manifest Records Digest (SHA-256):**
            <div class="dfir-mono">{html.escape(str(manifest.get('records_digest_sha256', 'N/A')))}</div>
            """,
            unsafe_allow_html=True,
        )
    with meta_col2:
        st.markdown(f"**Custody Verification:** {render_status_badge('INTACT' if custody_valid else 'INVALID')}", unsafe_allow_html=True)
        st.caption(custody_msg)
        st.markdown(f"**Audit Verification:** {render_status_badge('INTACT' if audit_valid else 'INVALID')}", unsafe_allow_html=True)
        st.caption(audit_msg)
        if read_error_count:
            st.warning(f"{read_error_count} file(s) had read errors during acquisition.")

    render_section_title("Integrity Verification Breakdown")
    if integrity_report:
        render_integrity_bar(
            verified=integrity_report.verified_count,
            modified=integrity_report.modified_count,
            missing=integrity_report.missing_count,
            new_count=integrity_report.new_count,
            error_count=integrity_report.error_count,
        )
    else:
        st.info("No integrity verification run in this session yet. Navigate to **Integrity Checker** to verify evidence against the baseline.")

    render_section_title("Evidence Category Distribution")
    if records:
        category_counts = {}
        for rec in records:
            cat = rec.file_type.category if rec.file_type else "Unclassified"
            category_counts[cat] = category_counts.get(cat, 0) + 1
        chart_df = pd.DataFrame(
            [{"Category": k, "Files": v} for k, v in sorted(category_counts.items(), key=lambda x: -x[1])]
        ).set_index("Category")
        st.bar_chart(chart_df, color="#00D4FF")

    render_section_title("Recent Evidence Inventory Snapshot")
    rows = []
    for rec in records[:10]:
        rows.append(
            {
                "Evidence ID": rec.evidence_id,
                "Relative Path": rec.relative_path,
                "Size": rec.metadata.size_human if rec.metadata else "N/A",
                "Detected Type": rec.file_type.detected_type if rec.file_type else "Unknown",
                "Mismatch": "YES" if (rec.file_type and rec.file_type.extension_mismatch) else "No",
                "SHA-256 (prefix)": f"{rec.sha256[:16]}..." if rec.sha256 else "ERROR",
                "Read Status": rec.read_status,
            }
        )
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
