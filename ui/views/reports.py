"""Investigation Report Generator view: JSON & CSV exports clearly separating facts from notes."""

from __future__ import annotations

from datetime import datetime, timezone

import streamlit as st

from core.exceptions import ForensicError
from core.report_generator import (
    custody_entries_to_csv_bytes,
    evidence_inventory_to_csv_bytes,
    integrity_findings_to_csv_bytes,
    sanitize_filename_token,
    serialize_report_json_bytes,
    unified_investigation_report_to_csv_bytes,
)
from ui.components import render_page_header, render_section_title
from ui.state import get_active_case_id, get_examiner_name, get_last_integrity_report, get_service


def render() -> None:
    render_page_header(
        "Investigation Report Generator",
        "Generate structured JSON and CSV investigation reports that strictly separate system-recorded forensic facts from human-authored investigator notes.",
    )

    service = get_service()
    case_id = get_active_case_id()
    if not case_id:
        st.info("Select or create a case in **Evidence Acquisition** or **SHA-256 Hash Generator** before generating reports.")
        return

    if not service.list_available_manifests(case_id):
        st.warning("This case does not have a baseline or hash manifest yet. Acquire evidence or generate hashes first.")
        return

    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    integrity_report = get_last_integrity_report(case_id)

    render_section_title("1. Investigation Details & Examiner Notes")
    c1, c2, c3 = st.columns(3)
    with c1:
        investigation_id = st.text_input(
            "Investigation ID",
            value=f"INV-{case_id}-{today_utc.replace('-', '')}",
        )
    with c2:
        investigation_date = st.text_input(
            "Investigation Date (UTC)",
            value=today_utc,
            help="ISO date (YYYY-MM-DD).",
        )
    with c3:
        examiner = st.text_input(
            "Lead Examiner",
            value=get_examiner_name(),
        )

    case_notes = st.text_area(
        "Investigator Notes (stored separately under INVESTIGATOR_NOTE — never mixed with recorded facts)",
        placeholder="Subjective observations, context, hypotheses, or next investigative steps...",
    )

    try:
        report_dict, records, custody_entries = service.build_report(
            case_id=case_id,
            examiner=examiner,
            integrity_report=integrity_report,
            case_notes=case_notes,
            investigation_id=investigation_id,
            investigation_date_utc=investigation_date,
        )
    except ForensicError as exc:
        st.error(f"Could not assemble investigation report: {exc}")
        return

    if integrity_report is None:
        st.info(
            "Tip: Run **Integrity Checker** first if you want live VERIFIED / MODIFIED / MISSING / NEW "
            "results included in this report."
        )

    safe_inv_name = sanitize_filename_token(investigation_id, fallback=case_id)
    render_section_title("2. Export Reports (JSON & CSV)")
    d1, d2, d3, d4, d5 = st.columns(5)
    with d1:
        st.download_button(
            "Full Report (JSON)",
            data=serialize_report_json_bytes(report_dict),
            file_name=f"{safe_inv_name}_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with d2:
        st.download_button(
            "Unified Report (CSV)",
            data=unified_investigation_report_to_csv_bytes(report_dict),
            file_name=f"{safe_inv_name}_report.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with d3:
        st.download_button(
            "Evidence Inventory CSV",
            data=evidence_inventory_to_csv_bytes(records),
            file_name=f"{safe_inv_name}_evidence_inventory.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with d4:
        if integrity_report is not None:
            st.download_button(
                "Integrity Findings CSV",
                data=integrity_findings_to_csv_bytes(integrity_report),
                file_name=f"{safe_inv_name}_integrity_findings.csv",
                mime="text/csv",
                use_container_width=True,
            )
        else:
            st.button("Integrity CSV (Run Check)", disabled=True, use_container_width=True)
    with d5:
        st.download_button(
            "Chain of Custody CSV",
            data=custody_entries_to_csv_bytes(custody_entries),
            file_name=f"{safe_inv_name}_chain_of_custody.csv",
            mime="text/csv",
            use_container_width=True,
        )

    st.caption(f"Archive directory: `{service.reports_dir}` (strictly isolated from evidence sources).")
    if st.button("Save Complete JSON & CSV Bundle to Disk", type="primary"):
        try:
            saved = service.export_reports(
                case_id=case_id,
                examiner=examiner,
                integrity_report=integrity_report,
                case_notes=case_notes,
                investigation_id=investigation_id,
                investigation_date_utc=investigation_date,
            )
            st.success(f"Saved {len(saved)} report file(s) to `{service.reports_dir}`:")
            for label, path in saved.items():
                st.write(f"- **{label}**: `{path.name}`")
        except (ForensicError, ValueError) as exc:
            st.error(f"Failed to export report bundle: {exc}")

    render_section_title("3. Facts vs. Investigator Notes Preview")
    tab_summary, tab_facts, tab_notes, tab_raw = st.tabs(
        ["Summary", "Recorded Facts (Objective)", "Investigator Notes (Commentary)", "Full JSON"]
    )
    with tab_summary:
        st.json(report_dict["report_metadata"])
        st.json(report_dict["forensic_summary"])
    with tab_facts:
        st.info("Everything in this tab is **RECORDED_FACT**: system-observed hashes, metadata, file types, integrity statuses, and hash-chained events.")
        st.json(report_dict["recorded_facts"])
    with tab_notes:
        st.warning("Everything in this tab is **INVESTIGATOR_NOTE**: human-authored reasons, remarks, and context — kept strictly separate from forensic measurements.")
        st.json(report_dict["investigator_notes"])
    with tab_raw:
        st.json(report_dict)
