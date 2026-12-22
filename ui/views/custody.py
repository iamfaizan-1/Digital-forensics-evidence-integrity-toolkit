"""Chain of Custody Manager view: append-only hash-chained handling ledger."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.config import CUSTODY_ACTIONS
from core.exceptions import ForensicError
from ui.components import (
    render_kpi_card,
    render_page_header,
    render_section_title,
    render_status_badge,
)
from ui.state import get_active_case_id, get_examiner_name, get_service


def render() -> None:
    render_page_header(
        "Chain of Custody Manager",
        "Maintain an append-only, hash-chained record of evidence collection, transfer, examination, verification, storage, and release events.",
    )

    service = get_service()
    case_id = get_active_case_id()
    if not case_id:
        st.info("Select or create a case in **Evidence Acquisition** or **SHA-256 Hash Generator** to manage its Chain of Custody ledger.")
        return

    evidence_options = ["CASE-ALL"]
    evidence_hash_map = {}
    try:
        manifest, records = service.load_baseline(case_id)
        evidence_hash_map["CASE-ALL"] = manifest.get("records_digest_sha256", "")
        for rec in records:
            evidence_options.append(rec.evidence_id)
            evidence_hash_map[rec.evidence_id] = rec.sha256 or ""
    except ForensicError:
        pass

    is_valid, chain_msg, entry_count = service.verify_custody_chain(case_id)
    audit_valid, audit_msg, audit_count = service.verify_audit_chain(case_id)

    k1, k2, k3 = st.columns(3)
    with k1:
        render_kpi_card(
            "Custody Ledger",
            "INTACT" if is_valid else "TAMPERED",
            f"{entry_count} chained entries",
            "#10B981" if is_valid else "#EF4444",
        )
    with k2:
        render_kpi_card(
            "Audit Trail",
            "INTACT" if audit_valid else "TAMPERED",
            f"{audit_count} append-only JSONL events",
            "#10B981" if audit_valid else "#EF4444",
        )
    with k3:
        st.markdown(
            f"**Custody Verification:** {render_status_badge('INTACT' if is_valid else 'INVALID')}",
            unsafe_allow_html=True,
        )
        st.caption(chain_msg)
        st.caption(audit_msg)

    render_section_title("Record Evidence Handling Event")
    with st.form("custody_entry_form"):
        c1, c2, c3 = st.columns(3)
        with c1:
            selected_evd = st.selectbox("Evidence ID", options=evidence_options)
        with c2:
            action = st.selectbox(
                "Action Performed",
                options=list(CUSTODY_ACTIONS),
                help="Includes COLLECTED, TRANSFERRED, EXAMINED, SEALED, VERIFIED, STORED, EXPORTED, RELEASED.",
            )
        with c3:
            actor = st.text_input(
                "Handler Name",
                value=get_examiner_name(),
            )

        reason = st.text_input(
            "Reason for Handling",
            placeholder="e.g., Initial field collection, transfer to forensic lab, malware triage examination...",
        )

        l1, l2 = st.columns(2)
        with l1:
            source_loc = st.text_input("Source Location", placeholder="e.g., Evidence Vault A / Locker 04")
        with l2:
            dest_loc = st.text_input("Destination Location", placeholder="e.g., Forensic Lab Workstation 02")

        notes = st.text_area(
            "Investigator Notes (clearly separated from recorded facts in reports)",
            placeholder="Seal number, observed condition, or contextual remarks...",
        )
        include_hash = st.checkbox("Attach current baseline SHA-256 digest automatically", value=True)
        submit = st.form_submit_button("Append Hash-Chained Custody Entry", type="primary")

    if submit:
        try:
            digest = evidence_hash_map.get(selected_evd, "") if include_hash else ""
            entry = service.record_custody_event(
                case_id=case_id,
                evidence_id=selected_evd,
                action=action,
                actor=actor,
                reason=reason,
                source_location=source_loc,
                destination_location=dest_loc,
                notes=notes,
                verified_sha256=digest,
            )
            st.success(
                f"Appended custody entry **{entry.entry_id}** ({entry.action} on {entry.evidence_id}) "
                f"and logged event to the append-only audit trail."
            )
            st.rerun()
        except (ForensicError, ValueError) as exc:
            st.error(f"Failed to record custody event: {exc}")

    render_section_title("Chain of Custody Ledger (Newest First)")
    entries = service.get_custody_entries(case_id)
    if not entries:
        st.info("No custody entries recorded yet.")
        return

    fc1, fc2 = st.columns(2)
    with fc1:
        filter_evd = st.selectbox("Filter by Evidence ID", ["ALL"] + sorted({e.evidence_id for e in entries}))
    with fc2:
        filter_act = st.selectbox("Filter by Action", ["ALL"] + sorted({e.action for e in entries}))

    filtered = [
        e for e in entries
        if (filter_evd == "ALL" or e.evidence_id == filter_evd)
        and (filter_act == "ALL" or e.action == filter_act)
    ]

    rows = [
        {
            "Entry ID": e.entry_id,
            "Date & Time (UTC)": e.timestamp_utc,
            "Evidence ID": e.evidence_id,
            "Action Performed": e.action,
            "Handler Name": e.actor,
            "Reason for Handling": e.reason,
            "From": e.source_location,
            "To": e.destination_location,
            "SHA-256 (prefix)": f"{e.verified_sha256[:16]}..." if e.verified_sha256 else "",
            "Investigator Notes": e.notes,
            "Entry Hash (prefix)": f"{e.entry_hash[:16]}...",
        }
        for e in reversed(filtered)
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
