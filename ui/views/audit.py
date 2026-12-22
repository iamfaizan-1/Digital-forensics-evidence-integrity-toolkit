"""Audit Log view: inspect append-only hash-chained forensic activity logs."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from core.exceptions import ForensicError
from ui.components import (
    render_kpi_card,
    render_page_header,
    render_section_title,
    render_status_badge,
)
from ui.state import get_active_case_id, get_service


def render() -> None:
    render_page_header(
        "Forensic Audit Log & Chain Verification",
        "Inspect the immutable, hash-chained JSONL trail of all scans, baseline captures, integrity checks, custody actions, and report exports.",
    )

    service = get_service()
    case_id = get_active_case_id()
    if not case_id:
        st.info("Select or create a case in **Evidence Acquisition** to view its audit trail.")
        return

    try:
        is_valid, message, count = service.verify_audit_chain(case_id)
        events = service.get_audit_events(case_id)
    except ForensicError as exc:
        st.error(f"Audit log error: {exc}")
        return

    k1, k2 = st.columns([1, 2])
    with k1:
        render_kpi_card(
            "Audit Chain Status",
            "INTACT" if is_valid else "TAMPERED",
            f"{count} signed JSONL events",
            "#10B981" if is_valid else "#EF4444",
        )
    with k2:
        st.markdown(
            f"**Verification Outcome:** {render_status_badge('INTACT' if is_valid else 'INVALID')}",
            unsafe_allow_html=True,
        )
        st.caption(message)

    if not events:
        st.info("No audit events have been logged for this case yet.")
        return

    render_section_title("Event Timeline")
    fc1, fc2 = st.columns(2)
    with fc1:
        mod_filter = st.selectbox("Filter by Module", ["ALL"] + sorted({e.module for e in events}))
    with fc2:
        out_filter = st.selectbox("Filter by Outcome", ["ALL"] + sorted({e.outcome for e in events}))

    filtered = [
        e for e in events
        if (mod_filter == "ALL" or e.module == mod_filter)
        and (out_filter == "ALL" or e.outcome == out_filter)
    ]

    rows = [
        {
            "Event ID": e.event_id,
            "Timestamp (UTC)": e.timestamp_utc,
            "Module": e.module,
            "Action": e.action,
            "Outcome": e.outcome,
            "Target": e.target,
            "Details": json.dumps(e.details, ensure_ascii=False),
            "Event Hash (prefix)": f"{e.event_hash[:16]}...",
        }
        for e in reversed(filtered)
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
