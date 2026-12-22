"""Evidence Acquisition view: read-only scan, SHA-256 hashing, metadata & magic-byte inspection."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.case_service import validate_case_id
from core.config import MAX_UPLOAD_FILES, MAX_UPLOAD_FILE_MB, MAX_UPLOAD_TOTAL_MB
from core.exceptions import ForensicError
from core.upload_manager import prepare_demo_evidence_copy, stage_uploaded_files
from ui.components import (
    render_kpi_card,
    render_page_header,
    render_readonly_banner,
    render_section_title,
)
from ui.state import (
    get_active_case_id,
    get_examiner_name,
    get_service,
    get_session_workspace,
    set_active_case_id,
    set_examiner_name,
    set_last_integrity_report,
)


def render() -> None:
    render_page_header(
        "Evidence Acquisition & Baseline Lock",
        "Acquire uploaded or synthetic demo evidence in read-only mode, generate SHA-256 digests, extract metadata, inspect magic-byte signatures, and lock a baseline manifest.",
    )
    render_readonly_banner()

    service = get_service()
    ws = get_session_workspace()

    source_mode = st.radio(
        "Acquisition Source",
        options=[
            "Upload Evidence Files (Cloud-Ready)",
            "Synthetic Demo Evidence (DEMO MODE)",
            "Local Directory Path (Self-Hosted)",
        ],
        horizontal=True,
    )

    with st.form("acquisition_form"):
        col1, col2 = st.columns(2)
        with col1:
            case_id_input = st.text_input(
                "Case Identifier",
                value=get_active_case_id() or "CASE-2026-001",
                help="Alphanumeric ID with hyphens or underscores (e.g., CASE-2026-001).",
            )
            if source_mode == "Upload Evidence Files (Cloud-Ready)":
                uploaded_files = st.file_uploader(
                    f"Upload Evidence Files (max {MAX_UPLOAD_FILES} files, {MAX_UPLOAD_FILE_MB} MiB/file, {MAX_UPLOAD_TOTAL_MB} MiB total)",
                    accept_multiple_files=True,
                )
                evidence_dir_input = ""
            elif source_mode == "Synthetic Demo Evidence (DEMO MODE)":
                uploaded_files = None
                evidence_dir_input = str(ws.demo_dir)
                st.info("Uses this session's isolated copy of the synthetic `sample_evidence` files.")
            else:
                uploaded_files = None
                evidence_dir_input = st.text_input(
                    "Evidence Source Directory",
                    value=str(ws.demo_dir),
                    placeholder="e.g., /path/to/evidence_folder",
                    help="Local directory examined in read-only mode. Must be separate from case/report storage.",
                )
        with col2:
            examiner_input = st.text_input(
                "Examiner Name / Badge ID",
                value=get_examiner_name(),
            )
            notes_input = st.text_input(
                "Acquisition Notes",
                value="",
                placeholder="Initial read-only forensic acquisition notes...",
            )

        opt1, opt2 = st.columns(2)
        with opt1:
            recursive = st.checkbox("Scan subdirectories recursively", value=True)
        with opt2:
            include_hidden = st.checkbox("Include hidden files (dotfiles)", value=True)

        submitted = st.form_submit_button("Start Read-Only Acquisition & Lock Baseline", type="primary")

    if submitted:
        progress_bar = st.progress(0, text="Initializing read-only evidence scan...")

        def _on_progress(current: int, total: int, rel_path: str) -> None:
            pct = int((current / max(total, 1)) * 100)
            progress_bar.progress(pct, text=f"Hashing [{current}/{total}]: {rel_path}")

        try:
            safe_id = validate_case_id(case_id_input)
            if source_mode == "Upload Evidence Files (Cloud-Ready)":
                staged_dir, _ = stage_uploaded_files(
                    uploaded_files or [],
                    ws.uploads_dir / f"acq_{safe_id}",
                    clear_existing=True,
                )
                resolved_source = staged_dir
            elif source_mode == "Synthetic Demo Evidence (DEMO MODE)":
                resolved_source = prepare_demo_evidence_copy(ws.demo_dir, reset=False)
            else:
                resolved_source = evidence_dir_input

            manifest, records, skipped_symlinks, skipped_errors = service.acquire_baseline(
                case_id=safe_id,
                evidence_dir=resolved_source,
                examiner=examiner_input,
                notes=notes_input,
                recursive=recursive,
                include_hidden=include_hidden,
                progress_callback=_on_progress,
            )
            progress_bar.empty()
            set_examiner_name(examiner_input)
            set_active_case_id(manifest["case_id"])
            set_last_integrity_report(manifest["case_id"], None)

            st.success(
                f"Baseline locked for case **{manifest['case_id']}** — "
                f"{len(records)} evidence file(s) hashed with SHA-256 and recorded in Chain of Custody."
            )
            if skipped_symlinks:
                st.info(f"Skipped {len(skipped_symlinks)} symbolic link(s) to preserve acquisition boundary.")
            if skipped_errors:
                st.warning(f"Encountered {len(skipped_errors)} directory access warning(s). Check Audit Log for details.")
        except (ForensicError, ValueError) as exc:
            progress_bar.empty()
            st.error(f"Acquisition failed: {exc}")

    # Display active case acquired inventory
    active_case = get_active_case_id()
    if not active_case:
        return

    try:
        manifest, records = service.load_baseline(active_case)
    except ForensicError:
        return

    render_section_title(f"Acquired Evidence Inventory — {active_case}")
    mismatch_count = sum(
        1 for r in records if r.file_type and (r.file_type.extension_mismatch or r.file_type.double_extension_warning)
    )
    ok_count = sum(1 for r in records if r.read_status == "OK")
    err_count = sum(1 for r in records if r.read_status == "ERROR")

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Total Evidence Items", str(len(records)), "Baseline locked", "#00D4FF")
    with k2:
        render_kpi_card("Readable (OK)", str(ok_count), "SHA-256 generated", "#10B981")
    with k3:
        render_kpi_card("Type Mismatches", str(mismatch_count), "Inspect flagged items", "#F59E0B" if mismatch_count else "#10B981")
    with k4:
        render_kpi_card("Read Errors", str(err_count), "Permission / I/O failures", "#A855F7" if err_count else "#94A3B8")

    # Search & anomaly filter
    f1, f2 = st.columns([3, 1])
    with f1:
        search_q = st.text_input("Filter by filename, path, ID, or detected type", value="")
    with f2:
        only_anomalies = st.checkbox("Show anomalies only", value=False)

    filtered = []
    for rec in records:
        ft = rec.file_type
        is_anomaly = bool(ft and (ft.extension_mismatch or ft.double_extension_warning)) or rec.read_status == "ERROR"
        if only_anomalies and not is_anomaly:
            continue
        if search_q.strip():
            needle = search_q.strip().lower()
            haystack = " ".join(
                [
                    rec.evidence_id,
                    rec.relative_path,
                    rec.sha256 or "",
                    ft.detected_type if ft else "",
                ]
            ).lower()
            if needle not in haystack:
                continue
        filtered.append(rec)

    table_rows = []
    for rec in filtered:
        meta = rec.metadata
        ft = rec.file_type
        table_rows.append(
            {
                "Evidence ID": rec.evidence_id,
                "Relative Path": rec.relative_path,
                "Size": meta.size_human if meta else "N/A",
                "Declared Ext": ft.declared_extension if ft else "",
                "Detected Type": ft.detected_type if ft else "Unknown",
                "Ext Mismatch": "FLAGGED" if (ft and ft.extension_mismatch) else "OK",
                "Double Ext": "FLAGGED" if (ft and ft.double_extension_warning) else "OK",
                "Modified (UTC)": meta.modified_at_utc if meta else "",
                "SHA-256": rec.sha256 or "READ ERROR",
                "Status": rec.read_status,
            }
        )

    if table_rows:
        st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

        render_section_title("Deep Artifact Inspector")
        labels = [f"{r.evidence_id} — {r.relative_path}" for r in filtered]
        chosen_label = st.selectbox("Select an evidence item for full forensic metadata & signature inspection", labels)
        chosen = filtered[labels.index(chosen_label)]

        ic1, ic2 = st.columns(2)
        with ic1:
            st.markdown("**Cryptographic Digest (SHA-256)**")
            st.code(chosen.sha256 or "UNAVAILABLE", language="text")
            if chosen.metadata:
                st.markdown("**Filesystem Metadata**")
                st.json(chosen.metadata.to_dict())
        with ic2:
            if chosen.file_type:
                st.markdown("**Magic-Byte File Type Identification**")
                if chosen.file_type.extension_mismatch:
                    st.warning(chosen.file_type.notes)
                if chosen.file_type.double_extension_warning:
                    st.error("Double-extension masquerading pattern detected in filename!")
                st.json(chosen.file_type.to_dict())
            if chosen.error_message:
                st.error(f"Read Error Detail: {chosen.error_message}")
    else:
        st.info("No evidence items match the active filters.")
