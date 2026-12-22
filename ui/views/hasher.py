"""SHA-256 Hash Generator view: chunked read-only hashing & JSON evidence manifest."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from core.config import MAX_UPLOAD_FILES, MAX_UPLOAD_FILE_MB, MAX_UPLOAD_TOTAL_MB
from core.exceptions import ForensicError
from core.hasher import build_hash_manifest_dict
from core.metadata_extractor import format_bytes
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
)

_CHUNK_OPTIONS = {
    "64 KiB (small memory footprint)": 64 * 1024,
    "256 KiB": 256 * 1024,
    "1 MiB (recommended)": 1024 * 1024,
    "4 MiB (fast for large files)": 4 * 1024 * 1024,
}


def render() -> None:
    render_page_header(
        "SHA-256 Hash Generator & Manifest",
        "Compute read-only cryptographic SHA-256 digests in chunks for selected or all scanned evidence files, record UTC timestamps, and lock a JSON evidence manifest.",
    )
    render_readonly_banner()

    service = get_service()
    ws = get_session_workspace()
    scan_result = st.session_state.get("last_scan_result")

    # Allow direct upload or demo scan if user jumped straight here without visiting Evidence Scanner
    if scan_result is None or not scan_result.files:
        st.info(
            "No scanned evidence files are loaded yet. Upload files below, load the synthetic demo sample, "
            "or run **Evidence Scanner** first."
        )
        c_up, c_demo = st.columns([2, 1])
        with c_up:
            quick_uploads = st.file_uploader(
                f"Upload files to hash (max {MAX_UPLOAD_FILES} files, {MAX_UPLOAD_FILE_MB} MiB/file, {MAX_UPLOAD_TOTAL_MB} MiB total)",
                accept_multiple_files=True,
                key="hasher_quick_uploader",
            )
            if st.button("Load Uploaded Files", disabled=not quick_uploads):
                try:
                    staged_dir, _ = stage_uploaded_files(quick_uploads, ws.uploads_dir / "hasher_batch")
                    st.session_state["last_scan_result"] = service.scan_directory_readonly(staged_dir, recursive=True)
                    st.rerun()
                except ForensicError as exc:
                    st.error(f"Upload failed: {exc}")
        with c_demo:
            if st.button("Load Synthetic Demo Evidence", type="primary", use_container_width=True):
                try:
                    demo_dir = prepare_demo_evidence_copy(ws.demo_dir, reset=False)
                    st.session_state["last_scan_result"] = service.scan_directory_readonly(demo_dir, recursive=True)
                    st.rerun()
                except ForensicError as exc:
                    st.error(f"Demo load failed: {exc}")
        return

    render_section_title("1. Configure Hashing & Select Evidence Files")
    c1, c2 = st.columns(2)
    with c1:
        case_id_input = st.text_input(
            "Case ID (for JSON manifest)",
            value=get_active_case_id() or "CASE-2026-001",
            help="Manifest is saved separately under data/cases/<case_id>/hash_manifest.json.",
        )
        chunk_label = st.selectbox(
            "Read Chunk Size",
            options=list(_CHUNK_OPTIONS.keys()),
            index=2,
            help="Files are streamed in chunks so multi-GB forensic images do not exhaust RAM.",
        )
    with c2:
        examiner_input = st.text_input(
            "Examiner / Custodian",
            value=get_examiner_name(),
        )
        notes_input = st.text_input(
            "Manifest Notes (optional)",
            value="",
            placeholder="Initial SHA-256 hash capture notes...",
        )

    save_manifest = st.checkbox(
        "Save original hash records to tamper-evident JSON evidence manifest",
        value=True,
    )

    label_to_file = {
        f"{item.evidence_id} — {item.relative_path} ({item.size_human})": item
        for item in scan_result.files
    }
    selected_labels = st.multiselect(
        "Select specific scanned files to hash",
        options=list(label_to_file.keys()),
        default=list(label_to_file.keys())[: min(3, len(label_to_file))],
        help="Choose individual files for targeted hashing, or click the button on the right to hash ALL scanned files.",
    )

    b1, b2 = st.columns(2)
    with b1:
        hash_selected_clicked = st.button(
            f"Generate SHA-256 for Selected Files ({len(selected_labels)})",
            disabled=not selected_labels,
            use_container_width=True,
        )
    with b2:
        hash_all_clicked = st.button(
            f"Generate SHA-256 for All Scanned Files ({len(scan_result.files)})",
            type="primary",
            use_container_width=True,
        )

    targets = None
    if hash_selected_clicked:
        targets = [label_to_file[lbl] for lbl in selected_labels]
    elif hash_all_clicked:
        targets = list(scan_result.files)

    if targets is not None:
        chunk_size = _CHUNK_OPTIONS[chunk_label]
        progress = st.progress(0, text="Preparing read-only SHA-256 hashing...")

        def _on_progress(idx: int, total: int, rel_path: str) -> None:
            progress.progress(int((idx / max(total, 1)) * 100), text=f"Hashing [{idx}/{total}]: {rel_path}")

        try:
            entries, manifest_path, manifest = service.generate_hashes_and_manifest(
                case_id=case_id_input,
                source_directory=scan_result.root_directory,
                scanned_files=targets,
                chunk_size=chunk_size,
                examiner=examiner_input,
                notes=notes_input,
                save_to_disk=save_manifest,
                progress_callback=_on_progress,
            )
            progress.empty()

            st.session_state["last_hash_entries"] = entries
            st.session_state["last_hash_manifest_path"] = str(manifest_path) if manifest_path else ""
            if manifest is not None:
                st.session_state["last_hash_manifest"] = manifest
                set_active_case_id(manifest["case_id"])
            else:
                st.session_state["last_hash_manifest"] = build_hash_manifest_dict(
                    case_id=case_id_input.strip() or "UNSAVED",
                    source_directory=scan_result.root_directory,
                    entries=entries,
                    chunk_size=chunk_size,
                    examiner=examiner_input,
                    notes=notes_input,
                )

            ok_count = sum(1 for e in entries if e.status == "OK")
            err_count = sum(1 for e in entries if e.status != "OK")
            set_examiner_name(examiner_input)

            if err_count:
                st.warning(
                    f"Hashed **{ok_count}** file(s) cleanly with **{err_count}** read error(s). "
                    "Review error details in the table below."
                )
            else:
                st.success(f"Successfully calculated SHA-256 digests for **{ok_count}** file(s) in read-only mode.")

            if manifest_path:
                st.info(f"JSON Evidence Hash Manifest saved to: `{manifest_path}`")
        except (ForensicError, ValueError) as exc:
            progress.empty()
            st.error(f"Hashing failed: {exc}")

    entries = st.session_state.get("last_hash_entries")
    manifest = st.session_state.get("last_hash_manifest")
    if not entries:
        return

    render_section_title("2. Hash Calculation Summary")
    ok_count = sum(1 for e in entries if e.status == "OK")
    err_count = sum(1 for e in entries if e.status != "OK")
    total_bytes = sum(e.bytes_read for e in entries if e.bytes_read is not None)

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Files Processed", str(len(entries)), "Chunked SHA-256 reads", "#00D4FF")
    with k2:
        render_kpi_card("Succeeded (OK)", str(ok_count), "Digests recorded", "#10B981")
    with k3:
        render_kpi_card("Errors", str(err_count), "Unreadable / missing", "#EF4444" if err_count else "#94A3B8")
    with k4:
        render_kpi_card("Bytes Hashed", format_bytes(total_bytes), f"{total_bytes:,} bytes read", "#38BDF8")

    render_section_title("3. SHA-256 Hash Results")
    rows = [
        {
            "Evidence ID": e.evidence_id,
            "Filename": e.file_name,
            "SHA-256 Hash": e.sha256 or "ERROR",
            "Size (Bytes)": e.bytes_read,
            "Duration (ms)": e.duration_ms,
            "Calculated At (UTC)": e.hashed_at_utc,
            "Status": e.status,
            "Error": e.error_message,
        }
        for e in entries
    ]
    df = pd.DataFrame(rows)

    def _style_status(val: str) -> str:
        if val == "OK":
            return "color: #34D399; font-weight: 700;"
        if val == "ERROR":
            return "color: #F87171; font-weight: 700;"
        return ""

    styled = (
        df.style.map(_style_status, subset=["Status"])
        if hasattr(df.style, "map")
        else df.style.applymap(_style_status, subset=["Status"])
    )

    st.dataframe(
        styled,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Evidence ID": st.column_config.TextColumn("Evidence ID", width="small"),
            "Filename": st.column_config.TextColumn("Filename", width="medium"),
            "SHA-256 Hash": st.column_config.TextColumn("SHA-256 Hash", width="large"),
            "Size (Bytes)": st.column_config.NumberColumn("Size (Bytes)", format="%d"),
            "Duration (ms)": st.column_config.NumberColumn("Duration (ms)", format="%.3f"),
            "Calculated At (UTC)": st.column_config.TextColumn("Calculated At (UTC)", width="medium"),
            "Status": st.column_config.TextColumn("Status", width="small"),
            "Error": st.column_config.TextColumn("Error Detail", width="medium"),
        },
    )

    if manifest:
        render_section_title("4. JSON Evidence Hash Manifest")
        manifest_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
        st.download_button(
            "Download JSON Hash Manifest",
            data=manifest_bytes,
            file_name=f"{manifest.get('case_id', 'evidence')}_hash_manifest.json",
            mime="application/json",
        )
        with st.expander("Preview JSON Evidence Manifest"):
            st.json(manifest)
