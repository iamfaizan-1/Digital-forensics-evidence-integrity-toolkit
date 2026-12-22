"""File Metadata & Magic-Byte Identification view."""

from __future__ import annotations

from pathlib import Path
import html

import pandas as pd
import streamlit as st

from core.config import MAX_UPLOAD_FILES, MAX_UPLOAD_FILE_MB, MAX_UPLOAD_TOTAL_MB
from core.exceptions import ForensicError
from core.models import ScannedFile
from core.report_generator import metadata_profiles_to_csv_bytes
from core.upload_manager import prepare_demo_evidence_copy, stage_uploaded_files
from ui.components import (
    render_kpi_card,
    render_page_header,
    render_readonly_banner,
    render_section_title,
    render_status_badge,
)
from ui.state import get_active_case_id, get_service, get_session_workspace


def render() -> None:
    render_page_header(
        "File Metadata Extraction & Signature Analysis",
        "Extract filesystem metadata, UTC timestamps, full file paths, SHA-256 hashes, and true file formats using magic-byte signatures — without trusting extensions alone.",
    )
    render_readonly_banner()

    service = get_service()
    ws = get_session_workspace()
    active_case = get_active_case_id()
    scan_result = st.session_state.get("last_scan_result")

    render_section_title("1. Choose Evidence Source to Inspect")
    mode = st.radio(
        "Inspection Mode",
        options=[
            "Upload File(s) to Inspect (Cloud-Ready)",
            "From Scanned / Demo Evidence Files",
            "Local File Path (Self-Hosted)",
        ],
        horizontal=True,
        label_visibility="collapsed",
    )

    targets: list[ScannedFile] | None = None
    run_inspection = False

    if mode == "Upload File(s) to Inspect (Cloud-Ready)":
        uploaded_meta = st.file_uploader(
            f"Upload evidence file(s) (max {MAX_UPLOAD_FILES} files, {MAX_UPLOAD_FILE_MB} MiB/file, {MAX_UPLOAD_TOTAL_MB} MiB total)",
            accept_multiple_files=True,
            key="metadata_uploader",
        )
        if st.button("Extract Metadata & Magic-Byte Signatures", type="primary", disabled=not uploaded_meta):
            try:
                staged_dir, _ = stage_uploaded_files(uploaded_meta, ws.uploads_dir / "metadata_batch")
                staged_scan = service.scan_directory_readonly(staged_dir, recursive=False)
                st.session_state["last_scan_result"] = staged_scan
                targets = list(staged_scan.files)
                run_inspection = True
            except ForensicError as exc:
                st.error(f"Upload staging failed: {exc}")
    elif mode == "From Scanned / Demo Evidence Files":
        if scan_result is None or not scan_result.files:
            st.info(
                "No scanned evidence files are loaded yet. Use **Evidence Scanner** first "
                "or load the synthetic demo sample below."
            )
            if st.button("Load Synthetic Demo Evidence", type="primary"):
                try:
                    demo_dir = prepare_demo_evidence_copy(ws.demo_dir, reset=False)
                    st.session_state["last_scan_result"] = service.scan_directory_readonly(
                        demo_dir, recursive=True
                    )
                    st.rerun()
                except ForensicError as exc:
                    st.error(f"Demo scan failed: {exc}")
        else:
            label_map = {
                f"{f.evidence_id} — {f.relative_path} ({f.size_human})": f
                for f in scan_result.files
            }
            selected_labels = st.multiselect(
                "Select scanned files to inspect",
                options=list(label_map.keys()),
                default=list(label_map.keys()),
            )
            b1, b2 = st.columns(2)
            with b1:
                if st.button(
                    f"Extract Metadata & Signatures (Selected: {len(selected_labels)})",
                    disabled=not selected_labels,
                    use_container_width=True,
                ):
                    targets = [label_map[lbl] for lbl in selected_labels]
                    run_inspection = True
            with b2:
                if st.button(
                    f"Extract Metadata & Signatures (All: {len(scan_result.files)})",
                    type="primary",
                    use_container_width=True,
                ):
                    targets = list(scan_result.files)
                    run_inspection = True
    else:
        demo_sample_file = ws.demo_dir / "disguised_image.jpg"
        default_single = str(demo_sample_file) if demo_sample_file.exists() else ""
        single_path_str = st.text_input(
            "Local File Path (Self-Hosted Only)",
            value=default_single,
            placeholder="e.g., /path/to/suspicious.jpg",
        )
        if st.button("Inspect Local File (Read-Only)", type="primary"):
            cleaned = single_path_str.strip()
            path = Path(cleaned).expanduser()
            if not cleaned:
                st.error("Please enter a valid file path.")
            elif not path.exists():
                st.error(f"File not found: `{path}`")
            elif not path.is_file():
                st.error(f"Path is not a regular file: `{path}`")
            else:
                targets = [
                    ScannedFile(
                        evidence_id="EVD-0001",
                        file_name=path.name,
                        extension=path.suffix.lower(),
                        relative_path=path.name,
                        absolute_path=str(path.resolve(strict=False)),
                        size_bytes=None,
                        size_human="Pending",
                    )
                ]
                run_inspection = True

    if run_inspection and targets:
        progress = st.progress(0, text="Extracting metadata (stat), magic bytes, and SHA-256...")

        def _on_progress(idx: int, total: int, rel_path: str) -> None:
            progress.progress(int((idx / max(total, 1)) * 100), text=f"Inspecting [{idx}/{total}]: {rel_path}")

        try:
            records = service.inspect_evidence_metadata(
                scanned_files=targets,
                case_id=active_case or None,
                progress_callback=_on_progress,
            )
            progress.empty()
            st.session_state["last_metadata_records"] = records

            mismatch_n = sum(1 for r in records if r.file_type and r.file_type.extension_mismatch)
            double_n = sum(1 for r in records if r.file_type and r.file_type.double_extension_warning)
            err_n = sum(1 for r in records if r.read_status == "ERROR")

            if err_n:
                st.warning(f"Inspected {len(records)} file(s) with {err_n} read error(s).")
            elif mismatch_n or double_n:
                st.warning(
                    f"Inspected **{len(records)}** file(s) — flagged **{mismatch_n}** extension mismatch(es) "
                    f"and **{double_n}** double-extension alert(s)!"
                )
            else:
                st.success(f"Extracted metadata, magic-byte signatures, and SHA-256 hashes for **{len(records)}** file(s).")
        except (ForensicError, ValueError) as exc:
            progress.empty()
            st.error(f"Metadata inspection failed: {exc}")

    records = st.session_state.get("last_metadata_records")
    if not records:
        return

    render_section_title("2. Extraction Summary")
    magic_hits = sum(1 for r in records if r.file_type and r.file_type.detection_method == "magic_bytes")
    mismatch_count = sum(1 for r in records if r.file_type and r.file_type.extension_mismatch)
    double_ext_count = sum(1 for r in records if r.file_type and r.file_type.double_extension_warning)
    err_count = sum(1 for r in records if r.read_status == "ERROR")

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Files Inspected", str(len(records)), "Metadata captured pre-read", "#00D4FF")
    with k2:
        render_kpi_card("Magic-Byte Matches", str(magic_hits), "Binary header identified", "#38BDF8")
    with k3:
        render_kpi_card(
            "Extension Mismatches",
            str(mismatch_count),
            "Spoofed / disguised format alerts",
            "#F59E0B" if mismatch_count else "#10B981",
        )
    with k4:
        render_kpi_card(
            "Double-Ext / Errors",
            f"{double_ext_count} / {err_count}",
            "Masquerade / access failures",
            "#EF4444" if (double_ext_count or err_count) else "#94A3B8",
        )

    render_section_title("3. Extracted Metadata & Signature Table")
    f1, f2, f3 = st.columns([2.4, 1.4, 1.2])
    with f1:
        search_q = st.text_input("Filter by ID, file name, path, or detected format", value="")
    with f2:
        categories = sorted({(r.file_type.category if r.file_type else "Unknown") for r in records})
        selected_cats = st.multiselect("Category", options=categories, default=categories)
    with f3:
        anomalies_only = st.checkbox("Anomalies / errors only", value=False)

    filtered = []
    needle = search_q.strip().lower()
    for rec in records:
        ft = rec.file_type
        meta = rec.metadata
        cat = ft.category if ft else "Unknown"
        if cat not in selected_cats:
            continue
        is_anomaly = bool(ft and (ft.extension_mismatch or ft.double_extension_warning)) or rec.read_status == "ERROR"
        if anomalies_only and not is_anomaly:
            continue
        if needle:
            haystack = " ".join(
                [
                    rec.evidence_id,
                    meta.file_name if meta else "",
                    rec.relative_path,
                    rec.absolute_path,
                    ft.detected_type if ft else "",
                    rec.sha256 or "",
                ]
            ).lower()
            if needle not in haystack:
                continue
        filtered.append(rec)

    rows = []
    for rec in filtered:
        meta = rec.metadata
        ft = rec.file_type
        rows.append(
            {
                "Evidence ID": rec.evidence_id,
                "File Name": meta.file_name if meta else Path(rec.relative_path).name,
                "Ext": (ft.declared_extension if ft else (meta.extension if meta else "")) or "(none)",
                "Size": meta.size_human if meta else "Unavailable",
                "Detected Format": ft.detected_type if ft else "Unknown",
                "Format Check": "MISMATCH" if (ft and ft.extension_mismatch) else ("DOUBLE EXT" if (ft and ft.double_extension_warning) else "OK"),
                "Created (UTC)": meta.created_at_utc if meta else "Unavailable",
                "Modified (UTC)": meta.modified_at_utc if meta else "Unavailable",
                "Accessed (UTC)": meta.accessed_at_utc if meta else "Unavailable",
                "SHA-256 (prefix)": f"{rec.sha256[:16]}..." if rec.sha256 else "ERROR",
                "Status": rec.read_status,
            }
        )

    if rows:
        df = pd.DataFrame(rows)

        def _style_check(val: str) -> str:
            if val == "OK":
                return "color: #34D399; font-weight: 700;"
            if val in ("MISMATCH", "DOUBLE EXT"):
                return "color: #FBBF24; font-weight: 700;"
            return ""

        styled = (
            df.style.map(_style_check, subset=["Format Check"])
            if hasattr(df.style, "map")
            else df.style.applymap(_style_check, subset=["Format Check"])
        )
        st.dataframe(styled, use_container_width=True, hide_index=True)

        st.download_button(
            "Download Metadata & Signatures CSV",
            data=metadata_profiles_to_csv_bytes(records),
            file_name="evidence_metadata_and_signatures.csv",
            mime="text/csv",
        )

        render_section_title("4. Detailed Artifact Profile")
        labels = [
            f"{r.evidence_id} — {(r.metadata.file_name if r.metadata else r.relative_path)}"
            for r in filtered
        ]
        chosen_label = st.selectbox("Select a file to inspect full metadata, timestamps, magic bytes & SHA-256", labels)
        chosen = filtered[labels.index(chosen_label)]
        meta = chosen.metadata
        ft = chosen.file_type

        if ft and ft.double_extension_warning:
            st.error("ALERT: Double-extension masquerading pattern detected in this filename!")
        if ft and ft.extension_mismatch:
            st.warning(f"FORMAT MISMATCH: {ft.notes}")
        if chosen.error_message:
            st.error(f"Read Error: {chosen.error_message}")

        left, right = st.columns(2)
        with left:
            st.markdown("**Identity & File Path**")
            st.markdown(
                f"""
                - **Evidence ID:** `{chosen.evidence_id}`
                - **File Name:** `{meta.file_name if meta else Path(chosen.relative_path).name}`
                - **Declared Extension:** `{(meta.extension if meta else '') or '(none)'}`
                - **File Size:** `{meta.size_human if meta else 'N/A'}` (`{chosen.size_bytes if chosen.size_bytes is not None else 'N/A'}` bytes)
                - **Full Path:** `{meta.file_path if (meta and meta.file_path) else chosen.absolute_path}`
                """
            )

            st.markdown("**SHA-256 Cryptographic Hash**")
            st.code(chosen.sha256 or "UNAVAILABLE (read error)", language="text")

            if meta:
                st.markdown("**Filesystem Timestamps (UTC)**")
                st.markdown(
                    f"""
                    - **Created:** `{meta.created_at_utc}`  
                      <span style="font-size:0.78rem;color:#94A3B8;">Source: {html.escape(str(meta.creation_time_source or 'OS stat'))}</span>
                    - **Last Modified:** `{meta.modified_at_utc}`
                    - **Last Accessed (pre-read):** `{meta.accessed_at_utc}`
                    - **Metadata Changed (`st_ctime`):** `{meta.metadata_changed_at_utc}`
                    """,
                    unsafe_allow_html=True,
                )

        with right:
            st.markdown("**Magic-Byte File Signature Analysis**")
            if ft:
                badge = render_status_badge("MODIFIED" if (ft.extension_mismatch or ft.double_extension_warning) else "VERIFIED")
                st.markdown(f"**Consistency Check:** {badge}", unsafe_allow_html=True)
                st.markdown(
                    f"""
                    - **Actual Detected Format:** `{ft.detected_type}`
                    - **Category:** `{ft.category}`
                    - **MIME Type:** `{ft.mime_type}`
                    - **Detection Method:** `{ft.detection_method}` (confidence: `{ft.confidence}`)
                    - **Expected Extensions:** `{', '.join(ft.expected_extensions) if ft.expected_extensions else 'N/A'}`
                    """
                )
                st.markdown("**Leading Header Bytes (Hex)**")
                st.code(ft.signature_hex or "(Empty file — 0 bytes)", language="text")
                if ft.notes:
                    st.caption(ft.notes)

            if meta:
                st.markdown("**Permissions & Filesystem Identifiers**")
                st.markdown(
                    f"""
                    - **Permissions:** `{meta.permissions_symbolic}` (`{meta.permissions_octal}`)
                    - **Read-Only Flag:** `{meta.is_readonly}` &nbsp;|&nbsp; **Hidden:** `{meta.is_hidden}`
                    - **Inode:** `{meta.inode}` &nbsp;|&nbsp; **Device ID:** `{meta.device_id}` &nbsp;|&nbsp; **Hard Links:** `{meta.hard_links}`
                    """
                )
    else:
        st.info("No inspected files match the current filter.")

    with st.expander("Forensic Note: Limitations of Filesystem Timestamps"):
        st.markdown(
            """
            - **Creation time varies by OS/filesystem:** Windows NTFS provides true creation time (`st_ctime` / `st_birthtime`), whereas many Linux filesystems historically do not expose creation time in Python `os.stat` (`st_ctime` means metadata-change time on POSIX).
            - **Last accessed (`atime`) is volatile:** Simply opening a file in a live OS may update `atime` depending on mount options (`relatime`, `noatime`, or Windows settings). This module captures `os.stat` *before* reading header bytes or hashing, and real investigations should use hardware/OS write blockers.
            - **Timestamps can be altered or forged:** Tools can "timestomp" `mtime`/`atime`, and copying/moving files across volumes often resets creation time while preserving or altering modified time.
            - **Timezone & clock drift:** Always record timestamps in UTC and cross-check suspect system clock skew against external logs (network/auth/SIEM).
            - **FAT32 / exFAT granularity:** Older filesystems store timestamps with coarse resolution (e.g., 2-second modified granularity) or local time without timezone offsets.
            """
        )
