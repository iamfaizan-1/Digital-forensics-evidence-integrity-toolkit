"""Evidence Scanner view: select a folder and inspect discovered files in read-only mode."""

from __future__ import annotations

from typing import Optional

import pandas as pd
import streamlit as st

from core.config import MAX_UPLOAD_FILES, MAX_UPLOAD_FILE_MB, MAX_UPLOAD_TOTAL_MB
from core.exceptions import ForensicError
from core.metadata_extractor import format_bytes
from core.report_generator import scan_result_to_csv_bytes
from core.scanner import ACCESS_STATUS_INACCESSIBLE, ACCESS_STATUS_OK
from core.upload_manager import prepare_demo_evidence_copy, stage_uploaded_files
from ui.components import (
    render_kpi_card,
    render_page_header,
    render_readonly_banner,
    render_section_title,
)
from ui.state import get_active_case_id, get_service, get_session_workspace


def _pick_folder_dialog(initial_dir: str = "") -> tuple[Optional[str], Optional[str]]:
    """Open a native OS folder selection dialog when running locally with a GUI.

    Returns:
        ``(selected_path, error_message)``. Both are ``None`` if the user cancelled.
    """
    try:
        import tkinter as tk
        from tkinter import filedialog
    except Exception as exc:  # pragma: no cover - depends on desktop environment
        return None, f"Native folder picker unavailable in this Python environment ({exc}). Paste the folder path manually."

    root = None
    try:
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        selected = filedialog.askdirectory(
            title="Select Evidence Folder (Read-Only Scan)",
            initialdir=initial_dir or None,
            mustexist=True,
        )
        return (selected if selected else None), None
    except Exception as exc:  # pragma: no cover - depends on headless display
        return None, f"Could not open native folder dialog ({exc}). Paste the folder path manually."
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


def render() -> None:
    render_page_header(
        "Evidence File Scanner",
        "Select any evidence directory to recursively discover files, inspect name, path, extension, and size, assign unique Evidence IDs, and surface permission errors safely.",
    )
    render_readonly_banner()

    service = get_service()
    ws = get_session_workspace()

    render_section_title("1. Select Evidence Source")
    tab_upload, tab_demo, tab_local = st.tabs(
        ["Upload Evidence Files (Cloud-Ready)", "Demo Sample Evidence", "Local Folder (Self-Hosted)"]
    )

    o1, o2, o3 = st.columns([1.2, 1.2, 2.6])
    with o1:
        recursive = st.checkbox("Scan subdirectories recursively", value=True, key="scanner_recursive")
    with o2:
        include_hidden = st.checkbox("Include hidden files", value=True, key="scanner_include_hidden")
    with o3:
        exclude_raw = st.text_input(
            "Exclude Patterns (comma-separated, optional)",
            value="",
            placeholder="e.g., *.tmp, Thumbs.db",
            key="scanner_excludes",
        )
    exclude_patterns = [p.strip() for p in exclude_raw.split(",") if p.strip()]

    log_to_case = False
    active_case = get_active_case_id()
    if active_case:
        log_to_case = st.checkbox(
            f"Log this scan event to active case audit trail (`{active_case}`)",
            value=False,
        )

    target_scan_dir = None
    trigger_scan = False

    with tab_upload:
        st.caption(
            f"Upload up to **{MAX_UPLOAD_FILES} files** (**{MAX_UPLOAD_FILE_MB} MiB** per file, "
            f"**{MAX_UPLOAD_TOTAL_MB} MiB** total). Files are staged read-only in this session's isolated workspace."
        )
        uploaded = st.file_uploader(
            "Upload evidence files to scan",
            accept_multiple_files=True,
            key="scanner_file_uploader",
        )
        if st.button("Stage & Scan Uploaded Files", type="primary", disabled=not uploaded):
            try:
                staged_dir, _ = stage_uploaded_files(
                    uploaded,
                    ws.uploads_dir / "scanner_batch",
                    clear_existing=True,
                )
                target_scan_dir = staged_dir
                trigger_scan = True
            except ForensicError as exc:
                st.error(f"Upload staging failed: {exc}")

    with tab_demo:
        st.caption(
            "Loads harmless synthetic sample files (`README_SAMPLE.txt`, `access_sample.log`, "
            "`incident_notes.txt`, and `disguised_image.jpg`) into your isolated session demo folder."
        )
        if st.button("Load & Scan Synthetic Demo Evidence", type="primary"):
            try:
                target_scan_dir = prepare_demo_evidence_copy(ws.demo_dir, reset=False)
                st.session_state["saved_scanner_folder_path"] = str(target_scan_dir)
                trigger_scan = True
            except ForensicError as exc:
                st.error(f"Demo setup failed: {exc}")

    with tab_local:
        st.caption("For local desktop / self-hosted runs only (not applicable to remote browser files on Streamlit Cloud).")
        # Sync widget key BEFORE instantiation to avoid StreamlitWidgetAlreadyInstantiatedError
        st.session_state["scanner_folder_path"] = st.session_state.get("saved_scanner_folder_path", str(ws.demo_dir))

        def _sync_scanner_folder() -> None:
            st.session_state["saved_scanner_folder_path"] = st.session_state.get("scanner_folder_path", "")

        p_col, b_col = st.columns([5, 1.5])
        with p_col:
            folder_input = st.text_input(
                "Evidence Directory Path",
                key="scanner_folder_path",
                on_change=_sync_scanner_folder,
                placeholder="e.g., /path/to/evidence_folder",
                label_visibility="collapsed",
            )
        with b_col:
            if st.button("Browse Folder...", use_container_width=True):
                picked, err = _pick_folder_dialog(folder_input)
                if err:
                    st.warning(err)
                elif picked:
                    st.session_state["saved_scanner_folder_path"] = picked
                    st.rerun()

        if st.button("Scan Local Folder (Read-Only)"):
            target_scan_dir = folder_input
            trigger_scan = True

    if trigger_scan and target_scan_dir is not None:
        try:
            with st.spinner("Scanning evidence directory in read-only mode..."):
                scan_result = service.scan_directory_readonly(
                    target_scan_dir,
                    recursive=recursive,
                    include_hidden=include_hidden,
                    exclude_patterns=exclude_patterns,
                    case_id=active_case if log_to_case else None,
                )
            st.session_state["last_scan_result"] = scan_result
            if scan_result.skipped_errors:
                st.warning(
                    f"Scan finished with {len(scan_result.skipped_errors)} permission/access issue(s). "
                    "Review the Inaccessible Items panel below."
                )
            else:
                st.success(
                    f"Read-only scan complete — discovered **{len(scan_result.files)}** file(s) "
                    f"({format_bytes(scan_result.total_size_bytes)}) with zero modifications."
                )
        except (ForensicError, ValueError) as exc:
            st.error(f"Scan failed: {exc}")

    scan_result = st.session_state.get("last_scan_result")
    if scan_result is None:
        st.info("Choose an evidence folder above and click **Run Read-Only Evidence Scan** to populate the inventory table.")
        return

    render_section_title("2. Scan Summary")
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Files Discovered", str(len(scan_result.files)), "Unique Evidence IDs assigned", "#00D4FF")
    with k2:
        render_kpi_card("Accessible Files", str(scan_result.accessible_count), "Metadata read cleanly", "#10B981")
    with k3:
        err_total = len(scan_result.skipped_errors)
        render_kpi_card(
            "Access Errors",
            str(err_total),
            "Permission / I/O issues",
            "#F59E0B" if err_total else "#94A3B8",
        )
    with k4:
        render_kpi_card(
            "Total Size",
            format_bytes(scan_result.total_size_bytes),
            f"{scan_result.total_size_bytes:,} bytes",
            "#38BDF8",
        )

    st.caption(
        f"**Root Directory:** `{scan_result.root_directory}` &nbsp;|&nbsp; "
        f"**Scanned (UTC):** `{scan_result.scanned_at_utc}` &nbsp;|&nbsp; "
        f"**Recursive:** `{scan_result.recursive}`"
    )

    render_section_title("3. Discovered Evidence Files")
    if not scan_result.files:
        st.info("No files were found matching the current scan settings.")
    else:
        f1, f2, f3 = st.columns([2.6, 1.2, 1.2])
        with f1:
            query = st.text_input(
                "Search Evidence ID, file name, or path",
                value="",
                placeholder="e.g., EVD-0002 or .log",
            )
        with f2:
            ext_choices = sorted({(f.extension or "(no ext)") for f in scan_result.files})
            selected_exts = st.multiselect("Extension", options=ext_choices, default=ext_choices)
        with f3:
            status_filter = st.selectbox(
                "Access Status",
                options=["ALL", ACCESS_STATUS_OK, ACCESS_STATUS_INACCESSIBLE],
            )

        filtered = []
        needle = query.strip().lower()
        for item in scan_result.files:
            ext_label = item.extension or "(no ext)"
            if ext_label not in selected_exts:
                continue
            if status_filter != "ALL" and item.access_status != status_filter:
                continue
            if needle:
                haystack = f"{item.evidence_id} {item.file_name} {item.relative_path} {item.extension}".lower()
                if needle not in haystack:
                    continue
            filtered.append(item)

        rows = [
            {
                "Evidence ID": item.evidence_id,
                "File Name": item.file_name,
                "Extension": item.extension or "(none)",
                "Size": item.size_human,
                "Size (Bytes)": item.size_bytes,
                "Relative Path": item.relative_path,
                "Full Path": item.absolute_path,
                "Access Status": item.access_status,
                "Error": item.error_message,
            }
            for item in filtered
        ]

        if rows:
            df = pd.DataFrame(rows)

            def _style_access(val: str) -> str:
                if val == ACCESS_STATUS_OK:
                    return "color: #34D399; font-weight: 700;"
                if val == ACCESS_STATUS_INACCESSIBLE:
                    return "color: #F87171; font-weight: 700;"
                return ""

            styled = (
                df.style.map(_style_access, subset=["Access Status"])
                if hasattr(df.style, "map")
                else df.style.applymap(_style_access, subset=["Access Status"])
            )

            st.dataframe(
                styled,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Evidence ID": st.column_config.TextColumn("Evidence ID", width="small"),
                    "File Name": st.column_config.TextColumn("File Name", width="medium"),
                    "Extension": st.column_config.TextColumn("Extension", width="small"),
                    "Size": st.column_config.TextColumn("Size", width="small"),
                    "Size (Bytes)": st.column_config.NumberColumn("Size (Bytes)", format="%d"),
                    "Relative Path": st.column_config.TextColumn("Relative Path", width="large"),
                    "Full Path": st.column_config.TextColumn("Full Path", width="large"),
                    "Access Status": st.column_config.TextColumn("Access Status", width="small"),
                    "Error": st.column_config.TextColumn("Error Detail", width="medium"),
                },
            )

            c_info, c_dl = st.columns([3, 1])
            with c_info:
                st.caption(f"Showing **{len(filtered)}** of **{len(scan_result.files)}** discovered file(s).")
            with c_dl:
                st.download_button(
                    "Download Scan Inventory CSV",
                    data=scan_result_to_csv_bytes(scan_result),
                    file_name="evidence_scan_inventory.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
        else:
            st.info("No files match the active search or filter criteria.")

    if scan_result.skipped_errors or scan_result.skipped_symlinks:
        render_section_title("4. Permission Errors & Skipped Items")
        if scan_result.skipped_errors:
            err_df = pd.DataFrame(scan_result.skipped_errors)
            st.dataframe(err_df, use_container_width=True, hide_index=True)
        if scan_result.skipped_symlinks:
            with st.expander(f"Skipped Symbolic Links ({len(scan_result.skipped_symlinks)})"):
                for sym in scan_result.skipped_symlinks:
                    st.write(f"- `{sym}`")
