"""Integrity Checker view: clearly distinguish VERIFIED, MODIFIED, MISSING, NEW, and ERROR evidence."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from core.config import (
    MAX_UPLOAD_FILES,
    MAX_UPLOAD_FILE_MB,
    MAX_UPLOAD_TOTAL_MB,
    STATUS_ERROR,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_VERIFIED,
)
from core.exceptions import ForensicError
from core.integrity_checker import load_manifest_for_verification
from core.report_generator import integrity_findings_to_csv_bytes
from core.upload_manager import stage_uploaded_files
from ui.components import (
    render_integrity_bar,
    render_kpi_card,
    render_page_header,
    render_readonly_banner,
    render_section_title,
    render_status_badge,
)
from ui.state import (
    get_active_case_id,
    get_examiner_name,
    get_last_integrity_report,
    get_service,
    get_session_workspace,
    set_last_integrity_report,
)


def render() -> None:
    render_page_header(
        "Evidence Integrity Verification",
        "Load previously recorded SHA-256 hashes from a baseline or hash manifest, recalculate current hashes read-only, and distinguish VERIFIED, MODIFIED, MISSING, and NEW files without overwriting original hashes.",
    )
    render_readonly_banner()

    service = get_service()
    ws = get_session_workspace()
    case_id = get_active_case_id()
    if not case_id:
        st.info(
            "Select or create a case in **Evidence Acquisition** or **SHA-256 Hash Generator** "
            "(or enable **DEMO MODE** in the sidebar) before running integrity verification."
        )
        return

    available_manifests = service.list_available_manifests(case_id)
    manifest_options = {p.name: str(p) for p in available_manifests}
    manifest_options["Upload JSON Manifest..."] = "__UPLOAD__"

    render_section_title("1. Select Original Manifest & Verification Target")
    selected_label = st.selectbox(
        "Manifest Source (read-only — never overwritten automatically)",
        options=list(manifest_options.keys()),
    )

    selected_manifest_path: Path | None = None
    default_source_dir = ""

    if manifest_options[selected_label] == "__UPLOAD__":
        uploaded_manifest = st.file_uploader(
            "Upload JSON Manifest (`baseline.json` or `hash_manifest.json`)",
            type=["json"],
            key="integrity_manifest_uploader",
        )
        if uploaded_manifest is not None:
            manifest_stage = ws.uploads_dir / f"uploaded_manifest_{case_id}.json"
            manifest_stage.write_bytes(bytes(uploaded_manifest.getvalue()))
            selected_manifest_path = manifest_stage
    else:
        selected_manifest_path = Path(manifest_options[selected_label])

    if selected_manifest_path and selected_manifest_path.exists():
        try:
            loaded_manifest, loaded_records = load_manifest_for_verification(selected_manifest_path)
            default_source_dir = loaded_manifest.get("source_directory", "")
            st.caption(
                f"Loaded **{selected_manifest_path.name}** — "
                f"`{len(loaded_records)}` original evidence hash record(s) | "
                f"Created (UTC): `{loaded_manifest.get('created_at_utc', 'N/A')}`"
            )
        except ForensicError as exc:
            st.error(f"Manifest integrity error: {exc}")
            return
    elif not available_manifests and manifest_options[selected_label] != "__UPLOAD__":
        st.warning(
            f"No `baseline.json` or `hash_manifest.json` found for case `{case_id}`. "
            "Acquire a baseline or generate hashes first."
        )
        return

    verify_mode = st.radio(
        "Verification Target",
        options=[
            "Verify Against Session / Demo Directory",
            "Upload Current Files to Compare (Cloud-Ready)",
        ],
        horizontal=True,
    )

    # In DEMO MODE on the session's disposable demo copy, allow simulating tampering safely
    if default_source_dir and Path(default_source_dir).resolve() == ws.demo_dir.resolve():
        with st.expander("DEMO MODE: Simulate Evidence Tampering (Isolated Session Copy Only)"):
            st.caption(
                "Tests `MODIFIED`, `MISSING`, and `NEW` detection on this session's disposable demo copy "
                "(never touches repository files)."
            )
            d1, d2, d3 = st.columns(3)
            with d1:
                if st.button("Modify `incident_notes.txt`"):
                    t = ws.demo_dir / "incident_notes.txt"
                    if t.exists():
                        import os, stat
                        os.chmod(t, stat.S_IWUSR | stat.S_IRUSR)
                        t.write_text("TAMPERED IN DEMO MODE!\n", encoding="utf-8")
                        st.warning("Modified `incident_notes.txt` in demo workspace.")
            with d2:
                if st.button("Delete `access_sample.log`"):
                    t = ws.demo_dir / "access_sample.log"
                    if t.exists():
                        import os, stat
                        os.chmod(t, stat.S_IWUSR | stat.S_IRUSR)
                        t.unlink()
                        st.warning("Deleted `access_sample.log` from demo workspace.")
            with d3:
                if st.button("Add `suspicious_drop.bin`"):
                    (ws.demo_dir / "suspicious_drop.bin").write_bytes(b"DEMO_UNTRACKED_PAYLOAD")
                    st.warning("Added `suspicious_drop.bin` to demo workspace.")

    with st.form("integrity_check_form"):
        if verify_mode == "Upload Current Files to Compare (Cloud-Ready)":
            verify_uploads = st.file_uploader(
                f"Upload current files to compare against baseline (max {MAX_UPLOAD_FILES} files, {MAX_UPLOAD_FILE_MB} MiB/file)",
                accept_multiple_files=True,
            )
            target_dir = ""
        else:
            verify_uploads = None
            target_dir = st.text_input(
                "Evidence Directory to Verify",
                value=default_source_dir,
                placeholder="e.g., /path/to/evidence_folder",
                help="Defaults to this case's session source directory.",
            )

        c1, c2 = st.columns(2)
        with c1:
            save_snapshot = st.checkbox(
                "Save timestamped verification snapshot (never overwrites baseline)",
                value=True,
            )
        with c2:
            record_in_custody = st.checkbox(
                "Record verification event in Chain of Custody ledger",
                value=True,
            )
        run_check = st.form_submit_button("Run Read-Only Integrity Verification", type="primary")

    if run_check:
        if selected_manifest_path is None or not selected_manifest_path.exists():
            st.error("Please select or upload a valid JSON evidence manifest file before verifying.")
        else:
            try:
                resolved_verify_dir = target_dir
                if verify_mode == "Upload Current Files to Compare (Cloud-Ready)":
                    staged_dir, _ = stage_uploaded_files(
                        verify_uploads or [],
                        ws.uploads_dir / f"verify_{case_id}",
                        clear_existing=True,
                    )
                    resolved_verify_dir = str(staged_dir)

                examiner = get_examiner_name() if record_in_custody else ""
                with st.spinner("Recalculating SHA-256 hashes and comparing against original manifest..."):
                    report = service.verify_integrity(
                        case_id,
                        source_directory=resolved_verify_dir,
                        manifest_path=selected_manifest_path,
                        examiner=examiner,
                        save_snapshot=save_snapshot,
                    )
                set_last_integrity_report(case_id, report)
                if report.overall_status == "INTACT":
                    st.success("Integrity check complete: ALL baseline evidence items are VERIFIED (INTACT).")
                elif report.overall_status == "COMPROMISED":
                    st.error(
                        f"ALERT — Evidence integrity COMPROMISED: "
                        f"{report.modified_count} MODIFIED, {report.missing_count} MISSING!"
                    )
                else:
                    st.warning(
                        f"Integrity check complete (ATTENTION REQUIRED): "
                        f"{report.new_count} NEW/untracked file(s), {report.error_count} read error(s)."
                    )
            except (ForensicError, ValueError) as exc:
                st.error(f"Integrity verification failed: {exc}")

    report = get_last_integrity_report(case_id)
    if report is not None:
        render_section_title("2. Verification Dashboard Summary")
        st.markdown(
            f"**Overall Posture:** {render_status_badge(report.overall_status)} &nbsp;&nbsp; "
            f"**Baseline Created (UTC):** `{report.baseline_created_at_utc or 'N/A'}` &nbsp;&nbsp; "
            f"**Verified At (UTC):** `{report.checked_at_utc}`",
            unsafe_allow_html=True,
        )

        k1, k2, k3, k4, k5 = st.columns(5)
        with k1:
            render_kpi_card("Verified", str(report.verified_count), "Hashes match", "#10B981")
        with k2:
            render_kpi_card("Modified", str(report.modified_count), "Hashes differ", "#EF4444")
        with k3:
            render_kpi_card("Missing", str(report.missing_count), "Original file absent", "#F59E0B")
        with k4:
            render_kpi_card("Newly Added", str(report.new_count), "Not in original manifest", "#38BDF8")
        with k5:
            render_kpi_card("Read Errors", str(report.error_count), "Access / I/O errors", "#A855F7")

        render_integrity_bar(
            verified=report.verified_count,
            modified=report.modified_count,
            missing=report.missing_count,
            new_count=report.new_count,
            error_count=report.error_count,
        )

        # Baseline evidence comparison table (VERIFIED / MODIFIED / MISSING / ERROR)
        baseline_findings = [f for f in report.findings if f.status != STATUS_NEW]
        new_findings = [f for f in report.findings if f.status == STATUS_NEW]

        render_section_title("3. Baseline Evidence Comparison (VERIFIED / MODIFIED / MISSING / ERROR)")
        selected_statuses = st.multiselect(
            "Filter Baseline Status",
            options=[STATUS_MODIFIED, STATUS_MISSING, STATUS_ERROR, STATUS_VERIFIED],
            default=[STATUS_MODIFIED, STATUS_MISSING, STATUS_ERROR, STATUS_VERIFIED],
        )

        filtered_base = [f for f in baseline_findings if f.status in selected_statuses]
        if filtered_base:
            base_rows = []
            for finding in filtered_base:
                size_delta = ""
                if finding.baseline_size is not None and finding.current_size is not None:
                    diff = finding.current_size - finding.baseline_size
                    size_delta = f"{diff:+d} B"
                base_rows.append(
                    {
                        "Status": finding.status,
                        "Evidence ID": finding.evidence_id,
                        "Relative Path": finding.relative_path,
                        "Original SHA-256": f"{finding.baseline_sha256[:16]}..." if finding.baseline_sha256 else "",
                        "Current SHA-256": f"{finding.current_sha256[:16]}..." if finding.current_sha256 else "",
                        "Size Delta": size_delta,
                        "Changed Fields": ", ".join(finding.changed_fields) if finding.changed_fields else "None",
                        "Verified At (UTC)": finding.checked_at_utc,
                        "Detail": finding.detail,
                    }
                )
            df = pd.DataFrame(base_rows)

            def _color_status(val: str) -> str:
                palette = {
                    STATUS_VERIFIED: "color: #34D399; font-weight: 700;",
                    STATUS_MODIFIED: "color: #F87171; font-weight: 700;",
                    STATUS_MISSING: "color: #FBBF24; font-weight: 700;",
                    STATUS_ERROR: "color: #C084FC; font-weight: 700;",
                }
                return palette.get(val, "")

            styled = (
                df.style.map(_color_status, subset=["Status"])
                if hasattr(df.style, "map")
                else df.style.applymap(_color_status, subset=["Status"])
            )
            st.dataframe(styled, use_container_width=True, hide_index=True)

            # Side-by-side full hash comparison inspector
            render_section_title("4. Full SHA-256 Hash Comparison Inspector")
            labels = [f"[{f.status}] {f.evidence_id} — {f.relative_path}" for f in filtered_base]
            chosen_label = st.selectbox("Select an item to inspect complete hashes", labels)
            chosen = filtered_base[labels.index(chosen_label)]

            st.markdown(
                f"**Status:** {render_status_badge(chosen.status)} &nbsp; "
                f"**Verified At (UTC):** `{chosen.checked_at_utc}`",
                unsafe_allow_html=True,
            )
            h1, h2 = st.columns(2)
            with h1:
                st.caption("Original Manifest SHA-256")
                st.code(chosen.baseline_sha256 or "(Unavailable)", language="text")
            with h2:
                st.caption("Recalculated Current SHA-256")
                st.code(chosen.current_sha256 or "(Missing or unreadable)", language="text")
            st.caption(chosen.detail)
        else:
            st.info("No baseline findings match the selected status filter.")

        # Dedicated section for newly added / untracked files
        render_section_title(f"5. Newly Added / Untracked Files ({len(new_findings)})")
        if new_findings:
            st.warning(
                f"Detected **{len(new_findings)}** file(s) inside the evidence directory that were **not** present "
                "in the original manifest."
            )
            new_rows = [
                {
                    "Temp ID": f.evidence_id,
                    "Status": f.status,
                    "Relative Path": f.relative_path,
                    "Size (Bytes)": f.current_size,
                    "Current SHA-256": f.current_sha256 or "READ ERROR",
                    "Detected At (UTC)": f.checked_at_utc,
                    "Detail": f.detail,
                }
                for f in new_findings
            ]
            st.dataframe(pd.DataFrame(new_rows), use_container_width=True, hide_index=True)
        else:
            st.success("No newly added or untracked files detected in the evidence directory.")

        st.download_button(
            "Download Integrity Verification Findings CSV",
            data=integrity_findings_to_csv_bytes(report),
            file_name=f"{case_id}_integrity_findings.csv",
            mime="text/csv",
        )

    # Persistent timestamped verification history (separate from baseline!)
    history = service.list_verification_history(case_id)
    if history:
        render_section_title("6. Verification History (Immutable Timestamps)")
        st.caption(
            "Each verification run is stored as a separate snapshot under "
            f"`data/cases/{case_id}/verifications/` — original baseline hashes are never overwritten."
        )
        st.dataframe(pd.DataFrame(history), use_container_width=True, hide_index=True)
