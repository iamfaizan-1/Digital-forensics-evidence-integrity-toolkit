"""Main Streamlit entry point for the Digital Forensics and Evidence Integrity Toolkit."""

from __future__ import annotations

import streamlit as st

from core.config import APP_NAME, APP_SHORT_NAME, APP_VERSION, HASH_ALGORITHM, MAX_UPLOAD_FILE_MB
from core.exceptions import ForensicError
from core.upload_manager import prepare_demo_evidence_copy
from ui.state import (
    get_active_case_id,
    get_examiner_name,
    get_service,
    get_session_workspace,
    init_session_state,
    is_demo_mode,
    set_active_case_id,
    set_examiner_name,
    set_last_integrity_report,
)
from ui.theme import inject_theme
from ui.views import acquisition, audit, custody, dashboard, hasher, integrity, metadata, reports, scanner

st.set_page_config(
    page_title=APP_NAME,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme()
init_session_state()

_PAGES = {
    "Overview Dashboard": dashboard.render,
    "Evidence Scanner": scanner.render,
    "SHA-256 Hash Generator": hasher.render,
    "Metadata & File Types": metadata.render,
    "Evidence Acquisition": acquisition.render,
    "Integrity Checker": integrity.render,
    "Chain of Custody": custody.render,
    "Investigation Reports": reports.render,
    "Audit Log": audit.render,
}


def _sync_examiner_from_sidebar() -> None:
    set_examiner_name(st.session_state.get("examiner_name", ""))


def _render_sidebar() -> str:
    service = get_service()
    ws = get_session_workspace()
    with st.sidebar:
        st.markdown(f"### {APP_SHORT_NAME}")
        st.caption(f"v{APP_VERSION} • {HASH_ALGORITHM} • Session `{ws.session_id}`")
        st.divider()

        demo_enabled = st.toggle(
            "DEMO MODE (Synthetic Sample)",
            key="demo_mode",
            help="Loads harmless synthetic sample files into this session's isolated demo workspace.",
        )
        if demo_enabled:
            if st.button("Load / Reset Demo Case", use_container_width=True):
                try:
                    demo_dir = prepare_demo_evidence_copy(ws.demo_dir, reset=True)
                    manifest, records, _, _ = service.acquire_baseline(
                        case_id="DEMO-CASE-001",
                        evidence_dir=demo_dir,
                        examiner=get_examiner_name(),
                        notes="Synthetic DEMO MODE baseline (isolated ephemeral session copy).",
                    )
                    scan_res = service.scan_directory_readonly(demo_dir, recursive=True)
                    st.session_state["last_scan_result"] = scan_res
                    st.session_state["saved_scanner_folder_path"] = str(demo_dir)
                    set_active_case_id(manifest["case_id"])
                    set_last_integrity_report(manifest["case_id"], None)
                    st.success(f"Loaded {len(records)} synthetic demo files.")
                    st.rerun()
                except ForensicError as exc:
                    st.error(f"Demo load failed: {exc}")

        st.divider()

        cases = service.list_cases()
        if cases:
            current = get_active_case_id()
            default_idx = cases.index(current) if current in cases else 0
            selected_case = st.selectbox("Active Case (This Session)", options=cases, index=default_idx)
            set_active_case_id(selected_case)
        else:
            st.info("No cases in this session yet.")

        # Sync widget state before instantiation so forms never mutate an instantiated key
        st.session_state["examiner_name"] = get_examiner_name()
        st.text_input(
            "Examiner",
            key="examiner_name",
            on_change=_sync_examiner_from_sidebar,
            help="Recorded on custody and verification entries.",
        )

        st.divider()
        page_name = st.radio(
            "Navigation",
            options=list(_PAGES.keys()),
            key="nav_page",
            label_visibility="collapsed",
        )

        st.divider()
        st.markdown(
            f"""
            <div style="font-size:0.76rem;color:#94A3B8;line-height:1.5;">
                <strong>Cloud &amp; Forensic Notice</strong><br/>
                • Read-only binary hashing (<code>'rb'</code>)<br/>
                • Max upload: {MAX_UPLOAD_FILE_MB} MiB / file<br/>
                • Ephemeral session storage only<br/>
                • Processed on hosted server; export reports before exit
            </div>
            """,
            unsafe_allow_html=True,
        )
    return page_name


def main() -> None:
    selected_page = _render_sidebar()
    _PAGES[selected_page]()


if __name__ == "__main__":
    main()
