"""Streamlit session state initialization with per-session ephemeral workspace isolation."""

from __future__ import annotations

import secrets
import tempfile
import weakref
from pathlib import Path

import streamlit as st

from core.case_service import ForensicCaseService

DEFAULT_EXAMINER_NAME = "Lead Examiner"


class _EphemeralSessionWorkspace:
    """Owns an isolated temporary directory tree for a single browser session."""

    def __init__(self) -> None:
        self.session_id = secrets.token_hex(4).upper()
        self._tmpdir = tempfile.TemporaryDirectory(prefix=f"dfir_sess_{self.session_id}_")
        self.root = Path(self._tmpdir.name).resolve()
        self.cases_dir = self.root / "cases"
        self.reports_dir = self.root / "reports"
        self.uploads_dir = self.root / "uploads"
        self.demo_dir = self.root / "demo_evidence"

        for directory in (self.cases_dir, self.reports_dir, self.uploads_dir, self.demo_dir):
            directory.mkdir(parents=True, exist_ok=True)

        # Ensure cleanup when session object is garbage-collected
        self._finalizer = weakref.finalize(self, self._tmpdir.cleanup)


def get_session_workspace() -> _EphemeralSessionWorkspace:
    if "session_workspace" not in st.session_state:
        st.session_state["session_workspace"] = _EphemeralSessionWorkspace()
    return st.session_state["session_workspace"]


def get_service() -> ForensicCaseService:
    ws = get_session_workspace()
    if "forensic_service" not in st.session_state:
        st.session_state["forensic_service"] = ForensicCaseService(
            cases_dir=ws.cases_dir,
            reports_dir=ws.reports_dir,
        )
    return st.session_state["forensic_service"]


def init_session_state() -> None:
    ws = get_session_workspace()
    service = get_service()
    if "active_case_id" not in st.session_state:
        cases = service.list_cases()
        st.session_state["active_case_id"] = cases[0] if cases else ""
    if "saved_examiner_name" not in st.session_state:
        st.session_state["saved_examiner_name"] = DEFAULT_EXAMINER_NAME
    if "integrity_reports" not in st.session_state:
        st.session_state["integrity_reports"] = {}
    if "nav_page" not in st.session_state:
        st.session_state["nav_page"] = "Overview Dashboard"
    if "demo_mode" not in st.session_state:
        st.session_state["demo_mode"] = False
    if "saved_scanner_folder_path" not in st.session_state:
        st.session_state["saved_scanner_folder_path"] = str(ws.demo_dir)


def get_examiner_name() -> str:
    return st.session_state.get("saved_examiner_name", DEFAULT_EXAMINER_NAME)


def set_examiner_name(name: str) -> None:
    cleaned = (name or "").strip()
    st.session_state["saved_examiner_name"] = cleaned or DEFAULT_EXAMINER_NAME


def is_demo_mode() -> bool:
    return bool(st.session_state.get("demo_mode", False))


def get_active_case_id() -> str:
    return st.session_state.get("active_case_id", "")


def set_active_case_id(case_id: str) -> None:
    st.session_state["active_case_id"] = case_id


def get_last_integrity_report(case_id: str):
    return st.session_state.get("integrity_reports", {}).get(case_id)


def set_last_integrity_report(case_id: str, report) -> None:
    st.session_state.setdefault("integrity_reports", {})[case_id] = report
