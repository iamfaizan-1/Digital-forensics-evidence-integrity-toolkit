"""Pure-Python backend package for the Digital Forensics and Evidence Integrity Toolkit."""

from core.case_service import ForensicCaseService
from core.config import APP_NAME, APP_VERSION, HASH_ALGORITHM

__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "HASH_ALGORITHM",
    "ForensicCaseService",
]
