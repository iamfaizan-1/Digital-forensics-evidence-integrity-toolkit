"""Central configuration and forensic constants for the toolkit."""

from pathlib import Path

APP_NAME = "Digital Forensics and Evidence Integrity Toolkit"
APP_SHORT_NAME = "DFIR Integrity Toolkit"
APP_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"

# Hashing & upload limits (Streamlit Community Cloud safe defaults)
HASH_ALGORITHM = "SHA-256"
HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming reads to handle large files safely
MAGIC_HEADER_BYTES = 512  # Bytes read for file signature detection (covers TAR ustar at 257)
MAX_UPLOAD_FILE_MB = 25
MAX_UPLOAD_FILE_BYTES = MAX_UPLOAD_FILE_MB * 1024 * 1024
MAX_UPLOAD_TOTAL_MB = 100
MAX_UPLOAD_TOTAL_BYTES = MAX_UPLOAD_TOTAL_MB * 1024 * 1024
MAX_UPLOAD_FILES = 50

# Evidence identifier conventions
EVIDENCE_ID_PREFIX = "EVD"
NEW_EVIDENCE_ID_PREFIX = "NEW"
CUSTODY_ID_PREFIX = "COC"
AUDIT_ID_PREFIX = "AUD"
GENESIS_HASH = "0" * 64

# Canonical integrity verification statuses
STATUS_VERIFIED = "VERIFIED"
STATUS_MODIFIED = "MODIFIED"
STATUS_MISSING = "MISSING"
STATUS_NEW = "NEW"
STATUS_ERROR = "ERROR"

ALL_INTEGRITY_STATUSES = (
    STATUS_VERIFIED,
    STATUS_MODIFIED,
    STATUS_MISSING,
    STATUS_NEW,
    STATUS_ERROR,
)

# Valid chain of custody action types
CUSTODY_ACTIONS = (
    "COLLECTED",
    "ACQUIRED",
    "TRANSFERRED",
    "EXAMINED",
    "SEALED",
    "VERIFIED",
    "STORED",
    "EXPORTED",
    "RELEASED",
    "NOTE",
)

# Project directory defaults (kept strictly separate from external evidence directories)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_CASES_DIR = DEFAULT_DATA_DIR / "cases"
DEFAULT_REPORTS_DIR = DEFAULT_DATA_DIR / "reports"
DEFAULT_SAMPLE_DIR = PROJECT_ROOT / "sample_evidence"

# Standard per-case artifact filenames
BASELINE_FILENAME = "baseline.json"
HASH_MANIFEST_FILENAME = "hash_manifest.json"
CUSTODY_FILENAME = "custody_log.json"
AUDIT_LOG_FILENAME = "audit_log.jsonl"
CASE_META_FILENAME = "case_meta.json"
