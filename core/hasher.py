"""Module 2: Read-only streaming SHA-256 hash generator & JSON manifest writer.

All evidence files are opened strictly in read-only binary mode ('rb') and
hashed incrementally in configurable chunks so large forensic artifacts do not
exhaust memory. Hash records can be persisted to a tamper-evident JSON manifest
outside the evidence source directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from core.config import (
    HASH_ALGORITHM,
    HASH_CHUNK_SIZE,
    HASH_MANIFEST_FILENAME,
    SCHEMA_VERSION,
)
from core.exceptions import EvidenceReadError
from core.models import EvidenceHashEntry, HashResult, ScannedFile
from core.scanner import ensure_separate_directories


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_sha256(
    file_path: str | Path,
    chunk_size: int = HASH_CHUNK_SIZE,
    *,
    progress_callback: Optional[Callable[[int], None]] = None,
) -> HashResult:
    """Compute the SHA-256 digest of a file using read-only streaming reads.

    Args:
        file_path: Path to the target evidence file.
        chunk_size: Number of bytes read per chunk (defaults to 1 MiB).
        progress_callback: Optional callback invoked with cumulative bytes read.

    Raises:
        EvidenceReadError: If the target is missing, not a regular file,
            unreadable due to permissions, or encounters an I/O error.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    path = Path(file_path)
    start = time.perf_counter()
    hasher = hashlib.sha256()
    bytes_read = 0

    try:
        if not path.exists():
            raise EvidenceReadError(f"Evidence file not found: '{path}'")
        if not path.is_file():
            raise EvidenceReadError(f"Target path is not a regular file: '{path}'")

        # Strictly read-only binary open — never writes, creates, or truncates
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                bytes_read += len(chunk)
                if progress_callback:
                    progress_callback(bytes_read)
    except EvidenceReadError:
        raise
    except PermissionError as exc:
        raise EvidenceReadError(f"Permission denied reading '{path}': {exc}") from exc
    except IsADirectoryError as exc:
        raise EvidenceReadError(f"Cannot hash a directory: '{path}'") from exc
    except OSError as exc:
        raise EvidenceReadError(f"I/O error reading '{path}': {exc}") from exc

    duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
    return HashResult(
        algorithm=HASH_ALGORITHM,
        sha256=hasher.hexdigest().lower(),
        bytes_read=bytes_read,
        duration_ms=duration_ms,
        hashed_at_utc=_utc_now_iso(),
    )


def compute_bytes_sha256(payload: bytes) -> str:
    """Compute lowercase SHA-256 hex digest for in-memory bytes."""
    return hashlib.sha256(payload).hexdigest().lower()


def verify_digest(expected_sha256: str, actual_sha256: str) -> bool:
    """Compare two SHA-256 hex digests safely in constant time."""
    if not expected_sha256 or not actual_sha256:
        return False
    return hmac.compare_digest(expected_sha256.strip().lower(), actual_sha256.strip().lower())


def hash_scanned_files(
    scanned_files: Iterable[ScannedFile],
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
) -> List[EvidenceHashEntry]:
    """Compute SHA-256 digests for a batch of scanned evidence files.

    Individual read errors (e.g., locked or missing files) are captured in the
    returned entry's ``error_message`` with ``status='ERROR'`` so hashing
    continues cleanly for all remaining evidence files.
    """
    files = list(scanned_files)
    total = len(files)
    results: List[EvidenceHashEntry] = []

    for idx, item in enumerate(files, start=1):
        if progress_callback:
            progress_callback(idx, total, item.relative_path)

        try:
            digest = compute_sha256(item.absolute_path, chunk_size=chunk_size)
            results.append(
                EvidenceHashEntry(
                    evidence_id=item.evidence_id,
                    file_name=item.file_name,
                    relative_path=item.relative_path,
                    absolute_path=item.absolute_path,
                    algorithm=digest.algorithm,
                    sha256=digest.sha256,
                    bytes_read=digest.bytes_read,
                    duration_ms=digest.duration_ms,
                    hashed_at_utc=digest.hashed_at_utc,
                    status="OK",
                    error_message="",
                )
            )
        except EvidenceReadError as exc:
            results.append(
                EvidenceHashEntry(
                    evidence_id=item.evidence_id,
                    file_name=item.file_name,
                    relative_path=item.relative_path,
                    absolute_path=item.absolute_path,
                    algorithm=HASH_ALGORITHM,
                    sha256=None,
                    bytes_read=None,
                    duration_ms=None,
                    hashed_at_utc=_utc_now_iso(),
                    status="ERROR",
                    error_message=str(exc),
                )
            )

    return results


def _compute_records_digest(entries: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return compute_bytes_sha256(canonical.encode("utf-8"))


def build_hash_manifest_dict(
    *,
    case_id: str,
    source_directory: str,
    entries: List[EvidenceHashEntry],
    chunk_size: int = HASH_CHUNK_SIZE,
    examiner: str = "",
    notes: str = "",
) -> Dict[str, Any]:
    """Assemble a tamper-evident JSON manifest dictionary for hash records."""
    entry_dicts = [entry.to_dict() for entry in entries]
    ok_count = sum(1 for e in entries if e.status == "OK")
    err_count = sum(1 for e in entries if e.status != "OK")
    total_bytes = sum(e.bytes_read for e in entries if e.bytes_read is not None)

    return {
        "manifest_type": "sha256_evidence_hash_manifest",
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "created_at_utc": _utc_now_iso(),
        "source_directory": str(Path(source_directory).resolve(strict=False)) if source_directory else "",
        "algorithm": HASH_ALGORITHM,
        "chunk_size_bytes": int(chunk_size),
        "examination_mode": "read-only ('rb')",
        "examiner": examiner.strip(),
        "notes": notes.strip(),
        "total_files": len(entry_dicts),
        "hashed_ok_count": ok_count,
        "error_count": err_count,
        "total_bytes_read": total_bytes,
        "records_digest_sha256": _compute_records_digest(entry_dicts),
        "records": entry_dicts,
    }


def save_hash_manifest(
    *,
    output_dir: Path,
    case_id: str,
    source_directory: str,
    entries: List[EvidenceHashEntry],
    chunk_size: int = HASH_CHUNK_SIZE,
    examiner: str = "",
    notes: str = "",
    filename: str = HASH_MANIFEST_FILENAME,
) -> Tuple[Path, Dict[str, Any]]:
    """Save original SHA-256 hash records to a JSON evidence manifest.

    Enforces that ``output_dir`` does not overlap ``source_directory`` so
    original evidence folders are never modified or contaminated.
    """
    target_dir = Path(output_dir).resolve()
    if source_directory:
        ensure_separate_directories(source_directory, target_dir)

    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EvidenceReadError(f"Unable to prepare hash manifest directory '{target_dir}': {exc}") from exc

    manifest = build_hash_manifest_dict(
        case_id=case_id,
        source_directory=source_directory,
        entries=entries,
        chunk_size=chunk_size,
        examiner=examiner,
        notes=notes,
    )
    manifest_path = target_dir / filename
    try:
        with manifest_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(manifest, handle, indent=2, ensure_ascii=False)
    except OSError as exc:
        raise EvidenceReadError(f"Failed to write hash manifest '{manifest_path}': {exc}") from exc

    return manifest_path, manifest


def load_hash_manifest(manifest_path: str | Path) -> Tuple[Dict[str, Any], List[EvidenceHashEntry]]:
    """Load a JSON evidence hash manifest and verify its records digest."""
    path = Path(manifest_path)
    if not path.exists():
        raise EvidenceReadError(f"Hash manifest not found: '{path}'")

    try:
        with path.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceReadError(f"Failed to read hash manifest '{path}': {exc}") from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("records"), list):
        raise EvidenceReadError(f"Invalid hash manifest structure: '{path}'")

    stored_digest = manifest.get("records_digest_sha256", "")
    raw_records = manifest["records"]
    if not stored_digest:
        raise EvidenceReadError(
            f"Hash manifest '{path}' is missing required 'records_digest_sha256' integrity seal."
        )
    recalculated = _compute_records_digest(raw_records)
    if not verify_digest(stored_digest, recalculated):
        raise EvidenceReadError(
            "Hash manifest integrity check FAILED! The JSON manifest appears modified."
        )

    try:
        entries = [EvidenceHashEntry.from_dict(item) for item in raw_records]
    except (KeyError, TypeError) as exc:
        raise EvidenceReadError(f"Malformed record inside hash manifest '{path}': {exc}") from exc

    return manifest, entries
