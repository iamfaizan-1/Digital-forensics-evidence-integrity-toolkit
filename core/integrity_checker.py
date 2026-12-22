"""Module 5: Evidence integrity checker.

Manages baseline forensic manifests (JSON) and verifies live evidence folders
against those baselines in strictly read-only mode, clearly distinguishing:
VERIFIED, MODIFIED, MISSING, NEW, and ERROR items.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import (
    BASELINE_FILENAME,
    HASH_ALGORITHM,
    HASH_MANIFEST_FILENAME,
    NEW_EVIDENCE_ID_PREFIX,
    SCHEMA_VERSION,
    STATUS_ERROR,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_VERIFIED,
)
from core.exceptions import BaselineError, EvidenceReadError
from core.hasher import compute_sha256, load_hash_manifest, verify_digest
from core.metadata_extractor import extract_file_metadata
from core.models import EvidenceRecord, IntegrityFinding, IntegrityReport
from core.scanner import ensure_separate_directories, format_evidence_id, scan_evidence_directory


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_manifest_digest(records: List[Dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 hash over the baseline records list."""
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest().lower()


def save_baseline_manifest(
    *,
    case_dir: Path,
    case_id: str,
    source_directory: str,
    records: List[EvidenceRecord],
    examiner: str = "",
    notes: str = "",
    recursive: bool = True,
    include_hidden: bool = True,
) -> Tuple[Path, Dict[str, Any]]:
    """Save an immutable baseline JSON manifest outside the evidence directory."""
    case_dir = Path(case_dir)
    ensure_separate_directories(source_directory, case_dir)

    try:
        case_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BaselineError(f"Unable to create case directory '{case_dir}': {exc}") from exc

    record_dicts = [rec.to_dict() for rec in records]
    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "created_at_utc": _utc_now_iso(),
        "source_directory": str(Path(source_directory).resolve()),
        "algorithm": HASH_ALGORITHM,
        "examiner": examiner.strip(),
        "notes": notes.strip(),
        "scan_options": {
            "recursive": recursive,
            "include_hidden": include_hidden,
        },
        "total_files": len(record_dicts),
        "records_digest_sha256": compute_manifest_digest(record_dicts),
        "records": record_dicts,
    }

    manifest_path = case_dir / BASELINE_FILENAME
    try:
        with manifest_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(manifest, handle, indent=2, ensure_ascii=False)
    except OSError as exc:
        raise BaselineError(f"Failed to write baseline manifest '{manifest_path}': {exc}") from exc

    return manifest_path, manifest


def load_baseline_manifest(case_dir: Path) -> Tuple[Dict[str, Any], List[EvidenceRecord]]:
    """Load and validate a case baseline manifest JSON file."""
    manifest_path = Path(case_dir) / BASELINE_FILENAME
    if not manifest_path.exists():
        raise BaselineError(f"No baseline manifest found at '{manifest_path}'. Acquire evidence first.")

    try:
        with manifest_path.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"Failed to read baseline manifest '{manifest_path}': {exc}") from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("records"), list):
        raise BaselineError(f"Baseline manifest '{manifest_path}' is missing required 'records' list.")

    if not isinstance(manifest.get("case_id"), str) or not manifest.get("case_id").strip():
        raise BaselineError(f"Baseline manifest '{manifest_path}' is missing required 'case_id'.")

    raw_records = manifest["records"]
    stored_digest = manifest.get("records_digest_sha256", "")
    if not stored_digest:
        raise BaselineError(
            f"Baseline manifest '{manifest_path}' is missing required 'records_digest_sha256' integrity seal."
        )
    actual_digest = compute_manifest_digest(raw_records)
    if not verify_digest(stored_digest, actual_digest):
        raise BaselineError(
            "Baseline manifest integrity check FAILED! The baseline JSON file appears altered."
        )
    _validate_manifest_records(raw_records, manifest_path)

    try:
        records = [EvidenceRecord.from_dict(item) for item in raw_records]
    except (KeyError, TypeError) as exc:
        raise BaselineError(f"Malformed evidence record inside baseline manifest: {exc}") from exc

    return manifest, records


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _timestamp_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ")


def _validate_manifest_records(raw_records: List[Any], manifest_path: Path) -> None:
    """Validate structure and path safety of records inside a JSON manifest."""
    for idx, item in enumerate(raw_records, start=1):
        if not isinstance(item, dict):
            raise BaselineError(f"Invalid record #{idx} in '{manifest_path}': expected JSON object.")
        ev_id = item.get("evidence_id")
        rel_path = item.get("relative_path")
        if not isinstance(ev_id, str) or not ev_id.strip():
            raise BaselineError(f"Invalid record #{idx} in '{manifest_path}': missing 'evidence_id'.")
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise BaselineError(f"Invalid record #{idx} in '{manifest_path}': missing 'relative_path'.")
        if "\x00" in rel_path or rel_path.startswith(("/", "\\")) or ".." in Path(rel_path).parts:
            raise BaselineError(
                f"Unsafe relative_path '{rel_path}' in manifest record #{idx} ('{manifest_path}')."
            )
        sha = item.get("sha256")
        if sha is not None and (not isinstance(sha, str) or not _SHA256_RE.match(sha.strip())):
            raise BaselineError(
                f"Invalid SHA-256 digest in record #{idx} ({ev_id}) of '{manifest_path}'."
            )


def list_case_manifests(case_dir: Path) -> List[Path]:
    """Return existing JSON evidence manifests in a case directory."""
    case_path = Path(case_dir)
    found: List[Path] = []
    for name in (BASELINE_FILENAME, HASH_MANIFEST_FILENAME):
        candidate = case_path / name
        if candidate.exists() and candidate.is_file():
            found.append(candidate)
    return found


def load_manifest_for_verification(
    manifest_path: str | Path,
) -> Tuple[Dict[str, Any], List[EvidenceRecord]]:
    """Load either a full baseline.json or a sha256 hash_manifest.json for verification.

    Both manifest types are strictly validated via their ``records_digest_sha256``
    hash so tampered manifests are rejected before comparison. The original file
    is opened read-only and never modified.
    """
    path = Path(manifest_path).expanduser().resolve()
    if not path.exists():
        raise BaselineError(f"Evidence manifest not found: '{path}'")

    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"Failed to read manifest '{path}': {exc}") from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("records"), list):
        raise BaselineError(f"Manifest '{path}' is missing required 'records' list.")

    if raw.get("manifest_type") == "sha256_evidence_hash_manifest":
        if not raw.get("records_digest_sha256"):
            raise BaselineError(
                f"Manifest '{path}' is missing required 'records_digest_sha256' integrity seal."
            )
        _validate_manifest_records(raw["records"], path)
        try:
            manifest, hash_entries = load_hash_manifest(path)
        except EvidenceReadError as exc:
            raise BaselineError(str(exc)) from exc

        if not isinstance(manifest.get("case_id"), str) or not manifest.get("case_id").strip():
            raise BaselineError(f"Manifest '{path}' is missing required 'case_id'.")

        converted: List[EvidenceRecord] = []
        for entry in hash_entries:
            converted.append(
                EvidenceRecord(
                    evidence_id=entry.evidence_id,
                    case_id=manifest.get("case_id", "UNKNOWN"),
                    relative_path=entry.relative_path,
                    absolute_path=entry.absolute_path,
                    sha256=entry.sha256,
                    algorithm=entry.algorithm,
                    size_bytes=entry.bytes_read,
                    metadata=None,
                    file_type=None,
                    acquired_at_utc=entry.hashed_at_utc,
                    read_status=entry.status,
                    error_message=entry.error_message,
                )
            )
        return manifest, converted

    # Otherwise treat as a standard baseline.json manifest
    if not isinstance(raw.get("case_id"), str) or not raw.get("case_id").strip():
        raise BaselineError(f"Baseline manifest '{path}' is missing required 'case_id'.")

    stored_digest = raw.get("records_digest_sha256", "")
    raw_records = raw["records"]
    if not stored_digest:
        raise BaselineError(
            f"Baseline manifest '{path}' is missing required 'records_digest_sha256' integrity seal."
        )
    actual_digest = compute_manifest_digest(raw_records)
    if not verify_digest(stored_digest, actual_digest):
        raise BaselineError(
            "Baseline manifest integrity check FAILED! The baseline JSON file appears altered."
        )
    _validate_manifest_records(raw_records, path)

    try:
        records = [EvidenceRecord.from_dict(item) for item in raw_records]
    except (KeyError, TypeError) as exc:
        raise BaselineError(f"Malformed evidence record inside baseline manifest: {exc}") from exc

    return raw, records


def save_verification_snapshot(case_dir: Path, report: IntegrityReport) -> Path:
    """Persist a timestamped verification result separately from the baseline manifest.

    Original baseline hashes are NEVER overwritten.
    """
    verifications_dir = Path(case_dir) / "verifications"
    try:
        verifications_dir.mkdir(parents=True, exist_ok=True)
        out_path = verifications_dir / f"verification_{_timestamp_slug()}.json"
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(report.to_dict(), handle, indent=2, ensure_ascii=False)
        return out_path
    except OSError as exc:
        raise BaselineError(f"Failed to save verification snapshot: {exc}") from exc


def load_verification_history(case_dir: Path) -> List[Dict[str, Any]]:
    """Load saved verification summary snapshots newest-first."""
    verifications_dir = Path(case_dir) / "verifications"
    if not verifications_dir.exists():
        return []

    history: List[Dict[str, Any]] = []
    for path in sorted(verifications_dir.glob("verification_*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            history.append(
                {
                    "snapshot_file": path.name,
                    "checked_at_utc": data.get("checked_at_utc", ""),
                    "overall_status": data.get("overall_status", ""),
                    "verified_count": data.get("verified_count", 0),
                    "modified_count": data.get("modified_count", 0),
                    "missing_count": data.get("missing_count", 0),
                    "new_count": data.get("new_count", 0),
                    "error_count": data.get("error_count", 0),
                }
            )
        except (OSError, json.JSONDecodeError):
            continue
    return history


def verify_against_baseline(
    *,
    manifest: Dict[str, Any],
    baseline_records: List[EvidenceRecord],
    source_directory: Optional[str | Path] = None,
) -> IntegrityReport:
    """Verify current files on disk against a baseline manifest (read-only).

    Status classification:
    - VERIFIED: Present, readable, and SHA-256 matches baseline exactly.
    - MODIFIED: Present and readable, but SHA-256 differs from baseline.
    - MISSING: Present in baseline, no longer found in the evidence directory.
    - NEW: Found in the evidence directory, not present in the baseline.
    - ERROR: File could not be read/hashed (e.g., locked or permission denied).
    """
    target_dir = Path(source_directory or manifest["source_directory"]).resolve()
    scan_opts = manifest.get("scan_options", {})
    recursive = bool(scan_opts.get("recursive", True))
    include_hidden = bool(scan_opts.get("include_hidden", True))

    scan_result = scan_evidence_directory(
        target_dir,
        recursive=recursive,
        include_hidden=include_hidden,
        follow_symlinks=False,
    )
    current_map = {sf.relative_path: sf for sf in scan_result.files}
    baseline_map = {rec.relative_path: rec for rec in baseline_records}

    # Track directories/paths blocked by PermissionError or OSError during scanning
    # so files inside unreadable subdirectories are classified as ERROR, not MISSING!
    blocked_dir_errors: Dict[str, str] = {}
    for err in scan_result.skipped_errors:
        err_path = err.get("path", "").replace("\\", "/").strip("/")
        err_msg = err.get("error", "Access error")
        err_type = err.get("error_type", "OSError")
        if err_path:
            blocked_dir_errors[err_path] = f"{err_type}: {err_msg}"

    def _find_blocking_error(rel_posix: str) -> Optional[str]:
        if rel_posix in blocked_dir_errors:
            return blocked_dir_errors[rel_posix]
        parts = rel_posix.split("/")
        for depth in range(1, len(parts)):
            parent_rel = "/".join(parts[:depth])
            if parent_rel in blocked_dir_errors:
                return f"Parent directory '{parent_rel}' inaccessible ({blocked_dir_errors[parent_rel]})"
        return None

    checked_at = _utc_now_iso()
    findings: List[IntegrityFinding] = []
    verified_count = 0
    modified_count = 0
    missing_count = 0
    new_count = 0
    error_count = 0

    for rel_path in sorted(baseline_map.keys(), key=str.lower):
        base_rec = baseline_map[rel_path]
        if rel_path not in current_map:
            blocking_err = _find_blocking_error(rel_path)
            if blocking_err:
                error_count += 1
                findings.append(
                    IntegrityFinding(
                        evidence_id=base_rec.evidence_id,
                        relative_path=rel_path,
                        status=STATUS_ERROR,
                        baseline_sha256=base_rec.sha256,
                        current_sha256=None,
                        baseline_size=base_rec.size_bytes,
                        current_size=None,
                        changed_fields=["read_access"],
                        checked_at_utc=checked_at,
                        detail=f"Cannot verify evidence due to access error: {blocking_err}",
                    )
                )
                continue

            missing_count += 1
            findings.append(
                IntegrityFinding(
                    evidence_id=base_rec.evidence_id,
                    relative_path=rel_path,
                    status=STATUS_MISSING,
                    baseline_sha256=base_rec.sha256,
                    current_sha256=None,
                    baseline_size=base_rec.size_bytes,
                    current_size=None,
                    changed_fields=["presence"],
                    checked_at_utc=checked_at,
                    detail="Evidence file recorded in baseline is missing from source directory.",
                )
            )
            continue

        current_file = current_map[rel_path]
        try:
            current_hash = compute_sha256(current_file.absolute_path)
            current_meta = extract_file_metadata(current_file.absolute_path)
        except EvidenceReadError as exc:
            error_count += 1
            findings.append(
                IntegrityFinding(
                    evidence_id=base_rec.evidence_id,
                    relative_path=rel_path,
                    status=STATUS_ERROR,
                    baseline_sha256=base_rec.sha256,
                    current_sha256=None,
                    baseline_size=base_rec.size_bytes,
                    current_size=None,
                    changed_fields=["read_access"],
                    checked_at_utc=checked_at,
                    detail=str(exc),
                )
            )
            continue

        if base_rec.sha256 is None:
            error_count += 1
            findings.append(
                IntegrityFinding(
                    evidence_id=base_rec.evidence_id,
                    relative_path=rel_path,
                    status=STATUS_ERROR,
                    baseline_sha256=None,
                    current_sha256=current_hash.sha256,
                    baseline_size=base_rec.size_bytes,
                    current_size=current_meta.size_bytes,
                    changed_fields=["baseline_unavailable"],
                    checked_at_utc=checked_at,
                    detail="Baseline had no SHA-256 digest due to an acquisition read error.",
                )
            )
            continue

        changed_fields: List[str] = []
        hash_matches = verify_digest(base_rec.sha256, current_hash.sha256)
        if not hash_matches:
            changed_fields.append("sha256")
        if base_rec.size_bytes != current_meta.size_bytes:
            changed_fields.append("size_bytes")
        if base_rec.metadata:
            if base_rec.metadata.modified_at_utc != current_meta.modified_at_utc:
                changed_fields.append("modified_at_utc")
            if base_rec.metadata.permissions_octal != current_meta.permissions_octal:
                changed_fields.append("permissions_octal")

        if hash_matches:
            verified_count += 1
            if changed_fields:
                detail = (
                    "SHA-256 matches baseline exactly (content intact), "
                    f"though metadata changed: {', '.join(changed_fields)}."
                )
            else:
                detail = "SHA-256 digest and core metadata match baseline exactly."
            findings.append(
                IntegrityFinding(
                    evidence_id=base_rec.evidence_id,
                    relative_path=rel_path,
                    status=STATUS_VERIFIED,
                    baseline_sha256=base_rec.sha256,
                    current_sha256=current_hash.sha256,
                    baseline_size=base_rec.size_bytes,
                    current_size=current_meta.size_bytes,
                    changed_fields=changed_fields,
                    checked_at_utc=checked_at,
                    detail=detail,
                )
            )
        else:
            modified_count += 1
            findings.append(
                IntegrityFinding(
                    evidence_id=base_rec.evidence_id,
                    relative_path=rel_path,
                    status=STATUS_MODIFIED,
                    baseline_sha256=base_rec.sha256,
                    current_sha256=current_hash.sha256,
                    baseline_size=base_rec.size_bytes,
                    current_size=current_meta.size_bytes,
                    changed_fields=changed_fields,
                    checked_at_utc=checked_at,
                    detail="CRITICAL: File content changed — SHA-256 hash differs from baseline.",
                )
            )

    # Identify newly introduced (untracked) files in the evidence directory
    new_paths = sorted(set(current_map.keys()) - set(baseline_map.keys()), key=str.lower)
    for idx, rel_path in enumerate(new_paths, start=1):
        current_file = current_map[rel_path]
        new_id = format_evidence_id(idx, prefix=NEW_EVIDENCE_ID_PREFIX)
        new_count += 1
        try:
            current_hash = compute_sha256(current_file.absolute_path)
            current_meta = extract_file_metadata(current_file.absolute_path)
            findings.append(
                IntegrityFinding(
                    evidence_id=new_id,
                    relative_path=rel_path,
                    status=STATUS_NEW,
                    baseline_sha256=None,
                    current_sha256=current_hash.sha256,
                    baseline_size=None,
                    current_size=current_meta.size_bytes,
                    changed_fields=["untracked_addition"],
                    checked_at_utc=checked_at,
                    detail="File was not present when the baseline was captured.",
                )
            )
        except EvidenceReadError as exc:
            findings.append(
                IntegrityFinding(
                    evidence_id=new_id,
                    relative_path=rel_path,
                    status=STATUS_NEW,
                    baseline_sha256=None,
                    current_sha256=None,
                    baseline_size=None,
                    current_size=None,
                    changed_fields=["untracked_addition", "read_access"],
                    checked_at_utc=checked_at,
                    detail=f"New untracked file could not be read: {exc}",
                )
            )

    # Overall posture determination
    if modified_count > 0 or missing_count > 0:
        overall_status = "COMPROMISED"
    elif error_count > 0 or new_count > 0:
        overall_status = "ATTENTION_REQUIRED"
    else:
        overall_status = "INTACT"

    return IntegrityReport(
        case_id=manifest["case_id"],
        source_directory=str(target_dir),
        baseline_created_at_utc=manifest.get("created_at_utc", ""),
        checked_at_utc=checked_at,
        total_baseline=len(baseline_records),
        verified_count=verified_count,
        modified_count=modified_count,
        missing_count=missing_count,
        new_count=new_count,
        error_count=error_count,
        overall_status=overall_status,
        findings=findings,
    )
