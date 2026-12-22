"""High-level orchestration service separating backend logic from the UI.

Coordinates scanning, hashing, metadata extraction, file type identification,
integrity checking, chain of custody management, audit logging, and reporting.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.audit_logger import AuditLogger
from core.config import (
    CASE_META_FILENAME,
    DEFAULT_CASES_DIR,
    DEFAULT_REPORTS_DIR,
    HASH_ALGORITHM,
    HASH_CHUNK_SIZE,
    HASH_MANIFEST_FILENAME,
)
from core.custody_manager import CustodyManager
from core.exceptions import BaselineError, EvidencePathError, EvidenceReadError
from core.file_type_identifier import identify_file_type
from core.hasher import (
    compute_sha256,
    hash_scanned_files,
    load_hash_manifest,
    save_hash_manifest,
)
from core.integrity_checker import (
    list_case_manifests,
    load_baseline_manifest,
    load_manifest_for_verification,
    load_verification_history,
    save_baseline_manifest,
    save_verification_snapshot,
    verify_against_baseline,
)
from core.metadata_extractor import extract_file_metadata
from core.models import (
    AuditEvent,
    CustodyEntry,
    EvidenceHashEntry,
    EvidenceRecord,
    IntegrityReport,
    ScannedFile,
)
from core.report_generator import build_investigation_report_dict, save_report_bundle
from core.scanner import (
    ensure_separate_directories,
    format_evidence_id,
    scan_evidence_directory,
    validate_evidence_directory,
)

_SAFE_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_case_id(case_id: str) -> str:
    """Ensure case identifiers are safe filesystem folder names (no traversal)."""
    cleaned = (case_id or "").strip()
    if not _SAFE_CASE_ID_RE.match(cleaned):
        raise ValueError(
            "Case ID must be 2-64 characters using only letters, numbers, hyphens, or underscores."
        )
    return cleaned


class ForensicCaseService:
    """Backend facade used by the Streamlit dashboard (or CLI/tests)."""

    def __init__(
        self,
        cases_dir: Path = DEFAULT_CASES_DIR,
        reports_dir: Path = DEFAULT_REPORTS_DIR,
    ) -> None:
        self.cases_dir = Path(cases_dir).resolve()
        self.reports_dir = Path(reports_dir).resolve()
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def get_case_dir(self, case_id: str) -> Path:
        safe_id = validate_case_id(case_id)
        case_dir = (self.cases_dir / safe_id).resolve()
        # Extra defense against path escape
        case_dir.relative_to(self.cases_dir)
        return case_dir

    def list_cases(self) -> List[str]:
        """Return sorted list of existing forensic case IDs."""
        if not self.cases_dir.exists():
            return []
        return sorted(
            [p.name for p in self.cases_dir.iterdir() if p.is_dir() and not p.name.startswith(".")],
            key=str.lower,
        )

    def _audit(self, case_id: str) -> AuditLogger:
        return AuditLogger(self.get_case_dir(case_id), case_id)

    def _custody(self, case_id: str) -> CustodyManager:
        return CustodyManager(self.get_case_dir(case_id), case_id)

    def save_case_metadata(
        self,
        case_id: str,
        *,
        examiner: str = "",
        description: str = "",
        source_directory: str = "",
    ) -> Dict[str, Any]:
        case_dir = self.get_case_dir(case_id)
        case_dir.mkdir(parents=True, exist_ok=True)
        meta_path = case_dir / CASE_META_FILENAME

        existing: Dict[str, Any] = {}
        if meta_path.exists():
            try:
                existing = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = {}

        meta = {
            "case_id": case_id,
            "created_at_utc": existing.get("created_at_utc", _utc_now_iso()),
            "updated_at_utc": _utc_now_iso(),
            "examiner": examiner.strip() or existing.get("examiner", ""),
            "description": description.strip() or existing.get("description", ""),
            "source_directory": source_directory or existing.get("source_directory", ""),
        }
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        return meta

    def load_case_metadata(self, case_id: str) -> Dict[str, Any]:
        meta_path = self.get_case_dir(case_id) / CASE_META_FILENAME
        if not meta_path.exists():
            return {"case_id": case_id, "examiner": "", "description": "", "source_directory": ""}
        try:
            return json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"case_id": case_id, "examiner": "", "description": "", "source_directory": ""}

    def scan_directory_readonly(
        self,
        evidence_dir: str | Path,
        *,
        recursive: bool = True,
        include_hidden: bool = True,
        exclude_patterns: Optional[List[str]] = None,
        case_id: Optional[str] = None,
    ):
        """Run a standalone read-only evidence folder scan without altering files.

        If an active ``case_id`` is provided, the scan summary is recorded in
        that case's append-only audit log.
        """
        validated_dir = validate_evidence_directory(evidence_dir)
        scan_result = scan_evidence_directory(
            validated_dir,
            recursive=recursive,
            include_hidden=include_hidden,
            follow_symlinks=False,
            exclude_patterns=exclude_patterns,
        )

        if case_id:
            try:
                safe_id = validate_case_id(case_id)
                self._audit(safe_id).log(
                    module="scanner",
                    action="PREVIEW_SCAN_COMPLETED",
                    outcome="SUCCESS" if not scan_result.skipped_errors else "ALERT",
                    target=str(validated_dir),
                    details={
                        "total_files": len(scan_result.files),
                        "accessible": scan_result.accessible_count,
                        "inaccessible": scan_result.inaccessible_count,
                        "skipped_symlinks": len(scan_result.skipped_symlinks),
                        "skipped_errors": len(scan_result.skipped_errors),
                        "total_size_bytes": scan_result.total_size_bytes,
                        "recursive": recursive,
                        "include_hidden": include_hidden,
                    },
                )
            except ValueError:
                pass

        return scan_result

    def generate_hashes_and_manifest(
        self,
        *,
        case_id: str,
        source_directory: str,
        scanned_files: List[ScannedFile],
        chunk_size: int = HASH_CHUNK_SIZE,
        examiner: str = "",
        notes: str = "",
        save_to_disk: bool = True,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Tuple[List[EvidenceHashEntry], Optional[Path], Optional[Dict[str, Any]]]:
        """Compute chunked SHA-256 hashes for scanned files and optionally save JSON manifest."""
        entries = hash_scanned_files(
            scanned_files,
            chunk_size=chunk_size,
            progress_callback=progress_callback,
        )

        manifest_path: Optional[Path] = None
        manifest: Optional[Dict[str, Any]] = None

        if save_to_disk:
            safe_id = validate_case_id(case_id)
            case_dir = self.get_case_dir(safe_id)
            if source_directory:
                ensure_separate_directories(source_directory, case_dir)

            manifest_path, manifest = save_hash_manifest(
                output_dir=case_dir,
                case_id=safe_id,
                source_directory=source_directory,
                entries=entries,
                chunk_size=chunk_size,
                examiner=examiner,
                notes=notes,
            )

            self._audit(safe_id).log(
                module="hasher",
                action="HASH_MANIFEST_SAVED",
                outcome="SUCCESS" if manifest["error_count"] == 0 else "ALERT",
                target=manifest_path.name,
                details={
                    "total_files": manifest["total_files"],
                    "hashed_ok_count": manifest["hashed_ok_count"],
                    "error_count": manifest["error_count"],
                    "chunk_size_bytes": chunk_size,
                    "records_digest_sha256": manifest["records_digest_sha256"],
                },
            )
            if examiner.strip():
                self._custody(safe_id).record_entry(
                    evidence_id="CASE-ALL",
                    action="SEALED",
                    actor=examiner.strip(),
                    source_location=source_directory,
                    destination_location=f"Case Hash Manifest ({manifest_path.name})",
                    notes=notes.strip() or f"Saved SHA-256 manifest for {manifest['total_files']} file(s).",
                    verified_sha256=manifest["records_digest_sha256"],
                )

        return entries, manifest_path, manifest

    def inspect_evidence_metadata(
        self,
        *,
        scanned_files: List[ScannedFile],
        case_id: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> List[EvidenceRecord]:
        """Extract metadata, magic-byte file type, and SHA-256 hash in read-only mode.

        Captures ``os.stat`` attributes BEFORE opening files for magic-byte or
        SHA-256 reads so the reported ``accessed_at_utc`` reflects the pre-read
        timestamp whenever possible.
        """
        records: List[EvidenceRecord] = []
        total = len(scanned_files)
        inspected_at = _utc_now_iso()
        active_case = case_id.strip() if case_id else "INSPECT"

        for index, scanned in enumerate(scanned_files, start=1):
            evidence_id = scanned.evidence_id or format_evidence_id(index)
            if progress_callback:
                progress_callback(index, total, scanned.relative_path)

            sha256_hex: Optional[str] = None
            size_bytes: Optional[int] = None
            metadata = None
            file_type = None
            read_status = "OK"
            error_parts: List[str] = []

            # 1. Capture filesystem metadata FIRST (before any content read)
            try:
                metadata = extract_file_metadata(scanned.absolute_path)
                size_bytes = metadata.size_bytes
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_parts.append(str(exc))

            # 2. Identify true file format via magic-byte header signature ('rb')
            try:
                file_type = identify_file_type(scanned.absolute_path)
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_parts.append(str(exc))

            # 3. Compute read-only streaming SHA-256 hash ('rb')
            try:
                hash_result = compute_sha256(scanned.absolute_path)
                sha256_hex = hash_result.sha256
                if size_bytes is None:
                    size_bytes = hash_result.bytes_read
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_parts.append(str(exc))

            records.append(
                EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=active_case,
                    relative_path=scanned.relative_path,
                    absolute_path=scanned.absolute_path,
                    sha256=sha256_hex,
                    algorithm=HASH_ALGORITHM,
                    size_bytes=size_bytes,
                    metadata=metadata,
                    file_type=file_type,
                    acquired_at_utc=inspected_at,
                    read_status=read_status,
                    error_message=" | ".join(error_parts),
                )
            )

        if case_id:
            try:
                safe_id = validate_case_id(case_id)
                mismatches = sum(
                    1
                    for r in records
                    if r.file_type and (r.file_type.extension_mismatch or r.file_type.double_extension_warning)
                )
                errors = sum(1 for r in records if r.read_status == "ERROR")
                self._audit(safe_id).log(
                    module="metadata_extractor",
                    action="METADATA_INSPECTION_COMPLETED",
                    outcome="SUCCESS" if errors == 0 else "ALERT",
                    target=f"{len(records)} file(s)",
                    details={
                        "total_inspected": len(records),
                        "extension_mismatches": mismatches,
                        "read_errors": errors,
                    },
                )
            except ValueError:
                pass

        return records

    def load_case_hash_manifest(self, case_id: str) -> Tuple[Dict[str, Any], List[EvidenceHashEntry]]:
        safe_id = validate_case_id(case_id)
        return load_hash_manifest(self.get_case_dir(safe_id) / HASH_MANIFEST_FILENAME)

    def acquire_baseline(
        self,
        *,
        case_id: str,
        evidence_dir: str | Path,
        examiner: str = "",
        notes: str = "",
        recursive: bool = True,
        include_hidden: bool = True,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Tuple[Dict[str, Any], List[EvidenceRecord], List[str], List[Dict[str, str]]]:
        """Scan, hash, extract metadata, identify types, and lock a baseline manifest."""
        safe_id = validate_case_id(case_id)
        case_dir = self.get_case_dir(safe_id)
        validated_dir = validate_evidence_directory(evidence_dir)
        ensure_separate_directories(validated_dir, case_dir)
        ensure_separate_directories(validated_dir, self.reports_dir)

        audit = self._audit(safe_id)
        custody = self._custody(safe_id)

        self.save_case_metadata(
            safe_id,
            examiner=examiner,
            description=notes,
            source_directory=str(validated_dir),
        )

        scan_result = scan_evidence_directory(
            validated_dir,
            recursive=recursive,
            include_hidden=include_hidden,
            follow_symlinks=False,
        )

        audit.log(
            module="scanner",
            action="SCAN_COMPLETED",
            outcome="SUCCESS",
            target=str(validated_dir),
            details={
                "discovered_files": len(scan_result.files),
                "skipped_symlinks": len(scan_result.skipped_symlinks),
                "skipped_errors": len(scan_result.skipped_errors),
                "recursive": recursive,
                "include_hidden": include_hidden,
            },
        )

        records: List[EvidenceRecord] = []
        total = len(scan_result.files)
        acquired_at = _utc_now_iso()

        for index, scanned in enumerate(scan_result.files, start=1):
            evidence_id = scanned.evidence_id or format_evidence_id(index)
            if progress_callback:
                progress_callback(index, total, scanned.relative_path)

            sha256_hex: Optional[str] = None
            size_bytes: Optional[int] = None
            metadata = None
            file_type = None
            read_status = "OK"
            error_msg = ""

            try:
                hash_result = compute_sha256(scanned.absolute_path)
                sha256_hex = hash_result.sha256
                size_bytes = hash_result.bytes_read
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_msg = str(exc)

            try:
                metadata = extract_file_metadata(scanned.absolute_path)
                if size_bytes is None:
                    size_bytes = metadata.size_bytes
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_msg = (error_msg + f" | {exc}").strip(" |")

            try:
                file_type = identify_file_type(scanned.absolute_path)
            except EvidenceReadError as exc:
                read_status = "ERROR"
                error_msg = (error_msg + f" | {exc}").strip(" |")

            record = EvidenceRecord(
                evidence_id=evidence_id,
                case_id=safe_id,
                relative_path=scanned.relative_path,
                absolute_path=scanned.absolute_path,
                sha256=sha256_hex,
                algorithm=HASH_ALGORITHM,
                size_bytes=size_bytes,
                metadata=metadata,
                file_type=file_type,
                acquired_at_utc=acquired_at,
                read_status=read_status,
                error_message=error_msg,
            )
            records.append(record)

            if read_status == "ERROR":
                audit.log(
                    module="acquisition",
                    action="FILE_READ_ERROR",
                    outcome="ERROR",
                    target=scanned.relative_path,
                    details={"evidence_id": evidence_id, "error": error_msg},
                )

        manifest_path, manifest = save_baseline_manifest(
            case_dir=case_dir,
            case_id=safe_id,
            source_directory=str(validated_dir),
            records=records,
            examiner=examiner,
            notes=notes,
            recursive=recursive,
            include_hidden=include_hidden,
        )

        audit.log(
            module="integrity_checker",
            action="BASELINE_SAVED",
            outcome="SUCCESS",
            target=manifest_path.name,
            details={
                "total_files": len(records),
                "records_digest_sha256": manifest["records_digest_sha256"],
                "error_count": sum(1 for r in records if r.read_status == "ERROR"),
            },
        )

        custody_actor = examiner.strip() or "System Examiner"
        custody.record_entry(
            evidence_id="CASE-ALL",
            action="ACQUIRED",
            actor=custody_actor,
            source_location=str(validated_dir),
            destination_location=f"Case Baseline ({manifest_path.name})",
            notes=notes.strip() or f"Read-only baseline acquired for {len(records)} evidence files.",
            verified_sha256=manifest["records_digest_sha256"],
        )

        return manifest, records, scan_result.skipped_symlinks, scan_result.skipped_errors

    def load_baseline(self, case_id: str) -> Tuple[Dict[str, Any], List[EvidenceRecord]]:
        safe_id = validate_case_id(case_id)
        return load_baseline_manifest(self.get_case_dir(safe_id))

    def has_baseline(self, case_id: str) -> bool:
        try:
            self.load_baseline(case_id)
            return True
        except (BaselineError, ValueError):
            return False

    def list_available_manifests(self, case_id: str) -> List[Path]:
        """Return available JSON manifests (baseline.json / hash_manifest.json) for a case."""
        return list_case_manifests(self.get_case_dir(validate_case_id(case_id)))

    def list_verification_history(self, case_id: str) -> List[Dict[str, Any]]:
        """Return previous timestamped integrity verification summaries for a case."""
        return load_verification_history(self.get_case_dir(validate_case_id(case_id)))

    def verify_integrity(
        self,
        case_id: str,
        *,
        source_directory: Optional[str | Path] = None,
        manifest_path: Optional[str | Path] = None,
        examiner: str = "",
        save_snapshot: bool = True,
    ) -> IntegrityReport:
        """Verify live evidence directory against a stored JSON manifest (read-only).

        Accepts either ``baseline.json`` (default) or ``hash_manifest.json``
        (or any custom manifest path). Never modifies or overwrites the original
        baseline manifest hashes.
        """
        safe_id = validate_case_id(case_id)
        case_dir = self.get_case_dir(safe_id)

        if manifest_path is not None:
            resolved_manifest = Path(manifest_path).expanduser().resolve()
            manifest, baseline_records = load_manifest_for_verification(resolved_manifest)
            manifest_label = resolved_manifest.name
        else:
            manifests = list_case_manifests(case_dir)
            if manifests:
                manifest, baseline_records = load_manifest_for_verification(manifests[0])
                manifest_label = manifests[0].name
            else:
                manifest, baseline_records = self.load_baseline(safe_id)
                manifest_label = "baseline.json"

        target_dir = validate_evidence_directory(source_directory or manifest["source_directory"])

        report = verify_against_baseline(
            manifest=manifest,
            baseline_records=baseline_records,
            source_directory=target_dir,
        )

        snapshot_name = ""
        if save_snapshot:
            snapshot_path = save_verification_snapshot(case_dir, report)
            snapshot_name = snapshot_path.name

        audit = self._audit(safe_id)
        audit.log(
            module="integrity_checker",
            action="INTEGRITY_VERIFIED",
            outcome="SUCCESS" if report.overall_status == "INTACT" else "ALERT",
            target=str(target_dir),
            details={
                "manifest_used": manifest_label,
                "snapshot_saved": snapshot_name,
                "overall_status": report.overall_status,
                "verified": report.verified_count,
                "modified": report.modified_count,
                "missing": report.missing_count,
                "new": report.new_count,
                "error": report.error_count,
            },
        )

        if examiner.strip():
            self._custody(safe_id).record_entry(
                evidence_id="CASE-ALL",
                action="VERIFIED",
                actor=examiner.strip(),
                source_location=str(target_dir),
                destination_location="Integrity Check Engine",
                notes=(
                    f"Result: {report.overall_status} via {manifest_label} "
                    f"(Verified={report.verified_count}, Modified={report.modified_count}, "
                    f"Missing={report.missing_count}, New={report.new_count}, Error={report.error_count})."
                ),
                verified_sha256=manifest.get("records_digest_sha256", ""),
            )

        return report

    def record_custody_event(
        self,
        *,
        case_id: str,
        evidence_id: str,
        action: str,
        actor: str,
        reason: str = "",
        source_location: str = "",
        destination_location: str = "",
        notes: str = "",
        verified_sha256: str = "",
    ) -> CustodyEntry:
        safe_id = validate_case_id(case_id)
        entry = self._custody(safe_id).record_entry(
            evidence_id=evidence_id,
            action=action,
            actor=actor,
            reason=reason,
            source_location=source_location,
            destination_location=destination_location,
            notes=notes,
            verified_sha256=verified_sha256,
        )
        self._audit(safe_id).log(
            module="custody_manager",
            action=f"CUSTODY_{entry.action}",
            outcome="SUCCESS",
            target=entry.evidence_id,
            details={"entry_id": entry.entry_id, "actor": entry.actor, "reason": entry.reason},
        )
        return entry

    def get_custody_entries(self, case_id: str) -> List[CustodyEntry]:
        return self._custody(validate_case_id(case_id)).load_entries()

    def verify_custody_chain(self, case_id: str) -> Tuple[bool, str, int]:
        return self._custody(validate_case_id(case_id)).verify_chain()

    def get_audit_events(self, case_id: str) -> List[AuditEvent]:
        return self._audit(validate_case_id(case_id)).load_events()

    def verify_audit_chain(self, case_id: str) -> Tuple[bool, str, int]:
        return self._audit(validate_case_id(case_id)).verify_chain()

    def build_report(
        self,
        *,
        case_id: str,
        examiner: str,
        integrity_report: Optional[IntegrityReport] = None,
        case_notes: str = "",
        investigation_id: str = "",
        investigation_date_utc: str = "",
    ) -> Tuple[Dict[str, Any], List[EvidenceRecord], List[CustodyEntry]]:
        safe_id = validate_case_id(case_id)
        case_dir = self.get_case_dir(safe_id)
        manifests = list_case_manifests(case_dir)
        if manifests:
            manifest, records = load_manifest_for_verification(manifests[0])
        else:
            manifest, records = self.load_baseline(safe_id)
        custody_entries = self.get_custody_entries(safe_id)
        custody_status = self.verify_custody_chain(safe_id)
        audit_events = self.get_audit_events(safe_id)
        audit_status = self.verify_audit_chain(safe_id)

        report_dict = build_investigation_report_dict(
            case_id=safe_id,
            examiner=examiner,
            baseline_manifest=manifest,
            evidence_records=records,
            integrity_report=integrity_report,
            custody_entries=custody_entries,
            custody_chain_status=custody_status,
            audit_events=audit_events,
            audit_chain_status=audit_status,
            case_notes=case_notes,
            investigation_id=investigation_id,
            investigation_date_utc=investigation_date_utc,
        )
        return report_dict, records, custody_entries

    def export_reports(
        self,
        *,
        case_id: str,
        examiner: str,
        integrity_report: Optional[IntegrityReport] = None,
        case_notes: str = "",
        investigation_id: str = "",
        investigation_date_utc: str = "",
        output_dir: Optional[Path] = None,
    ) -> Dict[str, Path]:
        safe_id = validate_case_id(case_id)
        target_dir = Path(output_dir or self.reports_dir).resolve()
        manifests = list_case_manifests(self.get_case_dir(safe_id))
        if manifests:
            manifest, _ = load_manifest_for_verification(manifests[0])
        else:
            manifest, _ = self.load_baseline(safe_id)
        source_dir = manifest.get("source_directory", "")
        if source_dir:
            ensure_separate_directories(source_dir, target_dir)

        report_dict, records, custody_entries = self.build_report(
            case_id=safe_id,
            examiner=examiner,
            integrity_report=integrity_report,
            case_notes=case_notes,
            investigation_id=investigation_id,
            investigation_date_utc=investigation_date_utc,
        )
        saved = save_report_bundle(
            output_dir=target_dir,
            case_id=safe_id,
            report_dict=report_dict,
            evidence_records=records,
            integrity_report=integrity_report,
            custody_entries=custody_entries,
            evidence_source_dir=source_dir,
        )

        self._audit(safe_id).log(
            module="report_generator",
            action="REPORT_EXPORTED",
            outcome="SUCCESS",
            target=str(target_dir),
            details={
                "investigation_id": report_dict["report_metadata"]["investigation_id"],
                "files": [p.name for p in saved.values()],
            },
        )
        if examiner.strip():
            self._custody(safe_id).record_entry(
                evidence_id="CASE-ALL",
                action="EXPORTED",
                actor=examiner.strip(),
                reason="Investigation report export",
                source_location=f"Case {safe_id}",
                destination_location=str(target_dir),
                notes=f"Exported {len(saved)} report artifacts (JSON/CSV).",
            )
        return saved
