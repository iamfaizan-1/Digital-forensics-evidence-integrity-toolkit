"""Module 7: Investigation report generator (JSON & CSV).

Produces structured forensic reports strictly outside the evidence directory,
suitable for legal documentation, incident response archives, and SOC review.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import APP_NAME, APP_VERSION, HASH_ALGORITHM, SCHEMA_VERSION
from core.exceptions import ReportGenerationError
from core.models import AuditEvent, CustodyEntry, EvidenceRecord, IntegrityReport, ScanResult
from core.scanner import ensure_separate_directories


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename_token(value: str, fallback: str = "report") -> str:
    """Sanitize a user-supplied identifier before using it in a filename."""
    cleaned = _SAFE_TOKEN_RE.sub("_", (value or "").strip()).strip("._-")
    return cleaned[:80] if cleaned else fallback


def _sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in untrusted CSV text cells."""
    if not isinstance(value, str) or not value:
        return value
    if value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _write_safe_csv_row(writer: csv.DictWriter, row: Dict[str, Any]) -> None:
    writer.writerow({k: _sanitize_csv_cell(v) for k, v in row.items()})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _timestamp_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")


def build_investigation_report_dict(
    *,
    case_id: str,
    examiner: str,
    baseline_manifest: Optional[Dict[str, Any]],
    evidence_records: List[EvidenceRecord],
    integrity_report: Optional[IntegrityReport],
    custody_entries: List[CustodyEntry],
    custody_chain_status: Tuple[bool, str, int],
    audit_events: List[AuditEvent],
    audit_chain_status: Tuple[bool, str, int],
    case_notes: str = "",
    investigation_id: str = "",
    investigation_date_utc: str = "",
) -> Dict[str, Any]:
    """Assemble a JSON-serializable investigation report separating facts from notes."""
    generated_at = _utc_now_iso()
    inv_date = investigation_date_utc.strip() or generated_at[:10]
    inv_id = investigation_id.strip() or f"INV-{case_id}-{inv_date.replace('-', '')}"

    mismatch_items = [
        {
            "evidence_id": r.evidence_id,
            "relative_path": r.relative_path,
            "declared_extension": r.file_type.declared_extension if r.file_type else "",
            "detected_type": r.file_type.detected_type if r.file_type else "",
            "extension_mismatch": r.file_type.extension_mismatch if r.file_type else False,
            "double_extension_warning": r.file_type.double_extension_warning if r.file_type else False,
            "signature_hex": r.file_type.signature_hex if r.file_type else "",
        }
        for r in evidence_records
        if r.file_type and (r.file_type.extension_mismatch or r.file_type.double_extension_warning)
    ]

    total_bytes = sum(r.size_bytes or 0 for r in evidence_records)

    # Objective, system-captured forensic facts ONLY
    custody_facts = [
        {
            "entry_id": c.entry_id,
            "evidence_id": c.evidence_id,
            "timestamp_utc": c.timestamp_utc,
            "action": c.action,
            "handler_name": c.actor,
            "source_location": c.source_location,
            "destination_location": c.destination_location,
            "verified_sha256": c.verified_sha256,
            "prev_entry_hash": c.prev_entry_hash,
            "entry_hash": c.entry_hash,
        }
        for c in custody_entries
    ]

    # Human-authored notes & handling reasons explicitly separated from recorded facts
    custody_notes = [
        {
            "entry_id": c.entry_id,
            "evidence_id": c.evidence_id,
            "timestamp_utc": c.timestamp_utc,
            "handler_name": c.actor,
            "action": c.action,
            "reason_for_handling": c.reason,
            "notes": c.notes,
        }
        for c in custody_entries
        if c.reason or c.notes
    ]

    return {
        "report_metadata": {
            "toolkit": APP_NAME,
            "toolkit_version": APP_VERSION,
            "schema_version": SCHEMA_VERSION,
            "investigation_id": inv_id,
            "investigation_date_utc": inv_date,
            "generated_at_utc": generated_at,
            "case_id": case_id,
            "examiner": examiner.strip() or "Unspecified",
            "hash_algorithm": HASH_ALGORITHM,
            "examination_mode": "Read-Only (binary 'rb' & non-mutating os.stat)",
        },
        "forensic_summary": {
            "total_baseline_evidence": len(evidence_records),
            "total_size_bytes": total_bytes,
            "extension_mismatch_or_masquerade_count": len(mismatch_items),
            "integrity_overall_status": integrity_report.overall_status if integrity_report else "NOT_CHECKED",
            "verified_count": integrity_report.verified_count if integrity_report else 0,
            "modified_count": integrity_report.modified_count if integrity_report else 0,
            "missing_count": integrity_report.missing_count if integrity_report else 0,
            "new_count": integrity_report.new_count if integrity_report else 0,
            "error_count": integrity_report.error_count if integrity_report else 0,
            "custody_chain_valid": custody_chain_status[0],
            "custody_chain_message": custody_chain_status[1],
            "custody_entry_count": custody_chain_status[2],
            "audit_chain_valid": audit_chain_status[0],
            "audit_chain_message": audit_chain_status[1],
            "audit_event_count": audit_chain_status[2],
        },
        "recorded_facts": {
            "classification": "RECORDED_FACT — System-observed measurements and cryptographic digests",
            "baseline_manifest_info": {
                "source_directory": baseline_manifest.get("source_directory", "") if baseline_manifest else "",
                "created_at_utc": baseline_manifest.get("created_at_utc", "") if baseline_manifest else "",
                "records_digest_sha256": baseline_manifest.get("records_digest_sha256", "") if baseline_manifest else "",
                "scan_options": baseline_manifest.get("scan_options", {}) if baseline_manifest else {},
            },
            "file_type_anomalies": mismatch_items,
            "evidence_details": [r.to_dict() for r in evidence_records],
            "integrity_verification_results": integrity_report.to_dict() if integrity_report else None,
            "chain_of_custody_events": custody_facts,
            "audit_trail_events": [a.to_dict() for a in audit_events],
        },
        "investigator_notes": {
            "classification": "INVESTIGATOR_NOTE — Human-authored commentary (separate from recorded facts)",
            "author": examiner.strip() or "Unspecified",
            "recorded_at_utc": generated_at,
            "executive_summary_notes": case_notes.strip(),
            "baseline_acquisition_notes": (baseline_manifest.get("notes", "") if baseline_manifest else ""),
            "custody_reasons_and_notes": custody_notes,
        },
        "forensic_disclaimer": (
            "Objective forensic facts (SHA-256 digests, metadata, file signatures, integrity statuses, "
            "and hash-chained event records) are strictly separated from human-authored investigator notes. "
            "For court-admissible acquisition of physical media, pair this toolkit with validated hardware "
            "or OS-level write blockers and examine verified forensic copies."
        ),
    }


def serialize_report_json_bytes(report: Dict[str, Any]) -> bytes:
    """Serialize a report dictionary to UTF-8 formatted JSON bytes."""
    return json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")


def evidence_inventory_to_csv_bytes(records: List[EvidenceRecord]) -> bytes:
    """Export evidence inventory records as UTF-8 CSV bytes."""
    buffer = io.StringIO()
    fieldnames = [
        "evidence_id",
        "case_id",
        "relative_path",
        "sha256",
        "algorithm",
        "size_bytes",
        "size_human",
        "declared_extension",
        "detected_type",
        "category",
        "mime_type",
        "extension_mismatch",
        "double_extension_warning",
        "created_at_utc",
        "modified_at_utc",
        "accessed_at_utc",
        "permissions_octal",
        "is_readonly",
        "is_hidden",
        "read_status",
        "error_message",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for rec in records:
        meta = rec.metadata
        ft = rec.file_type
        _write_safe_csv_row(
            writer,
            {
                "evidence_id": rec.evidence_id,
                "case_id": rec.case_id,
                "relative_path": rec.relative_path,
                "sha256": rec.sha256 or "",
                "algorithm": rec.algorithm,
                "size_bytes": rec.size_bytes if rec.size_bytes is not None else "",
                "size_human": meta.size_human if meta else "",
                "declared_extension": ft.declared_extension if ft else "",
                "detected_type": ft.detected_type if ft else "",
                "category": ft.category if ft else "",
                "mime_type": ft.mime_type if ft else "",
                "extension_mismatch": ft.extension_mismatch if ft else "",
                "double_extension_warning": ft.double_extension_warning if ft else "",
                "created_at_utc": meta.created_at_utc if meta else "",
                "modified_at_utc": meta.modified_at_utc if meta else "",
                "accessed_at_utc": meta.accessed_at_utc if meta else "",
                "permissions_octal": meta.permissions_octal if meta else "",
                "is_readonly": meta.is_readonly if meta else "",
                "is_hidden": meta.is_hidden if meta else "",
                "read_status": rec.read_status,
                "error_message": rec.error_message,
            }
        )
    return buffer.getvalue().encode("utf-8-sig")


def integrity_findings_to_csv_bytes(integrity_report: IntegrityReport) -> bytes:
    """Export integrity verification findings as UTF-8 CSV bytes."""
    buffer = io.StringIO()
    fieldnames = [
        "evidence_id",
        "relative_path",
        "status",
        "baseline_sha256",
        "current_sha256",
        "baseline_size",
        "current_size",
        "changed_fields",
        "checked_at_utc",
        "detail",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for finding in integrity_report.findings:
        _write_safe_csv_row(
            writer,
            {
                "evidence_id": finding.evidence_id,
                "relative_path": finding.relative_path,
                "status": finding.status,
                "baseline_sha256": finding.baseline_sha256 or "",
                "current_sha256": finding.current_sha256 or "",
                "baseline_size": finding.baseline_size if finding.baseline_size is not None else "",
                "current_size": finding.current_size if finding.current_size is not None else "",
                "changed_fields": "; ".join(finding.changed_fields),
                "checked_at_utc": finding.checked_at_utc,
                "detail": finding.detail,
            }
        )
    return buffer.getvalue().encode("utf-8-sig")


def custody_entries_to_csv_bytes(entries: List[CustodyEntry]) -> bytes:
    """Export chain of custody ledger entries as UTF-8 CSV bytes."""
    buffer = io.StringIO()
    fieldnames = [
        "entry_id",
        "case_id",
        "evidence_id",
        "timestamp_utc",
        "action",
        "actor",
        "reason",
        "source_location",
        "destination_location",
        "verified_sha256",
        "notes",
        "prev_entry_hash",
        "entry_hash",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for entry in entries:
        _write_safe_csv_row(writer, entry.to_dict())
    return buffer.getvalue().encode("utf-8-sig")


def unified_investigation_report_to_csv_bytes(report_dict: Dict[str, Any]) -> bytes:
    """Export a unified CSV clearly separating RECORDED_FACT rows from INVESTIGATOR_NOTE rows."""
    buffer = io.StringIO()
    fieldnames = [
        "record_classification",
        "section",
        "investigation_id",
        "investigation_date_utc",
        "evidence_or_entry_id",
        "timestamp_utc",
        "item_name_or_action",
        "sha256_or_hash",
        "file_type_or_handler",
        "integrity_status",
        "value_or_content",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()

    meta = report_dict.get("report_metadata", {})
    inv_id = meta.get("investigation_id", "")
    inv_date = meta.get("investigation_date_utc", "")
    facts = report_dict.get("recorded_facts", {})
    notes_sec = report_dict.get("investigator_notes", {})

    # 1. Recorded Facts: Evidence details, hashes, metadata & file type
    for rec in facts.get("evidence_details", []):
        m = rec.get("metadata") or {}
        ft = rec.get("file_type") or {}
        _write_safe_csv_row(
            writer,
            {
                "record_classification": "RECORDED_FACT",
                "section": "EVIDENCE_METADATA",
                "investigation_id": inv_id,
                "investigation_date_utc": inv_date,
                "evidence_or_entry_id": rec.get("evidence_id", ""),
                "timestamp_utc": rec.get("acquired_at_utc", ""),
                "item_name_or_action": rec.get("relative_path", ""),
                "sha256_or_hash": rec.get("sha256") or "",
                "file_type_or_handler": ft.get("detected_type", ""),
                "integrity_status": rec.get("read_status", ""),
                "value_or_content": (
                    f"size={rec.get('size_bytes')}B; ext={ft.get('declared_extension', '')}; "
                    f"mismatch={ft.get('extension_mismatch', False)}; "
                    f"created={m.get('created_at_utc', '')}; modified={m.get('modified_at_utc', '')}"
                ),
            },
        )

    # 2. Recorded Facts: Integrity verification results
    integrity = facts.get("integrity_verification_results")
    if integrity:
        for f in integrity.get("findings", []):
            _write_safe_csv_row(
                writer,
                {
                    "record_classification": "RECORDED_FACT",
                    "section": "INTEGRITY_VERIFICATION",
                    "investigation_id": inv_id,
                    "investigation_date_utc": inv_date,
                    "evidence_or_entry_id": f.get("evidence_id", ""),
                    "timestamp_utc": f.get("checked_at_utc", ""),
                    "item_name_or_action": f.get("relative_path", ""),
                    "sha256_or_hash": f.get("current_sha256") or "",
                    "file_type_or_handler": f"baseline={f.get('baseline_sha256') or 'NONE'}",
                    "integrity_status": f.get("status", ""),
                    "value_or_content": f.get("detail", ""),
                },
            )

    # 3. Recorded Facts: Chain of Custody events
    for c in facts.get("chain_of_custody_events", []):
        _write_safe_csv_row(
            writer,
            {
                "record_classification": "RECORDED_FACT",
                "section": "CHAIN_OF_CUSTODY",
                "investigation_id": inv_id,
                "investigation_date_utc": inv_date,
                "evidence_or_entry_id": f"{c.get('entry_id', '')}/{c.get('evidence_id', '')}",
                "timestamp_utc": c.get("timestamp_utc", ""),
                "item_name_or_action": c.get("action", ""),
                "sha256_or_hash": c.get("entry_hash", ""),
                "file_type_or_handler": c.get("handler_name", ""),
                "integrity_status": "HASH_CHAINED",
                "value_or_content": f"from={c.get('source_location', '')}; to={c.get('destination_location', '')}",
            },
        )

    # 4. Investigator Notes (explicitly separated from Recorded Facts)
    if notes_sec.get("executive_summary_notes"):
        _write_safe_csv_row(
            writer,
            {
                "record_classification": "INVESTIGATOR_NOTE",
                "section": "EXECUTIVE_SUMMARY",
                "investigation_id": inv_id,
                "investigation_date_utc": inv_date,
                "evidence_or_entry_id": "CASE",
                "timestamp_utc": notes_sec.get("recorded_at_utc", ""),
                "item_name_or_action": "EXAMINER_REMARKS",
                "sha256_or_hash": "",
                "file_type_or_handler": notes_sec.get("author", ""),
                "integrity_status": "NON_FACT_NOTE",
                "value_or_content": notes_sec.get("executive_summary_notes", ""),
            },
        )

    if notes_sec.get("baseline_acquisition_notes"):
        _write_safe_csv_row(
            writer,
            {
                "record_classification": "INVESTIGATOR_NOTE",
                "section": "ACQUISITION_NOTES",
                "investigation_id": inv_id,
                "investigation_date_utc": inv_date,
                "evidence_or_entry_id": "CASE-ALL",
                "timestamp_utc": facts.get("baseline_manifest_info", {}).get("created_at_utc", ""),
                "item_name_or_action": "ACQUISITION_CONTEXT",
                "sha256_or_hash": "",
                "file_type_or_handler": notes_sec.get("author", ""),
                "integrity_status": "NON_FACT_NOTE",
                "value_or_content": notes_sec.get("baseline_acquisition_notes", ""),
            },
        )

    for n in notes_sec.get("custody_reasons_and_notes", []):
        _write_safe_csv_row(
            writer,
            {
                "record_classification": "INVESTIGATOR_NOTE",
                "section": "CUSTODY_REASON_AND_NOTES",
                "investigation_id": inv_id,
                "investigation_date_utc": inv_date,
                "evidence_or_entry_id": f"{n.get('entry_id', '')}/{n.get('evidence_id', '')}",
                "timestamp_utc": n.get("timestamp_utc", ""),
                "item_name_or_action": n.get("action", ""),
                "sha256_or_hash": "",
                "file_type_or_handler": n.get("handler_name", ""),
                "integrity_status": "NON_FACT_NOTE",
                "value_or_content": f"reason={n.get('reason_for_handling', '')}; notes={n.get('notes', '')}",
            },
        )

    return buffer.getvalue().encode("utf-8-sig")


def scan_result_to_csv_bytes(scan_result: ScanResult) -> bytes:
    """Export standalone evidence scanner results as UTF-8 CSV bytes."""
    buffer = io.StringIO()
    fieldnames = [
        "evidence_id",
        "file_name",
        "extension",
        "relative_path",
        "absolute_path",
        "size_bytes",
        "size_human",
        "access_status",
        "is_symlink",
        "error_message",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for item in scan_result.files:
        _write_safe_csv_row(
            writer,
            {
                "evidence_id": item.evidence_id,
                "file_name": item.file_name,
                "extension": item.extension or "(none)",
                "relative_path": item.relative_path,
                "absolute_path": item.absolute_path,
                "size_bytes": item.size_bytes if item.size_bytes is not None else "",
                "size_human": item.size_human,
                "access_status": item.access_status,
                "is_symlink": item.is_symlink,
                "error_message": item.error_message,
            }
        )
    return buffer.getvalue().encode("utf-8-sig")


def metadata_profiles_to_csv_bytes(records: List[EvidenceRecord]) -> bytes:
    """Export extracted metadata, SHA-256 hashes, and magic-byte signatures as CSV."""
    buffer = io.StringIO()
    fieldnames = [
        "evidence_id",
        "file_name",
        "extension",
        "relative_path",
        "file_path",
        "size_bytes",
        "size_human",
        "created_at_utc",
        "creation_time_source",
        "modified_at_utc",
        "accessed_at_utc",
        "metadata_changed_at_utc",
        "sha256",
        "detected_type",
        "category",
        "mime_type",
        "signature_hex",
        "detection_method",
        "extension_mismatch",
        "double_extension_warning",
        "confidence",
        "permissions_symbolic",
        "permissions_octal",
        "is_readonly",
        "is_hidden",
        "read_status",
        "error_message",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for rec in records:
        meta = rec.metadata
        ft = rec.file_type
        _write_safe_csv_row(
            writer,
            {
                "evidence_id": rec.evidence_id,
                "file_name": meta.file_name if meta else Path(rec.relative_path).name,
                "extension": meta.extension if meta else Path(rec.relative_path).suffix.lower(),
                "relative_path": rec.relative_path,
                "file_path": (meta.file_path or rec.absolute_path) if meta else rec.absolute_path,
                "size_bytes": rec.size_bytes if rec.size_bytes is not None else "",
                "size_human": meta.size_human if meta else "",
                "created_at_utc": meta.created_at_utc if meta else "",
                "creation_time_source": meta.creation_time_source if meta else "",
                "modified_at_utc": meta.modified_at_utc if meta else "",
                "accessed_at_utc": meta.accessed_at_utc if meta else "",
                "metadata_changed_at_utc": meta.metadata_changed_at_utc if meta else "",
                "sha256": rec.sha256 or "",
                "detected_type": ft.detected_type if ft else "",
                "category": ft.category if ft else "",
                "mime_type": ft.mime_type if ft else "",
                "signature_hex": ft.signature_hex if ft else "",
                "detection_method": ft.detection_method if ft else "",
                "extension_mismatch": ft.extension_mismatch if ft else "",
                "double_extension_warning": ft.double_extension_warning if ft else "",
                "confidence": ft.confidence if ft else "",
                "permissions_symbolic": meta.permissions_symbolic if meta else "",
                "permissions_octal": meta.permissions_octal if meta else "",
                "is_readonly": meta.is_readonly if meta else "",
                "is_hidden": meta.is_hidden if meta else "",
                "read_status": rec.read_status,
                "error_message": rec.error_message,
            }
        )
    return buffer.getvalue().encode("utf-8-sig")


def save_report_bundle(
    *,
    output_dir: Path,
    case_id: str,
    report_dict: Dict[str, Any],
    evidence_records: List[EvidenceRecord],
    integrity_report: Optional[IntegrityReport],
    custody_entries: List[CustodyEntry],
    evidence_source_dir: Optional[str] = None,
) -> Dict[str, Path]:
    """Write JSON and CSV report files into a dedicated reports directory."""
    target_dir = Path(output_dir).resolve()
    if evidence_source_dir:
        ensure_separate_directories(evidence_source_dir, target_dir)

    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportGenerationError(f"Unable to create report output directory '{target_dir}': {exc}") from exc

    safe_case_id = sanitize_filename_token(case_id, fallback="case")
    slug = _timestamp_slug()
    saved: Dict[str, Path] = {}

    try:
        json_path = target_dir / f"{safe_case_id}_investigation_report_{slug}.json"
        json_path.write_bytes(serialize_report_json_bytes(report_dict))
        saved["json_report"] = json_path

        unified_csv_path = target_dir / f"{safe_case_id}_investigation_report_{slug}.csv"
        unified_csv_path.write_bytes(unified_investigation_report_to_csv_bytes(report_dict))
        saved["unified_investigation_csv"] = unified_csv_path

        inv_path = target_dir / f"{safe_case_id}_evidence_inventory_{slug}.csv"
        inv_path.write_bytes(evidence_inventory_to_csv_bytes(evidence_records))
        saved["evidence_csv"] = inv_path

        if integrity_report is not None:
            int_path = target_dir / f"{safe_case_id}_integrity_findings_{slug}.csv"
            int_path.write_bytes(integrity_findings_to_csv_bytes(integrity_report))
            saved["integrity_csv"] = int_path

        coc_path = target_dir / f"{safe_case_id}_chain_of_custody_{slug}.csv"
        coc_path.write_bytes(custody_entries_to_csv_bytes(custody_entries))
        saved["custody_csv"] = coc_path
    except OSError as exc:
        raise ReportGenerationError(f"Failed while writing report files to '{target_dir}': {exc}") from exc

    return saved
