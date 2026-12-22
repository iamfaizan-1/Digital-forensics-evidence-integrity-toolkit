"""Unit tests covering all 7 core forensic modules and safety guarantees."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.audit_logger import AuditLogger
from core.case_service import ForensicCaseService, validate_case_id
from core.config import (
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_VERIFIED,
)
from core.custody_manager import CustodyManager
from core.exceptions import BaselineError, CustodyError, EvidencePathError, EvidenceReadError
from core.file_type_identifier import identify_file_type
from core.hasher import (
    compute_sha256,
    hash_scanned_files,
    load_hash_manifest,
    save_hash_manifest,
    verify_digest,
)
from core.metadata_extractor import extract_file_metadata
from core.report_generator import (
    custody_entries_to_csv_bytes,
    evidence_inventory_to_csv_bytes,
    integrity_findings_to_csv_bytes,
    metadata_profiles_to_csv_bytes,
    scan_result_to_csv_bytes,
    serialize_report_json_bytes,
    unified_investigation_report_to_csv_bytes,
)
from core.scanner import (
    ACCESS_STATUS_INACCESSIBLE,
    ACCESS_STATUS_OK,
    ensure_separate_directories,
    scan_evidence_directory,
)


class TestForensicToolkitCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.evidence_dir = self.root / "evidence"
        self.cases_dir = self.root / "workspace" / "cases"
        self.reports_dir = self.root / "workspace" / "reports"
        self.evidence_dir.mkdir(parents=True)

        # Create sample artifacts
        (self.evidence_dir / "notes.txt").write_text("Original forensic note.\n", encoding="utf-8")
        sub = self.evidence_dir / "logs"
        sub.mkdir()
        (sub / "app.log").write_text("2026-12-21 INFO started\n", encoding="utf-8")
        # Real PNG magic header (8 bytes)
        (self.evidence_dir / "pixel.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        # Disguised text file with .jpg extension
        (self.evidence_dir / "fake.jpg").write_text("Not actually a JPEG image!", encoding="utf-8")
        # Double extension sample
        (self.evidence_dir / "invoice.pdf.exe").write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")
        # Empty file
        (self.evidence_dir / "empty.bin").write_bytes(b"")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_scanner_deterministic_and_readonly(self) -> None:
        # Capture mtime/content before scan to verify zero modification
        notes_path = self.evidence_dir / "notes.txt"
        before_bytes = notes_path.read_bytes()
        before_mtime = notes_path.stat().st_mtime_ns

        result = scan_evidence_directory(self.evidence_dir)
        rels = [f.relative_path for f in result.files]
        self.assertEqual(
            rels,
            ["empty.bin", "fake.jpg", "invoice.pdf.exe", "logs/app.log", "notes.txt", "pixel.png"],
        )
        # Unique deterministic Evidence IDs
        ids = [f.evidence_id for f in result.files]
        self.assertEqual(ids, ["EVD-0001", "EVD-0002", "EVD-0003", "EVD-0004", "EVD-0005", "EVD-0006"])
        self.assertEqual(len(set(ids)), 6)

        # Verify rich attributes populated
        png_item = next(f for f in result.files if f.file_name == "pixel.png")
        self.assertEqual(png_item.extension, ".png")
        self.assertEqual(png_item.size_bytes, 16)
        self.assertEqual(png_item.size_human, "16 B")
        self.assertEqual(png_item.access_status, ACCESS_STATUS_OK)
        self.assertEqual(result.accessible_count, 6)
        self.assertEqual(result.inaccessible_count, 0)
        self.assertGreater(result.total_size_bytes, 0)

        # Non-recursive scan skips subdirectory files
        shallow = scan_evidence_directory(self.evidence_dir, recursive=False)
        self.assertNotIn("logs/app.log", [f.relative_path for f in shallow.files])

        # Exclude pattern filter works
        filtered = scan_evidence_directory(self.evidence_dir, exclude_patterns=["*.log", "*.bin"])
        self.assertNotIn("empty.bin", [f.relative_path for f in filtered.files])
        self.assertNotIn("logs/app.log", [f.relative_path for f in filtered.files])

        # CSV export includes expected columns
        csv_text = scan_result_to_csv_bytes(result).decode("utf-8-sig")
        self.assertIn("evidence_id,file_name,extension", csv_text)
        self.assertIn("EVD-0006,pixel.png,.png", csv_text)

        # Original file untouched
        self.assertEqual(notes_path.read_bytes(), before_bytes)
        self.assertEqual(notes_path.stat().st_mtime_ns, before_mtime)

    def test_scanner_handles_permission_errors_gracefully(self) -> None:
        restricted_dir = self.evidence_dir / "restricted"
        restricted_dir.mkdir()
        (restricted_dir / "secret.txt").write_text("hidden", encoding="utf-8")

        real_scandir = os.scandir

        def _fake_scandir(path):
            if Path(path).resolve() == restricted_dir.resolve():
                raise PermissionError("Access denied (simulated)")
            return real_scandir(path)

        with mock.patch("core.scanner.os.scandir", side_effect=_fake_scandir):
            result = scan_evidence_directory(self.evidence_dir)

        # Scan still finds all accessible files and records the denied subfolder
        self.assertIn("pixel.png", [f.file_name for f in result.files])
        self.assertEqual(len(result.skipped_errors), 1)
        self.assertEqual(result.skipped_errors[0]["path"], "restricted")
        self.assertEqual(result.skipped_errors[0]["error_type"], "PermissionError")

        # Also test per-file stat PermissionError
        class _DeniedEntry:
            def __init__(self, real_entry):
                self._real = real_entry
                self.name = real_entry.name
                self.path = real_entry.path

            def is_symlink(self):
                return self._real.is_symlink()

            def is_dir(self, follow_symlinks=False):
                return self._real.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, follow_symlinks=False):
                return self._real.is_file(follow_symlinks=follow_symlinks)

            def stat(self, follow_symlinks=False):
                if self.name == "notes.txt":
                    raise PermissionError("Locked file (simulated)")
                return self._real.stat(follow_symlinks=follow_symlinks)

        class _WrappedScandir:
            def __init__(self, path):
                self._cm = real_scandir(path)

            def __enter__(self):
                return (_DeniedEntry(e) for e in self._cm.__enter__())

            def __exit__(self, *args):
                return self._cm.__exit__(*args)

        with mock.patch("core.scanner.os.scandir", side_effect=lambda p: _WrappedScandir(p)):
            file_err_result = scan_evidence_directory(self.evidence_dir)

        denied = next(f for f in file_err_result.files if f.file_name == "notes.txt")
        self.assertEqual(denied.access_status, ACCESS_STATUS_INACCESSIBLE)
        self.assertIsNone(denied.size_bytes)
        self.assertEqual(denied.size_human, "Unavailable")
        self.assertEqual(file_err_result.inaccessible_count, 1)
        self.assertTrue(any(e["path"] == "notes.txt" for e in file_err_result.skipped_errors))

    def test_ensure_separate_directories_blocks_overlap(self) -> None:
        with self.assertRaises(EvidencePathError):
            ensure_separate_directories(self.evidence_dir, self.evidence_dir)
        with self.assertRaises(EvidencePathError):
            ensure_separate_directories(self.evidence_dir, self.evidence_dir / "reports")
        # Should succeed when separate
        ensure_separate_directories(self.evidence_dir, self.reports_dir)

    def test_hasher_matches_reference_and_preserves_content(self) -> None:
        target = self.evidence_dir / "notes.txt"
        before = target.read_bytes()
        result = compute_sha256(target, chunk_size=4)
        after = target.read_bytes()
        expected = hashlib.sha256(before).hexdigest()
        self.assertEqual(result.sha256, expected)
        self.assertEqual(result.bytes_read, len(before))
        self.assertTrue(result.hashed_at_utc.endswith("Z"))
        self.assertEqual(before, after)
        self.assertTrue(verify_digest(expected.upper(), result.sha256))

        # Progress callback increments cleanly across chunks
        seen_bytes = []
        compute_sha256(target, chunk_size=5, progress_callback=seen_bytes.append)
        self.assertTrue(len(seen_bytes) >= 2)
        self.assertEqual(seen_bytes[-1], len(before))

        with self.assertRaises(EvidenceReadError):
            compute_sha256(self.evidence_dir / "does_not_exist.txt")

    def test_hash_scanned_files_and_json_manifest_tamper_detection(self) -> None:
        scan_res = scan_evidence_directory(self.evidence_dir)
        # Create a missing-file scenario in the list to confirm graceful error capture
        missing_item = scan_res.files[0].__class__(
            evidence_id="EVD-9999",
            file_name="vanished.bin",
            extension=".bin",
            relative_path="vanished.bin",
            absolute_path=str(self.evidence_dir / "vanished.bin"),
            size_bytes=0,
            size_human="0 B",
        )
        batch = list(scan_res.files) + [missing_item]
        notes_path = self.evidence_dir / "notes.txt"
        before_mtime = notes_path.stat().st_mtime_ns

        entries = hash_scanned_files(batch, chunk_size=8)
        self.assertEqual(len(entries), len(batch))
        self.assertEqual(sum(1 for e in entries if e.status == "OK"), len(scan_res.files))
        err_entry = next(e for e in entries if e.evidence_id == "EVD-9999")
        self.assertEqual(err_entry.status, "ERROR")
        self.assertIsNone(err_entry.sha256)
        self.assertTrue(err_entry.hashed_at_utc.endswith("Z"))
        self.assertEqual(notes_path.stat().st_mtime_ns, before_mtime)

        # Reject saving manifest inside evidence directory
        with self.assertRaises(EvidencePathError):
            save_hash_manifest(
                output_dir=self.evidence_dir,
                case_id="CASE-HASH-01",
                source_directory=str(self.evidence_dir),
                entries=entries,
            )

        # Save to isolated folder & verify reload
        manifest_path, manifest = save_hash_manifest(
            output_dir=self.cases_dir / "CASE-HASH-01",
            case_id="CASE-HASH-01",
            source_directory=str(self.evidence_dir),
            entries=entries,
            chunk_size=8,
            examiner="Alice Analyst",
        )
        self.assertTrue(manifest_path.exists())
        self.assertEqual(manifest["error_count"], 1)
        loaded_manifest, loaded_entries = load_hash_manifest(manifest_path)
        self.assertEqual(len(loaded_entries), len(entries))
        self.assertEqual(loaded_manifest["records_digest_sha256"], manifest["records_digest_sha256"])

        # Tamper with saved JSON manifest -> must raise EvidenceReadError
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        raw["records"][0]["sha256"] = "a" * 64
        manifest_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(EvidenceReadError):
            load_hash_manifest(manifest_path)

    def test_metadata_extractor(self) -> None:
        png_path = self.evidence_dir / "pixel.png"
        meta = extract_file_metadata(png_path)
        self.assertEqual(meta.file_name, "pixel.png")
        self.assertEqual(meta.extension, ".png")
        self.assertEqual(meta.size_bytes, 16)
        self.assertTrue(meta.modified_at_utc.endswith("Z"))
        self.assertTrue(meta.accessed_at_utc.endswith("Z"))
        self.assertTrue(meta.metadata_changed_at_utc.endswith("Z"))
        self.assertTrue(meta.file_path.endswith("pixel.png"))
        self.assertTrue(bool(meta.creation_time_source))

        # Full profile inspection (metadata + magic bytes + SHA-256) without modifying file
        before_bytes = png_path.read_bytes()
        before_mtime = png_path.stat().st_mtime_ns
        scan_res = scan_evidence_directory(self.evidence_dir)
        service = ForensicCaseService(cases_dir=self.cases_dir, reports_dir=self.reports_dir)
        records = service.inspect_evidence_metadata(scanned_files=scan_res.files)
        self.assertEqual(len(records), len(scan_res.files))

        fake_jpg = next(r for r in records if r.relative_path == "fake.jpg")
        self.assertTrue(fake_jpg.file_type.extension_mismatch)
        self.assertEqual(fake_jpg.file_type.detection_method, "text_heuristic")
        self.assertIsNotNone(fake_jpg.sha256)
        self.assertEqual(len(fake_jpg.sha256), 64)

        csv_out = metadata_profiles_to_csv_bytes(records).decode("utf-8-sig")
        self.assertIn("creation_time_source", csv_out)
        self.assertIn("signature_hex", csv_out)
        self.assertIn("fake.jpg", csv_out)

        self.assertEqual(png_path.read_bytes(), before_bytes)
        self.assertEqual(png_path.stat().st_mtime_ns, before_mtime)

    def test_file_type_identifier_detects_magic_and_anomalies(self) -> None:
        png_info = identify_file_type(self.evidence_dir / "pixel.png")
        self.assertEqual(png_info.detected_type, "PNG Image")
        self.assertFalse(png_info.extension_mismatch)

        fake_jpg = identify_file_type(self.evidence_dir / "fake.jpg")
        self.assertTrue(fake_jpg.extension_mismatch)
        self.assertEqual(fake_jpg.detection_method, "text_heuristic")

        double_ext = identify_file_type(self.evidence_dir / "invoice.pdf.exe")
        self.assertTrue(double_ext.double_extension_warning)
        self.assertIn("PE Executable", double_ext.detected_type)

        empty_info = identify_file_type(self.evidence_dir / "empty.bin")
        self.assertEqual(empty_info.category, "Empty")

    def test_end_to_end_acquisition_integrity_custody_audit_and_reports(self) -> None:
        service = ForensicCaseService(cases_dir=self.cases_dir, reports_dir=self.reports_dir)
        manifest, records, _, _ = service.acquire_baseline(
            case_id="CASE-TEST-01",
            evidence_dir=self.evidence_dir,
            examiner="Alice Analyst",
            notes="Initial unit test baseline",
        )
        self.assertEqual(len(records), 6)
        self.assertEqual(records[0].evidence_id, "EVD-0001")
        self.assertIn("records_digest_sha256", manifest)

        # Clean verification -> all VERIFIED, INTACT
        intact_report = service.verify_integrity("CASE-TEST-01", examiner="Alice Analyst")
        self.assertEqual(intact_report.overall_status, "INTACT")
        self.assertEqual(intact_report.verified_count, 6)
        self.assertEqual(intact_report.modified_count, 0)
        self.assertEqual(intact_report.missing_count, 0)
        self.assertEqual(intact_report.new_count, 0)

        # Simulate tampering: modify one, delete one, add one
        (self.evidence_dir / "notes.txt").write_text("TAMPERED CONTENT!\n", encoding="utf-8")
        (self.evidence_dir / "logs" / "app.log").unlink()
        (self.evidence_dir / "dropped.bin").write_bytes(b"\x01\x02\x03")

        tampered_report = service.verify_integrity("CASE-TEST-01", examiner="Alice Analyst")
        self.assertEqual(tampered_report.overall_status, "COMPROMISED")
        self.assertEqual(tampered_report.verified_count, 4)
        self.assertEqual(tampered_report.modified_count, 1)
        self.assertEqual(tampered_report.missing_count, 1)
        self.assertEqual(tampered_report.new_count, 1)

        statuses = {f.relative_path: f.status for f in tampered_report.findings}
        self.assertEqual(statuses["notes.txt"], STATUS_MODIFIED)
        self.assertEqual(statuses["logs/app.log"], STATUS_MISSING)
        self.assertEqual(statuses["dropped.bin"], STATUS_NEW)
        self.assertEqual(statuses["pixel.png"], STATUS_VERIFIED)

        # Chain of custody & audit log integrity (collection, transfer, examination)
        service.record_custody_event(
            case_id="CASE-TEST-01",
            evidence_id="EVD-0005",
            action="COLLECTED",
            actor="Alice Analyst",
            reason="Initial incident response collection",
            source_location="Endpoint-01",
            destination_location="Evidence Bag #14",
            notes="Sealed in tamper-evident pouch",
        )
        service.record_custody_event(
            case_id="CASE-TEST-01",
            evidence_id="EVD-0005",
            action="TRANSFERRED",
            actor="Charlie Courier",
            reason="Transport to forensic lab",
            source_location="Evidence Bag #14",
            destination_location="Lab Vault A",
        )
        service.record_custody_event(
            case_id="CASE-TEST-01",
            evidence_id="EVD-0005",
            action="EXAMINED",
            actor="Bob Reviewer",
            reason="Investigate SHA-256 hash mismatch",
            source_location="Lab Vault A",
            destination_location="Workstation 2",
            notes="Verified hash mismatch on notes.txt",
        )
        coc_ok, _, coc_count = service.verify_custody_chain("CASE-TEST-01")
        aud_ok, _, aud_count = service.verify_audit_chain("CASE-TEST-01")
        self.assertTrue(coc_ok)
        self.assertGreaterEqual(coc_count, 6)
        self.assertTrue(aud_ok)
        self.assertGreaterEqual(aud_count, 7)

        # Export JSON and CSV report bundle
        saved = service.export_reports(
            case_id="CASE-TEST-01",
            examiner="Alice Analyst",
            integrity_report=tampered_report,
            case_notes="Detected modification and missing log file.",
            investigation_id="INV-2026-0099",
            investigation_date_utc="2026-12-21",
        )
        self.assertIn("json_report", saved)
        self.assertIn("unified_investigation_csv", saved)
        self.assertIn("evidence_csv", saved)
        self.assertIn("integrity_csv", saved)
        self.assertIn("custody_csv", saved)
        for path in saved.values():
            self.assertTrue(path.exists())

        # Validate JSON separates recorded_facts vs investigator_notes
        report_dict, recs, coc_entries = service.build_report(
            case_id="CASE-TEST-01",
            examiner="Alice Analyst",
            integrity_report=tampered_report,
            case_notes="Examiner hypothesis pending review.",
            investigation_id="INV-2026-0099",
            investigation_date_utc="2026-12-21",
        )
        parsed = json.loads(serialize_report_json_bytes(report_dict).decode("utf-8"))
        self.assertEqual(parsed["report_metadata"]["investigation_id"], "INV-2026-0099")
        self.assertEqual(parsed["report_metadata"]["investigation_date_utc"], "2026-12-21")
        self.assertEqual(parsed["forensic_summary"]["modified_count"], 1)
        self.assertIn("recorded_facts", parsed)
        self.assertIn("investigator_notes", parsed)
        self.assertNotIn("notes", parsed["recorded_facts"]["chain_of_custody_events"][0])
        self.assertEqual(parsed["investigator_notes"]["executive_summary_notes"], "Examiner hypothesis pending review.")
        self.assertTrue(
            any(n["reason_for_handling"] == "Investigate SHA-256 hash mismatch" for n in parsed["investigator_notes"]["custody_reasons_and_notes"])
        )

        # Validate CSV exports
        unified_csv = unified_investigation_report_to_csv_bytes(report_dict).decode("utf-8-sig")
        self.assertIn("RECORDED_FACT", unified_csv)
        self.assertIn("INVESTIGATOR_NOTE", unified_csv)
        self.assertIn("INV-2026-0099", unified_csv)
        self.assertIn("evidence_id", evidence_inventory_to_csv_bytes(recs).decode("utf-8-sig"))
        self.assertIn("MODIFIED", integrity_findings_to_csv_bytes(tampered_report).decode("utf-8-sig"))
        coc_csv = custody_entries_to_csv_bytes(coc_entries).decode("utf-8-sig")
        self.assertIn("reason", coc_csv)
        self.assertIn("EXAMINED", coc_csv)

    def test_tamper_detection_on_custody_audit_and_baseline(self) -> None:
        service = ForensicCaseService(cases_dir=self.cases_dir, reports_dir=self.reports_dir)
        service.acquire_baseline(
            case_id="CASE-TAMPER",
            evidence_dir=self.evidence_dir,
            examiner="Alice",
        )
        case_dir = service.get_case_dir("CASE-TAMPER")

        # Tamper with custody ledger
        custody = CustodyManager(case_dir, "CASE-TAMPER")
        raw_coc = json.loads(custody.ledger_path.read_text(encoding="utf-8"))
        raw_coc["entries"][0]["actor"] = "Malicious Editor"
        custody.ledger_path.write_text(json.dumps(raw_coc), encoding="utf-8")
        coc_valid, _, _ = custody.verify_chain()
        self.assertFalse(coc_valid)

        # Tamper with audit log
        audit = AuditLogger(case_dir, "CASE-TAMPER")
        lines = audit.log_path.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["outcome"] = "FAKE"
        lines[0] = json.dumps(first)
        audit.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        aud_valid, _, _ = audit.verify_chain()
        self.assertFalse(aud_valid)

        # Tamper with baseline manifest
        baseline_path = case_dir / "baseline.json"
        raw_base = json.loads(baseline_path.read_text(encoding="utf-8"))
        raw_base["records"][0]["sha256"] = "f" * 64
        baseline_path.write_text(json.dumps(raw_base), encoding="utf-8")
        with self.assertRaises(BaselineError):
            service.load_baseline("CASE-TAMPER")

    def test_verify_against_hash_manifest_preserves_original_manifest(self) -> None:
        service = ForensicCaseService(cases_dir=self.cases_dir, reports_dir=self.reports_dir)
        scan_res = scan_evidence_directory(self.evidence_dir)
        _, manifest_path, _ = service.generate_hashes_and_manifest(
            case_id="CASE-INT-HASH",
            source_directory=str(self.evidence_dir),
            scanned_files=scan_res.files,
            examiner="Alice Analyst",
        )
        self.assertIsNotNone(manifest_path)
        original_manifest_bytes = manifest_path.read_bytes()

        # Mutate evidence directory: modify 1, delete 1, add 1
        (self.evidence_dir / "notes.txt").write_text("Changed after sealing!\n", encoding="utf-8")
        (self.evidence_dir / "empty.bin").unlink()
        (self.evidence_dir / "intruder.txt").write_text("unexpected file", encoding="utf-8")

        report = service.verify_integrity(
            "CASE-INT-HASH",
            manifest_path=manifest_path,
            examiner="Bob Verifier",
            save_snapshot=True,
        )
        self.assertEqual(report.overall_status, "COMPROMISED")
        self.assertEqual(report.verified_count, 4)
        self.assertEqual(report.modified_count, 1)
        self.assertEqual(report.missing_count, 1)
        self.assertEqual(report.new_count, 1)
        self.assertTrue(report.checked_at_utc.endswith("Z"))

        statuses = {f.relative_path: f.status for f in report.findings}
        self.assertEqual(statuses["notes.txt"], STATUS_MODIFIED)
        self.assertEqual(statuses["empty.bin"], STATUS_MISSING)
        self.assertEqual(statuses["intruder.txt"], STATUS_NEW)
        self.assertEqual(statuses["pixel.png"], STATUS_VERIFIED)

        # Original hash manifest MUST remain byte-for-byte identical
        self.assertEqual(manifest_path.read_bytes(), original_manifest_bytes)

        # Timestamped verification snapshot saved separately
        history = service.list_verification_history("CASE-INT-HASH")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["overall_status"], "COMPROMISED")
        self.assertTrue(history[0]["checked_at_utc"].endswith("Z"))

    def test_invalid_case_id_and_custody_action(self) -> None:
        with self.assertRaises(ValueError):
            validate_case_id("../escape")
        with self.assertRaises(ValueError):
            validate_case_id("a")

        coc = CustodyManager(self.cases_dir / "CASE-ERR", "CASE-ERR")
        with self.assertRaises(CustodyError):
            coc.record_entry(evidence_id="EVD-0001", action="DELETE", actor="Alice")


if __name__ == "__main__":
    unittest.main()
