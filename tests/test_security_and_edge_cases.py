"""Comprehensive security and forensic edge-case test suite covering all 9 scenarios."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.audit_logger import AuditLogger
from core.case_service import ForensicCaseService
from core.config import (
    STATUS_ERROR,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_NEW,
    STATUS_VERIFIED,
)
from core.exceptions import AuditLogError, BaselineError, EvidencePathError, EvidenceReadError
from core.file_type_identifier import identify_file_type
from core.hasher import compute_sha256, load_hash_manifest
from core.integrity_checker import load_manifest_for_verification
from core.report_generator import (
    custody_entries_to_csv_bytes,
    evidence_inventory_to_csv_bytes,
    sanitize_filename_token,
    unified_investigation_report_to_csv_bytes,
)
from core.scanner import scan_evidence_directory
from core.upload_manager import (
    prepare_demo_evidence_copy,
    sanitize_uploaded_filename,
    stage_uploaded_files,
)

_EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TestSecurityAndForensicScenarios(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.evidence_dir = self.root / "evidence"
        self.cases_dir = self.root / "workspace" / "cases"
        self.reports_dir = self.root / "workspace" / "reports"
        self.evidence_dir.mkdir(parents=True)
        self.service = ForensicCaseService(cases_dir=self.cases_dir, reports_dir=self.reports_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_normal_and_2_empty_files(self) -> None:
        normal = self.evidence_dir / "report.txt"
        normal.write_text("Standard forensic evidence text.\n", encoding="utf-8")
        empty = self.evidence_dir / "zero_bytes.log"
        empty.write_bytes(b"")

        before_bytes = normal.read_bytes()
        before_mtime = normal.stat().st_mtime_ns

        manifest, records, _, _ = self.service.acquire_baseline(
            case_id="SEC-01-NORMAL-EMPTY",
            evidence_dir=self.evidence_dir,
            examiner="QA Examiner",
        )
        by_name = {r.relative_path: r for r in records}

        self.assertEqual(by_name["report.txt"].sha256, hashlib.sha256(before_bytes).hexdigest())
        self.assertEqual(by_name["zero_bytes.log"].sha256, _EMPTY_SHA256)
        self.assertEqual(by_name["zero_bytes.log"].size_bytes, 0)
        self.assertEqual(by_name["zero_bytes.log"].file_type.category, "Empty")
        self.assertEqual(manifest["total_files"], 2)

        # Original files untouched
        self.assertEqual(normal.read_bytes(), before_bytes)
        self.assertEqual(normal.stat().st_mtime_ns, before_mtime)

    def test_3_large_file_streaming_sha256_accuracy(self) -> None:
        # 5 MiB deterministic payload streamed across 20 chunks of 256 KiB
        large_file = self.evidence_dir / "large_capture.bin"
        chunk = (b"\x00\x01\x02\x03FORENSIC_BLOCK_DATA" * 50000)[: 1024 * 1024]
        expected_hasher = hashlib.sha256()
        with large_file.open("wb") as handle:
            for _ in range(5):
                handle.write(chunk)
                expected_hasher.update(chunk)

        expected_digest = expected_hasher.hexdigest()
        seen = []
        result = compute_sha256(large_file, chunk_size=256 * 1024, progress_callback=seen.append)
        self.assertEqual(result.sha256, expected_digest)
        self.assertEqual(result.bytes_read, 5 * 1024 * 1024)
        self.assertEqual(len(seen), 20)
        self.assertEqual(seen[-1], 5 * 1024 * 1024)

    def test_4_modified_5_missing_6_new_files_and_baseline_immutability(self) -> None:
        a = self.evidence_dir / "intact.txt"
        b = self.evidence_dir / "modify_me.txt"
        c = self.evidence_dir / "delete_me.txt"
        a.write_bytes(b"INTACT")
        b.write_bytes(b"ORIGINAL_BYTE_0")
        c.write_bytes(b"PRESENT_AT_BASELINE")

        self.service.acquire_baseline(
            case_id="SEC-02-DIFF",
            evidence_dir=self.evidence_dir,
            examiner="QA Examiner",
        )
        baseline_path = self.service.get_case_dir("SEC-02-DIFF") / "baseline.json"
        baseline_bytes_before = baseline_path.read_bytes()

        # Single-byte flip on b, delete c, add d
        b.write_bytes(b"ORIGINAL_BYTE_1")
        c.unlink()
        (self.evidence_dir / "newly_dropped.txt").write_bytes(b"UNTRACKED")

        report = self.service.verify_integrity("SEC-02-DIFF", examiner="QA Verifier")
        self.assertEqual(report.overall_status, "COMPROMISED")
        self.assertEqual(report.verified_count, 1)
        self.assertEqual(report.modified_count, 1)
        self.assertEqual(report.missing_count, 1)
        self.assertEqual(report.new_count, 1)

        by_path = {f.relative_path: f.status for f in report.findings}
        self.assertEqual(by_path["intact.txt"], STATUS_VERIFIED)
        self.assertEqual(by_path["modify_me.txt"], STATUS_MODIFIED)
        self.assertEqual(by_path["delete_me.txt"], STATUS_MISSING)
        self.assertEqual(by_path["newly_dropped.txt"], STATUS_NEW)

        # Baseline MUST remain byte-for-byte untouched
        self.assertEqual(baseline_path.read_bytes(), baseline_bytes_before)

    def test_7_incorrect_extensions_and_short_magic_false_positives(self) -> None:
        # Text disguised as PDF
        fake_pdf = self.evidence_dir / "secret.pdf"
        fake_pdf.write_text("Plain text masquerading as PDF.", encoding="utf-8")
        info_pdf = identify_file_type(fake_pdf)
        self.assertTrue(info_pdf.extension_mismatch)

        # Double extension masquerading as invoice.pdf.exe
        dbl = self.evidence_dir / "invoice.pdf.exe"
        dbl.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00")
        info_dbl = identify_file_type(dbl)
        self.assertTrue(info_dbl.double_extension_warning)
        self.assertIn("PE Executable", info_dbl.detected_type)

        # REGRESSION: Plain ASCII text starting with "BM" must NOT be flagged as BMP
        bm_text = self.evidence_dir / "bmw_notes.txt"
        bm_text.write_text("BMW dealership inventory list for Q4 2026.", encoding="utf-8")
        info_bm_text = identify_file_type(bm_text)
        self.assertEqual(info_bm_text.detection_method, "text_heuristic")
        self.assertFalse(info_bm_text.extension_mismatch)

        # REGRESSION: Plain ASCII text starting with "MZ" must NOT be flagged as EXE
        mz_text = self.evidence_dir / "mz_notes.txt"
        mz_text.write_text("MZ initials memo about quarterly audit review.", encoding="utf-8")
        info_mz_text = identify_file_type(mz_text)
        self.assertEqual(info_mz_text.detection_method, "text_heuristic")
        self.assertFalse(info_mz_text.extension_mismatch)

        # Real BMP header (14 bytes with zero reserved bytes at offset 6..10) IS detected as BMP
        real_bmp = self.evidence_dir / "real.bmp"
        real_bmp.write_bytes(b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00")
        info_bmp = identify_file_type(real_bmp)
        self.assertEqual(info_bmp.detected_type, "BMP Image")
        self.assertFalse(info_bmp.extension_mismatch)

    def test_8_permission_denied_subdirectory_classified_as_error_not_missing(self) -> None:
        sub = self.evidence_dir / "locked_dir"
        sub.mkdir()
        (sub / "protected.txt").write_text("sensitive evidence", encoding="utf-8")
        (self.evidence_dir / "open.txt").write_text("accessible evidence", encoding="utf-8")

        self.service.acquire_baseline(
            case_id="SEC-03-PERM",
            evidence_dir=self.evidence_dir,
            examiner="QA Examiner",
        )

        real_scandir = os.scandir

        def _deny_locked_dir(path):
            if Path(path).resolve() == sub.resolve():
                raise PermissionError("Simulated ACL denial")
            return real_scandir(path)

        with mock.patch("core.scanner.os.scandir", side_effect=_deny_locked_dir):
            report = self.service.verify_integrity("SEC-03-PERM", examiner="QA Examiner")

        by_path = {f.relative_path: f.status for f in report.findings}
        self.assertEqual(by_path["open.txt"], STATUS_VERIFIED)
        # MUST be ERROR, NOT falsely MISSING!
        self.assertEqual(by_path["locked_dir/protected.txt"], STATUS_ERROR)
        self.assertEqual(report.missing_count, 0)
        self.assertEqual(report.error_count, 1)
        self.assertEqual(report.overall_status, "ATTENTION_REQUIRED")

    def test_9_invalid_evidence_manifests_rejected(self) -> None:
        malformed_dir = self.root / "bad_manifests"
        malformed_dir.mkdir()

        # a) Corrupt JSON syntax
        corrupt = malformed_dir / "corrupt.json"
        corrupt.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(BaselineError):
            load_manifest_for_verification(corrupt)

        # b) Missing records list
        no_records = malformed_dir / "no_records.json"
        no_records.write_text(json.dumps({"case_id": "X"}), encoding="utf-8")
        with self.assertRaises(BaselineError):
            load_manifest_for_verification(no_records)

        # c) Stripped records_digest_sha256 seal (bypass attempt)
        stripped = malformed_dir / "stripped.json"
        stripped.write_text(
            json.dumps(
                {
                    "case_id": "X",
                    "records": [{"evidence_id": "EVD-0001", "relative_path": "a.txt", "sha256": _EMPTY_SHA256}],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(BaselineError):
            load_manifest_for_verification(stripped)
        with self.assertRaises(EvidenceReadError):
            stripped_hash = malformed_dir / "stripped_hash.json"
            stripped_hash.write_text(
                json.dumps(
                    {
                        "manifest_type": "sha256_evidence_hash_manifest",
                        "case_id": "X",
                        "records": [{"evidence_id": "EVD-0001", "relative_path": "a.txt", "sha256": _EMPTY_SHA256}],
                    }
                ),
                encoding="utf-8",
            )
            load_hash_manifest(stripped_hash)

        # d) Path traversal inside manifest relative_path
        traversal_recs = [{"evidence_id": "EVD-0001", "relative_path": "../../etc/passwd", "sha256": _EMPTY_SHA256}]
        canonical = json.dumps(traversal_recs, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        trav_path = malformed_dir / "traversal.json"
        trav_path.write_text(
            json.dumps(
                {
                    "case_id": "X",
                    "records_digest_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                    "records": traversal_recs,
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(BaselineError):
            load_manifest_for_verification(trav_path)

        # e) Invalid SHA-256 hex format inside manifest
        bad_hash_recs = [{"evidence_id": "EVD-0001", "relative_path": "a.txt", "sha256": "not-a-valid-sha256"}]
        canonical_bad = json.dumps(bad_hash_recs, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        bad_hash_path = malformed_dir / "bad_hash.json"
        bad_hash_path.write_text(
            json.dumps(
                {
                    "case_id": "X",
                    "records_digest_sha256": hashlib.sha256(canonical_bad.encode("utf-8")).hexdigest(),
                    "records": bad_hash_recs,
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(BaselineError):
            load_manifest_for_verification(bad_hash_path)

    def test_security_csv_formula_injection_and_filename_sanitization(self) -> None:
        # Filename sanitization blocks path traversal and reserved chars
        self.assertEqual(sanitize_filename_token("../../evil:inv?"), "evil_inv")
        self.assertEqual(sanitize_filename_token("   "), "report")

        # Formula-like file name & investigator notes must be neutralized with leading single quote
        evil_name = "=cmd|' /C calc'!A0.txt"
        evil_file = self.evidence_dir / "safe_host.txt"
        evil_file.write_text("benign", encoding="utf-8")

        _, records, _, _ = self.service.acquire_baseline(
            case_id="SEC-04-CSV",
            evidence_dir=self.evidence_dir,
            examiner="@attacker",
            notes="+SUM(1,1)",
        )
        self.service.record_custody_event(
            case_id="SEC-04-CSV",
            evidence_id="EVD-0001",
            action="NOTE",
            actor="=EVIL_ACTOR",
            reason="-dangerous_reason",
            notes=evil_name,
        )

        report_dict, recs, coc_entries = self.service.build_report(
            case_id="SEC-04-CSV",
            examiner="@attacker",
            case_notes="=1+1",
            investigation_id="../INV:01",
        )
        unified_csv = unified_investigation_report_to_csv_bytes(report_dict).decode("utf-8-sig")
        coc_csv = custody_entries_to_csv_bytes(coc_entries).decode("utf-8-sig")
        inv_csv = evidence_inventory_to_csv_bytes(recs).decode("utf-8-sig")

        self.assertIn("'=1+1", unified_csv)
        self.assertIn("'@attacker", unified_csv)
        self.assertIn("'=EVIL_ACTOR", coc_csv)
        self.assertIn("'-dangerous_reason", coc_csv)
        self.assertIn("'=cmd", coc_csv)
        self.assertTrue(len(inv_csv) > 0)

    def test_security_audit_log_corrupt_tail_and_null_byte_path(self) -> None:
        with self.assertRaises(EvidencePathError):
            scan_evidence_directory("bad\x00path")

        case_dir = self.cases_dir / "SEC-05-AUD"
        case_dir.mkdir(parents=True)
        audit = AuditLogger(case_dir, "SEC-05-AUD")
        audit.log_path.write_text('["not","a","dict"]\n', encoding="utf-8")
        with self.assertRaises(AuditLogError):
            audit.log(module="test", action="PING", outcome="SUCCESS")

    def test_cloud_upload_staging_limits_and_demo_copy(self) -> None:
        class _FakeUpload:
            def __init__(self, name: str, payload: bytes) -> None:
                self.name = name
                self._payload = payload

            def getvalue(self) -> bytes:
                return self._payload

        # Filename sanitization blocks path traversal and reserved chars
        self.assertEqual(sanitize_uploaded_filename("../../evil\\shell?.txt"), "shell_.txt")
        self.assertEqual(sanitize_uploaded_filename(".."), "evidence_file.bin")

        # Per-file size limit enforced
        with self.assertRaises(EvidenceReadError):
            stage_uploaded_files(
                [_FakeUpload("huge.bin", b"A" * 200)],
                self.root / "stage_limit",
                max_file_bytes=100,
            )

        # Total batch size limit enforced
        with self.assertRaises(EvidenceReadError):
            stage_uploaded_files(
                [_FakeUpload("a.bin", b"A" * 60), _FakeUpload("b.bin", b"B" * 60)],
                self.root / "stage_total",
                max_file_bytes=100,
                max_total_bytes=100,
            )

        # Max file count enforced
        with self.assertRaises(EvidencePathError):
            stage_uploaded_files(
                [_FakeUpload("1.txt", b"1"), _FakeUpload("2.txt", b"2"), _FakeUpload("3.txt", b"3")],
                self.root / "stage_count",
                max_files=2,
            )

        # Valid staging preserves exact bytes and deduplicates names safely
        staged_dir, saved = stage_uploaded_files(
            [
                _FakeUpload("evidence.txt", b"FIRST_PAYLOAD"),
                _FakeUpload("evidence.txt", b"SECOND_PAYLOAD"),
            ],
            self.root / "stage_ok",
        )
        self.assertEqual(len(saved), 2)
        self.assertEqual((staged_dir / "evidence.txt").read_bytes(), b"FIRST_PAYLOAD")
        self.assertEqual((staged_dir / "evidence_2.txt").read_bytes(), b"SECOND_PAYLOAD")

        # Demo mode copy isolates sample evidence without modifying repo source
        demo_copy = prepare_demo_evidence_copy(self.root / "demo_session_copy", reset=True)
        self.assertTrue((demo_copy / "disguised_image.jpg").exists())
        self.assertTrue((demo_copy / "access_sample.log").exists())


if __name__ == "__main__":
    unittest.main()
