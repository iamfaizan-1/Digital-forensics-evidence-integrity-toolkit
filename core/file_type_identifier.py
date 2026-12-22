"""Module 4: File type identification via magic-byte signatures.

Reads a small header slice strictly in read-only mode ('rb') to identify the
true file format and detect extension spoofing/masquerading or double extensions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from core.config import MAGIC_HEADER_BYTES
from core.exceptions import EvidenceReadError
from core.models import FileTypeInfo


@dataclass(frozen=True)
class _SignatureRule:
    offset: int
    magic: bytes
    detected_type: str
    category: str
    mime_type: str
    expected_extensions: Tuple[str, ...]
    notes: str = ""


# Ordered from most specific to most general
_SIGNATURES: Tuple[_SignatureRule, ...] = (
    # Forensic & System Artifacts
    _SignatureRule(0, b"ElfFile\x00", "Windows Event Log (EVTX)", "Forensic Log", "application/x-ms-evtx", (".evtx",)),
    _SignatureRule(0, b"\x0a\x0d\x0d\x0a", "PCAPNG Packet Capture", "Network Capture", "application/x-pcapng", (".pcapng",)),
    _SignatureRule(0, b"\xd4\xc3\xb2\xa1", "PCAP Capture (LE)", "Network Capture", "application/vnd.tcpdump.pcap", (".pcap", ".cap", ".dmp")),
    _SignatureRule(0, b"\xa1\xb2\xc3\xd4", "PCAP Capture (BE)", "Network Capture", "application/vnd.tcpdump.pcap", (".pcap", ".cap", ".dmp")),
    _SignatureRule(0, b"SQLite format 3\x00", "SQLite 3 Database", "Database", "application/vnd.sqlite3", (".sqlite", ".sqlite3", ".db", ".db3")),
    # Executables & Binaries
    _SignatureRule(0, b"\x7fELF", "ELF Executable/Library", "Executable", "application/x-elf", (".elf", ".so", ".bin", "")),
    _SignatureRule(0, b"MZ", "Windows PE Executable (EXE/DLL/SYS)", "Executable", "application/vnd.microsoft.portable-executable", (".exe", ".dll", ".sys", ".scr", ".ocx")),
    _SignatureRule(0, b"\xfe\xed\xfa\xce", "Mach-O Binary (32-bit BE)", "Executable", "application/x-mach-binary", (".dylib", ".o", "")),
    _SignatureRule(0, b"\xfe\xed\xfa\xcf", "Mach-O Binary (64-bit BE)", "Executable", "application/x-mach-binary", (".dylib", ".o", "")),
    _SignatureRule(0, b"\xcf\xfa\xed\xfe", "Mach-O Binary (64-bit LE)", "Executable", "application/x-mach-binary", (".dylib", ".o", "")),
    _SignatureRule(0, b"\xce\xfa\xed\xfe", "Mach-O Binary (32-bit LE)", "Executable", "application/x-mach-binary", (".dylib", ".o", "")),
    # Documents
    _SignatureRule(0, b"%PDF-", "PDF Document", "Document", "application/pdf", (".pdf",)),
    _SignatureRule(0, b"{\\rtf", "Rich Text Format (RTF)", "Document", "application/rtf", (".rtf",)),
    _SignatureRule(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Microsoft OLE2 Compound File", "Document", "application/x-ole-storage", (".doc", ".xls", ".ppt", ".msg", ".msi")),
    # Images
    _SignatureRule(0, b"\x89PNG\r\n\x1a\n", "PNG Image", "Image", "image/png", (".png",)),
    _SignatureRule(0, b"\xff\xd8\xff", "JPEG Image", "Image", "image/jpeg", (".jpg", ".jpeg", ".jfif")),
    _SignatureRule(0, b"GIF87a", "GIF Image (87a)", "Image", "image/gif", (".gif",)),
    _SignatureRule(0, b"GIF89a", "GIF Image (89a)", "Image", "image/gif", (".gif",)),
    _SignatureRule(0, b"BM", "BMP Image", "Image", "image/bmp", (".bmp",)),
    _SignatureRule(0, b"II*\x00", "TIFF Image (LE)", "Image", "image/tiff", (".tif", ".tiff")),
    _SignatureRule(0, b"MM\x00*", "TIFF Image (BE)", "Image", "image/tiff", (".tif", ".tiff")),
    # Archives & Containers
    _SignatureRule(0, b"PK\x03\x04", "ZIP Archive / Office OOXML / JAR", "Archive", "application/zip", (".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".jar", ".apk", ".epub")),
    _SignatureRule(0, b"PK\x05\x06", "ZIP Archive (Empty)", "Archive", "application/zip", (".zip",)),
    _SignatureRule(0, b"Rar!\x1a\x07\x01\x00", "RAR Archive (v5)", "Archive", "application/vnd.rar", (".rar",)),
    _SignatureRule(0, b"Rar!\x1a\x07\x00", "RAR Archive (v4)", "Archive", "application/vnd.rar", (".rar",)),
    _SignatureRule(0, b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", "Archive", "application/x-7z-compressed", (".7z",)),
    _SignatureRule(0, b"\x1f\x8b", "GZIP Compressed File", "Archive", "application/gzip", (".gz", ".tgz")),
    _SignatureRule(0, b"BZh", "BZIP2 Compressed File", "Archive", "application/x-bzip2", (".bz2", ".tbz2")),
    _SignatureRule(0, b"\xfd7zXZ\x00", "XZ Compressed File", "Archive", "application/x-xz", (".xz", ".txz")),
    _SignatureRule(257, b"ustar", "TAR Archive", "Archive", "application/x-tar", (".tar",)),
    # Media
    _SignatureRule(0, b"ID3", "MP3 Audio (ID3)", "Audio", "audio/mpeg", (".mp3",)),
    _SignatureRule(4, b"ftyp", "ISO BMFF Media (MP4/MOV/M4A)", "Media", "video/mp4", (".mp4", ".mov", ".m4a", ".m4v", ".heic")),
)

_HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta",
    ".scr", ".pif", ".com", ".msi", ".sh", ".elf", ".py", ".jar",
}

_DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv", ".zip", ".mp4",
}

_TEXT_LIKE_EXTENSIONS = {
    ".txt", ".log", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".html", ".htm",
    ".md", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".py", ".ps1", ".sh",
    ".bat", ".cmd", ".js", ".ts", ".css", ".sql", ".eml", ".env", "",
}


def _has_double_extension(file_name: str) -> bool:
    parts = file_name.lower().split(".")
    if len(parts) < 3:
        return False
    final_ext = f".{parts[-1]}"
    prev_ext = f".{parts[-2]}"
    return prev_ext in _DECOY_EXTENSIONS and final_ext in _HIGH_RISK_EXTENSIONS


def _is_valid_short_magic(rule: _SignatureRule, header: bytes) -> bool:
    """Validate short 2-byte magic headers to avoid false positives on plain text."""
    if rule.magic == b"BM":
        # Standard BMP header is >= 14 bytes with 4 zero reserved bytes at offset 6..10
        return len(header) >= 14 and header[6:10] == b"\x00\x00\x00\x00"
    if rule.magic == b"MZ":
        # Real DOS/PE stubs contain binary bytes or a valid e_lfanew pointer at offset 0x3C
        if len(header) >= 64:
            e_lfanew = int.from_bytes(header[60:64], "little")
            return 0x40 <= e_lfanew <= 0x10000
        # For truncated synthetic MZ stubs, reject pure printable ASCII text (e.g., "MZ notes")
        return not _looks_like_text(header)
    return True


def _inspect_riff(header: bytes) -> Optional[_SignatureRule]:
    if len(header) >= 12 and header[:4] == b"RIFF":
        form = header[8:12]
        if form == b"WEBP":
            return _SignatureRule(0, b"RIFF", "WebP Image", "Image", "image/webp", (".webp",))
        if form == b"WAVE":
            return _SignatureRule(0, b"RIFF", "WAV Audio", "Audio", "audio/wav", (".wav",))
        if form == b"AVI ":
            return _SignatureRule(0, b"RIFF", "AVI Video", "Video", "video/x-msvideo", (".avi",))
    return None


def _looks_like_text(header: bytes) -> bool:
    if not header:
        return False
    if b"\x00" in header:
        return False
    try:
        decoded = header.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    return (printable / max(len(decoded), 1)) >= 0.90


def _classify_text(header: bytes, declared_ext: str) -> Tuple[str, str, str, List[str], str]:
    sample = header.decode("utf-8", errors="ignore").lstrip()
    lower_sample = sample.lower()

    if lower_sample.startswith("<?xml"):
        return "XML Document", "Structured Data", "application/xml", [".xml", ".svg", ".plist", ".config"], "High"
    if lower_sample.startswith("<!doctype html") or lower_sample.startswith("<html"):
        return "HTML Document", "Web Content", "text/html", [".html", ".htm"], "High"
    if declared_ext in (".json", ".jsonl") or sample.startswith(("{", "[")):
        try:
            json.loads(sample)
            return "JSON Data", "Structured Data", "application/json", [".json", ".jsonl"], "High"
        except json.JSONDecodeError:
            if declared_ext == ".json" and sample.startswith(("{", "[")):
                return "JSON Data (partial header)", "Structured Data", "application/json", [".json", ".jsonl"], "Medium"
    if declared_ext == ".log":
        return "Plain Text Log", "Log File", "text/plain", [".log", ".txt"], "Medium"
    if declared_ext == ".csv":
        return "CSV Text Data", "Structured Data", "text/csv", [".csv", ".txt"], "Medium"

    return "Plain Text (UTF-8)", "Text", "text/plain", sorted(_TEXT_LIKE_EXTENSIONS - {""}), "Medium"


def identify_file_type(file_path: str | Path) -> FileTypeInfo:
    """Identify a file's type using read-only header signature inspection."""
    path = Path(file_path)
    declared_ext = path.suffix.lower()
    double_ext = _has_double_extension(path.name)

    try:
        with path.open("rb") as handle:
            header = handle.read(MAGIC_HEADER_BYTES)
    except FileNotFoundError as exc:
        raise EvidenceReadError(f"Cannot identify file type; missing file: '{path}'") from exc
    except PermissionError as exc:
        raise EvidenceReadError(f"Permission denied reading header of '{path}'") from exc
    except OSError as exc:
        raise EvidenceReadError(f"OS error reading header of '{path}': {exc}") from exc

    sig_hex = header[:16].hex(" ").upper() if header else ""

    if not header:
        return FileTypeInfo(
            detected_type="Empty File (0 bytes)",
            category="Empty",
            mime_type="application/x-empty",
            signature_hex="",
            declared_extension=declared_ext,
            expected_extensions=[],
            detection_method="size_check",
            extension_mismatch=False,
            double_extension_warning=double_ext,
            confidence="High",
            notes="Zero-byte file contains no header signature.",
        )

    # Check RIFF sub-formats first
    matched_rule = _inspect_riff(header)
    if matched_rule is None:
        for rule in _SIGNATURES:
            end = rule.offset + len(rule.magic)
            if len(header) >= end and header[rule.offset:end] == rule.magic:
                if not _is_valid_short_magic(rule, header):
                    continue
                matched_rule = rule
                break

    if matched_rule is not None:
        expected = list(matched_rule.expected_extensions)
        mismatch = bool(declared_ext) and (declared_ext not in expected)
        notes = matched_rule.notes
        if mismatch:
            notes = (
                f"Extension '{declared_ext}' does not match detected magic-byte type "
                f"'{matched_rule.detected_type}'."
            )
        if double_ext:
            notes = (notes + " Double-extension masquerading pattern detected.").strip()
        return FileTypeInfo(
            detected_type=matched_rule.detected_type,
            category=matched_rule.category,
            mime_type=matched_rule.mime_type,
            signature_hex=sig_hex,
            declared_extension=declared_ext,
            expected_extensions=[e for e in expected if e],
            detection_method="magic_bytes",
            extension_mismatch=mismatch,
            double_extension_warning=double_ext,
            confidence="High",
            notes=notes,
        )

    # Fallback: UTF-8 text heuristic (catches text files disguised as images/binaries)
    if _looks_like_text(header):
        detected, category, mime, expected_exts, confidence = _classify_text(header, declared_ext)
        mismatch = declared_ext not in _TEXT_LIKE_EXTENSIONS
        notes = ""
        if mismatch:
            notes = (
                f"Content appears to be UTF-8 text, conflicting with declared binary/media "
                f"extension '{declared_ext}'."
            )
        if double_ext:
            notes = (notes + " Double-extension masquerading pattern detected.").strip()
        return FileTypeInfo(
            detected_type=detected,
            category=category,
            mime_type=mime,
            signature_hex=sig_hex,
            declared_extension=declared_ext,
            expected_extensions=expected_exts,
            detection_method="text_heuristic",
            extension_mismatch=mismatch,
            double_extension_warning=double_ext,
            confidence=confidence,
            notes=notes,
        )

    notes = "Unknown binary format; no known magic-byte signature matched."
    if double_ext:
        notes += " Double-extension masquerading pattern detected."

    return FileTypeInfo(
        detected_type="Unknown Binary Data",
        category="Binary / Unknown",
        mime_type="application/octet-stream",
        signature_hex=sig_hex,
        declared_extension=declared_ext,
        expected_extensions=[],
        detection_method="unrecognized",
        extension_mismatch=False,
        double_extension_warning=double_ext,
        confidence="Low",
        notes=notes,
    )
