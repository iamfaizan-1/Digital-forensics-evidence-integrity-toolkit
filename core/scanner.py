"""Module 1: Read-only evidence file scanner.

Discovers files inside an evidence source directory recursively using strictly
non-mutating filesystem calls (os.scandir and stat with follow_symlinks=False).
Assigns deterministic, unique Evidence IDs (e.g., EVD-0001), collects file
name, path, extension, and size, and records permission or I/O errors cleanly
without modifying, moving, or deleting any original evidence.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from core.config import EVIDENCE_ID_PREFIX
from core.exceptions import EvidencePathError
from core.metadata_extractor import format_bytes
from core.models import ScanResult, ScannedFile

ACCESS_STATUS_OK = "ACCESSIBLE"
ACCESS_STATUS_INACCESSIBLE = "INACCESSIBLE"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_evidence_directory(directory: str | Path) -> Path:
    """Validate that the supplied evidence directory exists and is readable."""
    if not directory or not str(directory).strip():
        raise EvidencePathError("Evidence directory path cannot be empty.")

    raw = str(directory).strip()
    if "\x00" in raw:
        raise EvidencePathError("Evidence directory path contains invalid null bytes.")

    try:
        path = Path(raw).expanduser().resolve()
    except (OSError, ValueError) as exc:
        raise EvidencePathError(f"Invalid evidence directory path '{raw}': {exc}") from exc
    if not path.exists():
        raise EvidencePathError(f"Evidence directory does not exist: '{path}'")
    if not path.is_dir():
        raise EvidencePathError(f"Evidence path is not a directory: '{path}'")

    # Read-only accessibility check via os.scandir without touching files
    try:
        with os.scandir(path) as it:
            next(it, None)
    except PermissionError as exc:
        raise EvidencePathError(f"Permission denied accessing evidence directory: '{path}'") from exc
    except OSError as exc:
        raise EvidencePathError(f"Unable to read evidence directory '{path}': {exc}") from exc

    return path


def ensure_separate_directories(evidence_dir: str | Path, output_dir: str | Path) -> None:
    """Prevent writing toolkit outputs inside the evidence source directory."""
    ev_path = Path(evidence_dir).expanduser().resolve()
    out_path = Path(output_dir).expanduser().resolve()

    if out_path == ev_path:
        raise EvidencePathError(
            "Output directory must be separate from the evidence directory to preserve forensic integrity."
        )
    try:
        out_path.relative_to(ev_path)
    except ValueError:
        return

    raise EvidencePathError(
        f"Output directory '{out_path}' is inside evidence directory '{ev_path}'. "
        "Choose a separate location so original evidence is never contaminated."
    )


def format_evidence_id(sequence_number: int, prefix: str = EVIDENCE_ID_PREFIX) -> str:
    """Generate a standardized forensic evidence identifier (e.g., EVD-0001)."""
    return f"{prefix}-{sequence_number:04d}"


def _is_hidden_name(name: str) -> bool:
    return name.startswith(".")


def _matches_any_pattern(rel_posix: str, name: str, patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        cleaned = pattern.strip()
        if not cleaned:
            continue
        if fnmatch.fnmatch(name, cleaned) or fnmatch.fnmatch(rel_posix, cleaned):
            return True
    return False


def _safe_relative_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def scan_evidence_directory(
    directory: str | Path,
    *,
    recursive: bool = True,
    include_hidden: bool = True,
    follow_symlinks: bool = False,
    exclude_patterns: Optional[List[str]] = None,
    id_prefix: str = EVIDENCE_ID_PREFIX,
) -> ScanResult:
    """Perform a deterministic, read-only scan of an evidence directory.

    For every discovered file, collects:
      - Unique deterministic Evidence ID (assigned after sorting paths)
      - File name, lowercase extension, relative and absolute paths
      - File size in bytes and human-readable units (via non-mutating stat)
      - Accessibility status (ACCESSIBLE vs INACCESSIBLE) and error details

    PermissionError and OSError failures on subdirectories or individual files
    are captured in ``skipped_errors`` without interrupting the rest of the scan.
    Symbolic links are NOT followed by default to preserve acquisition scope.
    """
    root_path = validate_evidence_directory(directory)
    patterns = exclude_patterns or []
    discovered: List[ScannedFile] = []
    skipped_symlinks: List[str] = []
    skipped_errors: List[Dict[str, str]] = []

    def _walk(current_dir: Path) -> None:
        try:
            with os.scandir(current_dir) as entries:
                sorted_entries = sorted(entries, key=lambda e: e.name.lower())
        except PermissionError:
            skipped_errors.append(
                {
                    "path": _safe_relative_path(current_dir, root_path),
                    "error_type": "PermissionError",
                    "error": "Permission denied while listing directory contents.",
                }
            )
            return
        except OSError as exc:
            skipped_errors.append(
                {
                    "path": _safe_relative_path(current_dir, root_path),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )
            return

        for entry in sorted_entries:
            entry_path = Path(entry.path)
            rel_posix = _safe_relative_path(entry_path, root_path)

            try:
                is_symlink = entry.is_symlink() or (
                    hasattr(entry, "is_junction") and entry.is_junction()
                )
            except OSError as exc:
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": type(exc).__name__,
                        "error": f"Unable to inspect directory entry: {exc}",
                    }
                )
                continue

            if not include_hidden and _is_hidden_name(entry.name):
                continue
            if patterns and _matches_any_pattern(rel_posix, entry.name, patterns):
                continue

            if is_symlink and not follow_symlinks:
                skipped_symlinks.append(rel_posix)
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=follow_symlinks)
            except PermissionError:
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": "PermissionError",
                        "error": "Permission denied checking whether entry is a directory.",
                    }
                )
                continue
            except OSError as exc:
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                continue

            if is_dir:
                if recursive:
                    _walk(entry_path)
                continue

            try:
                is_file = entry.is_file(follow_symlinks=follow_symlinks)
            except PermissionError:
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": "PermissionError",
                        "error": "Permission denied checking file type.",
                    }
                )
                continue
            except OSError as exc:
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                continue

            if not is_file:
                continue

            abs_path_str = str(entry_path.resolve(strict=False))
            extension = entry_path.suffix.lower()

            # Read-only metadata inspection (does not open file contents)
            try:
                st = entry.stat(follow_symlinks=follow_symlinks)
                size_bytes: Optional[int] = int(st.st_size)
                size_human = format_bytes(size_bytes)
                access_status = ACCESS_STATUS_OK
                error_message = ""
            except PermissionError as exc:
                size_bytes = None
                size_human = "Unavailable"
                access_status = ACCESS_STATUS_INACCESSIBLE
                error_message = f"Permission denied reading file metadata: {exc}"
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": "PermissionError",
                        "error": error_message,
                    }
                )
            except OSError as exc:
                size_bytes = None
                size_human = "Unavailable"
                access_status = ACCESS_STATUS_INACCESSIBLE
                error_message = f"Inaccessible file ({type(exc).__name__}): {exc}"
                skipped_errors.append(
                    {
                        "path": rel_posix,
                        "error_type": type(exc).__name__,
                        "error": error_message,
                    }
                )

            discovered.append(
                ScannedFile(
                    evidence_id="",  # Assigned deterministically after sorting below
                    file_name=entry.name,
                    extension=extension,
                    relative_path=rel_posix,
                    absolute_path=abs_path_str,
                    size_bytes=size_bytes,
                    size_human=size_human,
                    access_status=access_status,
                    error_message=error_message,
                    is_symlink=is_symlink,
                )
            )

    _walk(root_path)

    # Sort deterministically so identical folders always receive identical Evidence IDs
    discovered.sort(key=lambda f: f.relative_path.lower())
    assigned_files = [
        replace(item, evidence_id=format_evidence_id(idx, prefix=id_prefix))
        for idx, item in enumerate(discovered, start=1)
    ]

    total_size = sum(f.size_bytes for f in assigned_files if f.size_bytes is not None)
    accessible_count = sum(1 for f in assigned_files if f.access_status == ACCESS_STATUS_OK)
    inaccessible_count = sum(1 for f in assigned_files if f.access_status != ACCESS_STATUS_OK)

    return ScanResult(
        root_directory=str(root_path),
        scanned_at_utc=_utc_now_iso(),
        files=assigned_files,
        total_size_bytes=total_size,
        accessible_count=accessible_count,
        inaccessible_count=inaccessible_count,
        skipped_symlinks=skipped_symlinks,
        skipped_errors=skipped_errors,
        recursive=recursive,
        include_hidden=include_hidden,
    )
