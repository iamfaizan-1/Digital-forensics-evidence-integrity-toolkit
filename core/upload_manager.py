"""Cloud-safe upload staging and Demo Mode evidence management.

Writes uploaded evidence bytes once into an isolated per-session directory,
enforces file-size and file-count limits, sanitizes filenames, and marks staged
files read-only so forensic modules never modify them.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any, Iterable, List, Tuple

from core.config import (
    DEFAULT_SAMPLE_DIR,
    MAX_UPLOAD_FILES,
    MAX_UPLOAD_FILE_BYTES,
    MAX_UPLOAD_FILE_MB,
    MAX_UPLOAD_TOTAL_BYTES,
    MAX_UPLOAD_TOTAL_MB,
)
from core.exceptions import EvidencePathError, EvidenceReadError

_UNSAFE_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_uploaded_filename(raw_name: str, fallback: str = "evidence_file.bin") -> str:
    """Sanitize a user-supplied upload filename without altering file contents."""
    base = Path((raw_name or "").replace("\\", "/")).name.strip()
    if not base or base in (".", ".."):
        return fallback
    cleaned = _UNSAFE_NAME_CHARS.sub("_", base).strip(". ")
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned[:180]


def _set_readonly_best_effort(path: Path) -> None:
    """Mark a staged file read-only where supported by the host filesystem."""
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


def _make_tree_writable_for_reset(path: Path) -> None:
    """Allow resetting an ephemeral staging folder before writing a fresh batch."""
    if not path.exists():
        return
    for root, dirs, files in os.walk(path):
        for d in dirs:
            try:
                os.chmod(Path(root) / d, stat.S_IRWXU)
            except OSError:
                pass
        for f in files:
            try:
                os.chmod(Path(root) / f, stat.S_IWUSR | stat.S_IRUSR)
            except OSError:
                pass


def stage_uploaded_files(
    uploaded_files: Iterable[Any],
    target_dir: Path,
    *,
    clear_existing: bool = True,
    max_files: int = MAX_UPLOAD_FILES,
    max_file_bytes: int = MAX_UPLOAD_FILE_BYTES,
    max_total_bytes: int = MAX_UPLOAD_TOTAL_BYTES,
) -> Tuple[Path, List[Path]]:
    """Persist Streamlit UploadedFile objects into an isolated read-only staging directory.

    Args:
        uploaded_files: Iterable of file-like objects with ``.name`` and ``.getvalue()``/``.read()``.
        target_dir: Destination directory inside the session's ephemeral workspace.
        clear_existing: Whether to clear previous staged files in ``target_dir`` first.
        max_files: Maximum number of files permitted in a single batch.
        max_file_bytes: Maximum size per individual file in bytes.
        max_total_bytes: Maximum combined batch size in bytes.

    Returns:
        ``(resolved_target_dir, list_of_saved_paths)``
    """
    items = [f for f in uploaded_files if f is not None]
    if not items:
        raise EvidencePathError("No files were uploaded. Please select at least one evidence file.")

    if len(items) > max_files:
        raise EvidencePathError(
            f"Upload limit exceeded: {len(items)} files selected (maximum {max_files} files per batch)."
        )

    staged_payloads: List[Tuple[str, bytes]] = []
    total_bytes = 0
    seen_names: dict[str, int] = {}

    for item in items:
        raw_name = getattr(item, "name", "evidence_file.bin")
        safe_name = sanitize_uploaded_filename(raw_name)

        if hasattr(item, "getvalue"):
            data = bytes(item.getvalue())
        else:
            data = bytes(item.read())

        size = len(data)
        if size > max_file_bytes:
            raise EvidenceReadError(
                f"File '{safe_name}' ({size / (1024 * 1024):.2f} MiB) exceeds the "
                f"{MAX_UPLOAD_FILE_MB} MiB per-file upload limit."
            )

        total_bytes += size
        if total_bytes > max_total_bytes:
            raise EvidenceReadError(
                f"Total upload size exceeds the {MAX_UPLOAD_TOTAL_MB} MiB batch limit."
            )

        # Deduplicate colliding filenames safely
        lower_key = safe_name.lower()
        if lower_key in seen_names:
            seen_names[lower_key] += 1
            stem = Path(safe_name).stem
            suffix = Path(safe_name).suffix
            safe_name = f"{stem}_{seen_names[lower_key]}{suffix}"
        else:
            seen_names[lower_key] = 1

        staged_payloads.append((safe_name, data))

    dest_dir = Path(target_dir).resolve()
    if clear_existing and dest_dir.exists():
        _make_tree_writable_for_reset(dest_dir)
        shutil.rmtree(dest_dir, ignore_errors=True)

    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EvidencePathError(f"Unable to prepare upload staging directory: {exc}") from exc

    saved_paths: List[Path] = []
    for safe_name, data in staged_payloads:
        out_path = (dest_dir / safe_name).resolve()
        out_path.relative_to(dest_dir)  # Defense against path escape
        try:
            out_path.write_bytes(data)
            _set_readonly_best_effort(out_path)
            saved_paths.append(out_path)
        except OSError as exc:
            raise EvidenceReadError(f"Failed to stage uploaded file '{safe_name}': {exc}") from exc

    return dest_dir, saved_paths


def prepare_demo_evidence_copy(
    demo_dir: Path,
    *,
    sample_source_dir: Path = DEFAULT_SAMPLE_DIR,
    reset: bool = True,
) -> Path:
    """Copy synthetic sample evidence into an isolated per-session demo directory.

    This keeps the repository's ``sample_evidence/`` untouched and gives each
    hosted session its own disposable demo copy.
    """
    source = Path(sample_source_dir).resolve()
    if not source.exists() or not source.is_dir():
        raise EvidencePathError(f"Synthetic sample evidence directory not found: '{source}'")

    dest = Path(demo_dir).resolve()
    if reset and dest.exists():
        _make_tree_writable_for_reset(dest)
        shutil.rmtree(dest, ignore_errors=True)

    dest.mkdir(parents=True, exist_ok=True)
    for item in sorted(source.iterdir(), key=lambda p: p.name.lower()):
        if item.is_file():
            target_file = dest / item.name
            shutil.copyfile(item, target_file)
            _set_readonly_best_effort(target_file)

    return dest
