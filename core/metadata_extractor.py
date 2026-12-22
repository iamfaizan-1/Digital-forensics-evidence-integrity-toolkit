"""Module 3: Read-only file metadata extractor.

Collects filesystem attributes (size, UTC timestamps, permissions, inode/device
identifiers) strictly using non-mutating os.stat calls.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from core.exceptions import EvidenceReadError
from core.models import FileMetadata

# Windows FILE_ATTRIBUTE_HIDDEN constant for accurate hidden-file detection
_WIN_FILE_ATTRIBUTE_HIDDEN = 0x2


def _timestamp_to_utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string (e.g., '2.45 MiB')."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        value /= 1024.0
        if value < 1024.0:
            return f"{value:.2f} {unit}"
    return f"{value:.2f} EiB"


def _is_hidden(path: Path, st: os.stat_result) -> bool:
    if path.name.startswith("."):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & _WIN_FILE_ATTRIBUTE_HIDDEN)


def extract_file_metadata(file_path: str | Path) -> FileMetadata:
    """Extract filesystem metadata for a file without modifying its contents.

    Note: In live operating systems, reading file contents may update the OS
    access time (atime) depending on mount options. Use OS/hardware write
    blockers when examining original physical evidence.
    """
    path = Path(file_path)
    try:
        st = os.stat(path, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise EvidenceReadError(f"Cannot extract metadata; file not found: '{path}'") from exc
    except PermissionError as exc:
        raise EvidenceReadError(f"Permission denied inspecting metadata for '{path}'") from exc
    except OSError as exc:
        raise EvidenceReadError(f"OS error inspecting metadata for '{path}': {exc}") from exc

    mode = st.st_mode
    resolved_path = str(path.resolve(strict=False))

    # Accurately distinguish true creation time from POSIX inode-change time (st_ctime)
    if hasattr(st, "st_birthtime"):
        created_at_utc = _timestamp_to_utc_iso(st.st_birthtime)
        creation_source = "st_birthtime (OS creation time)"
    elif os.name == "nt":
        created_at_utc = _timestamp_to_utc_iso(st.st_ctime)
        creation_source = "st_ctime (Windows creation time)"
    else:
        created_at_utc = "Unavailable"
        creation_source = "unavailable (POSIX st_ctime is metadata-change time, not creation)"

    is_readonly = not bool(mode & stat.S_IWUSR)

    return FileMetadata(
        file_name=path.name,
        extension=path.suffix.lower(),
        parent_dir=str(path.parent),
        size_bytes=int(st.st_size),
        size_human=format_bytes(int(st.st_size)),
        created_at_utc=created_at_utc,
        modified_at_utc=_timestamp_to_utc_iso(st.st_mtime),
        accessed_at_utc=_timestamp_to_utc_iso(st.st_atime),
        metadata_changed_at_utc=_timestamp_to_utc_iso(st.st_ctime),
        permissions_octal=oct(stat.S_IMODE(mode)),
        permissions_symbolic=stat.filemode(mode),
        is_readonly=is_readonly,
        is_hidden=_is_hidden(path, st),
        inode=int(st.st_ino) if st.st_ino is not None else None,
        device_id=int(st.st_dev) if st.st_dev is not None else None,
        hard_links=int(st.st_nlink) if st.st_nlink is not None else None,
        uid=int(st.st_uid) if hasattr(st, "st_uid") else None,
        gid=int(st.st_gid) if hasattr(st, "st_gid") else None,
        file_path=resolved_path,
        creation_time_source=creation_source,
    )
