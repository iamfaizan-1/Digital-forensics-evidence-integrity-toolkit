"""Structured forensic data models using standard library dataclasses."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ScannedFile:
    """Represents a single file discovered during a read-only directory scan."""

    evidence_id: str
    file_name: str
    extension: str
    relative_path: str
    absolute_path: str
    size_bytes: Optional[int]
    size_human: str
    access_status: str = "ACCESSIBLE"
    error_message: str = ""
    is_symlink: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    """Summary output of scanning an evidence directory."""

    root_directory: str
    scanned_at_utc: str
    files: List[ScannedFile]
    total_size_bytes: int = 0
    accessible_count: int = 0
    inaccessible_count: int = 0
    skipped_symlinks: List[str] = field(default_factory=list)
    skipped_errors: List[Dict[str, str]] = field(default_factory=list)
    recursive: bool = True
    include_hidden: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HashResult:
    """Output of a read-only cryptographic hash computation."""

    algorithm: str
    sha256: str
    bytes_read: int
    duration_ms: float
    hashed_at_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EvidenceHashEntry:
    """Hash record linking a scanned evidence identifier to its SHA-256 digest."""

    evidence_id: str
    file_name: str
    relative_path: str
    absolute_path: str
    algorithm: str
    sha256: Optional[str]
    bytes_read: Optional[int]
    duration_ms: Optional[float]
    hashed_at_utc: str
    status: str = "OK"
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceHashEntry":
        return cls(**data)


@dataclass(frozen=True)
class FileMetadata:
    """Filesystem metadata extracted via read-only stat calls."""

    file_name: str
    extension: str
    parent_dir: str
    size_bytes: int
    size_human: str
    created_at_utc: str
    modified_at_utc: str
    accessed_at_utc: str
    metadata_changed_at_utc: str
    permissions_octal: str
    permissions_symbolic: str
    is_readonly: bool
    is_hidden: bool
    inode: Optional[int] = None
    device_id: Optional[int] = None
    hard_links: Optional[int] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    file_path: str = ""
    creation_time_source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FileMetadata":
        return cls(**data)


@dataclass(frozen=True)
class FileTypeInfo:
    """File type identification based on magic bytes and filename inspection."""

    detected_type: str
    category: str
    mime_type: str
    signature_hex: str
    declared_extension: str
    expected_extensions: List[str]
    detection_method: str
    extension_mismatch: bool
    double_extension_warning: bool
    confidence: str
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FileTypeInfo":
        return cls(**data)


@dataclass(frozen=True)
class EvidenceRecord:
    """Complete read-only forensic record for a single evidence item."""

    evidence_id: str
    case_id: str
    relative_path: str
    absolute_path: str
    sha256: Optional[str]
    algorithm: str
    size_bytes: Optional[int]
    metadata: Optional[FileMetadata]
    file_type: Optional[FileTypeInfo]
    acquired_at_utc: str
    read_status: str = "OK"
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "case_id": self.case_id,
            "relative_path": self.relative_path,
            "absolute_path": self.absolute_path,
            "sha256": self.sha256,
            "algorithm": self.algorithm,
            "size_bytes": self.size_bytes,
            "metadata": self.metadata.to_dict() if self.metadata else None,
            "file_type": self.file_type.to_dict() if self.file_type else None,
            "acquired_at_utc": self.acquired_at_utc,
            "read_status": self.read_status,
            "error_message": self.error_message,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceRecord":
        metadata = FileMetadata.from_dict(data["metadata"]) if data.get("metadata") else None
        file_type = FileTypeInfo.from_dict(data["file_type"]) if data.get("file_type") else None
        return cls(
            evidence_id=data["evidence_id"],
            case_id=data["case_id"],
            relative_path=data["relative_path"],
            absolute_path=data["absolute_path"],
            sha256=data.get("sha256"),
            algorithm=data.get("algorithm", "SHA-256"),
            size_bytes=data.get("size_bytes"),
            metadata=metadata,
            file_type=file_type,
            acquired_at_utc=data["acquired_at_utc"],
            read_status=data.get("read_status", "OK"),
            error_message=data.get("error_message", ""),
        )


@dataclass(frozen=True)
class IntegrityFinding:
    """Comparison outcome for a single evidence item during integrity checking."""

    evidence_id: str
    relative_path: str
    status: str
    baseline_sha256: Optional[str]
    current_sha256: Optional[str]
    baseline_size: Optional[int]
    current_size: Optional[int]
    changed_fields: List[str]
    checked_at_utc: str
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IntegrityFinding":
        return cls(**data)


@dataclass(frozen=True)
class IntegrityReport:
    """Aggregate result of verifying an evidence directory against a baseline."""

    case_id: str
    source_directory: str
    baseline_created_at_utc: str
    checked_at_utc: str
    total_baseline: int
    verified_count: int
    modified_count: int
    missing_count: int
    new_count: int
    error_count: int
    overall_status: str
    findings: List[IntegrityFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "source_directory": self.source_directory,
            "baseline_created_at_utc": self.baseline_created_at_utc,
            "checked_at_utc": self.checked_at_utc,
            "total_baseline": self.total_baseline,
            "verified_count": self.verified_count,
            "modified_count": self.modified_count,
            "missing_count": self.missing_count,
            "new_count": self.new_count,
            "error_count": self.error_count,
            "overall_status": self.overall_status,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class CustodyEntry:
    """A single hash-chained entry in the forensic chain of custody ledger."""

    entry_id: str
    case_id: str
    evidence_id: str
    timestamp_utc: str
    action: str
    actor: str
    source_location: str
    destination_location: str
    notes: str
    verified_sha256: str
    prev_entry_hash: str
    entry_hash: str
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CustodyEntry":
        return cls(**data)


@dataclass(frozen=True)
class AuditEvent:
    """An immutable, hash-chained audit trail record."""

    event_id: str
    timestamp_utc: str
    case_id: str
    module: str
    action: str
    outcome: str
    target: str
    details: Dict[str, Any]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEvent":
        return cls(**data)
