"""Custom exception hierarchy for the Digital Forensics Toolkit."""


class ForensicError(Exception):
    """Base exception for all forensic toolkit errors."""


class EvidencePathError(ForensicError):
    """Raised when an evidence or workspace path is invalid, missing, or unsafe."""


class EvidenceReadError(ForensicError):
    """Raised when an evidence file cannot be read in read-only mode."""


class BaselineError(ForensicError):
    """Raised when a baseline manifest is missing, malformed, or incompatible."""


class CustodyError(ForensicError):
    """Raised when a chain of custody operation fails or is invalid."""


class AuditLogError(ForensicError):
    """Raised when writing or verifying the forensic audit log fails."""


class ReportGenerationError(ForensicError):
    """Raised when generating JSON or CSV investigation reports fails."""
