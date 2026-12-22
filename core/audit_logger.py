"""Append-only, hash-chained forensic audit logger (JSONL format)."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import AUDIT_ID_PREFIX, AUDIT_LOG_FILENAME, GENESIS_HASH
from core.exceptions import AuditLogError
from core.models import AuditEvent


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _compute_event_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Maintains an append-only, tamper-evident audit trail for a forensic case.

    Each JSONL record stores the SHA-256 hash of the previous record, enabling
    verification that historical audit entries have not been altered or deleted.
    """

    def __init__(self, case_dir: Path, case_id: str) -> None:
        self.case_dir = Path(case_dir)
        self.case_id = case_id
        self.log_path = self.case_dir / AUDIT_LOG_FILENAME

    def _ensure_parent_dir(self) -> None:
        try:
            self.case_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AuditLogError(f"Unable to prepare audit directory '{self.case_dir}': {exc}") from exc

    def _read_tail_state(self) -> Tuple[int, str]:
        if not self.log_path.exists():
            return 0, GENESIS_HASH

        count = 0
        last_hash = GENESIS_HASH
        try:
            with self.log_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    record = json.loads(stripped)
                    if not isinstance(record, dict) or not isinstance(record.get("event_hash"), str):
                        raise AuditLogError(
                            f"Corrupt audit log record in '{self.log_path}': expected object with event_hash."
                        )
                    count += 1
                    last_hash = record["event_hash"]
        except (OSError, json.JSONDecodeError) as exc:
            raise AuditLogError(f"Failed to read existing audit log '{self.log_path}': {exc}") from exc

        return count, last_hash

    def log(
        self,
        *,
        module: str,
        action: str,
        outcome: str,
        target: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a single tamper-evident event to the case audit log."""
        self._ensure_parent_dir()
        count, prev_hash = self._read_tail_state()

        event_id = f"{AUDIT_ID_PREFIX}-{count + 1:05d}"
        timestamp_utc = _utc_now_iso()
        safe_details = details if isinstance(details, dict) else {}

        payload: Dict[str, Any] = {
            "event_id": event_id,
            "timestamp_utc": timestamp_utc,
            "case_id": self.case_id,
            "module": module,
            "action": action,
            "outcome": outcome,
            "target": target,
            "details": safe_details,
            "prev_hash": prev_hash,
        }
        event_hash = _compute_event_hash(payload)

        event = AuditEvent(
            event_id=event_id,
            timestamp_utc=timestamp_utc,
            case_id=self.case_id,
            module=module,
            action=action,
            outcome=outcome,
            target=target,
            details=safe_details,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

        try:
            with self.log_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(event.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
        except OSError as exc:
            raise AuditLogError(f"Unable to append audit event '{event_id}': {exc}") from exc

        return event

    def load_events(self) -> List[AuditEvent]:
        """Read all recorded audit events in chronological order."""
        if not self.log_path.exists():
            return []

        events: List[AuditEvent] = []
        try:
            with self.log_path.open("r", encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        data = json.loads(stripped)
                        events.append(AuditEvent.from_dict(data))
                    except (json.JSONDecodeError, KeyError, TypeError) as exc:
                        raise AuditLogError(
                            f"Corrupt audit log record at line {line_no} in '{self.log_path}': {exc}"
                        ) from exc
        except OSError as exc:
            raise AuditLogError(f"Unable to read audit log '{self.log_path}': {exc}") from exc

        return events

    def verify_chain(self) -> Tuple[bool, str, int]:
        """Validate the hash chain across all audit log entries.

        Returns:
            A tuple of ``(is_valid, message, event_count)``.
        """
        events = self.load_events()
        if not events:
            return True, "Audit log is empty (no entries recorded yet).", 0

        expected_prev = GENESIS_HASH
        for idx, event in enumerate(events, start=1):
            if not hmac.compare_digest(str(event.prev_hash), expected_prev):
                return (
                    False,
                    f"Audit chain broken at {event.event_id} (entry #{idx}): previous hash mismatch.",
                    len(events),
                )

            payload = {
                "event_id": event.event_id,
                "timestamp_utc": event.timestamp_utc,
                "case_id": event.case_id,
                "module": event.module,
                "action": event.action,
                "outcome": event.outcome,
                "target": event.target,
                "details": event.details,
                "prev_hash": event.prev_hash,
            }
            recalculated = _compute_event_hash(payload)
            if not hmac.compare_digest(str(event.event_hash), recalculated):
                return (
                    False,
                    f"Audit record tampered at {event.event_id} (entry #{idx}): event hash mismatch.",
                    len(events),
                )
            expected_prev = event.event_hash

        return True, f"Audit log chain intact ({len(events)} verified entries).", len(events)
