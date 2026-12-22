"""Module 6: Forensic chain of custody manager.

Tracks every acquisition, transfer, examination, verification, storage, and
release event using a hash-chained JSON ledger so tampering is detectable.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import CUSTODY_ACTIONS, CUSTODY_FILENAME, CUSTODY_ID_PREFIX, GENESIS_HASH
from core.exceptions import CustodyError
from core.models import CustodyEntry


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _compute_entry_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest().lower()


class CustodyManager:
    """Manages an append-only, hash-chained Chain of Custody ledger per case."""

    def __init__(self, case_dir: Path, case_id: str) -> None:
        self.case_dir = Path(case_dir)
        self.case_id = case_id
        self.ledger_path = self.case_dir / CUSTODY_FILENAME

    def _ensure_dir(self) -> None:
        try:
            self.case_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise CustodyError(f"Unable to create custody storage directory '{self.case_dir}': {exc}") from exc

    def load_entries(self) -> List[CustodyEntry]:
        """Load all chain of custody entries for this case."""
        if not self.ledger_path.exists():
            return []

        try:
            with self.ledger_path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise CustodyError(f"Failed to read custody ledger '{self.ledger_path}': {exc}") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            raise CustodyError(f"Custody ledger '{self.ledger_path}' has an invalid format.")

        try:
            return [CustodyEntry.from_dict(item) for item in raw["entries"]]
        except (KeyError, TypeError) as exc:
            raise CustodyError(f"Malformed custody entry in '{self.ledger_path}': {exc}") from exc

    def _save_entries(self, entries: List[CustodyEntry]) -> None:
        self._ensure_dir()
        payload = {
            "case_id": self.case_id,
            "updated_at_utc": _utc_now_iso(),
            "entry_count": len(entries),
            "entries": [entry.to_dict() for entry in entries],
        }
        try:
            with self.ledger_path.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False)
        except OSError as exc:
            raise CustodyError(f"Failed to persist custody ledger '{self.ledger_path}': {exc}") from exc

    def record_entry(
        self,
        *,
        evidence_id: str,
        action: str,
        actor: str,
        reason: str = "",
        source_location: str = "",
        destination_location: str = "",
        notes: str = "",
        verified_sha256: str = "",
    ) -> CustodyEntry:
        """Append a validated, hash-chained entry to the chain of custody."""
        clean_evidence_id = evidence_id.strip() or "CASE-ALL"
        clean_action = action.strip().upper()
        clean_actor = actor.strip()
        clean_reason = reason.strip()

        if clean_action not in CUSTODY_ACTIONS:
            raise CustodyError(
                f"Invalid custody action '{clean_action}'. Allowed values: {', '.join(CUSTODY_ACTIONS)}."
            )
        if not clean_actor:
            raise CustodyError("Handler / custodian name is required.")

        entries = self.load_entries()
        prev_hash = entries[-1].entry_hash if entries else GENESIS_HASH
        entry_id = f"{CUSTODY_ID_PREFIX}-{len(entries) + 1:04d}"
        timestamp_utc = _utc_now_iso()

        payload = {
            "entry_id": entry_id,
            "case_id": self.case_id,
            "evidence_id": clean_evidence_id,
            "timestamp_utc": timestamp_utc,
            "action": clean_action,
            "actor": clean_actor,
            "reason": clean_reason,
            "source_location": source_location.strip(),
            "destination_location": destination_location.strip(),
            "notes": notes.strip(),
            "verified_sha256": verified_sha256.strip().lower(),
            "prev_entry_hash": prev_hash,
        }
        entry_hash = _compute_entry_hash(payload)

        entry = CustodyEntry(
            entry_id=entry_id,
            case_id=self.case_id,
            evidence_id=clean_evidence_id,
            timestamp_utc=timestamp_utc,
            action=clean_action,
            actor=clean_actor,
            reason=clean_reason,
            source_location=source_location.strip(),
            destination_location=destination_location.strip(),
            notes=notes.strip(),
            verified_sha256=verified_sha256.strip().lower(),
            prev_entry_hash=prev_hash,
            entry_hash=entry_hash,
        )

        entries.append(entry)
        self._save_entries(entries)
        return entry

    def filter_entries(
        self,
        *,
        evidence_id: Optional[str] = None,
        action: Optional[str] = None,
    ) -> List[CustodyEntry]:
        """Return custody entries filtered by evidence ID and/or action type."""
        entries = self.load_entries()
        if evidence_id and evidence_id != "ALL":
            entries = [e for e in entries if e.evidence_id == evidence_id]
        if action and action != "ALL":
            entries = [e for e in entries if e.action == action.upper()]
        return entries

    def verify_chain(self) -> Tuple[bool, str, int]:
        """Verify cryptographic hash-chaining across all custody entries."""
        entries = self.load_entries()
        if not entries:
            return True, "No chain of custody entries recorded yet.", 0

        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(entries, start=1):
            if not hmac.compare_digest(str(entry.prev_entry_hash), expected_prev):
                return (
                    False,
                    f"Custody chain broken at {entry.entry_id} (entry #{idx}): previous hash mismatch.",
                    len(entries),
                )

            payload = {
                "entry_id": entry.entry_id,
                "case_id": entry.case_id,
                "evidence_id": entry.evidence_id,
                "timestamp_utc": entry.timestamp_utc,
                "action": entry.action,
                "actor": entry.actor,
                "reason": entry.reason,
                "source_location": entry.source_location,
                "destination_location": entry.destination_location,
                "notes": entry.notes,
                "verified_sha256": entry.verified_sha256,
                "prev_entry_hash": entry.prev_entry_hash,
            }
            recalculated = _compute_entry_hash(payload)
            if not hmac.compare_digest(str(entry.entry_hash), recalculated):
                return (
                    False,
                    f"Custody entry tampered at {entry.entry_id} (entry #{idx}): entry hash mismatch.",
                    len(entries),
                )
            expected_prev = entry.entry_hash

        return True, f"Chain of custody intact ({len(entries)} verified entries).", len(entries)
