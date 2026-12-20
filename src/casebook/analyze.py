"""Read-only consistency and timeline analysis for CASEBOOK cases.

This module looks beyond file hashes for logical contradictions an analyst
should review: unlinked or missing evidence references, contradictory
timestamps, duplicate identifiers or acquisitions, invalid labels and clock
regressions in the audit journal. It never edits the case.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from .core import (
    FINDING_STATUSES,
    NOTE_KINDS,
    SEVERITIES,
    load_case,
    parse_utc_timestamp,
    verify_case,
)
from .integrity import read_jsonl

KNOWN_ACTIONS = frozenset({
    "case.initialized",
    "evidence.added",
    "timeline.note_added",
    "finding.added",
    "report.generated",
    "digest.exported",
})
KNOWN_EVIDENCE_KINDS = frozenset({"file", "zip-archive"})


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return parse_utc_timestamp(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _read_records(path: Path) -> list[dict[str, Any]]:
    try:
        return read_jsonl(path)
    except (ValueError, OSError):
        return []


def analyze_case(case_path: str | Path) -> dict[str, Any]:
    """Run deterministic, read-only consistency checks and return observations."""
    root, metadata = load_case(case_path)
    integrity = verify_case(root)
    observations: list[dict[str, Any]] = []

    def add(level: str, code: str, message: str, **details: Any) -> None:
        item: dict[str, Any] = {"level": level, "code": code, "message": message}
        if details:
            item["details"] = details
        observations.append(item)

    for issue in integrity["issues"]:
        add("error", "integrity", issue)

    evidence = _read_records(root / "evidence" / "index.jsonl")
    findings = _read_records(root / "findings" / "findings.jsonl")
    notes = _read_records(root / "timeline" / "events.jsonl")
    audit = _read_records(root / "audit" / "events.jsonl")

    created_at = _timestamp(metadata.get("created_at"))
    updated_at = _timestamp(metadata.get("updated_at"))
    if created_at is None:
        add("warning", "metadata.invalid_created_at", "case.json created_at is missing or not a valid ISO-8601 timestamp.")
    if updated_at is None:
        add("warning", "metadata.invalid_updated_at", "case.json updated_at is missing or not a valid ISO-8601 timestamp.")
    if created_at is not None and updated_at is not None and updated_at < created_at:
        add("warning", "metadata.timestamp_order", "case.json updated_at precedes created_at.")

    # Evidence records -----------------------------------------------------------------
    evidence_by_id: dict[str, dict[str, Any]] = {}
    acquired_by_id: dict[str, datetime | None] = {}
    seen_evidence: set[str] = set()
    hash_groups: dict[str, list[str]] = {}
    for record in evidence:
        evidence_id = str(record.get("evidence_id", "unknown"))
        if evidence_id in seen_evidence:
            add("error", "evidence.duplicate_id", f"Duplicate evidence ID in index: {evidence_id}.", evidence_id=evidence_id)
        seen_evidence.add(evidence_id)
        evidence_by_id.setdefault(evidence_id, record)

        kind = record.get("kind")
        if isinstance(kind, str) and kind not in KNOWN_EVIDENCE_KINDS:
            add("warning", "evidence.unknown_kind", f"Evidence {evidence_id} has an unrecognized kind {kind!r}.", evidence_id=evidence_id)
        acquired_raw = record.get("acquired_at")
        acquired = _timestamp(acquired_raw)
        if acquired is None:
            add("warning", "evidence.invalid_acquired_at", f"Evidence {evidence_id} has a missing or invalid acquired_at timestamp.", evidence_id=evidence_id)
        acquired_by_id[evidence_id] = acquired
        if acquired is not None and created_at is not None and acquired < created_at:
            add(
                "warning",
                "evidence.predates_case_init",
                f"Evidence {evidence_id} acquisition time precedes case initialization.",
                evidence_id=evidence_id,
            )
        digest = record.get("sha256")
        if isinstance(digest, str) and len(digest) == 64:
            hash_groups.setdefault(digest.lower(), []).append(evidence_id)
        elif not isinstance(digest, str):
            add("warning", "evidence.invalid_digest", f"Evidence {evidence_id} has no valid SHA-256 digest.", evidence_id=evidence_id)

    for digest, ids in sorted(hash_groups.items()):
        if len(ids) > 1:
            add(
                "info",
                "evidence.duplicate_digest",
                f"Evidence items share the same SHA-256 digest: {', '.join(sorted(ids))}.",
                evidence_ids=sorted(ids),
                sha256=digest,
            )

    # Findings -------------------------------------------------------------------------
    seen_findings: set[str] = set()
    for finding in findings:
        finding_id = str(finding.get("finding_id", "unknown"))
        if finding_id in seen_findings:
            add("error", "finding.duplicate_id", f"Duplicate finding ID in index: {finding_id}.", finding_id=finding_id)
        seen_findings.add(finding_id)
        severity = finding.get("severity")
        if severity not in SEVERITIES:
            add("error", "finding.invalid_severity", f"Finding {finding_id} has invalid severity {severity!r}.", finding_id=finding_id)
        status = finding.get("status")
        if status not in FINDING_STATUSES:
            add("error", "finding.invalid_status", f"Finding {finding_id} has invalid status {status!r}.", finding_id=finding_id)
        created_raw = finding.get("created_at")
        finding_time = _timestamp(created_raw)
        if finding_time is None:
            add("warning", "finding.invalid_created_at", f"Finding {finding_id} has a missing or invalid created_at timestamp.", finding_id=finding_id)
        linked = finding.get("evidence_ids", [])
        if not isinstance(linked, list) or any(not isinstance(item, str) for item in linked):
            add("error", "finding.invalid_evidence_links", f"Finding {finding_id} has an invalid evidence_ids list.", finding_id=finding_id)
            linked = []
        if not linked:
            add("info", "finding.no_linked_evidence", f"Finding {finding_id} does not link any evidence item.", finding_id=finding_id)
        for evidence_id in linked:
            if evidence_id not in evidence_by_id:
                add(
                    "error",
                    "finding.unknown_evidence",
                    f"Finding {finding_id} references unregistered evidence {evidence_id}.",
                    finding_id=finding_id,
                    evidence_id=evidence_id,
                )
                continue
            acquired = acquired_by_id.get(evidence_id)
            if finding_time is not None and acquired is not None and finding_time < acquired:
                add(
                    "warning",
                    "finding.before_evidence",
                    f"Finding {finding_id} was created before linked evidence {evidence_id} was acquired.",
                    finding_id=finding_id,
                    evidence_id=evidence_id,
                )

    # Notes ----------------------------------------------------------------------------
    seen_notes: set[str] = set()
    for note in notes:
        note_id = str(note.get("note_id", "unknown"))
        if note_id in seen_notes:
            add("error", "note.duplicate_id", f"Duplicate note ID in index: {note_id}.", note_id=note_id)
        seen_notes.add(note_id)
        kind = note.get("kind")
        if kind not in NOTE_KINDS:
            add("error", "note.invalid_kind", f"Note {note_id} has invalid kind {kind!r}.", note_id=note_id)
        recorded_raw = note.get("recorded_at")
        recorded = _timestamp(recorded_raw)
        if recorded is None:
            add("warning", "note.invalid_recorded_at", f"Note {note_id} has a missing or invalid recorded_at timestamp.", note_id=note_id)
        event_raw = note.get("event_time")
        event_time = _timestamp(event_raw)
        if event_time is None:
            add("warning", "note.invalid_event_time", f"Note {note_id} has a missing or invalid event_time timestamp.", note_id=note_id)
        if event_time is not None and recorded is not None and event_time > recorded:
            add(
                "warning",
                "note.future_event_time",
                f"Note {note_id} event_time is later than its recorded_at timestamp.",
                note_id=note_id,
            )

    # Audit journal ordering and actions -------------------------------------------------
    previous_ts: datetime | None = None
    previous_sequence: Any = None
    for entry in audit:
        sequence = entry.get("sequence", "unknown")
        raw_ts = entry.get("timestamp")
        timestamp = _timestamp(raw_ts)
        if timestamp is None:
            add("warning", "audit.invalid_timestamp", f"Audit event {sequence} has a missing or invalid timestamp.", sequence=sequence)
        elif timestamp is not None:
            if previous_ts is not None and timestamp < previous_ts:
                add(
                    "warning",
                    "audit.timestamp_regression",
                    f"Audit event {sequence} timestamp precedes event {previous_sequence} (clock change or rewritten journal).",
                    sequence=sequence,
                    previous_sequence=previous_sequence,
                )
            previous_ts = timestamp
            previous_sequence = sequence
        action = entry.get("action")
        if isinstance(action, str) and action not in KNOWN_ACTIONS:
            add("info", "audit.unrecognized_action", f"Audit event {sequence} has an unrecognized action {action!r}.", sequence=sequence)

    errors = sum(1 for item in observations if item["level"] == "error")
    warnings = sum(1 for item in observations if item["level"] == "warning")
    infos = sum(1 for item in observations if item["level"] == "info")
    return {
        "ok": errors == 0,
        "strict_ok": errors == 0 and warnings == 0,
        "case_id": metadata.get("case_id", "unknown"),
        "counts": {
            "evidence": len(evidence),
            "derived": integrity.get("derived_count", 0),
            "findings": len(findings),
            "notes": len(notes),
            "audit": len(audit),
        },
        "summary": {"error": errors, "warning": warnings, "info": infos},
        "observations": observations,
        "integrity": integrity,
    }
