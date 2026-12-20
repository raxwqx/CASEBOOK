"""External, read-only case digest manifests for independent anchoring.

The manifest is deliberately kept outside the case directory. It records the
case metadata, evidence register, derived members, findings, notes and the
current audit-chain head, then hashes that snapshot. Verification is read-only
and never repairs or rewrites the case.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import __app_name__, __version__
from .core import (
    CasebookError,
    _write_case_metadata,
    _write_exclusive_file,
    load_case,
    resolve_new_output_path,
    verify_case,
)
from .integrity import (
    GENESIS_HASH,
    append_audit,
    canonical_json,
    read_jsonl,
    sha256_bytes,
    utc_now,
)

MANIFEST_FORMAT = "casebook-digest-v1"
MANIFEST_SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
CASE_FIELDS = (
    "schema_version",
    "case_id",
    "title",
    "analyst",
    "description",
    "status",
    "created_at",
    "tool",
)


def _read_records(path: Path) -> list[dict[str, Any]]:
    try:
        return read_jsonl(path)
    except (ValueError, OSError) as exc:
        raise CasebookError(f"Cannot read case records: {exc}") from exc


def _derived_records(audit: list[dict[str, Any]]) -> list[dict[str, Any]]:
    derived: list[dict[str, Any]] = []
    for entry in audit:
        if entry.get("action") != "evidence.added" or not isinstance(entry.get("details"), dict):
            continue
        members = entry["details"].get("derived_files", [])
        if not isinstance(members, list):
            continue
        for item in members:
            if not isinstance(item, dict):
                continue
            derived.append({
                "archive_evidence_id": item.get("archive_evidence_id"),
                "member_name": item.get("member_name"),
                "stored_path": item.get("stored_path"),
                "size_bytes": item.get("size_bytes"),
                "sha256": item.get("sha256"),
            })
    derived.sort(key=lambda item: (str(item.get("archive_evidence_id")), str(item.get("member_name"))))
    return derived


def _snapshot(root: Path, metadata: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    audit = _read_records(root / "audit" / "events.jsonl")
    evidence = _read_records(root / "evidence" / "index.jsonl")
    findings = _read_records(root / "findings" / "findings.jsonl")
    notes = _read_records(root / "timeline" / "events.jsonl")
    derived = _derived_records(audit)
    last = audit[-1] if audit else {}
    snapshot = {
        "case": {field: metadata.get(field) for field in CASE_FIELDS},
        "audit": {
            "count": len(audit),
            "head_hash": str(last.get("event_hash", GENESIS_HASH)),
            "head_timestamp": last.get("timestamp"),
        },
        "counts": {
            "evidence": len(evidence),
            "derived": len(derived),
            "findings": len(findings),
            "notes": len(notes),
            "audit": len(audit),
        },
        "evidence": evidence,
        "derived": derived,
        "findings": findings,
        "notes": notes,
    }
    return snapshot, audit


def build_digest(case_path: str | Path) -> dict[str, Any]:
    """Build an in-memory, read-only digest manifest for a case."""
    root, metadata = load_case(case_path)
    body: dict[str, Any] = {
        "manifest_format": MANIFEST_FORMAT,
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "tool": {"name": __app_name__, "version": __version__},
    }
    snapshot, _ = _snapshot(root, metadata)
    body.update(snapshot)
    body["digest"] = sha256_bytes(canonical_json(body))
    return body


def export_digest(case_path: str | Path, out: str | Path) -> tuple[Path, dict[str, Any], bool]:
    """Write a new digest manifest and record the export in the audit journal.

    Returns the destination, manifest and whether the audit event could be
    recorded. The manifest is written first so an audit failure cannot discard
    an otherwise valid external snapshot. The destination must be outside the
    case directory so the anchor cannot accidentally corrupt the case layout.
    """
    manifest = build_digest(case_path)
    root, metadata = load_case(case_path)
    destination = resolve_new_output_path(
        out, root, label="Digest manifest", outside_case=True
    )
    if destination.exists():
        raise FileExistsError(f"Digest destination already exists: {destination}")
    content = (json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    if len(content) > MAX_MANIFEST_BYTES:
        raise ValueError("Generated digest manifest exceeds CASEBOOK's 32 MiB manifest limit.")
    _write_exclusive_file(destination, content)
    audit_recorded = True
    try:
        append_audit(root, "digest.exported", {
            "path": str(destination),
            "manifest_sha256": sha256_bytes(content),
            "digest": manifest["digest"],
            "audit_anchor": manifest["audit"],
        })
    except (ValueError, OSError):
        audit_recorded = False
    else:
        _write_case_metadata(root, metadata)
    return destination, manifest, audit_recorded


def load_manifest(manifest_path: str | Path) -> dict[str, Any]:
    path = Path(manifest_path).expanduser()
    if path.is_symlink():
        raise CasebookError("Digest manifest must not be a symbolic link.")
    if not path.is_file():
        raise CasebookError(f"Digest manifest not found: {path}")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise CasebookError("Digest manifest exceeds CASEBOOK's 32 MiB manifest limit.")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CasebookError(f"Cannot read digest manifest: {exc}") from exc
    if not isinstance(manifest, dict):
        raise CasebookError("Digest manifest must contain a JSON object.")
    return manifest


def _manifest_problems(manifest: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if manifest.get("manifest_format") != MANIFEST_FORMAT:
        problems.append(f"Unsupported manifest format: {manifest.get('manifest_format')!r}.")
    recorded_digest = manifest.get("digest")
    body = {key: value for key, value in manifest.items() if key != "digest"}
    if not isinstance(recorded_digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", recorded_digest):
        problems.append("Manifest does not contain a valid SHA-256 digest.")
    elif sha256_bytes(canonical_json(body)) != recorded_digest:
        problems.append("Manifest digest does not match its own contents; the file was altered.")
    return problems


def _anchor_problems(anchor: Any, current_audit: list[dict[str, Any]]) -> list[str]:
    """Check that the audit journal still contains the anchored prefix."""
    if not isinstance(anchor, dict):
        return ["Manifest audit anchor is missing or invalid."]
    count = anchor.get("count")
    head = anchor.get("head_hash")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0 or not isinstance(head, str):
        return ["Manifest audit anchor is missing or invalid."]
    if count == 0:
        if head != GENESIS_HASH:
            return ["Manifest audit anchor is invalid for an empty journal."]
        return []
    if len(current_audit) < count:
        return [f"Audit journal is shorter than the anchored snapshot ({len(current_audit)} < {count})."]
    if str(current_audit[count - 1].get("event_hash")) != head:
        return ["Audit journal no longer matches the anchored snapshot hash."]
    return []


def verify_digest(case_path: str | Path, manifest_path: str | Path) -> dict[str, Any]:
    """Compare a stored manifest with the current case without modifying it."""
    manifest = load_manifest(manifest_path)
    recorded_digest = manifest.get("digest")
    problems: list[str] = _manifest_problems(manifest)

    snapshot: dict[str, Any] | None = None
    current_audit: list[dict[str, Any]] = []
    try:
        root, metadata = load_case(case_path)
        snapshot, current_audit = _snapshot(root, metadata)
        integrity = verify_case(root)
        for issue in integrity["issues"]:
            problems.append(f"Current case integrity check: {issue}")
    except (CasebookError, ValueError, OSError) as exc:
        problems.append(f"Cannot read the current case digest: {exc}")

    if snapshot is not None:
        for key, label in (
            ("case", "Case metadata"),
            ("evidence", "Evidence register"),
            ("derived", "Derived evidence register"),
            ("findings", "Findings register"),
            ("notes", "Notes register"),
        ):
            if manifest.get(key) != snapshot[key]:
                problems.append(f"{label} differs from the exported digest snapshot.")
        problems.extend(_anchor_problems(manifest.get("audit"), current_audit))

    counts = snapshot["counts"] if snapshot is not None else manifest.get("counts", {})
    source = snapshot if snapshot is not None else manifest
    case_info = source.get("case")
    case_id = str(case_info.get("case_id", "unknown")) if isinstance(case_info, dict) else "unknown"
    return {
        "ok": not problems,
        "case_id": case_id,
        "manifest_generated_at": manifest.get("generated_at"),
        "manifest_digest": recorded_digest if isinstance(recorded_digest, str) else "invalid",
        "audit_anchor": manifest.get("audit", {}),
        "counts": counts if isinstance(counts, dict) else {},
        "problems": problems,
    }


_RECORD_SECTIONS = (
    ("evidence", "Evidence", lambda item: str(item.get("evidence_id", ""))),
    ("derived", "Derived evidence", lambda item: f"{item.get('archive_evidence_id', '')}:{item.get('member_name', '')}"),
    ("findings", "Findings", lambda item: str(item.get("finding_id", ""))),
    ("notes", "Notes", lambda item: str(item.get("note_id", ""))),
)


def _records_by_id(items: Any, key_fn: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not isinstance(items, list):
        return result
    for item in items:
        if isinstance(item, dict):
            result.setdefault(str(key_fn(item)), item)
    return result


def diff_digest(case_path: str | Path, manifest_path: str | Path) -> dict[str, Any]:
    """Describe how the current case differs from a stored digest manifest.

    The case is never modified. Additions are allowed when the anchored audit
    prefix is intact; removals, record edits or a broken audit prefix make the
    result fail.
    """
    manifest = load_manifest(manifest_path)
    recorded_digest = manifest.get("digest")
    problems: list[str] = _manifest_problems(manifest)
    root, metadata = load_case(case_path)
    snapshot, current_audit = _snapshot(root, metadata)
    integrity = verify_case(root)
    for issue in integrity["issues"]:
        problems.append(f"Current case integrity check: {issue}")

    changes: dict[str, dict[str, list[dict[str, Any]]]] = {}
    summary: dict[str, dict[str, int]] = {}
    diverged = False
    for key, label, key_fn in _RECORD_SECTIONS:
        old_items = manifest.get(key)
        if not isinstance(old_items, list):
            problems.append(f"Manifest {label.lower()} section is missing or invalid.")
            old_items = []
        old_map = _records_by_id(old_items, key_fn)
        new_map = _records_by_id(snapshot[key], key_fn)
        removed = sorted(set(old_map) - set(new_map))
        added = sorted(set(new_map) - set(old_map))
        changed = sorted(
            key for key in (set(old_map) & set(new_map))
            if canonical_json(old_map[key]) != canonical_json(new_map[key])
        )
        if removed or changed:
            diverged = True
        changes[key] = {
            "added": [new_map[key] for key in added],
            "removed": [old_map[key] for key in removed],
            "changed": [{"id": key, "before": old_map[key], "after": new_map[key]} for key in changed],
        }
        summary[key] = {
            "before": len(old_map),
            "after": len(new_map),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
        }

    old_case_raw = manifest.get("case")
    if not isinstance(old_case_raw, dict):
        problems.append("Manifest case section is missing or invalid.")
        old_case: dict[str, Any] = {}
    else:
        old_case = old_case_raw
    new_case = snapshot["case"]
    case_changes = {
        field: {"before": old_case.get(field), "after": new_case.get(field)}
        for field in sorted(set(old_case) | set(new_case))
        if old_case.get(field) != new_case.get(field)
    }
    if case_changes:
        diverged = True

    anchor = manifest.get("audit")
    anchor_problems = _anchor_problems(anchor, current_audit)
    old_count = anchor.get("count") if isinstance(anchor, dict) else None
    continuity_reason = anchor_problems[0] if anchor_problems else "Anchored audit prefix is intact."
    continuity = {
        "ok": not anchor_problems,
        "old_count": old_count if isinstance(old_count, int) and not isinstance(old_count, bool) else None,
        "new_count": len(current_audit),
        "added_events": (
            len(current_audit) - old_count
            if not anchor_problems and isinstance(old_count, int) and not isinstance(old_count, bool)
            else None
        ),
        "reason": continuity_reason,
    }

    append_only = continuity["ok"] and not diverged
    return {
        "ok": not problems and integrity["ok"] and continuity["ok"] and not diverged,
        "append_only": append_only,
        "case_id": metadata.get("case_id", "unknown"),
        "manifest_generated_at": manifest.get("generated_at"),
        "manifest_digest": recorded_digest if isinstance(recorded_digest, str) else "invalid",
        "integrity": integrity,
        "continuity": continuity,
        "changes": changes,
        "summary": summary,
        "case_changes": case_changes,
        "problems": problems,
    }
