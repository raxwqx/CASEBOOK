"""Merkle transparency snapshots and offline inclusion/consistency proofs.

The tree commits to the case's audit journal in order. Leaf hashes are
domain-separated with a 0x00 prefix and interior nodes with 0x01, then hashed
with SHA-256. Inclusion proofs show that one audit event belongs to a tree with
a trusted root; consistency proofs show that an older saved tree is a prefix of
a newer tree without disclosing the whole journal.

A proof is mathematical evidence relative to independently trusted roots. It is
not a digital signature, a trusted timestamp or a substitute for the digest
manifest and normal integrity verification.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .core import CasebookError, _write_exclusive_file, load_case, resolve_new_output_path
from .integrity import (
    GENESIS_HASH,
    audit_event_hash,
    canonical_json,
    read_jsonl,
    sha256_file,
    verify_audit,
)

MERKLE_ALGORITHM = "casebook-merkle-sha256-v1"
SNAPSHOT_FORMAT = "casebook-merkle-snapshot-v1"
INCLUSION_FORMAT = "casebook-merkle-inclusion-v1"
CONSISTENCY_FORMAT = "casebook-merkle-consistency-v1"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_PROOF_SIBLINGS = 128

_EMPTY_ROOT_BYTES = hashlib.sha256(b"").digest()
EMPTY_ROOT_HEX = _EMPTY_ROOT_BYTES.hex()
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def _clean_root(value: Any, label: str = "Merkle root") -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value.strip()):
        raise CasebookError(f"{label} must be a 64-character hexadecimal SHA-256 value.")
    return value.strip().lower()


def _hash_bytes(value: Any, label: str) -> bytes:
    cleaned = _clean_root(value, label)
    return bytes.fromhex(cleaned)


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(value: int) -> int:
    if value <= 1:
        raise ValueError("Merkle split requires at least two leaves.")
    return 1 << ((value - 1).bit_length() - 1)


def _subtree_hash(
    leaves: list[bytes],
    start: int,
    end: int,
    memo: dict[tuple[int, int], bytes],
) -> bytes:
    count = end - start
    if count == 0:
        return _EMPTY_ROOT_BYTES
    if count == 1:
        return _leaf_hash(leaves[start])
    key = (start, end)
    cached = memo.get(key)
    if cached is not None:
        return cached
    split = _largest_power_of_two_less_than(count)
    value = _node_hash(
        _subtree_hash(leaves, start, start + split, memo),
        _subtree_hash(leaves, start + split, end, memo),
    )
    memo[key] = value
    return value


def _root_bytes(leaves: list[bytes]) -> bytes:
    return _subtree_hash(leaves, 0, len(leaves), {})


def _root_hex(leaves: list[bytes]) -> str:
    return _root_bytes(leaves).hex()


def _inclusion_path(leaves: list[bytes], index: int) -> list[bytes]:
    size = len(leaves)
    if not 0 <= index < size:
        raise ValueError("Index is outside the Merkle tree.")
    memo: dict[tuple[int, int], bytes] = {}
    path: list[bytes] = []

    def visit(start: int, end: int, position: int) -> None:
        count = end - start
        if count == 1:
            return
        split = _largest_power_of_two_less_than(count)
        if position < split:
            visit(start, start + split, position)
            path.append(_subtree_hash(leaves, start + split, end, memo))
        else:
            visit(start + split, end, position - split)
            path.append(_subtree_hash(leaves, start, start + split, memo))

    visit(0, size, index)
    return path


def _consistency_path(leaves: list[bytes], old_size: int) -> list[bytes]:
    size = len(leaves)
    if not 0 <= old_size <= size:
        raise ValueError("Old tree size is outside the Merkle tree.")
    if old_size == 0 or old_size == size:
        return []
    memo: dict[tuple[int, int], bytes] = {}
    path: list[bytes] = []

    def subproof(start: int, end: int, prefix_size: int, complete: bool) -> None:
        count = end - start
        if prefix_size == count:
            if not complete:
                path.append(_subtree_hash(leaves, start, end, memo))
            return
        split = _largest_power_of_two_less_than(count)
        if prefix_size <= split:
            subproof(start, start + split, prefix_size, complete)
            path.append(_subtree_hash(leaves, start + split, end, memo))
        else:
            subproof(start + split, end, prefix_size - split, False)
            path.append(_subtree_hash(leaves, start, start + split, memo))

    subproof(0, size, old_size, True)
    return path


def _verify_inclusion_bytes(
    leaf_data: bytes,
    index: int,
    tree_size: int,
    siblings: list[bytes],
    root: bytes,
) -> bool:
    fn = index
    sn = tree_size - 1
    current = _leaf_hash(leaf_data)
    for sibling in siblings:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            current = _node_hash(sibling, current)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            current = _node_hash(current, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and current == root


def _verify_consistency_bytes(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    siblings: list[bytes],
) -> bool:
    if old_size > new_size:
        return False
    if old_size == new_size:
        return len(siblings) == 0 and old_root == new_root
    if old_size == 0:
        return len(siblings) == 0 and old_root == _EMPTY_ROOT_BYTES
    path = list(siblings)
    if (old_size & (old_size - 1)) == 0:
        path = [old_root] + path
    if not path:
        return False
    fn = old_size - 1
    sn = new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = path[0]
    sr = path[0]
    for sibling in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = _node_hash(sibling, fr)
            sr = _node_hash(sibling, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node_hash(sr, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def merkle_root_for_audit(audit: list[dict[str, Any]]) -> str:
    """Return the audit Merkle root for already-loaded audit events."""
    return _root_hex([canonical_json(event) for event in audit])


def _read_audit(root: Path) -> list[dict[str, Any]]:
    try:
        return read_jsonl(root / "audit" / "events.jsonl")
    except (ValueError, OSError) as exc:
        raise CasebookError(f"Cannot read audit journal: {exc}") from exc


def _write_artifact(path: str | Path, document: dict[str, Any], root: Path, label: str) -> Path:
    destination = resolve_new_output_path(path, root, label=label, outside_case=True)
    if destination.exists():
        raise FileExistsError(f"{label} destination already exists: {destination}")
    content = (json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Generated {label.lower()} exceeds CASEBOOK's artifact size limit.")
    _write_exclusive_file(destination, content)
    return destination


def _load_document(path: str | Path, label: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if source.is_symlink():
        raise CasebookError(f"{label} must not be a symbolic link.")
    if not source.is_file():
        raise CasebookError(f"{label} not found: {source}")
    try:
        if source.stat().st_size > MAX_ARTIFACT_BYTES:
            raise CasebookError(f"{label} exceeds CASEBOOK's artifact size limit.")
        document = json.loads(source.read_text(encoding="utf-8"))
    except CasebookError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CasebookError(f"Cannot read {label.lower()}: {exc}") from exc
    if not isinstance(document, dict):
        raise CasebookError(f"{label} must contain a JSON object.")
    return document


def merkle_snapshot(case_path: str | Path) -> dict[str, Any]:
    """Build a deterministic Merkle root snapshot for the current audit journal."""
    root, metadata = load_case(case_path)
    audit = _read_audit(root)
    if audit:
        last_hash = audit[-1].get("event_hash")
        if not isinstance(last_hash, str) or not _HEX64.fullmatch(last_hash):
            raise CasebookError("Audit journal head has no valid event_hash; run casebook verify first.")
        head_hash = last_hash.lower()
    else:
        head_hash = GENESIS_HASH
    return {
        "format": SNAPSHOT_FORMAT,
        "algorithm": MERKLE_ALGORITHM,
        "case_id": metadata.get("case_id", "unknown"),
        "tree_size": len(audit),
        "root": merkle_root_for_audit(audit),
        "audit_head_hash": head_hash,
    }


def save_merkle_snapshot(case_path: str | Path, out: str | Path) -> tuple[Path, dict[str, Any]]:
    snapshot = merkle_snapshot(case_path)
    root, _ = load_case(case_path)
    destination = _write_artifact(out, snapshot, root, "Merkle snapshot")
    return destination, snapshot


def load_merkle_snapshot(path: str | Path) -> dict[str, Any]:
    document = _load_document(path, "Merkle snapshot")
    if document.get("format") != SNAPSHOT_FORMAT:
        raise CasebookError(f"Unsupported Merkle snapshot format: {document.get('format')!r}.")
    if document.get("algorithm") != MERKLE_ALGORITHM:
        raise CasebookError(f"Unsupported Merkle algorithm: {document.get('algorithm')!r}.")
    tree_size = document.get("tree_size")
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 0:
        raise CasebookError("Merkle snapshot has an invalid tree_size.")
    document["root"] = _clean_root(document.get("root"), "Merkle snapshot root")
    document["audit_head_hash"] = _clean_root(
        document.get("audit_head_hash"), "Merkle snapshot audit_head_hash"
    )
    if not isinstance(document.get("case_id"), str):
        raise CasebookError("Merkle snapshot has an invalid case_id.")
    return document


def _selector_matches(event: dict[str, Any], kind: str, value: str) -> bool:
    action_map = {
        "evidence": ("evidence.added", "evidence_id"),
        "finding": ("finding.added", "finding_id"),
        "note": ("timeline.note_added", "note_id"),
    }
    action, field = action_map[kind]
    if event.get("action") != action:
        return False
    details = event.get("details")
    if not isinstance(details, dict):
        return False
    record = details.get("record")
    if not isinstance(record, dict):
        return False
    return record.get(field) == value


def create_inclusion_proof(
    case_path: str | Path,
    *,
    sequence: int | None = None,
    evidence_id: str | None = None,
    finding_id: str | None = None,
    note_id: str | None = None,
) -> dict[str, Any]:
    """Create a self-contained inclusion proof for one audit journal event."""
    selectors = [
        value
        for value in (sequence, evidence_id, finding_id, note_id)
        if value is not None
    ]
    if len(selectors) != 1:
        raise CasebookError("Choose exactly one of sequence, evidence ID, finding ID or note ID.")
    root_path, metadata = load_case(case_path)
    audit = _read_audit(root_path)
    chain_problems = verify_audit(audit)
    if chain_problems:
        raise CasebookError(
            "Audit journal failed hash-chain verification; refusing to create a proof: "
            + "; ".join(chain_problems[:3])
        )
    if sequence is not None:
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            raise CasebookError("Audit sequence must be an integer.")
        if not 1 <= sequence <= len(audit):
            raise CasebookError(f"Audit sequence must be between 1 and {len(audit)}.")
        index = sequence - 1
    else:
        kind, value = (
            ("evidence", evidence_id)
            if evidence_id is not None
            else ("finding", finding_id)
            if finding_id is not None
            else ("note", note_id)
        )
        if not isinstance(value, str) or not value.strip():
            raise CasebookError(f"Provide a non-empty {kind} ID.")
        value = value.strip()
        matches = [
            index
            for index, entry in enumerate(audit)
            if _selector_matches(entry, kind, value)
        ]
        if not matches:
            raise CasebookError(f"No audit event found for {kind} {value}.")
        index = matches[0]
    leaves = [canonical_json(entry) for entry in audit]
    event = audit[index]
    siblings = _inclusion_path(leaves, index)
    return {
        "format": INCLUSION_FORMAT,
        "algorithm": MERKLE_ALGORITHM,
        "case_id": metadata.get("case_id", "unknown"),
        "tree_size": len(audit),
        "index": index,
        "sequence": index + 1,
        "root": _root_hex(leaves),
        "event": event,
        "event_hash": event.get("event_hash"),
        "proof": [item.hex() for item in siblings],
    }


def save_inclusion_proof(
    case_path: str | Path,
    out: str | Path,
    **selectors: Any,
) -> tuple[Path, dict[str, Any]]:
    proof = create_inclusion_proof(case_path, **selectors)
    root, _ = load_case(case_path)
    destination = _write_artifact(out, proof, root, "Merkle inclusion proof")
    return destination, proof


def _artifact_expectation(event: dict[str, Any]) -> tuple[str | None, int | None]:
    details = event.get("details")
    if not isinstance(details, dict):
        return None, None
    action = event.get("action")
    if action == "evidence.added":
        record = details.get("record")
        if not isinstance(record, dict):
            return None, None
        digest = record.get("sha256")
        size = record.get("size_bytes")
        expected_size = size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None
        return (digest.lower() if isinstance(digest, str) and _HEX64.fullmatch(digest) else None, expected_size)
    if action == "report.generated":
        digest = details.get("sha256")
        return (digest.lower() if isinstance(digest, str) and _HEX64.fullmatch(digest) else None, None)
    if action == "digest.exported":
        digest = details.get("manifest_sha256")
        return (digest.lower() if isinstance(digest, str) and _HEX64.fullmatch(digest) else None, None)
    return None, None


def verify_inclusion_proof(
    proof_path: str | Path,
    expected_root: str,
    artifact_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a stored inclusion proof offline against a trusted Merkle root."""
    trusted_root = _clean_root(expected_root, "Trusted Merkle root")
    document = _load_document(proof_path, "Merkle inclusion proof")
    problems: list[str] = []
    if document.get("format") != INCLUSION_FORMAT:
        problems.append(f"Unsupported proof format: {document.get('format')!r}.")
    if document.get("algorithm") != MERKLE_ALGORITHM:
        problems.append(f"Unsupported proof algorithm: {document.get('algorithm')!r}.")

    structural = True
    tree_size = document.get("tree_size")
    index = document.get("index")
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 1:
        problems.append("Merkle proof has an invalid tree_size.")
        structural = False
    if not isinstance(index, int) or isinstance(index, bool):
        problems.append("Merkle proof has an invalid index.")
        structural = False
    elif structural and not 0 <= index < tree_size:
        problems.append("Merkle proof index is outside the tree.")
        structural = False

    event = document.get("event")
    if not isinstance(event, dict):
        problems.append("Merkle proof does not contain an audit event object.")
        structural = False

    siblings: list[bytes] | None = None
    raw_siblings = document.get("proof")
    if not isinstance(raw_siblings, list) or len(raw_siblings) > MAX_PROOF_SIBLINGS:
        problems.append("Merkle proof path is missing or invalid.")
        structural = False
    else:
        try:
            siblings = [_hash_bytes(item, "Merkle proof sibling") for item in raw_siblings]
        except CasebookError as exc:
            problems.append(str(exc))
            structural = False

    if document.get("root") != trusted_root:
        problems.append("Proof root does not match the trusted root supplied for verification.")

    event_action: str | None = None
    event_hash: str | None = None
    if isinstance(event, dict):
        if isinstance(event.get("action"), str):
            event_action = event["action"]
        recorded = event.get("event_hash")
        body = {key: value for key, value in event.items() if key != "event_hash"}
        if not isinstance(recorded, str) or audit_event_hash(body) != recorded:
            problems.append("Proven audit event does not match its recorded event_hash.")
        else:
            event_hash = recorded
            if document.get("event_hash") != recorded:
                problems.append("Proof event_hash field does not match the proven audit event.")

    if structural and siblings is not None and isinstance(event, dict):
        try:
            leaf_ok = _verify_inclusion_bytes(
                canonical_json(event), index, tree_size, siblings, bytes.fromhex(trusted_root)
            )
        except Exception:  # pragma: no cover - defensive guard for malformed input
            leaf_ok = False
        if not leaf_ok:
            problems.append("Merkle inclusion proof does not match the trusted root.")

    artifact_checked = False
    artifact_sha: str | None = None
    if artifact_path is not None:
        artifact = Path(artifact_path).expanduser()
        if artifact.is_symlink():
            problems.append("Artifact must not be a symbolic link.")
        elif not artifact.is_file():
            problems.append(f"Artifact not found or not a regular file: {artifact}")
        else:
            try:
                artifact_sha = sha256_file(artifact)
                artifact_size = artifact.stat().st_size
            except OSError as exc:
                problems.append(f"Cannot read artifact: {exc}")
            else:
                if isinstance(event, dict):
                    expected_sha, expected_size = _artifact_expectation(event)
                    if expected_sha is None:
                        problems.append(
                            "Proven audit event does not record an artifact SHA-256 to compare."
                        )
                    else:
                        artifact_checked = True
                        if artifact_sha != expected_sha:
                            problems.append(
                                "Artifact SHA-256 does not match the digest recorded in the proven audit event."
                            )
                        elif expected_size is not None and artifact_size != expected_size:
                            problems.append(
                                "Artifact byte size does not match the size recorded in the proven audit event."
                            )

    return {
        "ok": not problems,
        "problems": problems,
        "case_id": document.get("case_id") if isinstance(document.get("case_id"), str) else "unknown",
        "tree_size": tree_size if isinstance(tree_size, int) and not isinstance(tree_size, bool) else None,
        "index": index if isinstance(index, int) and not isinstance(index, bool) else None,
        "sequence": index + 1 if isinstance(index, int) and not isinstance(index, bool) else None,
        "root": trusted_root,
        "event_action": event_action,
        "event_hash": event_hash,
        "artifact_checked": artifact_checked,
        "artifact_sha256": artifact_sha,
    }


def create_consistency_proof(case_path: str | Path, snapshot_path: str | Path) -> dict[str, Any]:
    """Create a proof that the current audit tree extends a saved Merkle snapshot."""
    root_path, metadata = load_case(case_path)
    snapshot = load_merkle_snapshot(snapshot_path)
    case_id = metadata.get("case_id", "unknown")
    if snapshot.get("case_id") != case_id:
        raise CasebookError(
            f"Merkle snapshot belongs to case {snapshot.get('case_id')!r}, not {case_id!r}."
        )
    audit = _read_audit(root_path)
    chain_problems = verify_audit(audit)
    if chain_problems:
        raise CasebookError(
            "Audit journal failed hash-chain verification; refusing to create a proof: "
            + "; ".join(chain_problems[:3])
        )
    leaves = [canonical_json(entry) for entry in audit]
    old_size = snapshot["tree_size"]
    new_size = len(audit)
    if old_size > new_size:
        raise CasebookError(
            f"Current audit journal ({new_size} events) is shorter than the snapshot ({old_size} events); "
            "cannot prove an append-only extension."
        )
    actual_old_root = _root_hex(leaves[:old_size])
    if actual_old_root != snapshot["root"]:
        raise CasebookError(
            "Current audit journal prefix does not match the saved Merkle snapshot root; "
            "the journal has diverged or the snapshot belongs to a different state."
        )
    actual_head = audit[old_size - 1].get("event_hash") if old_size > 0 else GENESIS_HASH
    if not isinstance(actual_head, str) or actual_head.lower() != snapshot["audit_head_hash"]:
        raise CasebookError(
            "Current audit journal prefix does not match the snapshot's audit head hash."
        )
    return {
        "format": CONSISTENCY_FORMAT,
        "algorithm": MERKLE_ALGORITHM,
        "case_id": case_id,
        "old_size": old_size,
        "new_size": new_size,
        "old_root": snapshot["root"],
        "new_root": _root_hex(leaves),
        "proof": [item.hex() for item in _consistency_path(leaves, old_size)],
    }


def save_consistency_proof(
    case_path: str | Path,
    snapshot_path: str | Path,
    out: str | Path,
) -> tuple[Path, dict[str, Any]]:
    proof = create_consistency_proof(case_path, snapshot_path)
    root, _ = load_case(case_path)
    destination = _write_artifact(out, proof, root, "Merkle consistency proof")
    return destination, proof


def verify_consistency_proof(
    proof_path: str | Path,
    old_root: str,
    new_root: str,
) -> dict[str, Any]:
    """Verify a stored consistency proof offline against trusted old and new roots."""
    trusted_old = _clean_root(old_root, "Trusted old Merkle root")
    trusted_new = _clean_root(new_root, "Trusted new Merkle root")
    document = _load_document(proof_path, "Merkle consistency proof")
    problems: list[str] = []
    if document.get("format") != CONSISTENCY_FORMAT:
        problems.append(f"Unsupported proof format: {document.get('format')!r}.")
    if document.get("algorithm") != MERKLE_ALGORITHM:
        problems.append(f"Unsupported proof algorithm: {document.get('algorithm')!r}.")

    structural = True
    old_size = document.get("old_size")
    new_size = document.get("new_size")
    if not isinstance(old_size, int) or isinstance(old_size, bool) or old_size < 0:
        problems.append("Consistency proof has an invalid old_size.")
        structural = False
    if not isinstance(new_size, int) or isinstance(new_size, bool) or new_size < 0:
        problems.append("Consistency proof has an invalid new_size.")
        structural = False
    if structural and old_size > new_size:
        problems.append("Consistency proof old_size exceeds new_size.")
        structural = False

    siblings: list[bytes] | None = None
    raw_siblings = document.get("proof")
    if not isinstance(raw_siblings, list) or len(raw_siblings) > MAX_PROOF_SIBLINGS:
        problems.append("Consistency proof hashes are missing or invalid.")
        structural = False
    else:
        try:
            siblings = [_hash_bytes(item, "Consistency proof hash") for item in raw_siblings]
        except CasebookError as exc:
            problems.append(str(exc))
            structural = False

    if document.get("old_root") != trusted_old:
        problems.append("Proof old_root does not match the trusted old root.")
    if document.get("new_root") != trusted_new:
        problems.append("Proof new_root does not match the trusted new root.")

    if structural and siblings is not None:
        try:
            consistent = _verify_consistency_bytes(
                old_size,
                new_size,
                bytes.fromhex(trusted_old),
                bytes.fromhex(trusted_new),
                siblings,
            )
        except Exception:  # pragma: no cover - defensive guard for malformed input
            consistent = False
        if not consistent:
            problems.append(
                "Consistency proof does not prove that the old tree is a prefix of the new tree."
            )

    return {
        "ok": not problems,
        "problems": problems,
        "case_id": document.get("case_id") if isinstance(document.get("case_id"), str) else "unknown",
        "old_size": old_size if isinstance(old_size, int) and not isinstance(old_size, bool) else None,
        "new_size": new_size if isinstance(new_size, int) and not isinstance(new_size, bool) else None,
        "old_root": trusted_old,
        "new_root": trusted_new,
    }
