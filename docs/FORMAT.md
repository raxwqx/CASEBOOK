# Case and exchange formats

## Case metadata

`case.json` is UTF-8 JSON. `schema_version` identifies the storage format. Fields added in later releases may require a migration tool; do not manually change the schema version. CASEBOOK 1.2.0 keeps `schema_version` at 1 and the existing JSONL record formats unchanged.

## JSON Lines records

Indexes use JSON Lines: one complete JSON object per line, UTF-8, newline-terminated. This allows append-oriented records and readable diffs. An index must not be edited independently of its audit record, because `casebook verify` reports differences.

## Suggested ZIP layout

```text
casebook-bundle/
├── README.md
├── manifest.json
├── evidence/
│   ├── tool-export.json
│   └── extracted-log.txt
└── notes/
    └── acquisition-context.md
```

Use relative paths; don't include absolute filesystem paths, credentials, hidden OS metadata, or executable setup scripts. The importer rejects path traversal and special files, Windows device names, and Windows-incompatible characters/components. `manifest.json` is documentation for the bundle creator; in version 1 it is not parsed as trusted instructions.

## External digest manifest

`casebook digest CASE --out FILE` writes a UTF-8 JSON document with `manifest_format` set to `casebook-digest-v1`. It contains:

- `schema_version`, `generated_at`, and the exporting `tool` name/version;
- selected stable `case` metadata (case ID, title, analyst, description, status, creation time, schema and tool);
- `audit` with the anchored event count, head hash and head timestamp;
- `counts` for evidence, derived members, findings, notes and audit events;
- the complete `evidence`, `derived`, `findings` and `notes` registers used for the snapshot;
- `digest`, a SHA-256 over the canonical JSON of every other field.

The manifest is a snapshot, not a signature or timestamp authority. `casebook digest CASE --verify FILE` re-hashes the manifest, compares each snapshot section with the current case, re-runs case integrity checks, and confirms that the anchored audit-chain prefix is still present. Additional audit events after the anchor are allowed; changing evidence, indexes or the anchored prefix is reported as a failure.

`casebook delta CASE --since FILE` performs a read-only comparison against the same manifest and reports additions, removals, changed records, case metadata differences and audit-prefix continuity. Removing or changing a recorded item is treated as divergence. Exporting a report or manifest after the anchor only adds audit events and remains append-only.

## Merkle snapshot, inclusion proof and consistency proof

All three documents are UTF-8 JSON objects stored outside the case and written with exclusive creation (new files are never overwritten). Symlink destinations and artifact files are rejected. The tree algorithm is `casebook-merkle-sha256-v1`.

### Tree construction

The ordered audit journal is the leaf sequence. Each leaf is hashed as:

```text
leaf = SHA-256(0x00 || canonical_json(audit_event))
node = SHA-256(0x01 || left_child || right_child)
empty_tree_root = SHA-256("")
```

`canonical_json` uses sorted keys, UTF-8, compact separators and no extra whitespace. For an interval larger than one leaf, the split point is the largest power of two strictly less than the interval length. The root is lowercase hexadecimal when serialized.

### Snapshot (`casebook-merkle-snapshot-v1`)

```json
{
  "format": "casebook-merkle-snapshot-v1",
  "algorithm": "casebook-merkle-sha256-v1",
  "case_id": "CB-YYYYMMDD-XXXXXX",
  "tree_size": 4,
  "root": "<64 lowercase hex characters>",
  "audit_head_hash": "<64 lowercase hex characters or 64 zeros for an empty journal>"
}
```

Snapshots are deterministic for the same audit journal; they contain no generation timestamp. Keep a snapshot in trusted storage or publish its root separately if offline verification matters.

### Inclusion proof (`casebook-merkle-inclusion-v1`)

```json
{
  "format": "casebook-merkle-inclusion-v1",
  "algorithm": "casebook-merkle-sha256-v1",
  "case_id": "CB-YYYYMMDD-XXXXXX",
  "tree_size": 4,
  "index": 1,
  "sequence": 2,
  "root": "<64 hex characters>",
  "event": { "sequence": 2, "action": "evidence.added", "details": {}, "event_hash": "..." },
  "event_hash": "<event_hash of the proven event>",
  "proof": ["<sibling hash hex>", "..."]
}
```

`index` is zero-based; `sequence` is the one-based audit journal sequence. Verification recomputes the leaf from `event`, walks the sibling path, compares the resulting root to the trusted `--root`, recomputes the event's own `event_hash`, and optionally checks `--artifact FILE` against the SHA-256 (and byte size, when recorded) in the proven event for `evidence.added`, `report.generated` or `digest.exported`.

### Consistency proof (`casebook-merkle-consistency-v1`)

```json
{
  "format": "casebook-merkle-consistency-v1",
  "algorithm": "casebook-merkle-sha256-v1",
  "case_id": "CB-YYYYMMDD-XXXXXX",
  "old_size": 2,
  "new_size": 4,
  "old_root": "<64 hex characters>",
  "new_root": "<64 hex characters>",
  "proof": ["<hash hex>", "..."]
}
```

The proof algorithm follows the RFC 6962 Merkle tree audit/consistency path construction. Verification requires both roots to be supplied externally (`--old-root`, `--new-root`) and confirms that `old_root` is a prefix of `new_root`. An old size of zero yields an empty proof and only confirms the empty old root; the new root remains whatever trusted value the verifier supplied. Proof files contain no signature and prove only inclusion/prefix relations to trusted roots.
