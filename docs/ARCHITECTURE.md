# Architecture

CASEBOOK separates the terminal interface from case storage and evidence operations.

```text
CLI (argparse)
  ├── ui.py             terminal presentation, no external library
  ├── core.py           case metadata, evidence records, notes, findings, verify
  ├── archive.py        ZIP limits, path checks, extraction and derived hashes
  ├── integrity.py      SHA-256 helpers, JSONL storage, chained audit journal
  ├── digest.py         external read-only digest manifests, delta comparison and verification
  ├── merkle.py         audit Merkle snapshots, inclusion proofs and consistency proofs
  ├── analyze.py        read-only consistency, timeline and cross-reference analysis
  └── reports.py        JSON, Markdown and self-contained HTML exports
```

## Storage model

- `case.json` contains the case's schema version and top-level metadata.
- `evidence/index.jsonl` records original evidence files and their hashes.
- `audit/events.jsonl` records operations as a sequence of events, each linking to the preceding event hash.
- Evidence, findings, and notes are duplicated in the audit event details so verification can detect divergence between indexes and the journal.
- ZIP members are derived data, recorded by path, byte size, and digest in the corresponding `evidence.added` audit event. The original ZIP remains stored as an original evidence item.
- Digest manifests are external snapshots built from the case metadata, evidence register, derived members, findings, notes and audit-chain head. They are written outside the case layout and verified by comparison, never by mutating the case.
- `delta` compares the current case with a stored digest manifest, lists additions/removals/changes and checks that the anchored audit-chain prefix is still intact.
- `analyze` performs read-only semantic checks beyond byte hashes: cross-references between findings and evidence, duplicate IDs/digests, timestamp contradictions, label validity and audit clock regressions.
- `merkle` builds a domain-separated SHA-256 Merkle tree over the ordered audit journal events. External snapshots record the root and tree size; inclusion proofs show one audit event belongs to a trusted root, and consistency proofs show that a newer journal extends an older saved root. Proof artifacts are generated and verified without network access and never mutate the case.

## Deliberate design choices

- JSON and JSONL are human-inspectable and easy to diff.
- SHA-256 is provided by Python's standard library.
- No evidence is executed; only ZIP regular-file bytes are read and copied.
- ZIP paths are validated and extraction is confined to a temporary derived directory before it is committed.
- Archive and evidence names are also checked against Windows device names and forbidden path components, so an import behaves consistently across supported platforms.
- Reports are standalone and require no hosted fonts, scripts, or network assets. A damaged JSONL index produces a report that records the failure instead of aborting report generation.
- Digest export uses exclusive creation and records an audit event; digest verification is read-only.
- Reports cannot be written into `evidence/`, `audit/`, `findings/` or `timeline/`; digest manifests must be written outside the case. Failed exclusive writes remove their partial file.
- Merkle leaves hash `SHA-256(0x00 || canonical_json(event))`; interior nodes hash `SHA-256(0x01 || left || right)`. The empty tree root is `SHA-256("")`. Proof creation refuses an invalid audit hash chain, and consistency creation refuses a snapshot belonging to another case or whose prefix root/head no longer matches.
- `verify` also flags unexpected files, directories or symbolic links inside `findings/`, `timeline/` and `audit/`, and reports unreadable data paths as issues instead of crashing.

## Limits

This is not a database with concurrent-writer locking. Avoid adding evidence from multiple processes to the same case simultaneously. A local hash chain detects many edits, but is not a cryptographic signature or an independently trusted timestamping service.

Merkle proofs are mathematical proofs relative to roots that the verifier obtains from an independent, trusted channel. A proof generated over a rewritten local journal does not detect that rewrite unless an earlier root was preserved separately. Merkle proofs do not sign the case, authenticate the analyst, prove artifact truth, or replace normal `verify` and external digest anchoring. Consistency proofs from an empty tree (`tree_size = 0`) are trivial by construction: they confirm the empty old root and trust the supplied new root.
