# Changelog

## 1.2.0 - 2026-12-20

- Added audit-journal Merkle transparency snapshots with `casebook merkle show` and deterministic, domain-separated SHA-256 tree roots.
- Added offline inclusion proofs with `casebook merkle proof` and `casebook merkle verify`, selectable by audit sequence, evidence ID, finding ID or note ID. Verification can optionally check an artifact's SHA-256 and byte size against the proven event.
- Added append-only consistency proofs with `casebook merkle extend` and `casebook merkle verify-extend`, proving that a newer audit journal extends a previously saved Merkle snapshot without modifying the case. Proof generation refuses damaged hash chains, shorter or diverged prefixes and snapshots from another case.
- Added `casebook delta CASE --since MANIFEST` to summarize additions, removals, changed records and audit-prefix continuity against a previously exported digest manifest.
- Added `casebook analyze CASE [--strict]` for read-only consistency checks: unregistered evidence references, invalid labels, duplicate IDs and digests, contradictory note/finding/evidence timestamps, audit clock regressions, unrecognized audit actions and integrity failures.
- Fixed API `add_note` event times bypassing validation/normalization, and fixed timeline sorting for mixed UTC offsets or legacy invalid timestamps.
- Hardened `verify` to report unreadable or directory data paths without crashing and to flag unexpected files, directories or symbolic links in the `findings/`, `timeline/` and `audit/` directories.
- Digest manifests can no longer be written inside the case directory; report destinations can no longer target protected case directories or symbolic links. Failed report/digest/artifact writes clean up partial files.
- Fixed digest-anchor verification edge handling for a zero-count anchor and tightened manifest digest validation.
- Escaped Markdown table cells and headings in generated reports.
- Updated `doctor` to report the actual terminal encoding/ASCII fallback and report-directory writability.
- Fixed `finding add` API type validation and label whitespace around severity/status/evidence IDs.
- Expanded the regression suite to 88 tests and updated English/Turkish README and format, architecture and methodology documentation.

## 1.1.0 - 2026-11-18

- Added external, read-only SHA-256 case digest manifests with `casebook digest CASE --out FILE` and `casebook digest CASE --verify FILE`.
- Digest manifests anchor case metadata, evidence and derived-member hashes, findings, notes and the audit-chain head; verification also re-checks current case integrity and detects manifest tampering or a truncated audit prefix.
- Fixed duplicate default report filenames when reports are generated within the same clock tick.
- Fixed report generation aborting when an evidence, finding, timeline or audit index cannot be parsed; the report now records the collection problem and the integrity failure.
- Hardened report rendering against non-numeric or invalid evidence sizes.
- Changed note and finding ID allocation to use the highest existing numeric ID instead of the record count.
- Rejected Windows device names and Windows-incompatible archive/evidence path components consistently on every platform.
- Added an ASCII banner/panel fallback and replacement output errors so legacy Windows console encodings cannot crash commands.
- Flushed and synced JSONL appends so completed writes are durable.
- Expanded the regression suite and updated English/Turkish documentation.

## 1.0.0 - 2026-10-22

- Initial public project structure and dependency-free Python CLI.
- Structured local cases with original and derived evidence areas.
- SHA-256 evidence hashing and a hash-chained audit journal.
- Defensive ZIP import with traversal, special-file, duplicate-name, encrypted-entry, size, count, and compression-ratio checks.
- Analyst notes, event timeline, findings, and evidence-linked reports.
- Self-contained HTML, Markdown, and JSON report renderers.
- Automated regression tests and cross-platform CI workflow.
