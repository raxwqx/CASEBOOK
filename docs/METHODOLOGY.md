# Methodology and evidence handling

## Original and derived files

CASEBOOK copies an input file into `evidence/originals/`, computes SHA-256 over the source and copied bytes, and only commits the record if those digests agree. For ZIP inputs, the archive remains the original. Accepted regular members are extracted separately into `evidence/derived/<evidence-id>/` and hashed individually.

This tool does not set source timestamps as proof of origin, acquire disk images, preserve filesystem metadata comprehensively, or establish legal admissibility. Treat acquisition context as analyst-supplied notes.

## ZIP validation

The importer rejects absolute and traversal paths, Windows drive-qualified paths, Windows reserved device names, Windows-incompatible characters and path components, symbolic links and special-file entries, duplicate case-insensitive names, encrypted files, excessive input/member/expanded sizes, excessive member counts, and unusually high per-member compression ratios. This reduces common archive extraction risks but is not a formal proof that all hostile archives are harmless.

## Integrity checks

- Evidence files: recorded byte size and SHA-256 digest.
- Derived archive members: recorded byte size and SHA-256 digest.
- Index parity: evidence, finding, and note indexes must match corresponding records embedded in the audit journal.
- Audit chain: sequence numbers, previous-event links, and event hashes.
- Case metadata: selected initialization fields must match the initial audit record.

The initial audit event does not independently authenticate an investigator identity. A person with write access to the case can potentially rewrite all records, regenerate the chain, or replace both the case and its audit journal. For high-assurance work, create a separately protected digest of the completed case and store it outside the case directory in trusted, access-controlled storage.

## External anchoring

Use `casebook digest CASE --out FILE` to write a read-only snapshot of the completed case outside its directory. The manifest records the case metadata, evidence and derived-member hashes, findings, notes and the audit-chain head, then hashes that snapshot. Export does not modify evidence or indexes; it records a `digest.exported` audit event. An existing manifest is never overwritten.

Use `casebook digest CASE --verify FILE` to compare the stored manifest with the current case. Verification re-hashes the manifest, compares every snapshot section, re-runs the regular integrity checks and confirms that the anchored audit prefix is intact. It never repairs or writes to the case. A failure means the case or manifest changed; preserve both and investigate before deciding whether to create a new anchor.

The digest is a consistency anchor, not a digital signature, trusted timestamp or proof of authorship. Protect the manifest in storage that is independent from the case and document where and when it was retained.

## Consistency analysis and delta review

`casebook analyze CASE [--strict]` is a read-only companion to `verify`. It surfaces logical issues that byte hashes cannot: findings that link unregistered evidence, findings created before their linked evidence was acquired, duplicate IDs or original-file digests, notes whose event time is later than their recording time, missing/invalid timestamps, invalid severity/status/kind labels, clock regressions in the audit journal, unrecognized audit actions and any normal integrity failure. Warnings are advisory unless `--strict` is used; errors fail both modes.

`casebook delta CASE --since MANIFEST` compares the current case with a stored digest manifest. Changes after the anchor are expected only as additions to a still-intact anchored audit prefix. Removing or modifying prior records, breaking the prefix, failing integrity checks or tampering with the manifest produces a failing result. Exporting the manifest itself appends a `digest.exported` audit event immediately after the snapshot, so an immediate delta can report an append-only audit-event addition with no record changes.

## Merkle transparency proofs

CASEBOOK can commit to the ordered audit journal with a domain-separated SHA-256 Merkle tree and produce compact proofs:

- `casebook merkle show CASE [--out SNAPSHOT]` computes a deterministic root for the current audit journal. Save snapshots outside the case or publish the root through another trusted channel.
- `casebook merkle proof CASE --evidence EVD-ID [--out FILE]` (also `--finding`, `--note` or `--sequence N`) creates an inclusion proof for one audit event. `casebook merkle verify FILE --root ROOT` checks it offline without access to the case. Adding `--artifact FILE` also re-hashes that file and compares the digest and recorded size in the proven event.
- `casebook merkle extend CASE --since SNAPSHOT [--out FILE]` creates a consistency proof only if the current audit chain verifies, the saved snapshot belongs to the same case, and the current journal's prefix still matches the snapshot's root and head hash. `casebook merkle verify-extend FILE --old-root OLD --new-root NEW` checks the prefix relationship offline using trusted roots.

These are transparency-style proofs, not signatures or trusted timestamps:

- An inclusion proof proves only that the shown audit event is a leaf of a tree with the trusted root. With `--artifact`, it additionally proves that the supplied file bytes match the SHA-256 (and size) recorded in that event. It does not prove the event's statements are true, that the artifact was acquired legally, or that the witness root is authentic.
- A consistency proof proves that a tree with the old trusted root is a prefix of a tree with the new trusted root. It does not prove that the new root contains only honest events, and an old size of zero is a trivial boundary case.
- Root authenticity depends on keeping snapshots/roots outside the case in trusted storage or another independently verified channel. If an actor can rewrite both the local journal and all stored roots, proofs will agree with the rewritten history.
- Proof creation refuses an audit journal that fails its own hash-chain check, and consistency creation refuses a shorter journal, a foreign case snapshot or a diverged prefix. Normal `verify` and external digest manifests remain the primary integrity workflow.

## Reporting

Reports show the current verification result and preserve observations separately from findings. A finding records the analyst's interpretation; it is not an automatic verdict. Review all generated content before distributing it.
