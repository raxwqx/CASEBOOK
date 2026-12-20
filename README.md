<div align="center">

# 🔐 CASEBOOK

### Offline-First Digital Forensics & Incident Investigation Workspace

[![Tests](https://github.com/raxwqx/CASEBOOK/actions/workflows/tests.yml/badge.svg)](https://github.com/raxwqx/CASEBOOK/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-none-16A34A?style=flat-square)](#security-and-privacy)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-64748b?style=flat-square)](#supported-environments)

**Preserve evidence. Record decisions. Verify integrity. Export a report.**

CASEBOOK is a local, terminal-based workspace for organizing digital investigation cases. It preserves original inputs, hashes evidence with SHA-256, validates ZIP imports, records analyst notes and findings, verifies a local hash-chained audit journal, generates portable reports, and can export a read-only case digest manifest for external anchoring. Its **Merkle transparency proofs** show that an audit event belongs to a trusted root and that a newer journal extends an older saved one; **delta** and **analyze** add read-only change review and logical consistency checks.

[English](#english) · [Türkçe](#turkce) · [Quick start](#quick-start) · [Command reference](#command-reference) · [Security model](#security-model-and-limitations)

</div>

---

<a id="english"></a>

# 🇬🇧 English

## Contents

- [What is CASEBOOK?](#what-is-casebook)
- [Who is it for?](#who-is-it-for)
- [Capabilities](#capabilities)
- [What CASEBOOK does not do](#what-casebook-does-not-do)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Command reference](#command-reference)
- [End-to-end investigation example](#end-to-end-investigation-example)
- [Case directory layout](#case-directory-layout)
- [Evidence ZIP format](#evidence-zip-format)
- [Integrity verification explained](#integrity-verification-explained)
- [Reports](#reports)
- [Security model and limitations](#security-model)
- [Testing and development](#testing-and-development)
- [Architecture](#architecture)
- [Troubleshooting](#troubleshooting)
- [Roadmap and status](#roadmap-and-status)
- [Contributing, security reports and license](#contributing-security-reports-and-license)

## What is CASEBOOK?

CASEBOOK is an **offline-first case-management and evidence-integrity helper** for digital forensics and incident response (DFIR). It gives an investigation a consistent place to keep original files, derived files, acquisition context, analyst observations, findings, a timeline, an audit journal, and reports.

It is intended to sit **alongside** specialist tools. For example, an analyst may export JSON or text output from a network analyzer, log-review utility, or other approved tool, then preserve that export and document the interpretation in CASEBOOK. CASEBOOK organizes and verifies records; it does not replace the analysis engine that created an artifact.

### The workflow

```text
CREATE CASE
    ↓
IMPORT FILE OR ZIP BUNDLE
    ↓
PRESERVE ORIGINAL + CALCULATE SHA-256
    ↓
RECORD NOTES, EVENTS AND FINDINGS
    ↓
VERIFY FILES, INDEXES AND AUDIT CHAIN
    ↓
ANALYZE CROSS-REFERENCES AND TIMELINE CONSISTENCY
    ↓
EXPORT HTML / MARKDOWN / JSON REPORT
    ↓
EXPORT EXTERNAL SHA-256 DIGEST MANIFEST (OPTIONAL)
    ↓
SAVE MERKLE SNAPSHOT / PROVE INCLUSION AND CONSISTENCY (OPTIONAL)
```

## Who is it for?

- **Students and lab users** who need repeatable, synthetic investigation exercises.
- **Security analysts** who want a small local workspace for records and exported findings.
- **DFIR practitioners** who need to distinguish source artifacts from extracted/derived material and analyst interpretation.
- **Tool builders** who want to document the output of their own analyzers without having to build a case-management layer first.

Only handle evidence you are authorized to possess and process. Use synthetic data for demos and tests.

## Capabilities

| Capability | What it means in practice |
|---|---|
| Structured cases | A predictable folder layout separates case metadata, original evidence, derived evidence, findings, notes, audit events and reports. |
| Original preservation | Input files are copied into the case. CASEBOOK hashes the source and stored copy and refuses to register the evidence if the digests differ. |
| SHA-256 inventory | Evidence and accepted ZIP members are recorded with hashes and byte sizes. |
| Defensive ZIP import | Rejects unsafe paths, symbolic links/special entries, duplicate paths, encrypted members and archives exceeding configured resource limits. |
| Derived evidence | Accepted regular ZIP members are extracted under a separate derived-evidence location; the original archive is retained. |
| Append-oriented records | JSON and JSON Lines (`.jsonl`) keep records readable and easy to inspect. |
| Hash-chained audit journal | Each journal event includes a digest and a link to the preceding event; verification checks the sequence and links. |
| Investigation notes and timeline | Records analyst-authored notes with a type and UTC-normalized event time, then displays a chronologically sorted timeline. |
| Evidence-linked findings | Findings can include severity, status, description and references to evidence IDs already in the case. |
| Portable reports | Exports a standalone HTML report or Markdown/JSON report data. Existing report paths are not silently overwritten, and default filenames stay unique even when several reports are created in the same second. |
| External digest manifest | Exports a read-only snapshot of case metadata, evidence hashes, derived members, findings, notes and the audit-chain head. `casebook digest --verify` compares a stored manifest with the current case without modifying it. |
| Delta review | `casebook delta CASE --since MANIFEST` summarizes additions, removals, changed records and case metadata differences since a stored digest manifest, and confirms that the anchored audit-chain prefix is still intact. |
| Consistency analysis | `casebook analyze CASE [--strict]` performs read-only cross-reference and timeline checks: unknown evidence references, findings dated before their linked evidence, duplicate IDs or digests, missing/invalid timestamps, clock regressions and more. |
| Merkle transparency proofs | `casebook merkle` builds deterministic SHA-256 Merkle roots over the ordered audit journal, creates compact inclusion proofs for one event and consistency proofs extending a saved snapshot, and verifies both offline against trusted roots. Inclusion verification can also re-hash a supplied artifact against the digest recorded in the proven event. |
| Local-first operation | No CASEBOOK network requests, telemetry, accounts, remote APIs, or third-party runtime dependencies. |
| Regression tests and CI configuration | Includes a standard-library `unittest` suite and a GitHub Actions matrix configured for supported Python versions on Linux, macOS and Windows. |

## What CASEBOOK does not do

CASEBOOK is deliberately scoped. It does **not**:

- acquire live memory, disk images, or volatile system state;
- parse PCAP/PCAPNG, inspect a live network, scan ports, or perform reconnaissance;
- log in to accounts, access mailboxes, decrypt data, or bypass controls;
- execute files imported as evidence;
- automatically classify an artifact as malicious or decide what happened;
- prove who created a file, when it was originally created, or whether its contents are factually true;
- digitally sign a case, provide a trusted timestamping service, encrypt the case directory, or guarantee legal admissibility;
- authenticate Merkle roots by itself: a proof is meaningful only relative to roots obtained through a separate trusted channel.

Use dedicated tools for acquisition and technical analysis. Record the tool, source, version, method and relevant context as analyst notes where appropriate.

## Quick start

These commands assume CASEBOOK is installed and `casebook` is available on your `PATH`.

```bash
# 1. Create a case
casebook init CASE-001 --title "Training Lab" --analyst "analyst-handle"

# 2. Add the included synthetic demonstration bundle
casebook add CASE-001 examples/casebook-demo-bundle.zip \
  --source "CASEBOOK synthetic demo" \
  --note "Bundled training artifact; not real incident evidence"

# 3. Check recorded integrity
casebook verify CASE-001

# 4. Generate a standalone HTML report
casebook report CASE-001 --format html

# 5. Review case metadata and timeline
casebook show CASE-001
casebook timeline CASE-001

# 6. Anchor the case snapshot outside the case directory
casebook digest CASE-001 --out ../CASE-001.digest.json
casebook digest CASE-001 --verify ../CASE-001.digest.json

# 7. Review consistency and save a Merkle transparency snapshot
casebook analyze CASE-001 --strict
casebook merkle show CASE-001 --out ../CASE-001.merkle.json
```

The HTML report is written into the case's `reports/` directory unless you provide `--out`. Keep the report and the case data protected: reports may disclose filenames, observations, findings and other sensitive details. Digest manifests must be exported outside the case directory, and Merkle proof artifacts should be stored outside the case as well. Keep an exported digest manifest outside the case directory and in storage you trust.

### First-run alternative: enter the case directory

```bash
casebook init CASE-001 --title "Training Lab"
cd CASE-001
casebook add . ../examples/casebook-demo-bundle.zip --source "synthetic demo"
casebook verify .
casebook report . --format html
casebook digest . --out ../CASE-001.digest.json
```

In the second example, the relative path assumes `CASE-001/` and `examples/` are siblings under the project directory.

## Installation

### Requirements

- Python **3.10 or newer**.
- Linux, macOS or Windows with a compatible Python installation.
- No third-party **runtime** packages.
- For development, the project is installed in editable mode and tests use Python's built-in `unittest` framework. Building/installing from source may require standard Python packaging tools such as `pip` and `setuptools`.

### Option A: install a short global command with `pipx` (recommended for Kali Linux)

On Kali or another Debian-based system:

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
```

If `pipx ensurepath` says it changed your `PATH`, open a new terminal. Change into the directory that contains `pyproject.toml`, then install CASEBOOK:

```bash
cd /path/to/CASEBOOK
pipx install .
casebook --version
casebook
```

The installed command is `casebook`, even though the Python distribution package is named `casebook-dfir`.

To reinstall the local source after making changes:

```bash
pipx reinstall casebook-dfir
```

To uninstall it:

```bash
pipx uninstall casebook-dfir
```

### Option B: install into a virtual environment

Use this option when you want a project-local installation or a development environment.

**Linux / macOS:**

```bash
cd /path/to/CASEBOOK
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
casebook --version
casebook
```

**Windows PowerShell:**

```powershell
cd C:\path\to\CASEBOOK
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
casebook --version
casebook
```

### Option C: run directly from the source checkout

This uses the included launcher and does not require installing the package first:

```bash
cd /path/to/CASEBOOK
./casebook --help
./casebook --version
```

The launcher sets `PYTHONPATH` for the local `src/` package and invokes `python3 -m casebook`.

### Verify installation

```bash
casebook --version
casebook --help
casebook doctor
```

`doctor` reports the Python runtime and basic local runtime checks. Add a case path to also verify that case:

```bash
casebook doctor CASE-001
```

## Command reference

Run `casebook --help` for the complete parser-generated help available in your installed version. The reference below documents the commands implemented in version 1.2.0.

| Command | Purpose |
|---|---|
| `casebook` | Show the terminal banner and quick-start examples. |
| `casebook --version` | Print the CASEBOOK version. |
| `casebook --help` | List available commands and options. |
| `casebook init PATH [--title TEXT] [--analyst NAME] [--description TEXT]` | Initialize a case directory. The target must not already contain case data. |
| `casebook add CASE FILE [--source TEXT] [--note TEXT]` | Register a file or import a ZIP archive as original and derived evidence. |
| `casebook show [CASE]` | Show metadata and counts. `CASE` defaults to the current directory. |
| `casebook verify [CASE]` | Verify evidence files, derived members, indexes, case metadata and the audit chain. Defaults to `.`. |
| `casebook note [CASE] --text TEXT [--kind KIND] [--when ISO-8601]` | Record an analyst note. Kinds: `observation`, `action`, `decision`, `question`, `context`. |
| `casebook timeline [CASE]` | Display a case timeline. |
| `casebook finding add [CASE] --title TEXT --severity LEVEL --description TEXT [--status STATUS] [--evidence EVD-ID]...` | Record an analyst finding, optionally linked to existing evidence IDs. |
| `casebook report [CASE] [--format html\|markdown\|md\|json] [--out PATH]` | Generate a report. The default format is `html`. |
| `casebook digest [CASE] --out FILE` | Export a read-only SHA-256 digest manifest. The destination must not already exist. |
| `casebook digest [CASE] --verify FILE` | Verify a stored digest manifest against the current case without modifying it. |
| `casebook delta [CASE] --since FILE` | Compare the current case with a stored digest manifest and report additions, removals, changes and audit-prefix continuity. |
| `casebook analyze [CASE] [--strict]` | Run read-only consistency, timeline and cross-reference checks. `--strict` also fails on warnings. |
| `casebook merkle show [CASE] [--out SNAPSHOT]` | Compute and optionally save a deterministic Merkle root snapshot of the audit journal. |
| `casebook merkle proof [CASE] (--sequence N \| --evidence EVD-ID \| --finding FND-ID \| --note NOTE-ID) [--out FILE]` | Create an inclusion proof for one audit event. |
| `casebook merkle verify FILE --root HEX [--artifact FILE]` | Verify an inclusion proof offline against a trusted root, optionally checking an artifact's SHA-256 and byte size. |
| `casebook merkle extend [CASE] --since SNAPSHOT [--out FILE]` | Create a consistency proof showing the current audit journal extends a saved snapshot. |
| `casebook merkle verify-extend FILE --old-root HEX --new-root HEX` | Verify a consistency proof offline against trusted old and new roots. |
| `casebook doctor [CASE]` | Check the local runtime and terminal rendering; if a case is supplied, also verify its integrity and report-directory writability. |

### `init` — create a case

```bash
casebook init CASE-002 \
  --title "Authentication Log Review" \
  --analyst "styx" \
  --description "Controlled lab exercise using synthetic log exports"
```

Use a new, empty destination. CASEBOOK creates the standard case structure and records initialization in the audit journal.

### `add` — preserve evidence

```bash
casebook add CASE-002 ./auth-events.json \
  --source "isolated lab VM" \
  --note "Exported after the scenario completed"

casebook add CASE-002 ./evidence-bundle.zip \
  --source "approved training bundle" \
  --note "Contains synthetic artifacts only"
```

`FILE` can be a regular file or a ZIP file. CASEBOOK records the original input, byte size and SHA-256 digest. For ZIPs, the original archive is preserved and accepted regular members are recorded separately as derived evidence. Evidence IDs are generated by CASEBOOK; copy the IDs printed by `casebook add` when linking findings.

### `note` — record an analyst observation or action

```bash
casebook note CASE-002 \
  --kind observation \
  --text "The supplied synthetic log contains repeated authentication failures" \
  --when 2026-10-22T12:30:00Z
```

`--when` accepts ISO-8601. A value without an explicit timezone is interpreted as UTC by the current implementation; a value with a timezone is normalized to UTC. If `--when` is omitted, CASEBOOK records the current time in UTC. Record what you observed separately from what you infer.

### `finding add` — document an interpretation

```bash
casebook finding add CASE-002 \
  --title "Repeated authentication failures" \
  --severity medium \
  --status in_review \
  --description "Observed in synthetic data; validate with surrounding events." \
  --evidence EVD-0001
```

Severity must be one of `info`, `low`, `medium`, `high` or `critical`. Status must be one of `open`, `in_review`, `resolved` or `false_positive`. You can repeat `--evidence EVD-ID` to link more than one existing evidence item. Severity and status are analyst-entered labels, not automatic verdicts.

### `verify` — validate recorded integrity

```bash
casebook verify CASE-002
```

The verifier reports an overall pass/fail result and checks the records the application maintains, including file hashes and sizes, derived members, index-to-audit consistency, case initialization metadata and the local audit chain. A failed check requires investigation; verification does not silently repair evidence.

### `report` — export a portable report

```bash
casebook report CASE-002 --format html
casebook report CASE-002 --format markdown --out ./case-002-report.md
casebook report CASE-002 --format json --out ./case-002-report.json
```

Supported formats are `html`, `markdown`, the alias `md`, and `json`. If `--out` is omitted, CASEBOOK chooses a unique filename under the case's `reports/` directory, including microsecond precision and a collision suffix when necessary. Existing output paths are not overwritten. A report can still be generated when integrity issues exist, including when an index file is damaged: the report marks the failure, lists the collection problem, and preserves the readable records. The command returns a non-zero status and the report warns about the issues; review it before use.

### `digest` — anchor a completed case externally

```bash
casebook digest CASE-002 --out ../CASE-002.digest.json
casebook digest CASE-002 --verify ../CASE-002.digest.json
```

`--out` writes a new, read-only JSON manifest containing the case metadata, evidence register, derived members, findings, notes and the current audit-chain head, then hashes that snapshot. Export refuses to overwrite an existing file, refuses destinations inside the case directory, and records the export in the audit journal.

`--verify` is read-only. It hashes the manifest again, compares every recorded snapshot section with the current case, re-checks current case integrity, and confirms that the anchored audit-chain prefix is still present. It does not repair, rewrite or append to the case. A passing result therefore means the stored manifest and the current case still describe the same evidence records and audit prefix; it does not add a digital signature or a trusted timestamp.

Keep the manifest outside the case directory. If a case is later updated (for example, a new note is added), an older digest will correctly report that the snapshot is no longer identical. Export a new manifest only after deciding that the new state is the one you want to anchor.

### `delta` — review changes since a digest manifest

```bash
casebook delta CASE-002 --since ../CASE-002.digest.json
```

`delta` is read-only. It re-verifies the stored manifest, compares its snapshot with the current case, and prints record counts and additions/removals/changes for evidence, derived files, findings, notes and case metadata. It also checks whether the audit-chain prefix anchored by the manifest is still intact. Appending after the anchor is reported as append-only continuity; removing or changing previously recorded items, breaking the anchored prefix, failing `verify`, or tampering with the manifest produces a failed result (exit status 2). Exporting the manifest itself appends a `digest.exported` audit event, so an immediate `delta` may show only that audit-event addition with no record changes.

### `analyze` — check logical consistency

```bash
casebook analyze CASE-002
casebook analyze CASE-002 --strict
```

`analyze` is read-only and complements `verify` by looking for logical problems that hashes alone cannot reveal: duplicate evidence/finding/note IDs, findings that reference unregistered evidence, findings created before linked evidence was acquired, findings without linked evidence (informational), notes whose `event_time` is later than their `recorded_at`, missing or invalid timestamps, `updated_at` preceding `created_at`, invalid severity/status/kind labels, duplicate original-evidence SHA-256 digests (informational), audit timestamps that go backwards, unrecognized audit actions and every integrity issue reported by `verify`. Errors fail both modes; warnings fail only with `--strict`. Observations are advisory prompts for analyst review, never automatic verdicts.

### `merkle` — audit transparency snapshots and offline proofs

```bash
# Compute and save a snapshot (root + tree size); publish the root separately
casebook merkle show CASE-002 --out ../CASE-002.merkle.json

# Prove that one audit event (by sequence or by record ID) is in the tree
casebook merkle proof CASE-002 --evidence EVD-0001 --out ../CASE-002.proof.json

# Verify the proof offline against the trusted root, optionally re-hashing an artifact
casebook merkle verify ../CASE-002.proof.json \
  --root <64-hex-root> \
  --artifact CASE-002/evidence/originals/EVD-0001-....zip

# After more events are appended, prove the new journal extends the saved snapshot
casebook merkle extend CASE-002 --since ../CASE-002.merkle.json --out ../CASE-002.consistency.json
casebook merkle verify-extend ../CASE-002.consistency.json \
  --old-root <saved-root> --new-root <current-root>
```

The tree is built over the ordered audit journal events with domain-separated SHA-256: `leaf = SHA-256(0x00 || canonical_json(event))`, `node = SHA-256(0x01 || left || right)`, and the empty root is `SHA-256("")`. Proof artifacts are UTF-8 JSON, written with exclusive creation, and never overwrite existing files or modify the case. `verify` and `verify-extend` read only the proof file (and optional artifact) and the roots you supply; they do not need the case. Proof creation refuses a journal whose hash chain fails verification, and consistency creation refuses a snapshot from another case, a shorter journal, or a journal whose prefix root/head no longer matches the snapshot.

These are transparency-style mathematical proofs, not signatures or trusted timestamps: an inclusion proof shows the event is a leaf of the tree with the trusted root, and a consistency proof shows the old tree is a prefix of the new tree. Roots must come from an independently trusted channel; if an actor can rewrite both the local journal and all saved roots, the proofs will agree with the rewritten history. See [docs/FORMAT.md](docs/FORMAT.md) for the exact JSON formats.

### `NO_COLOR` — disable ANSI color output

The terminal theme respects the [NO_COLOR convention](https://no-color.org/):

```bash
NO_COLOR=1 casebook show CASE-002
```

## End-to-end investigation example

The following is a self-contained workflow using the synthetic bundle included in the repository. Run it from the repository root after installing CASEBOOK.

```bash
# Create a case
casebook init LAB-001 \
  --title "Synthetic Evidence Handling Exercise" \
  --analyst "training-analyst" \
  --description "Demonstration using repository-provided synthetic data"

# Import the included sample bundle
casebook add LAB-001 examples/casebook-demo-bundle.zip \
  --source "CASEBOOK repository example" \
  --note "Synthetic training data; not a real incident"

# Record a note
casebook note LAB-001 \
  --kind context \
  --text "The supplied artifacts are synthetic and are used to demonstrate case handling."

# Record a finding (use an evidence ID printed by the add command)
casebook finding add LAB-001 \
  --title "Demonstration artifact recorded" \
  --severity info \
  --status resolved \
  --description "The sample bundle was imported and recorded for workflow demonstration." \
  --evidence EVD-0001

# Inspect, verify and export
casebook show LAB-001
casebook timeline LAB-001
casebook verify LAB-001
casebook analyze LAB-001 --strict
casebook report LAB-001 --format html
casebook digest LAB-001 --out ../LAB-001.digest.json
casebook merkle show LAB-001 --out ../LAB-001.merkle.json
casebook doctor LAB-001
```

If the generated evidence ID is not `EVD-0001`, replace it with the actual ID shown by the import command. The sample data is synthetic and must not be interpreted as proof of real activity.

## Case directory layout

A newly created case starts with this structure. Files and records are added as the investigation proceeds.

```text
CASE-001/
├── case.json                       # Case ID, title, schema and initialization metadata
├── README.md                       # Case-specific notes and reminders
├── evidence/
│   ├── index.jsonl                 # Register of original evidence items
│   ├── originals/                  # Preserved input files and ZIP archives
│   └── derived/
│       └── EVD-0001/                # Accepted ZIP members associated with an item
├── findings/
│   └── findings.jsonl              # Analyst-authored findings
├── timeline/
│   └── events.jsonl                # Analyst notes and event-time annotations
├── audit/
│   └── events.jsonl                # Hash-chained local operation journal
└── reports/                        # Exported HTML, Markdown or JSON reports
```

JSON Lines means each line is a complete JSON object. Do not edit the index files manually or separately from the audit journal: CASEBOOK is designed to report divergence between these records. An exported digest manifest is intentionally stored outside this directory; it is a separate anchor, not part of the case layout.

## Evidence ZIP format

CASEBOOK expects a conventional ZIP archive containing **regular files in relative directories**. The archive does not need a special manifest to be imported. A suggested exchange layout is:

```text
casebook-bundle.zip
└── casebook-bundle/
    ├── README.md
    ├── manifest.json
    ├── evidence/
    │   ├── tool-export.json
    │   └── extracted-log.txt
    └── notes/
        └── acquisition-context.md
```

### Bundle guidance

- Use a clear root folder and descriptive filenames.
- Include a `README.md` with the source, acquisition method, tool/version and relevant context.
- Use relative paths. Do not add absolute paths or `../` path traversal entries.
- Keep credentials, API keys, tokens, private messages and real personal data out of public examples.
- Prefer regular files. Symbolic links and special entries are rejected.
- Do not include executable setup scripts that ask a recipient to run them.
- Treat `manifest.json` as **untrusted descriptive text**. Version 1.2.0 does not execute it or use it as trusted instructions.
- Keep the original ZIP and its derived files distinct. CASEBOOK preserves the input archive and extracts accepted members into a separate evidence tree.

### ZIP import safety limits in version 1.2.0

| Limit | Default |
|---|---:|
| Compressed archive size | 256 MiB maximum |
| Number of archive members | 2,000 maximum |
| Size of one uncompressed member | 100 MiB maximum |
| Total uncompressed member size | 512 MiB maximum |
| Compression ratio for one member | 200:1 maximum |

The importer also rejects absolute paths, traversal paths, Windows drive-qualified paths, Windows device names and other names that cannot be created safely on Windows (including forbidden characters, control characters, and components ending in a space or dot), duplicate case-insensitive member paths, encrypted members, symbolic links and special-file entries. These safeguards reduce common archive extraction risks; they do **not** prove that every malicious archive is harmless. Do not import archives from untrusted sources into an important case without appropriate isolation and backups.

## Integrity verification explained

`casebook verify CASE` checks several related records, not just a single hash:

1. **Original evidence:** checks recorded file size and SHA-256 against the bytes stored under `evidence/originals/`.
2. **Derived evidence:** checks the accepted members extracted from ZIP files.
3. **Unregistered files:** checks for unexpected files or symbolic links in locations that CASEBOOK is expected to manage.
4. **Index parity:** checks that evidence, note and finding indexes correspond to the records embedded in audit events.
5. **Audit chain:** checks sequence numbers, previous-event links and recomputed event digests.
6. **Case metadata:** checks selected initialization metadata against the initial audit record.
7. **External digest manifest (optional):** `casebook digest --verify` compares a separately stored snapshot with the current case and its audit-chain prefix.
8. **Change and consistency review (optional):** `casebook delta --since` checks anchored-prefix continuity and lists changes; `casebook analyze` adds cross-reference and timeline checks.
9. **Merkle proofs (optional):** `casebook merkle` commits to the ordered audit journal; inclusion and consistency proofs are verified offline against independently trusted roots.

The verifier also flags unexpected files, directories or symbolic links inside the `evidence/originals/`, `evidence/derived/`, `findings/`, `timeline/` and `audit/` locations, and reports unreadable data paths as issues instead of crashing.

### What a passing result means

A passing result means the records CASEBOOK knows about are mutually consistent with the hashes and structure it verifies at that time. It does **not** prove provenance, authorship, original creation time, factual accuracy, absence of malware, or legal admissibility. An attacker who can rewrite the full local case may be able to replace records and recompute hashes.

For stronger preservation, export a final digest manifest with `casebook digest CASE --out FILE`, keep it outside the case directory in a trusted location, restrict write access, use protected or immutable storage where appropriate, and document acquisition and transfer procedures separately. The manifest is not digitally signed; it is an external record of the local snapshot.

## Reports

CASEBOOK supports three report data formats, with `md` as an alias for Markdown:

| Format | Intended use |
|---|---|
| HTML | A standalone, human-readable report for review in a browser. It does not require hosted fonts, scripts or remote assets. |
| Markdown | A text-based report suitable for repositories, notes, review and version-controlled documentation. |
| JSON | Structured report data for downstream processing or custom tooling. |

The report contains the case summary, evidence register, findings, timeline/audit context and an integrity summary. If an index cannot be parsed, the report still records the readable data, lists the collection problem and reports the integrity failure instead of aborting. Default report names include microsecond precision and a collision suffix, so multiple reports created in quick succession do not overwrite or block each other. Markdown output escapes table cells and headings so untrusted text cannot break the table layout. Reports cannot be written into protected case data directories (`evidence/`, `audit/`, `findings/`, `timeline/`) or to symbolic-link destinations; failed writes remove partial files. Review the report before sharing it because it may contain confidential investigation details. Generated reports are not digitally signed.

## Security model and limitations

### Design protections

- No evidence file is executed by CASEBOOK.
- ZIP extraction validates paths and entry types, applies size and compression-ratio limits, and stages accepted members before adding them to the case.
- Evidence files are copied and hashed; mismatched source/stored digests prevent the evidence record from being committed.
- Report rendering escapes untrusted text in HTML and Markdown output.
- Existing report destinations are not silently overwritten. Report outputs are refused inside protected case data directories and at symbolic-link destinations.
- Digest manifests must be written outside the case directory, are created exclusively and are never silently overwritten. Export does not modify evidence or indexes; it records the export as an audit event. Verification, `delta`, `analyze`, and Merkle verification never write to the case.
- Report, digest and Merkle artifact writes clean up partial files if a write fails; Merkle artifact verification rejects oversized or symbolic-link inputs.
- Merkle inclusion and consistency proofs are checked offline against verifier-supplied roots and are explicitly documented as proofs relative to trusted roots, not signatures.
- The program does not make network requests or send telemetry.

### Trust boundaries

| Component | Trust assumption and caution |
|---|---|
| Input files and ZIP members | Untrusted. Import does not make their content safe to open in another application. |
| Case directory | Local data, not encrypted by CASEBOOK. Protect it with OS permissions and full-disk encryption as appropriate. |
| Audit journal | Hash-chained but not signed or externally anchored. A sufficiently privileged local actor may rewrite the chain. |
| Analyst notes/findings | Human-authored interpretation. CASEBOOK does not validate whether the interpretation is correct. |
| Reports | Portable exports that may reveal sensitive data. Inspect them before distribution. |
| External digest manifest | A hash snapshot, not a signature or trusted timestamp. Store it outside the case and protect it; anyone who can rewrite both the case and the manifest can make them agree. |
| Merkle snapshots and proofs | Mathematical inclusion/consistency proofs relative to trusted roots. Not signatures, timestamps or proof of factual truth. Root authenticity depends on keeping snapshots/roots outside the case in trusted storage. A proof over a rewritten local journal only agrees with the rewritten state unless an earlier root was kept elsewhere. |

### Responsible-use statement

Use CASEBOOK only with files and data you are authorized to handle. Do not use it to conceal unauthorized access, publish private data, or present a local hash as proof of an artifact's origin. This is a case-recording and integrity helper, not a certification of forensic soundness.

## Testing and development

### Run the test suite

The repository uses Python's built-in `unittest` runner. On a machine with compatible Python packaging tools, create a development environment and install the project in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m compileall -q src tests
python -m unittest discover -s tests -v
```

You can also run the tests from a source checkout without installing the package, by setting the local package path:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On Windows PowerShell, use `$env:PYTHONPATH = "src"` before the unittest command. The normal installed/editable workflow is recommended for development.

### Test coverage areas

The 88 test methods in the current suite cover:

- case initialization and expected directory structure;
- original file copying, hashing and evidence ID assignment;
- missing input and symbolic-link input rejection;
- safe ZIP extraction, bad archives, path traversal and Windows drive paths;
- duplicate members, symlink members, compression ratio and path-prefix collisions;
- evidence, derived-file, metadata, index and audit tampering detection;
- note ordering, finding validation and evidence links;
- report generation, output collision handling and HTML escaping;
- report generation from damaged indexes, unique default filenames and defensive numeric rendering;
- Windows-safe archive and evidence names, highest-ID record allocation and durable JSONL appends;
- external digest export/verification, manifest tampering and truncated audit-anchor detection;
- delta comparison for unchanged, append-only and diverged states, removed/changed records and tampered manifests;
- consistency analysis for future note times, duplicate digests, dangling evidence links and integrity failures, including strict mode;
- Merkle snapshots, inclusion proofs by sequence/evidence/finding/note, optional artifact checks, Consistency proofs across tree sizes and from an empty snapshot, and rejection of tampered, wrong-case or diverged proofs;
- timestamp validation/normalization, mixed-offset timeline sorting, stricter protected-output directories, symlink/partial-write cleanup, Markdown escaping and doctor terminal reporting;
- CLI command workflows, expected errors, banner output, non-UTF-8 console fallback and integrity verification.

**Last local test run recorded for this README:** `88 tests`, all passed using `PYTHONPATH=src python3 -m unittest discover -s tests -v`. This is a local result for the current code checkout, not a claim that a remote GitHub Actions workflow has already passed on every matrix combination.

### Continuous integration

The workflow in [`.github/workflows/tests.yml`](.github/workflows/tests.yml) is configured for:

- Operating systems: Ubuntu, Windows and macOS runners.
- Python versions: 3.10, 3.11, 3.12 and 3.13.
- Editable install, syntax compilation, the `unittest` suite, the module version entry point, and smoke tests for digest export/verification, Merkle proofs, `delta`, and `analyze`.

Check the [Actions tab](https://github.com/raxwqx/CASEBOOK/actions) for the latest remote run status.

## Architecture

```text
casebook CLI (argparse)
│
├── ui.py          terminal banner, theme, panels and status messages
├── core.py        case lifecycle, evidence records, notes, findings and verification
├── archive.py     ZIP validation, extraction limits and derived-file hashes
├── integrity.py   SHA-256 helpers, JSONL records and audit hash chain
├── digest.py      external read-only digest manifests, verification and delta comparison
├── merkle.py      audit-journal Merkle snapshots, inclusion and consistency proofs
├── analyze.py     read-only consistency, timeline and cross-reference checks
└── reports.py     HTML, Markdown and JSON renderers
```

### Design principles

- **Offline by default:** no network-facing features or telemetry.
- **Standard-library runtime:** no third-party runtime dependencies.
- **Preserve originals:** keep original inputs separate from derived extraction results.
- **Explicit provenance context:** capture source and acquisition notes supplied by the analyst.
- **Fail closed for unsafe archive structures:** reject known dangerous entry patterns and configured resource-limit violations.
- **Human interpretation remains explicit:** observations, findings and automated integrity checks are distinct concepts.
- **Portable data:** UTF-8 JSON/JSONL storage and reports suitable for offline review.
- **External anchoring stays explicit:** digest manifests and Merkle snapshots are opt-in, stored outside the case and never described as signatures or trusted timestamps. Merkle proofs are verified only against independently trusted roots.

More detail: [Architecture](docs/ARCHITECTURE.md) · [Case and ZIP formats](docs/FORMAT.md) · [Methodology](docs/METHODOLOGY.md) · [Security policy](SECURITY.md)

## Supported environments

| Environment | Status |
|---|---|
| Kali Linux / Debian-based Linux | Intended and suitable for terminal use with Python 3.10+ |
| Other Linux distributions | Expected to work with compatible Python; not individually certified here |
| macOS | Included in the configured CI matrix |
| Windows | Included in the configured CI matrix; use PowerShell examples for virtual environments |

CASEBOOK is a console application. Terminal support for Unicode and ANSI color varies; `casebook doctor` reports whether the Unicode theme or ASCII fallback is active, and color can be disabled with `NO_COLOR=1`.

## Troubleshooting

### `casebook: command not found`

- If installed with `pipx`, run `pipx ensurepath` and open a new terminal.
- Confirm the install: `pipx list`.
- For source-only use, run `./casebook --help` from the project root.

### `ModuleNotFoundError: No module named 'casebook'` while running tests

Install the package into your active development environment with `python -m pip install -e .`, or run the tests with `PYTHONPATH=src` from the repository root. Ensure that you activated the intended virtual environment first.

### A ZIP import is rejected

Review the error and the bundle structure. CASEBOOK deliberately rejects absolute/traversal paths, duplicate names, symlinks and special entries, encrypted members, and archives that exceed limits. Repackage only files you are authorized to process into a conventional ZIP of regular files and try again. Do not disable checks just to force an import.

### `casebook verify` fails

Preserve the current case directory before investigating. Review the listed issue, confirm whether files or JSONL records have changed, and compare against any separately stored trusted digest or backup. CASEBOOK does not automatically repair an evidence record because silent repair could obscure what happened.

### The report exists already

CASEBOOK avoids overwriting an existing report. Choose a new path with `--out`, or move the previous report aside after you have preserved any version you need. Default report names are unique, so simply rerunning `casebook report` without `--out` creates a new file.

### `casebook digest --verify` fails

Preserve both the case and the stored manifest. Read each reported problem: changed evidence bytes, a modified index, a rewritten manifest or a truncated audit journal all produce a failed result. Do not edit the manifest to make verification pass. Compare against trusted backups and, if the current case state is the one you intend to anchor, export a new manifest after documenting why the earlier snapshot no longer applies. Exporting a manifest into the case directory is intentionally rejected; choose a path outside the case.

### `casebook delta` or `casebook analyze` reports problems

For `delta`, preserve the case and manifest and compare against trusted backups; a non-append-only change or broken anchored prefix requires investigation. For `analyze`, review each observation code and message: errors indicate broken integrity or invalid/dangling references, while warnings are advisory timeline or metadata contradictions that `--strict` turns into a failure. Analysis never repairs records.

### `casebook merkle verify` or `verify-extend` fails

Confirm that you supplied the exact trusted roots (64 hex characters) from your separate trusted snapshot, not the root printed by the proof file alone. Check that the proof file has not been edited, that `--artifact` points to the exact original bytes (not a symlink), that the proof belongs to the same case and that the journal was not truncated or rewritten before the anchored prefix. A consistency failure means the new journal is not an append-only extension of the trusted old root; preserve both states and investigate. Root authenticity depends on your trusted copy of the root.

## Roadmap and status

**Current release line: 1.2.0.** The implemented baseline includes local case management, evidence hashing, defensive ZIP import, notes/timeline, findings, integrity checks, report export, external digest manifests with delta review, Merkle transparency snapshots with offline inclusion/consistency proofs, and read-only consistency analysis.

Possible future directions, subject to design and tests, include signed digest manifests, schema migration helpers and explicitly versioned adapters for known tool-output formats. These are ideas, **not features promised by the current release**. CASEBOOK does not currently provide native parsers for SPECTRA, ORBIT, TIDEWATCH or other tools; their output must be handled as files using the supported import workflow unless a verified adapter is added in a future version.

## Contributing, security reports and license

Contributions are welcome when they improve correctness, usability or safety and include tests. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Please never submit live incident evidence, real personal information, captured credentials, API keys or tokens.

For vulnerability reports, follow [SECURITY.md](SECURITY.md). Avoid publishing exploitable details before a fix is available.

Released under the [MIT License](LICENSE).

---

<a id="turkce"></a>

# 🇹🇷 Türkçe

## İçindekiler

- [CASEBOOK nedir?](#casebook-nedir)
- [Kimler için tasarlandı?](#kimler-icin-tasarlandi)
- [Özellikler](#ozellikler)
- [CASEBOOK ne yapmaz?](#casebook-ne-yapmaz)
- [Hızlı başlangıç](#hizli-baslangic)
- [Kurulum](#kurulum)
- [Komut kataloğu](#komut-katalogu)
- [Baştan sona örnek inceleme](#bastan-sona-ornek-inceleme)
- [Vaka klasörü yapısı](#vaka-klasoru-yapisi)
- [Delil ZIP biçimi](#delil-zip-bicimi)
- [Bütünlük doğrulaması nasıl çalışır?](#butunluk-dogrulamasi-nasil-calisir)
- [Raporlar](#raporlar)
- [Güvenlik modeli ve sınırlamalar](#guvenlik-modeli-ve-sinirlamalar)
- [Testler ve geliştirme](#testler-ve-gelistirme)
- [Mimari](#mimari)
- [Sorun giderme](#sorun-giderme)
- [Sürüm durumu ve yol haritası](#surum-durumu-ve-yol-haritasi)
- [Katkı, güvenlik bildirimi ve lisans](#katki-guvenlik-bildirimi-ve-lisans)

<a id="casebook-nedir"></a>

## CASEBOOK nedir?

CASEBOOK, dijital adli bilişim ve olay müdahalesi (DFIR) çalışmaları için tasarlanmış, **öncelikle çevrimdışı çalışan yerel bir vaka ve delil bütünlüğü yardımcısıdır**. Orijinal dosyaları, türetilmiş dosyaları, edinim bağlamını, analist notlarını, bulguları, zaman çizelgesini, denetim günlüğünü ve raporları tek bir standart klasör yapısında toplar; tamamlanan bir vakanın harici olarak sabitlenebilmesi için salt-okunur bir özet manifestosu da dışa aktarabilir. **Merkle şeffaflık kanıtları** bir denetim olayının güvenilen bir köke ait olduğunu ve yeni günlüğün eski kayıtlı bir günlüğü kapsadığını gösterir; **delta** ve **analyze** komutları salt-okunur değişiklik incelemesi ve mantıksal tutarlılık denetimi ekler.

Uzman analiz araçlarının **yerine geçmek için değil, onların yanında çalışmak için** tasarlanmıştır. Örneğin bir ağ analiz aracı veya günlük inceleme aracından alınan JSON/metin çıktısını CASEBOOK'a delil olarak ekleyebilir, kaynağını kaydedebilir ve bulgunun yorumunu belgeleyebilirsin. CASEBOOK kayıtları düzenler ve bütünlüklerini denetler; dosyayı üreten analiz motorunun yerini almaz.

### İş akışı

```text
VAKA OLUŞTUR
    ↓
DOSYA VEYA ZIP PAKETİ EKLE
    ↓
ORİJİNALİ KORU + SHA-256 HESAPLA
    ↓
NOTLARI, OLAYLARI VE BULGULARI KAYDET
    ↓
DOSYALARI, İNDEKSLERİ VE DENETİM ZİNCİRİNİ DOĞRULA
    ↓
ÇAPRAZ BAŞVURULARI VE ZAMAN ÇİZELGESİ TUTARLILIĞINI ANALİZ ET
    ↓
HTML / MARKDOWN / JSON RAPORU ÜRET
    ↓
HARİCİ SHA-256 ÖZET MANİFESTOSU DIŞA AKTAR (İSTEĞE BAĞLI)
    ↓
MERKLE ANLIK GÖRÜNTÜSÜ KAYDET / DAHİL OLMA VE TUTARLILIK KANITLA (İSTEĞE BAĞLI)
```

<a id="kimler-icin-tasarlandi"></a>

## Kimler için tasarlandı?

- **Öğrenciler ve laboratuvar kullanıcıları:** Tekrarlanabilir, sentetik inceleme senaryoları hazırlamak için.
- **Siber güvenlik analistleri:** Dosyaları, gözlemleri ve araç çıktılarıyla ilişkili bulguları yerelde düzenlemek için.
- **DFIR uygulayıcıları:** Kaynak dosyalar ile çıkarılmış/türetilmiş dosyaları ve analist yorumlarını birbirinden ayırmak için.
- **Güvenlik aracı geliştiricileri:** Kendi analiz araçlarından alınan çıktıları vaka kaydına dönüştürmek için.

Yalnızca işlemeye yetkili olduğun dosyaları kullan. Gösterim ve testlerde sentetik verileri tercih et.

<a id="ozellikler"></a>

## Özellikler

| Özellik | Pratikte ne sağlar? |
|---|---|
| Düzenli vaka yapısı | Vaka metadatası, orijinal deliller, türetilmiş deliller, bulgular, notlar, denetim kayıtları ve raporları ayrı tutar. |
| Orijinal dosyayı koruma | Girdi dosyasını vakaya kopyalar. Kaynak ve kopya için SHA-256 hesaplar; özetler uyuşmazsa kaydı tamamlamaz. |
| SHA-256 envanteri | Deliller ve kabul edilen ZIP üyeleri için hash ve bayt cinsinden boyut kaydeder. |
| Savunmacı ZIP içe aktarma | Güvensiz yolları, sembolik bağlantıları/özel dosyaları, yinelenen yolları, şifreli üyeleri ve belirlenen kaynak sınırlarını aşan arşivleri reddeder. |
| Türetilmiş deliller | Kabul edilen ZIP üyelerini ayrı bir klasöre çıkarır ve orijinal ZIP'i korur. |
| İncelenebilir kayıtlar | JSON ve JSON Lines (`.jsonl`) verileri metin olarak okunabilir tutar. |
| Hash zincirli denetim günlüğü | Her olay önceki olayla bağlantılı bir özet taşır; doğrulama sıralamayı ve bağlantıları kontrol eder. |
| Notlar ve zaman çizelgesi | Analist notlarını türü ve UTC'ye normalize edilmiş olay zamanı ile kaydeder. |
| Delille ilişkilendirilen bulgular | Önem derecesi, durum, açıklama ve mevcut delil kimlikleriyle ilişkilendirilmiş analist bulguları tutar. |
| Taşınabilir raporlar | Bağımsız HTML, Markdown veya JSON raporları oluşturur; var olan dosyaların üzerine sessizce yazmaz ve aynı saniyede üretilen varsayılan dosya adları benzersiz kalır. |
| Harici özet manifestosu | Vaka metadatası, delil hash'leri, türetilmiş üyeler, bulgular, notlar ve denetim zinciri başının salt-okunur anlık görüntüsünü dışa aktarır. `casebook digest --verify`, saklanan manifestoyu vakayı değiştirmeden mevcut durumla karşılaştırır. |
| Delta incelemesi | `casebook delta CASE --since MANIFEST`, saklanan özet manifestosundan bu yana eklemeleri, çıkarmaları, değişen kayıtları ve vaka metadatası farklarını özetler; sabitlenen denetim zinciri önekinin hâlâ sağlam olduğunu doğrular. |
| Tutarlılık analizi | `casebook analyze CASE [--strict]`, salt-okunur çapraz başvuru ve zaman çizelgesi denetimleri yapar: bilinmeyen delil başvuruları, bağlı delil edinilmeden önce tarihlenmiş bulgular, yinelenen kimlikler veya özetler, eksik/geçersiz zaman damgaları, saat geriye akışları ve daha fazlası. |
| Merkle şeffaflık kanıtları | `casebook merkle`, sıralı denetim günlüğü üzerinde belirlenimci SHA-256 Merkle kökleri kurar; tek bir olay için sıkıştırılmış dahil olma kanıtı ve kayıtlı bir anlık görüntüyü genişleten tutarlılık kanıtı üretir, ikisini de güvenilen köklere karşı çevrimdışı doğrular. Dahil olma doğrulaması, kanıtlanan olayda kayıtlı özetle bir dosyayı yeniden hash'leyerek de karşılaştırabilir. |
| Yerel çalışma | CASEBOOK ağ isteği, telemetri, kullanıcı hesabı, uzak API veya üçüncü taraf çalışma zamanı bağımlılığı kullanmaz. |
| Test ve CI altyapısı | Python'ın yerleşik `unittest` testlerini ve Linux/macOS/Windows için yapılandırılmış GitHub Actions matrisini içerir. |

<a id="casebook-ne-yapmaz"></a>

## CASEBOOK ne yapmaz?

CASEBOOK'in kapsamı bilerek sınırlı tutulmuştur. Program:

- canlı bellek, disk imajı veya uçucu sistem durumu edinmez;
- PCAP/PCAPNG ayrıştırmaz, canlı ağ denetlemez, port taramaz veya keşif (reconnaissance) yapmaz;
- hesaplara giriş yapmaz, posta kutularına erişmez, verilerin şifresini çözmez veya erişim denetimlerini aşmaz;
- delil olarak içe aktarılan dosyaları çalıştırmaz;
- bir dosyayı otomatik olarak zararlı ilan etmez veya olayın ne olduğunu kendiliğinden belirlemez;
- dosyanın sahibini, gerçek oluşturulma zamanını, içeriğinin doğruluğunu veya hukuki geçerliliğini kanıtlamaz;
- vakayı dijital olarak imzalamaz, güvenilir zaman damgası sağlamaz, vaka klasörünü şifrelemez veya adli geçerlilik garantisi vermez;
- Merkle köklerini kendi başına doğrulamaz: bir kanıt yalnızca ayrı bir güvenilir kanaldan elde edilen köklere göre anlam taşır.

Edinim ve teknik analiz için amaca uygun araçlar kullan. Gerektiğinde aracın adını, sürümünü, kaynağını, yöntemini ve ilgili bağlamı analist notlarına kaydet.

<a id="hizli-baslangic"></a>

## Hızlı başlangıç

Aşağıdaki komutlar CASEBOOK kurulu olduğunu ve `casebook` komutunun `PATH` içinde bulunduğunu varsayar.

```bash
# 1. Bir vaka oluştur
casebook init CASE-001 --title "Egitim Laboratuvari" --analyst "analist-adi"

# 2. Depoyla gelen sentetik demo paketini ekle
casebook add CASE-001 examples/casebook-demo-bundle.zip \
  --source "CASEBOOK sentetik demo" \
  --note "Eğitim amacıyla hazırlanmış sentetik veri; gerçek olay delili değildir"

# 3. Kayıtlı bütünlüğü denetle
casebook verify CASE-001

# 4. Bağımsız HTML raporu oluştur
casebook report CASE-001 --format html

# 5. Vaka özetini ve zaman çizelgesini incele
casebook show CASE-001
casebook timeline CASE-001

# 6. Vaka anlık görüntüsünü vaka klasörü dışında sabitle
casebook digest CASE-001 --out ../CASE-001.digest.json
casebook digest CASE-001 --verify ../CASE-001.digest.json

# 7. Tutarlılığı incele ve Merkle şeffaflık anlık görüntüsünü kaydet
casebook analyze CASE-001 --strict
casebook merkle show CASE-001 --out ../CASE-001.merkle.json
```

`--out` verilmediyse HTML raporu vakanın `reports/` klasörüne kaydedilir. Raporlar dosya adlarını, gözlemleri, bulguları ve hassas inceleme ayrıntılarını içerebilir; paylaşmadan önce kontrol et. Dışa aktarılan özet manifestosu vaka klasörünün dışında olmalıdır; Merkle kanıt dosyalarını da vaka dışında saklamak önerilir.

### Alternatif: vaka klasörüne girerek kullan

```bash
casebook init CASE-001 --title "Egitim Laboratuvari"
cd CASE-001
casebook add . ../examples/casebook-demo-bundle.zip --source "sentetik demo"
casebook verify .
casebook report . --format html
casebook digest . --out ../CASE-001.digest.json
```

Bu örnekte `CASE-001/` klasörü ile `examples/` klasörünün proje dizini altında kardeş klasörler olduğu varsayılır.

<a id="kurulum"></a>

## Kurulum

### Gereksinimler

- Python **3.10 veya daha yeni bir sürüm**.
- Uyumlu Python kurulumuna sahip Linux, macOS veya Windows.
- Üçüncü taraf **çalışma zamanı** paketi gerekmez.
- Geliştirme sırasında proje düzenlenebilir (editable) kurulumla yüklenir ve testler Python'ın yerleşik `unittest` çerçevesini kullanır. Kaynaktan kurulum/paket oluşturma için `pip` ve `setuptools` gibi standart paketleme araçları gerekebilir.

### Seçenek A: `pipx` ile kısa bir genel komut kur (Kali Linux için önerilir)

Kali veya Debian tabanlı sistemde:

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
```

`pipx ensurepath` `PATH` ayarını değiştirdiğini söylerse yeni bir terminal aç. `pyproject.toml` dosyasının bulunduğu proje dizinine geç ve yükle:

```bash
cd /path/to/CASEBOOK
pipx install .
casebook --version
casebook
```

Kullanacağın komutun adı `casebook`, Python dağıtım paketinin adı ise `casebook-dfir` olarak tanımlanmıştır.

Yerel kaynak kodunda değişiklik yaptıktan sonra yeniden kurmak için:

```bash
pipx reinstall casebook-dfir
```

Kaldırmak için:

```bash
pipx uninstall casebook-dfir
```

### Seçenek B: sanal ortama kur

Proje klasörüne özel kurulum veya geliştirme ortamı istediğinde bunu kullan.

**Linux / macOS:**

```bash
cd /path/to/CASEBOOK
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
casebook --version
casebook
```

**Windows PowerShell:**

```powershell
cd C:\path\to\CASEBOOK
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
casebook --version
casebook
```

### Seçenek C: kaynak kodundan doğrudan çalıştır

Bu yöntem paket yüklemeden, depodaki başlatıcıyı kullanır:

```bash
cd /path/to/CASEBOOK
./casebook --help
./casebook --version
```

Başlatıcı yerel `src/` klasörü için `PYTHONPATH` ayarlar ve `python3 -m casebook` komutunu çağırır.

### Kurulumu doğrula

```bash
casebook --version
casebook --help
casebook doctor
```

`doctor`, Python çalışma zamanını ve temel yerel ortam kontrollerini raporlar. Bir vaka yolu verirsen o vakanın bütünlüğünü de kontrol eder:

```bash
casebook doctor CASE-001
```

<a id="komut-katalogu"></a>

## Komut kataloğu

Kurulu sürümdeki tam seçenekleri görmek için `casebook --help` komutunu çalıştır. Aşağıdaki tablo 1.2.0 sürümünde uygulanan komutları açıklar.

| Komut | Amacı |
|---|---|
| `casebook` | Terminal başlığını ve hızlı başlangıç örneklerini gösterir. |
| `casebook --version` | CASEBOOK sürümünü gösterir. |
| `casebook --help` | Komutları ve seçenekleri listeler. |
| `casebook init PATH [--title TEXT] [--analyst NAME] [--description TEXT]` | Yeni bir vaka klasörü oluşturur. Hedefte önceden vaka verisi bulunmamalıdır. |
| `casebook add CASE FILE [--source TEXT] [--note TEXT]` | Dosyayı kaydeder veya ZIP arşivini güvenli biçimde içe aktarır. |
| `casebook show [CASE]` | Vaka metadatasını ve kayıt sayılarını gösterir. Varsayılan yol geçerli klasördür. |
| `casebook verify [CASE]` | Delilleri, türetilmiş üyeleri, indeksleri, vaka metadatasını ve denetim zincirini doğrular. Varsayılan `.` olur. |
| `casebook note [CASE] --text TEXT [--kind KIND] [--when ISO-8601]` | Analist notu ekler. Türler: `observation`, `action`, `decision`, `question`, `context`. |
| `casebook timeline [CASE]` | Vaka zaman çizelgesini gösterir. |
| `casebook finding add [CASE] --title TEXT --severity LEVEL --description TEXT [--status STATUS] [--evidence EVD-ID]...` | İsteğe bağlı olarak mevcut delil kimliklerine bağlanan bir bulgu ekler. |
| `casebook report [CASE] [--format html\|markdown\|md\|json] [--out PATH]` | Rapor üretir. Varsayılan biçim `html` olur. |
| `casebook digest [CASE] --out FILE` | Salt-okunur SHA-256 özet manifestosu dışa aktarır. Hedef dosya önceden var olmamalıdır. |
| `casebook digest [CASE] --verify FILE` | Saklanan özet manifestosunu vakayı değiştirmeden mevcut durumla doğrular. |
| `casebook delta [CASE] --since FILE` | Mevcut vakayı saklanan özet manifestosuyla karşılaştırır; eklemeleri, çıkarmaları, değişiklikleri ve denetim öneki sürekliliğini raporlar. |
| `casebook analyze [CASE] [--strict]` | Salt-okunur tutarlılık, zaman çizelgesi ve çapraz başvuru denetimleri çalıştırır. `--strict` uyarılarda da başarısız döner. |
| `casebook merkle show [CASE] [--out SNAPSHOT]` | Denetim günlüğü için belirlenimci bir Merkle kök anlık görüntüsü hesaplar ve isteğe bağlı kaydeder. |
| `casebook merkle proof [CASE] (--sequence N \| --evidence EVD-ID \| --finding FND-ID \| --note NOTE-ID) [--out FILE]` | Tek bir denetim olayı için dahil olma kanıtı oluşturur. |
| `casebook merkle verify FILE --root HEX [--artifact FILE]` | Dahil olma kanıtını güvenilen bir köke karşı çevrimdışı doğrular; isteğe bağlı olarak bir dosyanın SHA-256 ve boyutunu denetler. |
| `casebook merkle extend [CASE] --since SNAPSHOT [--out FILE]` | Mevcut denetim günlüğünün kayıtlı anlık görüntüyü genişlettiğini gösteren tutarlılık kanıtı oluşturur. |
| `casebook merkle verify-extend FILE --old-root HEX --new-root HEX` | Tutarlılık kanıtını güvenilen eski ve yeni köklere karşı çevrimdışı doğrular. |
| `casebook doctor [CASE]` | Yerel ortamı ve terminal gösterimini denetler; vaka yolu verilirse bütünlüğü ve rapor klasörü yazılabilirliğini de kontrol eder. |

### `init` — vaka oluşturma

```bash
casebook init CASE-002 \
  --title "Kimlik Dogrulama Gunlugu Incelemesi" \
  --analyst "styx" \
  --description "Sentetik günlük dışa aktarımlarıyla kontrollü laboratuvar çalışması"
```

Yeni ve boş bir hedef klasör kullan. CASEBOOK standart klasörleri oluşturur ve başlangıç olayını denetim günlüğüne kaydeder.

### `add` — delili koruma

```bash
casebook add CASE-002 ./auth-events.json \
  --source "izole laboratuvar VM" \
  --note "Senaryo tamamlandıktan sonra dışa aktarıldı"

casebook add CASE-002 ./evidence-bundle.zip \
  --source "izinli eğitim paketi" \
  --note "Yalnızca sentetik örnekler içerir"
```

`FILE` normal bir dosya veya ZIP olabilir. CASEBOOK girdiyi orijinal delil olarak saklar, boyutunu ve SHA-256 özetini kaydeder. ZIP için orijinal arşiv korunur; kabul edilen normal dosyalar ayrı bir türetilmiş delil konumuna çıkarılır ve kaydedilir. Delil kimliklerini CASEBOOK üretir; bulgu eklerken `casebook add` çıktısındaki kimliği kullan.

### `note` — gözlem veya işlemi kaydetme

```bash
casebook note CASE-002 \
  --kind observation \
  --text "Verilen sentetik günlükte tekrarlanan kimlik doğrulama hataları var" \
  --when 2026-10-22T12:30:00Z
```

`--when` ISO-8601 biçimini kabul eder. Zaman dilimi belirtilmemiş değer mevcut uygulamada UTC kabul edilir; zaman dilimi belirtilen değer UTC'ye dönüştürülür. `--when` verilmezse o anki UTC zamanı kaydedilir. Gözlemlediğin şeyi, çıkardığın yorumdan ayrı tut.

### `finding add` — yorumu bulgu olarak belgeleme

```bash
casebook finding add CASE-002 \
  --title "Tekrarlanan kimlik doğrulama hataları" \
  --severity medium \
  --status in_review \
  --description "Sentetik veride gözlendi; çevresindeki olaylarla doğrulanmalı." \
  --evidence EVD-0001
```

Önem derecesi `info`, `low`, `medium`, `high` veya `critical` olmalıdır. Durum `open`, `in_review`, `resolved` veya `false_positive` olabilir. Birden fazla mevcut delili ilişkilendirmek için `--evidence EVD-ID` seçeneğini tekrarla. Önem derecesi ve durum analistin belirlediği etiketlerdir, otomatik hüküm değildir.

### `verify` — kayıtlı bütünlüğü doğrulama

```bash
casebook verify CASE-002
```

Doğrulayıcı tek bir hash'e değil, uygulamanın tuttuğu ilişkili kayıtlara bakar. Dosya boyutları ve hash'ler, türetilmiş üyeler, indeks-denetim günlüğü tutarlılığı, başlangıç metadatası ve yerel denetim zinciri kontrol edilir. Başarısız bir kontrol araştırılmalıdır; doğrulama delili sessizce onarmaz.

### `report` — taşınabilir rapor oluşturma

```bash
casebook report CASE-002 --format html
casebook report CASE-002 --format markdown --out ./case-002-report.md
casebook report CASE-002 --format json --out ./case-002-report.json
```

Desteklenen biçimler `html`, `markdown`, `md` kısaltması ve `json` olur. `--out` verilmezse vaka içindeki `reports/` klasöründe benzersiz bir dosya adı seçilir; ad mikrosaniye hassasiyeti ve gerektiğinde çakışma eki içerir. Var olan hedef dosyanın üzerine yazılmaz. Bütünlük sorunu varsa, bir indeks dosyası hasarlı olsa bile rapor üretilebilir: rapor hatayı işaretler, toplama sorununu listeler ve okunabilen kayıtları korur. Komut sıfır dışı çıkış kodu döndürür ve raporda uyarı bulunur. Kullanımdan önce raporu incele.

### `digest` — tamamlanan vakayı harici olarak sabitleme

```bash
casebook digest CASE-002 --out ../CASE-002.digest.json
casebook digest CASE-002 --verify ../CASE-002.digest.json
```

`--out`, vaka metadatasını, delil kayıtlarını, türetilmiş üyeleri, bulguları, notları ve mevcut denetim zinciri başını içeren yeni ve salt-okunur bir JSON manifestosu yazar, ardından bu anlık görüntünün hash'ini hesaplar. Dışa aktarma var olan bir dosyanın üzerine yazmaz, vaka klasörü içindeki hedefleri reddeder ve işlemi denetim günlüğüne kaydeder.

`--verify` salt-okunur çalışır. Manifestoyu yeniden hash'ler, kaydedilen her anlık görüntü bölümünü mevcut vakayla karşılaştırır, mevcut vaka bütünlüğünü yeniden denetler ve sabitlenen denetim zinciri önekinin hâlâ mevcut olduğunu doğrular. Vakayı onarmaz, yeniden yazmaz veya vakaya kayıt eklemez. Başarılı sonuç, saklanan manifesto ile mevcut vakanın aynı delil kayıtlarını ve denetim önekini tanımladığı anlamına gelir; dijital imza veya güvenilir zaman damgası eklemez.

Manifestoyu vaka klasörünün dışında sakla. Vaka daha sonra güncellenirse (örneğin yeni bir not eklenirse), eski özet anlık görüntünün artık aynı olmadığını doğru biçimde bildirir. Yeni bir manifestoyu yalnızca yeni durumun sabitlemek istediğin durum olduğuna karar verdikten sonra dışa aktar.

### `delta` — özet manifestosundan bu yana değişiklikleri inceleme

```bash
casebook delta CASE-002 --since ../CASE-002.digest.json
```

`delta` salt-okunur çalışır. Saklanan manifestoyu yeniden doğrular, anlık görüntüsünü mevcut vakayla karşılaştırır ve delil, türetilmiş dosyalar, bulgular, notlar ve vaka metadatası için kayıt sayılarını ve eklenen/çıkarılan/değişen öğeleri yazdırır. Manifestonun sabitlediği denetim zinciri önekinin hâlâ sağlam olup olmadığını da denetler. Çapadan sonra ekleme yapılması yalnızca-ekleme (append-only) sürekliliği olarak raporlanır; önceden kaydedilmiş bir öğeyi çıkarmak veya değiştirmek, sabitlenen öneki bozmak, `verify` hatası veya manifestonun kurcalanması başarısız sonuç (çıkış kodu 2) üretir. Manifestonun kendisini dışa aktarmak bir `digest.exported` denetim olayı ekler; bu nedenle hemen ardından çalıştırılan `delta` yalnızca bu denetim olayı eklemesini gösterebilir.

### `analyze` — mantıksal tutarlılığı denetleme

```bash
casebook analyze CASE-002
casebook analyze CASE-002 --strict
```

`analyze` salt-okunur çalışır ve hash'lerin tek başına ortaya çıkaramayacağı mantıksal sorunlar için `verify` komutunu tamamlar: yinelenen delil/bulgu/not kimlikleri, kayıtsız delile başvuran bulgular, bağlı delil edinilmeden önce oluşturulmuş bulgular, delile bağlanmamış bulgular (bilgilendirme), `event_time` değeri `recorded_at` değerinden sonra olan notlar, eksik veya geçersiz zaman damgaları, `created_at` değerinden önce gelen `updated_at`, geçersiz önem/durum/tür etiketleri, aynı SHA-256 özetine sahip orijinal deliller (bilgilendirme), geriye giden denetim zaman damgaları, tanınmayan denetim eylemleri ve `verify` tarafından bildirilen tüm bütünlük sorunları. Hatalar her iki kipte de başarısız olur; uyarılar yalnızca `--strict` ile başarısız sayılır. Gözlemler analist incelemesi için yol gösterici uyarılardır, otomatik hüküm değildir.

### `merkle` — denetim şeffaflık anlık görüntüleri ve çevrimdışı kanıtlar

```bash
# Anlık görüntüyü hesapla ve kaydet (kök + ağaç boyutu); kökü ayrıca yayımla
casebook merkle show CASE-002 --out ../CASE-002.merkle.json

# Tek bir denetim olayının (sıra numarası veya kayıt kimliğiyle) ağaca dahil olduğunu kanıtla
casebook merkle proof CASE-002 --evidence EVD-0001 --out ../CASE-002.proof.json

# Kanıtı güvenilen köke karşı çevrimdışı doğrula, isteğe bağlı olarak dosyayı yeniden hash'le
casebook merkle verify ../CASE-002.proof.json \
  --root <64-karakterli-hex-kok> \
  --artifact CASE-002/evidence/originals/EVD-0001-....zip

# Yeni olaylar eklendikten sonra yeni günlüğün kayıtlı anlık görüntüyü genişlettiğini kanıtla
casebook merkle extend CASE-002 --since ../CASE-002.merkle.json --out ../CASE-002.consistency.json
casebook merkle verify-extend ../CASE-002.consistency.json \
  --old-root <kayitli-kok> --new-root <guncel-kok>
```

Ağaç, sıralı denetim günlüğü olayları üzerinde alan ayırıcı SHA-256 ile kurulur: `yaprak = SHA-256(0x00 || canonical_json(olay))`, `düğüm = SHA-256(0x01 || sol || sağ)` ve boş kök `SHA-256("")` değeridir. Kanıt dosyaları UTF-8 JSON'dur; dışlayıcı oluşturma ile yazılır, var olan dosyaların üzerine yazmaz ve vakayı değiştirmez. `verify` ve `verify-extend` yalnızca kanıt dosyasını (ve isteğe bağlı dosyayı) ve senin verdiğin kökleri okur; vakaya ihtiyaç duymaz. Kanıt üretimi hash zinciri doğrulamasından geçmeyen günlüğü reddeder; tutarlılık kanıtı üretimi başka bir vakaya ait anlık görüntüyü, daha kısa günlüğü veya önek kökü/başı artık anlık görüntüyle eşleşmeyen günlüğü reddeder.

Bunlar şeffaflık tarzı matematiksel kanıtlardır; imza veya güvenilir zaman damgası değildir: dahil olma kanıtı olayın güvenilen kökün ağacında bir yaprak olduğunu, tutarlılık kanıtı eski ağacın yeni ağacın öneki olduğunu gösterir. Kökler bağımsız ve güvenilir bir kanaldan gelmelidir; yerel günlüğü ve tüm kayıtlı kökleri yeniden yazabilen bir aktör varsa kanıtlar yeniden yazılmış geçmişle uyumlu görünür. Tam JSON biçimleri için [docs/FORMAT.md](docs/FORMAT.md) belgesine bak.

### `NO_COLOR` — ANSI renklerini kapatma

Terminal teması [NO_COLOR yaklaşımına](https://no-color.org/) uyar:

```bash
NO_COLOR=1 casebook show CASE-002
```

<a id="bastan-sona-ornek-inceleme"></a>

## Baştan sona örnek inceleme

Aşağıdaki akış depoda bulunan sentetik paketi kullanır. CASEBOOK kurulduktan sonra komutları proje kök dizininden çalıştır.

```bash
# Vaka oluştur
casebook init LAB-001 \
  --title "Sentetik Delil Isleme Calismasi" \
  --analyst "egitim-analisti" \
  --description "Depoda sağlanan sentetik verilerle gösterim"

# Örnek paketi içe aktar
casebook add LAB-001 examples/casebook-demo-bundle.zip \
  --source "CASEBOOK depo örneği" \
  --note "Sentetik eğitim verisi; gerçek olay değildir"

# Not ekle
casebook note LAB-001 \
  --kind context \
  --text "Sağlanan dosyalar sentetiktir ve iş akışını göstermek amacıyla kullanılır."

# Bir bulgu ekle (add komutunun yazdırdığı delil kimliğini kullan)
casebook finding add LAB-001 \
  --title "Gösterim dosyası kaydedildi" \
  --severity info \
  --status resolved \
  --description "Örnek paket, iş akışını göstermek için içe aktarıldı ve kaydedildi." \
  --evidence EVD-0001

# İncele, doğrula ve raporla
casebook show LAB-001
casebook timeline LAB-001
casebook verify LAB-001
casebook analyze LAB-001 --strict
casebook report LAB-001 --format html
casebook digest LAB-001 --out ../LAB-001.digest.json
casebook merkle show LAB-001 --out ../LAB-001.merkle.json
casebook doctor LAB-001
```

Üretilen delil kimliği `EVD-0001` değilse kendi `add` çıktındaki kimliği kullan. Örnek veriler sentetiktir; gerçek bir faaliyetin kanıtı olarak yorumlanmamalıdır.

<a id="vaka-klasoru-yapisi"></a>

## Vaka klasörü yapısı

Yeni vaka şu yapıyla başlar. Dosyalar ve kayıtlar inceleme ilerledikçe eklenir.

```text
CASE-001/
├── case.json                       # Vaka kimliği, başlık, şema ve başlangıç metadatası
├── README.md                       # Vakaya özel notlar ve hatırlatmalar
├── evidence/
│   ├── index.jsonl                 # Orijinal delil envanteri
│   ├── originals/                  # Korunan kaynak dosyaları ve ZIP arşivleri
│   └── derived/
│       └── EVD-0001/                # Bir delile bağlı kabul edilmiş ZIP üyeleri
├── findings/
│   └── findings.jsonl              # Analist tarafından yazılan bulgular
├── timeline/
│   └── events.jsonl                # Notlar ve olay zamanı kayıtları
├── audit/
│   └── events.jsonl                # Hash zincirli yerel işlem günlüğü
└── reports/                        # HTML, Markdown veya JSON dışa aktarımları
```

JSON Lines biçiminde her satır eksiksiz bir JSON nesnesidir. İndeks dosyalarını denetim günlüğünden bağımsız olarak elle düzenleme; CASEBOOK bu kayıtlar arasındaki uyumsuzluğu bildirmek üzere tasarlanmıştır. Dışa aktarılan özet manifestosu bilinçli olarak bu klasörün dışında saklanır; vaka yapısının parçası değil, ayrı bir çapadır.

<a id="delil-zip-bicimi"></a>

## Delil ZIP biçimi

CASEBOOK, **göreli klasör yollarında normal dosyalar** barındıran standart bir ZIP arşivi bekler. İçe aktarma için özel bir manifest zorunlu değildir. Önerilen paket düzeni:

```text
casebook-bundle.zip
└── casebook-bundle/
    ├── README.md
    ├── manifest.json
    ├── evidence/
    │   ├── tool-export.json
    │   └── extracted-log.txt
    └── notes/
        └── acquisition-context.md
```

### Paket hazırlama önerileri

- Anlamlı bir kök klasör ve açıklayıcı dosya adları kullan.
- Kaynağı, edinim yöntemini, araç/sürüm bilgisini ve bağlamı belirten bir `README.md` ekle.
- Göreli yollar kullan; mutlak yollar veya `../` ile dizin dışına çıkmaya çalışan girdiler ekleme.
- Kimlik bilgilerini, API anahtarlarını, token'ları, özel mesajları ve gerçek kişisel verileri herkese açık örneklere koyma.
- Normal dosyaları tercih et. Sembolik bağlantılar ve özel dosya girdileri reddedilir.
- Alıcıdan çalıştırmasını isteyen çalıştırılabilir kurulum betiklerini pakete ekleme.
- `manifest.json` dosyasını **güvenilmeyen açıklayıcı metin** olarak gör. 1.2.0 sürümü bunu çalıştırmaz veya güvenilir talimat kabul etmez.
- Orijinal ZIP'i çıkarılan dosyalardan ayrı tut. CASEBOOK giriş arşivini korur ve kabul edilen üyeleri ayrı bir delil ağacına çıkarır.

### 1.2.0 sürümündeki ZIP sınırları

| Sınır | Varsayılan değer |
|---|---:|
| Sıkıştırılmış arşiv boyutu | En fazla 256 MiB |
| Arşiv üyesi sayısı | En fazla 2.000 |
| Tek bir üyenin açılmış boyutu | En fazla 100 MiB |
| Tüm üyelerin toplam açılmış boyutu | En fazla 512 MiB |
| Tek bir üyenin sıkıştırma oranı | En fazla 200:1 |

İçe aktarıcı ayrıca mutlak yolları, dizin dışına çıkan yolları, Windows sürücü harfiyle başlayan yolları, Windows aygıt adlarını ve Windows'ta güvenli biçimde oluşturulamayan diğer adları (yasak karakterler, kontrol karakterleri ve boşluk veya nokta ile biten bileşenler dahil), büyük/küçük harf duyarsız yinelenen üye yollarını, şifreli üyeleri, sembolik bağlantıları ve özel dosya girdilerini reddeder. Bu önlemler yaygın arşiv açma risklerini azaltır; her kötü amaçlı arşivin zararsız olduğunu **kanıtlamaz**. Kaynağı güvenilir olmayan arşivleri önemli bir vakaya almadan önce uygun izolasyon ve yedekleme kullan.

<a id="butunluk-dogrulamasi-nasil-calisir"></a>

## Bütünlük doğrulaması nasıl çalışır?

`casebook verify CASE`, tek bir hash yerine birbiriyle ilişkili birkaç kayıt grubunu denetler:

1. **Orijinal delil:** `evidence/originals/` içindeki dosyanın boyutunu ve SHA-256 değerini kaydedilen değerlerle karşılaştırır.
2. **Türetilmiş delil:** ZIP'ten çıkarılıp kabul edilen üyeleri denetler.
3. **Kayıtsız dosyalar:** CASEBOOK'un yönettiği konumlarda beklenmeyen dosya veya sembolik bağlantı olup olmadığını kontrol eder.
4. **İndeks tutarlılığı:** Delil, not ve bulgu indekslerinin denetim olaylarında tutulan kayıtlarla eşleşmesini denetler.
5. **Denetim zinciri:** Sıra numaralarını, önceki olay bağlantılarını ve olay özetlerini kontrol eder.
6. **Vaka metadatası:** Bazı başlangıç alanlarını ilk denetim kaydıyla karşılaştırır.
7. **Harici özet manifestosu (isteğe bağlı):** `casebook digest --verify`, ayrı bir konumda saklanan anlık görüntüyü mevcut vaka ve denetim zinciri önekiyle karşılaştırır.
8. **Değişiklik ve tutarlılık incelemesi (isteğe bağlı):** `casebook delta --since` sabitlenen önek sürekliliğini denetler ve değişiklikleri listeler; `casebook analyze` çapraz başvuru ve zaman çizelgesi denetimleri ekler.
9. **Merkle kanıtları (isteğe bağlı):** `casebook merkle` sıralı denetim günlüğüne bağlanır; dahil olma ve tutarlılık kanıtları bağımsız güvenilen köklere karşı çevrimdışı doğrulanır.

Doğrulayıcı ayrıca `evidence/originals/`, `evidence/derived/`, `findings/`, `timeline/` ve `audit/` konumlarındaki beklenmeyen dosya, klasör veya sembolik bağlantıları işaretler; okunamayan veri yollarını çökmek yerine sorun olarak raporlar.

### Başarılı doğrulama ne anlama gelir?

Başarılı sonuç, o anda CASEBOOK'un tanıdığı ve denetlediği kayıtların, kaydedilmiş özetler ve yapı ile tutarlı olduğu anlamına gelir. Dosyanın kökenini, yazarı, ilk oluşturulma zamanını, içeriğin doğruluğunu, zararsızlığını veya hukuki geçerliliğini kanıtlamaz. Yerel vakanın tamamını yazma yetkisi olan bir kişi kayıtları değiştirip hash'leri yeniden hesaplayabilir.

Daha güçlü koruma için `casebook digest CASE --out FILE` ile nihai bir özet manifestosu dışa aktar; dosyayı vaka klasörünün dışında güvenilir bir konumda sakla; yazma erişimini sınırla; uygun olduğunda korumalı veya değiştirilemez depolama kullan; edinim ve aktarım adımlarını ayrıca belgele. Manifesto dijital olarak imzalanmaz; yerel anlık görüntünün harici bir kaydıdır.

<a id="raporlar"></a>

## Raporlar

CASEBOOK `md` kısaltmasıyla birlikte üç rapor veri biçimini destekler:

| Biçim | Kullanım amacı |
|---|---|
| HTML | Tarayıcıda incelenebilen bağımsız, okunabilir rapor. Harici yazı tipi, betik veya uzak kaynağa ihtiyaç duymaz. |
| Markdown | Depolarda, notlarda, incelemede ve sürüm kontrollü belgelerde kullanılabilecek metin raporu. |
| JSON | Sonraki işleme veya özel araçlar için yapılandırılmış rapor verisi. |

Rapor; vaka özetini, delil listesini, bulguları, zaman çizelgesi/denetim bağlamını ve bütünlük özetini içerir. Bir indeks ayrıştırılamazsa rapor yine okunabilen verileri kaydeder, toplama sorununu listeler ve işlemi durdurmak yerine bütünlük hatasını bildirir. Varsayılan rapor adları mikrosaniye hassasiyeti ve çakışma eki içerir; art arda oluşturulan birden fazla rapor birbirinin üzerine yazmaz veya birbirini engellemez. Markdown çıktısı, güvenilmeyen metnin tablo düzenini bozmaması için tablo hücrelerini ve başlıkları kaçışlar. Raporlar korumalı vaka veri klasörlerine (`evidence/`, `audit/`, `findings/`, `timeline/`) veya sembolik bağlantı hedeflerine yazılamaz; başarısız yazmalar kısmi dosyaları temizler. Raporlar gizli inceleme ayrıntıları taşıyabilir; paylaşmadan önce incele. Üretilen raporlar dijital olarak imzalanmaz.

<a id="guvenlik-modeli-ve-sinirlamalar"></a>

## Güvenlik modeli ve sınırlamalar

### Tasarımdaki korumalar

- CASEBOOK hiçbir delil dosyasını çalıştırmaz.
- ZIP çıkarımı yolları ve girdi türlerini doğrular, boyut/sıkıştırma sınırlarını uygular ve kabul edilen üyeleri vakaya eklemeden önce geçici alanda hazırlar.
- Delil dosyaları kopyalanır ve hash'lenir; kaynak ile kopyanın hash'i farklıysa kayıt tamamlanmaz.
- HTML ve Markdown rapor oluşturma sırasında güvenilmeyen metinler kaçışlama işleminden geçirilir.
- Var olan rapor hedeflerinin üzerine sessizce yazılmaz. Rapor çıktıları korumalı vaka veri klasörleri içinde ve sembolik bağlantı hedeflerinde reddedilir.
- Özet manifestoları vaka klasörünün dışına yazılmalıdır; dışlayıcı oluşturma ile yazılır ve üzerine sessizce yazılmaz. Dışa aktarma delilleri veya indeksleri değiştirmez; yalnızca dışa aktarma işlemini denetim olayı olarak kaydeder. Doğrulama, `delta`, `analyze` ve Merkle doğrulaması vakaya hiçbir şey yazmaz.
- Rapor, özet ve Merkle kanıt dosyası yazmaları başarısız olursa kısmi dosyaları temizler; Merkle kanıt doğrulaması aşırı büyük veya sembolik bağlantı girdilerini reddeder.
- Merkle dahil olma ve tutarlılık kanıtları doğrulayıcının sağladığı köklere karşı çevrimdışı denetlenir ve imza değil, güvenilen köklere göre kanıt olarak açıkça belgelenir.
- Program ağ isteği yapmaz ve telemetri göndermez.

### Güven sınırları

| Bileşen | Güven varsayımı ve dikkat |
|---|---|
| Girdi dosyaları ve ZIP üyeleri | Güvenilmez. İçe aktarmak, dosyanın başka bir uygulamada açılmasını güvenli hâle getirmez. |
| Vaka klasörü | CASEBOOK tarafından şifrelenmez. Uygun olduğunda işletim sistemi izinleri ve tam disk şifrelemesiyle koru. |
| Denetim günlüğü | Hash zincirlidir; imzalı veya harici güvenilir kaynağa sabitlenmiş değildir. Yerel yazma yetkisi olan biri zinciri yeniden oluşturabilir. |
| Analist notları/bulguları | İnsan tarafından yazılmış yorumlardır. CASEBOOK bunların doğruluğunu doğrulamaz. |
| Raporlar | Hassas verileri açığa çıkarabilecek taşınabilir çıktılardır. Dağıtmadan önce denetle. |
| Harici özet manifestosu | Bir hash anlık görüntüsüdür; imza veya güvenilir zaman damgası değildir. Vaka dışında sakla ve koru; hem vakayı hem manifestoyu yeniden yazabilen biri ikisini uyumlu hâle getirebilir. |
| Merkle anlık görüntüleri ve kanıtları | Güvenilen köklere göre matematiksel dahil olma/tutarlılık kanıtlarıdır. İmza, zaman damgası veya olgusal doğruluk kanıtı değildir. Kökün gerçekliği, anlık görüntü/köklerin vaka dışında güvenilir depolamada tutulmasına bağlıdır. Yeniden yazılmış yerel günlük üzerinde üretilen kanıt, eski bir kök başka yerde saklanmadıkça yalnızca yeniden yazılmış durumla uyumlu olur. |

### Sorumlu kullanım

CASEBOOK'u yalnızca işlemeye yetkili olduğun dosyalarla kullan. Yetkisiz erişimi gizlemek, özel verileri yayımlamak veya yerel bir hash'i dosyanın kökeninin kanıtı gibi sunmak için kullanma. CASEBOOK vaka kayıt ve bütünlük yardımcısıdır; adli sağlamlık sertifikası değildir.

<a id="testler-ve-gelistirme"></a>

## Testler ve geliştirme

### Test takımını çalıştır

Depoda Python'ın yerleşik `unittest` test çalıştırıcısı kullanılır. Python paketleme araçlarının bulunduğu bir sistemde geliştirme ortamı oluştur ve projeyi düzenlenebilir kipte kur:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m compileall -q src tests
python -m unittest discover -s tests -v
```

Paketi kurmadan, kaynak kodu üzerinden test etmek de mümkündür:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Windows PowerShell'de `unittest` komutundan önce `$env:PYTHONPATH = "src"` ayarla. Geliştirme için normal kurulum/düzenlenebilir kurulum akışı önerilir.

### Test kapsamındaki alanlar

Mevcut test takımındaki 88 test metodu şu konuları kapsar:

- vaka başlangıcı ve beklenen klasör yapısı;
- orijinal dosya kopyalama, hash hesaplama ve delil kimliği atama;
- eksik girdi ve sembolik bağlantı girdi reddi;
- güvenli ZIP çıkarımı, bozuk arşiv, yol aşımı ve Windows sürücü yolları;
- yinelenen üyeler, sembolik bağlantı üyeleri, sıkıştırma oranı ve yol öneki çakışmaları;
- delil, türetilmiş dosya, metadata, indeks ve denetim kaydı değişikliklerinin tespiti;
- not sıralaması, bulgu doğrulama ve delil bağlantıları;
- rapor oluşturma, var olan hedefi koruma ve HTML kaçışlama;
- hasarlı indekslerden rapor üretme, benzersiz varsayılan dosya adları ve savunmacı sayısal gösterim;
- Windows uyumlu arşiv ve delil adları, en yüksek kimlik numarasına göre kayıt üretimi ve dayanıklı JSONL eklemeleri;
- harici özet dışa aktarma/doğrulama, manifesto değişikliği ve kesilmiş denetim çapası tespiti;
- değişmemiş, yalnızca-ekleme ve sapmış durumlar için delta karşılaştırması, çıkarılan/değişen kayıtlar ve kurcalanmış manifestolar;
- gelecekteki not zamanları, yinelenen özetler, kopuk delil bağlantıları ve bütünlük hataları için tutarlılık analizi (strict kip dahil);
- Merkle anlık görüntüleri, sıra/delil/bulgu/not seçicileriyle dahil olma kanıtları, isteğe bağlı dosya denetimi, farklı ağaç boyutları ve boş anlık görüntü için tutarlılık kanıtları, kurcalanmış/başka vakaya ait/sapmış kanıtların reddi;
- zaman damgası doğrulama/normalizasyonu, karışık saat dilimli zaman çizelgesi sıralaması, daha sıkı korumalı çıktı klasörleri, sembolik bağlantı/kısmi yazma temizliği, Markdown kaçışlama ve doctor terminal raporlaması;
- CLI iş akışları, beklenen hatalar, başlangıç ekranı, UTF-8 olmayan konsol geri dönüşü ve bütünlük doğrulaması.

**Bu README için son yerel test sonucu:** `PYTHONPATH=src python3 -m unittest discover -s tests -v` komutu ile `88 tests` çalıştı ve tamamı geçti. Bu, mevcut kaynak kodu üzerindeki yerel sonuçtur; uzak GitHub Actions iş akışının tüm matris kombinasyonlarında geçtiği iddiası değildir.

### Sürekli entegrasyon (CI)

[`.github/workflows/tests.yml`](.github/workflows/tests.yml) iş akışı şu kombinasyonlar için yapılandırılmıştır:

- İşletim sistemleri: Ubuntu, Windows ve macOS.
- Python sürümleri: 3.10, 3.11, 3.12 ve 3.13.
- Düzenlenebilir kurulum, sözdizimi derlemesi, `unittest` takımı, modül sürüm komutu ve özet dışa aktarma/doğrulama, Merkle kanıtları, `delta` ve `analyze` duman testleri.

Uzak çalıştırmaların en güncel durumunu [Actions sekmesinden](https://github.com/raxwqx/CASEBOOK/actions) kontrol et.

<a id="mimari"></a>

## Mimari

```text
casebook CLI (argparse)
│
├── ui.py          terminal başlığı, tema, paneller ve durum mesajları
├── core.py        vaka yaşam döngüsü, deliller, notlar, bulgular ve doğrulama
├── archive.py     ZIP doğrulaması, çıkarma sınırları ve türetilmiş dosya hash'leri
├── integrity.py   SHA-256 yardımcıları, JSONL kayıtları ve denetim hash zinciri
├── digest.py      harici salt-okunur özet manifestoları, doğrulama ve delta karşılaştırması
├── merkle.py      denetim günlüğü Merkle anlık görüntüleri, dahil olma ve tutarlılık kanıtları
├── analyze.py     salt-okunur tutarlılık, zaman çizelgesi ve çapraz başvuru denetimleri
└── reports.py     HTML, Markdown ve JSON rapor oluşturucular
```

### Tasarım ilkeleri

- **Varsayılan olarak çevrimdışı:** ağ üzerinden özellik veya telemetri yoktur.
- **Standart kütüphane ile çalışma:** üçüncü taraf çalışma zamanı bağımlılığı yoktur.
- **Orijinalleri koruma:** giriş dosyaları türetilmiş çıkarım sonuçlarından ayrı tutulur.
- **Kaynak bağlamını açık tutma:** analistin sağladığı kaynak ve edinim notları kaydedilir.
- **Güvensiz arşivlerde güvenli tarafta kalma:** bilinen tehlikeli girdi biçimleri ve kaynak limitleri reddedilir.
- **İnsan yorumunu ayrı tutma:** gözlemler, bulgular ve otomatik bütünlük denetimleri birbirinden ayrıdır.
- **Taşınabilir veri:** çevrimdışı incelemeye uygun UTF-8 JSON/JSONL kayıtları ve raporlar.
- **Harici çapa açık ve isteğe bağlıdır:** özet manifestoları ve Merkle anlık görüntüleri kullanıcı tarafından istenir, vaka dışında saklanır ve imza veya güvenilir zaman damgası olarak tanımlanmaz. Merkle kanıtları yalnızca bağımsız olarak güvenilen köklere karşı doğrulanır.

Daha fazla ayrıntı: [Mimari](docs/ARCHITECTURE.md) · [Vaka ve ZIP biçimleri](docs/FORMAT.md) · [Yöntem](docs/METHODOLOGY.md) · [Güvenlik politikası](SECURITY.md)

## Desteklenen ortamlar

| Ortam | Durum |
|---|---|
| Kali Linux / Debian tabanlı Linux | Python 3.10+ ile terminal kullanımına uygun |
| Diğer Linux dağıtımları | Uyumlu Python ile çalışması beklenir; burada ayrı ayrı sertifikalandırılmamıştır |
| macOS | Yapılandırılmış CI matrisine dahildir |
| Windows | Yapılandırılmış CI matrisine dahildir; sanal ortam örneklerinde PowerShell kullanılır |

CASEBOOK bir konsol uygulamasıdır. Unicode ve ANSI renk desteği terminale göre değişebilir; `casebook doctor` Unicode temasının mı yoksa ASCII geri dönüşünün mü etkin olduğunu raporlar, `NO_COLOR=1` ile renkleri kapatabilirsin.

<a id="sorun-giderme"></a>

## Sorun giderme

### `casebook: command not found`

- `pipx` ile kurduysan `pipx ensurepath` çalıştır ve yeni terminal aç.
- Kurulumu `pipx list` ile kontrol et.
- Yalnızca kaynak kodunu kullanıyorsan proje kökünden `./casebook --help` çalıştır.

### Testleri çalıştırırken `ModuleNotFoundError: No module named 'casebook'`

Aktif geliştirme ortamına `python -m pip install -e .` ile yükle veya depoda `PYTHONPATH=src` ile test komutunu çalıştır. Doğru sanal ortamı etkinleştirdiğinden emin ol.

### ZIP içe aktarma reddediliyor

Hata mesajını ve paket yapısını incele. CASEBOOK mutlak/dizin dışına çıkan yolları, yinelenen adları, sembolik bağlantıları ve özel girdileri, şifreli üyeleri ve limitleri aşan arşivleri kasıtlı olarak reddeder. Gerekirse yalnızca işlemeye yetkili olduğun dosyaları normal dosyalardan oluşan standart bir ZIP'e yeniden paketle. İçe aktarmayı zorlamak için kontrolleri devre dışı bırakma.

### `casebook verify` başarısız

İncelemeye başlamadan önce mevcut vaka klasörünü koru. Listelenen sorunu incele, dosya veya JSONL kayıtlarının değişip değişmediğini kontrol et ve varsa harici güvenilir özet ya da yedek ile karşılaştır. Sessiz onarım adli kaydın geçmişini gizleyebileceği için CASEBOOK delil kaydını otomatik onarmaz.

### Rapor dosyası zaten var

CASEBOOK var olan raporun üzerine yazmaz. `--out` ile yeni bir yol belirle veya gerekli eski raporu koruduktan sonra başka yere taşı. Varsayılan rapor adları benzersizdir; `--out` vermeden `casebook report` komutunu yeniden çalıştırmak yeni bir dosya oluşturur.

### `casebook digest --verify` başarısız

Hem vakayı hem de saklanan manifestoyu koru. Bildirilen her sorunu oku: değişmiş delil baytları, değiştirilmiş bir indeks, yeniden yazılmış bir manifesto veya kesilmiş denetim günlüğü başarısız sonuç üretir. Doğrulamayı geçirmek için manifestoyu elle düzenleme. Güvenilir yedeklerle karşılaştır ve mevcut vaka durumunu sabitlemek istiyorsan, önceki anlık görüntünün neden artık geçerli olmadığını belgeledikten sonra yeni bir manifesto dışa aktar. Manifestoyu vaka klasörü içine dışa aktarmak kasıtlı olarak reddedilir; vaka dışında bir yol seç.

### `casebook delta` veya `casebook analyze` sorun bildiriyor

`delta` için vakayı ve manifestoyu koru, güvenilir yedeklerle karşılaştır; yalnızca-ekleme dışı bir değişiklik veya bozulmuş sabitlenmiş önek araştırma gerektirir. `analyze` için her gözlem kodunu ve mesajını incele: hatalar bozuk bütünlüğü veya geçersiz/kopuk başvuruları, uyarılar ise `--strict` ile hataya dönüşen tavsiye niteliğinde zaman çizelgesi veya metadata çelişkilerini gösterir. Analiz kayıtları asla onarmaz.

### `casebook merkle verify` veya `verify-extend` başarısız

Ayrı güvenilir anlık görüntünden gelen kökleri (64 hex karakter) tam olarak verdiğini doğrula; yalnızca kanıt dosyasının yazdırdığı köke güvenme. Kanıt dosyasının düzenlenmediğini, `--artifact` yolunun tam orijinal baytları gösterdiğini (sembolik bağlantı olmadığını), kanıtın aynı vakaya ait olduğunu ve günlüğün sabitlenen önekten önce kesilmediğini veya yeniden yazılmadığını kontrol et. Tutarlılık hatası, yeni günlüğün güvenilen eski kökün yalnızca-ekleme uzantısı olmadığı anlamına gelir; her iki durumu da koru ve incele. Kökün gerçekliği senin güvendiğin kök kopyasına bağlıdır.

<a id="surum-durumu-ve-yol-haritasi"></a>

## Sürüm durumu ve yol haritası

**Mevcut sürüm hattı: 1.2.0.** Uygulanan temel özellikler yerel vaka yönetimi, delil hash'leme, savunmacı ZIP içe aktarma, notlar/zaman çizelgesi, bulgular, bütünlük denetimleri, rapor dışa aktarma, delta incelemesiyle birlikte harici özet manifestoları, çevrimdışı dahil olma/tutarlılık kanıtlarıyla Merkle şeffaflık anlık görüntüleri ve salt-okunur tutarlılık analizidir.

Gelecekte değerlendirilebilecek geliştirmeler arasında imzalı özet manifestoları, şema geçiş yardımcıları ve bilinen araç çıktı biçimleri için açıkça sürümlenmiş bağdaştırıcılar bulunabilir. Bunlar fikir aşamasındadır; mevcut sürümün sunduğu özellikler değildir. CASEBOOK şu anda SPECTRA, ORBIT, TIDEWATCH veya diğer araçlar için yerleşik ayrıştırıcı sağlamaz. Gelecekte doğrulanmış bir bağdaştırıcı eklenmediği sürece bu araçların çıktıları desteklenen dosya içe aktarma iş akışıyla eklenmelidir.

<a id="katki-guvenlik-bildirimi-ve-lisans"></a>

## Katkı, güvenlik bildirimi ve lisans

Doğruluğu, kullanılabilirliği veya güvenliği artıran ve testlerle desteklenen katkılar memnuniyetle karşılanır. Pull request açmadan önce [CONTRIBUTING.md](CONTRIBUTING.md) belgesini oku. Gerçek olay delillerini, kişisel bilgileri, yakalanmış kimlik bilgilerini, API anahtarlarını veya token'ları asla depoya ekleme.

Güvenlik açığı bildirimleri için [SECURITY.md](SECURITY.md) yönergesini izle. Düzeltme yayımlanmadan önce istismar ayrıntılarını kamuya açık şekilde paylaşmaktan kaçın.

Proje [MIT Lisansı](LICENSE) ile yayımlanmıştır.

---

<div align="center">

**CASEBOOK · Keep the evidence. Document the reasoning. Verify the record.**

**CASEBOOK · Delili koru. Gerekçeyi belgele. Kaydı doğrula.**

</div>
