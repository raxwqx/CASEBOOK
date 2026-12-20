"""Command-line interface for CASEBOOK."""
from __future__ import annotations

import argparse
import os
import platform
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .analyze import analyze_case
from .core import (
    CasebookError,
    add_evidence,
    add_finding,
    add_note,
    init_case,
    load_case,
    normalize_timestamp,
    timeline as get_timeline,
    verify_case,
)
from .digest import diff_digest, export_digest, verify_digest
from .merkle import (
    create_consistency_proof,
    create_inclusion_proof,
    merkle_root_for_audit,
    merkle_snapshot,
    save_consistency_proof,
    save_inclusion_proof,
    save_merkle_snapshot,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from .reports import write_report
from .ui import Theme, banner, configure_output, error, info, kv, panel, severity, success, warning


def _iso_time(value: str) -> str:
    try:
        return normalize_timestamp(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("Use ISO-8601, e.g. 2026-10-24T12:30:00Z.") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="casebook",
        description="Offline-first digital forensics case workspace.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick start:\n"
            "  casebook init CASE-001 --title \"Training Lab\"\n"
            "  cd CASE-001\n"
            "  casebook add . ../evidence.zip --source lab\n"
            "  casebook verify .\n"
            "  casebook report . --format html\n"
            "  casebook digest . --out ../CASE-001.digest.json\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"CASEBOOK {__version__}")
    sub = parser.add_subparsers(dest="command")

    init_parser = sub.add_parser("init", help="Create a structured investigation case")
    init_parser.add_argument("path", help="New case directory")
    init_parser.add_argument("--title", help="Case title (defaults to the directory name)")
    init_parser.add_argument("--analyst", help="Analyst name or handle")
    init_parser.add_argument("--description", default="", help="Short case description")

    add_parser = sub.add_parser("add", help="Preserve and hash a file or safely import a ZIP")
    add_parser.add_argument("case", help="Case directory (use '.' from inside the case)")
    add_parser.add_argument("file", help="Evidence file or ZIP archive")
    add_parser.add_argument("--source", default="local acquisition", help="Where the file came from")
    add_parser.add_argument("--note", default="", help="Short acquisition note")

    verify_parser = sub.add_parser("verify", help="Verify evidence hashes, indexes, metadata, and audit chain")
    verify_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")

    show_parser = sub.add_parser("show", help="Show a compact case summary")
    show_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")

    note_parser = sub.add_parser("note", help="Append an analyst note to the timeline")
    note_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    note_parser.add_argument("--text", required=True, help="Note content")
    note_parser.add_argument("--kind", choices=["observation", "action", "decision", "question", "context"], default="observation")
    note_parser.add_argument("--when", type=_iso_time, help="Event time in ISO-8601 (defaults to now in UTC)")

    timeline_parser = sub.add_parser("timeline", help="Show the case timeline")
    timeline_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")

    find_parser = sub.add_parser("finding", help="Record an analyst finding")
    find_sub = find_parser.add_subparsers(dest="finding_command", required=True)
    find_add = find_sub.add_parser("add", help="Add a finding to the case")
    find_add.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    find_add.add_argument("--title", required=True, help="Short finding title")
    find_add.add_argument("--severity", required=True, choices=["info", "low", "medium", "high", "critical"])
    find_add.add_argument("--description", required=True, help="What was observed and why it matters")
    find_add.add_argument("--status", choices=["open", "in_review", "resolved", "false_positive"], default="open")
    find_add.add_argument("--evidence", action="append", default=[], metavar="EVD-ID", help="Link an evidence ID; may be repeated")

    report_parser = sub.add_parser("report", help="Generate a self-contained Markdown, JSON, or HTML report")
    report_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    report_parser.add_argument("--format", choices=["markdown", "md", "json", "html"], default="html")
    report_parser.add_argument("--out", help="Output path (must not already exist)")

    digest_parser = sub.add_parser(
        "digest",
        help="Export or verify an external SHA-256 case digest manifest",
        description=(
            "Create a read-only snapshot of the case outside its directory, or verify a "
            "previously exported manifest against the current case."
        ),
    )
    digest_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    digest_group = digest_parser.add_mutually_exclusive_group(required=True)
    digest_group.add_argument("--out", metavar="FILE", help="Write a new digest manifest (must not already exist)")
    digest_group.add_argument("--verify", metavar="FILE", help="Verify a stored digest manifest without modifying the case")

    delta_parser = sub.add_parser(
        "delta",
        help="Summarize additions and verify append-only continuity since a digest manifest",
    )
    delta_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    delta_parser.add_argument("--since", required=True, metavar="FILE", help="Previously exported digest manifest")

    analyze_parser = sub.add_parser(
        "analyze",
        help="Run read-only consistency, timeline and cross-reference analysis",
    )
    analyze_parser.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    analyze_parser.add_argument("--strict", action="store_true", help="Return a failure status when warnings are present")

    merkle_parser = sub.add_parser(
        "merkle",
        help="Create Merkle snapshots and offline inclusion or consistency proofs",
        description=(
            "Commit to the ordered audit journal with a Merkle tree. Inclusion proofs "
            "show that one audit event belongs to a trusted root; consistency proofs "
            "show that a newer journal extends a saved root without modifying the case."
        ),
    )
    merkle_sub = merkle_parser.add_subparsers(dest="merkle_command", required=True)

    merkle_show = merkle_sub.add_parser("show", help="Compute and optionally save the current audit Merkle root")
    merkle_show.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    merkle_show.add_argument("--out", metavar="SNAPSHOT", help="Write a new Merkle snapshot JSON file")

    merkle_proof = merkle_sub.add_parser("proof", help="Create an inclusion proof for one audit event")
    merkle_proof.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    selector = merkle_proof.add_mutually_exclusive_group(required=True)
    selector.add_argument("--sequence", type=int, help="Audit event sequence number (1-based)")
    selector.add_argument("--evidence", metavar="EVD-ID", help="Prove the acquisition event of an evidence item")
    selector.add_argument("--finding", metavar="FND-ID", help="Prove the insertion event of a finding")
    selector.add_argument("--note", metavar="NOTE-ID", help="Prove the insertion event of a note")
    merkle_proof.add_argument("--out", metavar="FILE", help="Write a new inclusion proof JSON file")

    merkle_verify = merkle_sub.add_parser("verify", help="Verify a saved inclusion proof offline against a trusted root")
    merkle_verify.add_argument("proof", help="Saved inclusion proof JSON file")
    merkle_verify.add_argument("--root", required=True, metavar="HEX", help="Trusted audit Merkle root")
    merkle_verify.add_argument("--artifact", metavar="FILE", help="Optionally check a file's SHA-256 against the proven event")

    merkle_extend = merkle_sub.add_parser("extend", help="Create a consistency proof extending a saved snapshot")
    merkle_extend.add_argument("case", nargs="?", default=".", help="Case directory (default: current directory)")
    merkle_extend.add_argument("--since", required=True, metavar="SNAPSHOT", help="Previously saved Merkle snapshot JSON file")
    merkle_extend.add_argument("--out", metavar="FILE", help="Write a new consistency proof JSON file")

    merkle_verify_extend = merkle_sub.add_parser(
        "verify-extend",
        help="Verify a saved consistency proof offline against trusted old and new roots",
    )
    merkle_verify_extend.add_argument("proof", help="Saved consistency proof JSON file")
    merkle_verify_extend.add_argument("--old-root", required=True, metavar="HEX", help="Trusted old Merkle root")
    merkle_verify_extend.add_argument("--new-root", required=True, metavar="HEX", help="Trusted new Merkle root")

    doctor_parser = sub.add_parser("doctor", help="Check runtime and required casebook files")
    doctor_parser.add_argument("case", nargs="?", help="Optional case directory to inspect")

    return parser


def _show_home() -> None:
    banner()
    panel("READY FOR AN INVESTIGATION", [
        "Create a case, preserve evidence, record findings, verify integrity, and generate portable reports.",
        "Everything works locally. CASEBOOK makes no network requests and installs no third-party runtime packages.",
    ])
    print()
    print(Theme.paint("  QUICK START", Theme.CYAN, Theme.BOLD))
    print("  casebook init CASE-001 --title \"Training Lab\"")
    print("  cd CASE-001")
    print("  casebook add . ../evidence.zip --source lab")
    print("  casebook verify .")
    print("  casebook report . --format html")
    print("  casebook digest . --out ../CASE-001.digest.json")
    print("  casebook merkle show . --out ../CASE-001.merkle.json")
    print()
    info("Run 'casebook --help' to explore all commands.")


def _summary(case: dict[str, object], root: Path) -> None:
    evidence_file = root / "evidence" / "index.jsonl"
    findings_file = root / "findings" / "findings.jsonl"
    notes_file = root / "timeline" / "events.jsonl"
    audit_file = root / "audit" / "events.jsonl"
    from .integrity import read_jsonl
    evidence = read_jsonl(evidence_file)
    findings = read_jsonl(findings_file)
    notes = read_jsonl(notes_file)
    audit = read_jsonl(audit_file)
    derived = sum(
        record.get("derived_count")
        if isinstance(record.get("derived_count"), int) and not isinstance(record.get("derived_count"), bool)
        else 0
        for record in evidence
    )
    kv("Case ID", case.get("case_id", "unknown"))
    kv("Title", case.get("title", "Untitled"))
    kv("Analyst", case.get("analyst", "unspecified"))
    kv("Status", case.get("status", "unknown"))
    kv("Created (UTC)", case.get("created_at", "unknown"))
    kv("Evidence", len(evidence))
    kv("Derived files", derived)
    kv("Findings", len(findings))
    kv("Notes", len(notes))
    kv("Audit entries", len(audit))
    kv("Audit Merkle root", merkle_root_for_audit(audit))


def main(argv: Sequence[str] | None = None) -> int:
    configure_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        _show_home()
        return 0
    banner()
    try:
        if args.command == "init":
            root, case = init_case(args.path, args.title, args.analyst, args.description)
            success(f"Created case {case['case_id']} at {root}")
            kv("Title", case["title"])
            kv("Analyst", case["analyst"])
            print()
            panel("NEXT STEPS", [
                f"cd {root}",
                "casebook add . /path/to/evidence.zip --source lab",
                "casebook verify .",
                "casebook report . --format html",
            ])
            return 0

        if args.command == "add":
            record = add_evidence(args.case, args.file, args.source, args.note)
            success(f"Evidence registered: {record['evidence_id']}")
            kv("Original", record["filename"])
            kv("Stored as", record["stored_path"])
            kv("Size", f"{record['size_bytes']:,} bytes")
            kv("SHA-256", record["sha256"])
            if record["kind"] == "zip-archive":
                kv("ZIP members", record["derived_count"])
                info("Original ZIP preserved; extracted members stored separately as derived evidence.")
            return 0

        if args.command == "verify":
            result = verify_case(args.case)
            (success if result["ok"] else error)("Integrity verification PASSED." if result["ok"] else "Integrity verification FAILED.")
            kv("Case ID", result["case_id"])
            kv("Files checked", result["checked_files"])
            kv("Original evidence", result["evidence_count"])
            kv("Derived files", result["derived_count"])
            kv("Audit entries", result["audit_count"])
            if result["issues"]:
                print()
                for issue in result["issues"]:
                    error(issue)
                return 2
            return 0

        if args.command == "show":
            root, case = load_case(args.case)
            _summary(case, root)
            return 0

        if args.command == "note":
            record = add_note(args.case, args.text, args.kind, args.when)
            success(f"Timeline note added: {record['note_id']}")
            kv("Kind", record["kind"])
            kv("Event time", record["event_time"])
            return 0

        if args.command == "timeline":
            events = get_timeline(args.case)
            if not events:
                info("No timeline events yet. Add evidence or create a note with 'casebook note --text ...'.")
                return 0
            panel("CASE TIMELINE", [f"{e.get('when', 'unknown')}  [{str(e.get('kind', '')).upper():9}]  {e.get('label', '')}" for e in events], width=90)
            return 0

        if args.command == "finding" and args.finding_command == "add":
            finding = add_finding(args.case, args.title, args.severity, args.description, args.status, args.evidence)
            success(f"Finding registered: {finding['finding_id']}")
            kv("Severity", severity(finding["severity"]))
            kv("Status", finding["status"])
            kv("Title", finding["title"])
            kv("Evidence", ", ".join(finding["evidence_ids"]) or "None linked")
            return 0

        if args.command == "report":
            path, integrity = write_report(args.case, args.format, args.out)
            success(f"Report written: {path}")
            if integrity["ok"]:
                info("Report integrity snapshot: PASS")
            else:
                warning("Report generated with integrity issues; inspect the report before relying on it.")
            if not integrity.get("report_audit_recorded", True):
                warning("Report was written, but the audit journal could not record the export.")
            kv("Format", args.format.upper())
            kv("Size", f"{path.stat().st_size:,} bytes")
            if not integrity.get("report_audit_recorded", True):
                return 2
            return 0 if integrity["ok"] else 2

        if args.command == "digest":
            if args.out:
                path, manifest, audit_recorded = export_digest(args.case, args.out)
                success(f"Digest manifest written: {path}")
                kv("Case ID", manifest["case"].get("case_id", "unknown"))
                kv("Manifest SHA-256", manifest["digest"])
                kv(
                    "Audit anchor",
                    f"{manifest['audit']['count']} event(s), {str(manifest['audit']['head_hash'])[:16]}…",
                )
                kv(
                    "Snapshot counts",
                    ", ".join(f"{key}={value}" for key, value in manifest["counts"].items()),
                )
                info("Keep this manifest outside the case and in trusted storage; it is not digitally signed.")
                if not audit_recorded:
                    warning("Manifest was written, but the audit journal could not record the export.")
                    return 2
                return 0
            result = verify_digest(args.case, args.verify)
            (success if result["ok"] else error)(
                "Digest verification PASSED." if result["ok"] else "Digest verification FAILED."
            )
            kv("Case ID", result["case_id"])
            kv("Manifest generated (UTC)", result["manifest_generated_at"] or "unknown")
            kv("Manifest SHA-256", result["manifest_digest"])
            anchor = result["audit_anchor"] if isinstance(result["audit_anchor"], dict) else {}
            kv("Audit anchor", f"{anchor.get('count', 'unknown')} event(s)")
            kv("Current counts", ", ".join(f"{key}={value}" for key, value in result["counts"].items()))
            if result["problems"]:
                print()
                for problem in result["problems"]:
                    error(problem)
                return 2
            return 0

        if args.command == "delta":
            result = diff_digest(args.case, args.since)
            if result["ok"]:
                record_additions = sum(item["added"] for item in result["summary"].values())
                added_events = result["continuity"].get("added_events")
                event_additions = added_events if isinstance(added_events, int) and added_events > 0 else 0
                if record_additions:
                    success(
                        f"Case advanced append-only since the manifest "
                        f"(+{record_additions} record(s), +{event_additions} audit event(s))."
                    )
                elif event_additions:
                    success(
                        f"Case advanced append-only since the manifest (+{event_additions} audit event(s))."
                    )
                else:
                    success("Case is unchanged since the digest manifest.")
            else:
                error("Case has diverged from the digest manifest.")
            kv("Case ID", result["case_id"])
            kv("Manifest (UTC)", result["manifest_generated_at"] or "unknown")
            continuity = result["continuity"]
            added_events = continuity.get("added_events")
            audit_text = f"{continuity['new_count']} event(s)"
            if isinstance(added_events, int) and added_events >= 0:
                audit_text += f" (+{added_events} since manifest)"
            kv("Audit events", audit_text)
            kv(
                "Continuity",
                "PASS (anchored prefix intact)" if continuity["ok"] else f"FAIL ({continuity['reason']})",
            )
            for key, label in (
                ("evidence", "Evidence"),
                ("derived", "Derived files"),
                ("findings", "Findings"),
                ("notes", "Notes"),
            ):
                item = result["summary"][key]
                kv(
                    label,
                    f"{item['before']} -> {item['after']} (+{item['added']}, -{item['removed']}, ~{item['changed']})",
                )
            changes = result["changes"]

            def _short(value: Any, limit: int = 90) -> str:
                text = str(value)
                return text if len(text) <= limit else text[: limit - 1] + "…"

            for record in changes["evidence"]["added"]:
                info(f"New evidence: {record.get('evidence_id')} · {record.get('filename')} ({record.get('kind')})")
            for record in changes["derived"]["added"]:
                info(f"New derived file: {record.get('archive_evidence_id')}/{record.get('member_name')}")
            for record in changes["findings"]["added"]:
                info(
                    f"New finding: {record.get('finding_id')} · {record.get('title')} "
                    f"[{record.get('severity')}/{record.get('status')}]"
                )
            for record in changes["notes"]["added"]:
                info(f"New note: {record.get('note_id')} · {record.get('kind')}: {_short(record.get('text', ''))}")
            for key, label in (("evidence", "evidence"), ("derived", "derived file"), ("findings", "finding"), ("notes", "note")):
                for record in changes[key]["removed"]:
                    identifier = record.get("evidence_id") or record.get("finding_id") or record.get("note_id") or record.get("member_name")
                    error(f"Removed {label}: {identifier}")
                for item in changes[key]["changed"]:
                    error(f"Changed {label}: {item.get('id')}")
            for field, delta in result["case_changes"].items():
                error(f"Changed case metadata '{field}': {delta.get('before')!r} -> {delta.get('after')!r}")
            for problem in result["problems"]:
                error(problem)
            return 0 if result["ok"] else 2

        if args.command == "analyze":
            result = analyze_case(args.case)
            passed = result["strict_ok"] if args.strict else result["ok"]
            if not result["ok"]:
                error("Consistency analysis FAILED.")
            elif args.strict and not result["strict_ok"]:
                error("Consistency analysis FAILED in strict mode due to warnings.")
            elif result["summary"]["warning"]:
                warning("Consistency analysis PASSED with warnings.")
            else:
                success("Consistency analysis PASSED.")
            kv("Case ID", result["case_id"])
            kv(
                "Records",
                ", ".join(f"{key}={value}" for key, value in result["counts"].items()),
            )
            summary = result["summary"]
            kv(
                "Observations",
                f"{summary['error']} error(s), {summary['warning']} warning(s), {summary['info']} info",
            )
            if result["observations"]:
                print()
                for item in result["observations"]:
                    line = f"[{item['code']}] {item['message']}"
                    level = item["level"]
                    if level == "error":
                        error(line)
                    elif level == "warning":
                        warning(line)
                    else:
                        info(line)
            return 0 if passed else 2

        if args.command == "merkle":
            if args.merkle_command == "show":
                if args.out:
                    path, snapshot = save_merkle_snapshot(args.case, args.out)
                    success(f"Merkle snapshot written: {path}")
                else:
                    snapshot = merkle_snapshot(args.case)
                    success("Audit journal Merkle root computed.")
                kv("Case ID", snapshot["case_id"])
                kv("Algorithm", snapshot["algorithm"])
                kv("Tree size", snapshot["tree_size"])
                kv("Merkle root", snapshot["root"])
                kv("Audit head hash", snapshot["audit_head_hash"])
                info("Save a snapshot outside the case and publish its root if independent verification is needed.")
                return 0

            if args.merkle_command == "proof":
                selectors: dict[str, Any] = {}
                if args.sequence is not None:
                    selectors["sequence"] = args.sequence
                elif args.evidence is not None:
                    selectors["evidence_id"] = args.evidence
                elif args.finding is not None:
                    selectors["finding_id"] = args.finding
                elif args.note is not None:
                    selectors["note_id"] = args.note
                if args.out:
                    path, proof = save_inclusion_proof(args.case, args.out, **selectors)
                    success(f"Merkle inclusion proof written: {path}")
                else:
                    proof = create_inclusion_proof(args.case, **selectors)
                    success("Merkle inclusion proof created (use --out FILE to save it).")
                kv("Case ID", proof["case_id"])
                event = proof["event"] if isinstance(proof.get("event"), dict) else {}
                kv("Audit sequence", f"{proof['sequence']} ({event.get('action', 'unknown')})")
                kv("Tree size", proof["tree_size"])
                kv("Merkle root", proof["root"])
                kv("Proof hashes", len(proof["proof"]))
                return 0

            if args.merkle_command == "verify":
                result = verify_inclusion_proof(args.proof, args.root, args.artifact)
                (success if result["ok"] else error)(
                    "Merkle inclusion proof PASSED." if result["ok"] else "Merkle inclusion proof FAILED."
                )
                kv("Case ID", result["case_id"])
                kv("Trusted root", result["root"])
                kv("Audit sequence", result["sequence"] if result["sequence"] is not None else "unknown")
                kv("Event", result["event_action"] or "unknown")
                kv("Event hash", result["event_hash"] or "unknown")
                if result["artifact_checked"]:
                    kv("Artifact SHA-256", result["artifact_sha256"])
                if result["problems"]:
                    print()
                    for problem in result["problems"]:
                        error(problem)
                    return 2
                return 0

            if args.merkle_command == "extend":
                if args.out:
                    path, proof = save_consistency_proof(args.case, args.since, args.out)
                    success(f"Merkle consistency proof written: {path}")
                else:
                    proof = create_consistency_proof(args.case, args.since)
                    success("Merkle consistency proof created (use --out FILE to save it).")
                kv("Case ID", proof["case_id"])
                kv("Old tree size", proof["old_size"])
                kv("New tree size", proof["new_size"])
                kv("Old root", proof["old_root"])
                kv("New root", proof["new_root"])
                kv("Proof hashes", len(proof["proof"]))
                return 0

            if args.merkle_command == "verify-extend":
                result = verify_consistency_proof(args.proof, args.old_root, args.new_root)
                (success if result["ok"] else error)(
                    "Merkle consistency proof PASSED." if result["ok"] else "Merkle consistency proof FAILED."
                )
                kv("Case ID", result["case_id"])
                kv("Old tree size", result["old_size"] if result["old_size"] is not None else "unknown")
                kv("New tree size", result["new_size"] if result["new_size"] is not None else "unknown")
                kv("Old root", result["old_root"])
                kv("New root", result["new_root"])
                if result["problems"]:
                    print()
                    for problem in result["problems"]:
                        error(problem)
                    return 2
                return 0

        if args.command == "doctor":
            utf8_theme = Theme.unicode_ok()
            encoding = getattr(sys.stdout, "encoding", None) or "unknown"
            checks: list[tuple[str, bool, str]] = [
                ("Python runtime", sys.version_info >= (3, 10), platform.python_version()),
                ("Standard-library only", True, "no third-party runtime dependencies"),
                (
                    "Terminal rendering",
                    True,
                    f"Unicode theme ({encoding})" if utf8_theme else f"ASCII fallback ({encoding} encoding)",
                ),
            ]
            if args.case:
                root, case = load_case(args.case)
                result = verify_case(root)
                checks.append(("Case integrity", bool(result["ok"]), f"{len(result['issues'])} issue(s)"))
                checks.append(
                    (
                        "Report output writable",
                        os.access(root / "reports", os.W_OK),
                        "reports/ directory",
                    )
                )
            for label, ok, detail in checks:
                (success if ok else error)(f"{label}: {detail}")
            return 0 if all(item[1] for item in checks) else 2

        parser.print_help()
        return 0
    except (CasebookError, ValueError, OSError, FileExistsError) as exc:
        error(str(exc))
        return 2
    except KeyboardInterrupt:
        error("Interrupted. No command was completed by CASEBOOK after the interrupt.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
