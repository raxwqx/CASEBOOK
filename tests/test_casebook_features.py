from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from casebook.analyze import analyze_case
from casebook.cli import _iso_time, main
from casebook.core import (
    CasebookError,
    add_evidence,
    add_finding,
    add_note,
    init_case,
    timeline,
    verify_case,
)
from casebook.digest import diff_digest, export_digest, verify_digest
from casebook.integrity import append_jsonl, sha256_file
from casebook.merkle import (
    EMPTY_ROOT_HEX,
    MERKLE_ALGORITHM,
    SNAPSHOT_FORMAT,
    create_consistency_proof,
    create_inclusion_proof,
    load_merkle_snapshot,
    merkle_root_for_audit,
    merkle_snapshot,
    save_consistency_proof,
    save_inclusion_proof,
    save_merkle_snapshot,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from casebook.reports import write_report


class FeatureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.case = self.base / "CASE-FEATURES"
        self.root, self.meta = init_case(self.case, "Feature Test Case", "test-analyst", "synthetic")
        self.input_dir = self.base / "input"
        self.input_dir.mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_input(self, name: str = "sample.txt", content: bytes = b"synthetic evidence\n") -> Path:
        path = self.input_dir / name
        path.write_bytes(content)
        return path

    def invoke(self, arguments: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(arguments)
        return code, out.getvalue(), err.getvalue()


class TimestampAndHardeningTests(FeatureTestCase):
    def test_add_note_normalizes_api_event_time_and_rejects_invalid_values(self) -> None:
        naive = add_note(self.root, "Naive local", event_time="2026-10-24 12:30:00")
        self.assertEqual(naive["event_time"], "2026-10-24T12:30:00Z")
        offset = add_note(self.root, "Offset", event_time="2026-10-24T12:30:00+03:00")
        self.assertEqual(offset["event_time"], "2026-10-24T09:30:00Z")
        with self.assertRaises(CasebookError):
            add_note(self.root, "Bad", event_time="not-a-timestamp")
        with self.assertRaises(CasebookError):
            add_note(self.root, "Bad type", event_time=123)  # type: ignore[arg-type]
        self.assertEqual(_iso_time("2026-10-24T12:30:00+03:00"), "2026-10-24T09:30:00Z")

    def test_timeline_sorts_mixed_offsets_by_actual_utc_instant(self) -> None:
        add_note(self.root, "Ten UTC", event_time="2026-10-24T10:00:00Z")
        add_note(self.root, "Nine UTC expressed as noon+03", event_time="2026-10-24T12:00:00+03:00")
        # Simulate a legacy/manually edited note with an unparseable timestamp;
        # timeline() must still render it last instead of crashing.
        append_jsonl(self.root / "audit" / "events.jsonl", {
            "sequence": 999,
            "timestamp": "2026-10-24T10:00:00Z",
            "action": "timeline.note_added",
            "details": {"record": {"note_id": "NOTE-9999", "event_time": "unknown", "kind": "observation", "text": "Unknown legacy value"}},
        })
        labels = [event["label"] for event in timeline(self.root)]
        self.assertEqual(labels, ["Nine UTC expressed as noon+03", "Ten UTC", "Unknown legacy value"])

    def test_verify_flags_unregistered_files_in_data_directories(self) -> None:
        (self.root / "audit" / "extra.json").write_text("{}", encoding="utf-8")
        (self.root / "findings" / "notes.txt").write_text("stray", encoding="utf-8")
        (self.root / "timeline" / "nested").mkdir()
        result = verify_case(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("Unregistered file in audit directory" in issue for issue in result["issues"]))
        self.assertTrue(any("Unregistered file in findings directory" in issue for issue in result["issues"]))
        self.assertTrue(any("Unexpected directory in timeline directory" in issue for issue in result["issues"]))

    def test_verify_reports_damaged_data_path_without_crashing(self) -> None:
        audit_file = self.root / "audit" / "events.jsonl"
        audit_file.unlink()
        audit_file.mkdir()
        result = verify_case(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(result["issues"])

    def test_verify_rejects_missing_or_symlinked_data_directory(self) -> None:
        import shutil
        shutil.rmtree(self.root / "timeline")
        with self.assertRaises(CasebookError):
            verify_case(self.root)
        (self.root / "timeline").mkdir()

        findings = self.root / "findings"
        shutil.rmtree(findings)
        outside = self.base / "outside-findings"
        outside.mkdir()
        try:
            findings.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable on this platform")
        with self.assertRaises(CasebookError):
            verify_case(self.root)

    def test_digest_destination_inside_case_is_rejected(self) -> None:
        output = self.root / "case.digest.json"
        with self.assertRaises(CasebookError):
            export_digest(self.root, output)
        self.assertFalse(output.exists())
        self.assertTrue(verify_case(self.root)["ok"])

    def test_report_cannot_be_written_into_protected_case_directories(self) -> None:
        for relative in ("evidence/originals/out.html", "evidence/derived/out.html", "audit/out.html", "findings/out.html", "timeline/out.html"):
            with self.subTest(relative=relative):
                with self.assertRaises(CasebookError):
                    write_report(self.root, "html", self.root / relative)
                self.assertFalse((self.root / relative).exists())
        self.assertTrue(verify_case(self.root)["ok"])

    def test_report_rejects_symlink_destination(self) -> None:
        target = self.base / "outside-report.html"
        link = self.root / "reports" / "linked.html"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable on this platform")
        with self.assertRaises(CasebookError):
            write_report(self.root, "html", link)
        self.assertFalse(target.exists())

    def test_failed_report_and_digest_writes_leave_no_partial_file(self) -> None:
        report_path = self.root / "reports" / "partial.html"
        with patch("casebook.core.os.fsync", side_effect=OSError("simulated disk failure")):
            with self.assertRaises(OSError):
                write_report(self.root, "html", report_path)
        self.assertFalse(report_path.exists())

        manifest_path = self.base / "partial.digest.json"
        with patch("casebook.core.os.fsync", side_effect=OSError("simulated disk failure")):
            with self.assertRaises(OSError):
                export_digest(self.root, manifest_path)
        self.assertFalse(manifest_path.exists())
        self.assertTrue(verify_case(self.root)["ok"])

    def test_markdown_report_escapes_table_cells_and_headings(self) -> None:
        add_note(self.root, "pipe | and\nnewline")
        add_finding(self.root, "Title\nwith newline", "low", "Description")
        rendered = render_markdown_for(self.root)
        self.assertIn("pipe \\| and newline", rendered)
        self.assertIn("### FND-0001 · Title with newline", rendered)
        self.assertNotIn("\nwith newline", rendered)

    def test_doctor_reports_actual_terminal_fallback(self) -> None:
        code, out, err = self.invoke(["doctor"])
        self.assertEqual(code, 0, (out, err))
        self.assertIn("Terminal rendering", out)
        self.assertIn("ASCII fallback", out)


def render_markdown_for(root: Path) -> str:
    from casebook.reports import collect_report_data, render_markdown
    return render_markdown(collect_report_data(root))


class AnalyzeTests(FeatureTestCase):
    def test_clean_case_analysis_passes_and_strict_mode_succeeds(self) -> None:
        record = add_evidence(self.root, self.write_input())
        add_finding(self.root, "Linked finding", "low", "Synthetic", evidence_ids=[record["evidence_id"]])
        result = analyze_case(self.root)
        self.assertTrue(result["ok"])
        self.assertTrue(result["strict_ok"], result["observations"])
        self.assertEqual(result["summary"]["error"], 0)
        self.assertEqual(result["summary"]["warning"], 0)
        code, out, _ = self.invoke(["analyze", str(self.root), "--strict"])
        self.assertEqual(code, 0, out)

    def test_future_event_time_warns_and_strict_mode_fails(self) -> None:
        add_note(self.root, "Future observation", event_time="2099-01-01T00:00:00Z")
        result = analyze_case(self.root)
        self.assertTrue(result["ok"])
        self.assertFalse(result["strict_ok"])
        self.assertTrue(any(item["code"] == "note.future_event_time" for item in result["observations"]))
        code, out, err = self.invoke(["analyze", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("PASSED with warnings", out + err)
        code, out, err = self.invoke(["analyze", str(self.root), "--strict"])
        self.assertEqual(code, 2)
        self.assertIn("strict mode", out + err)

    def test_duplicate_evidence_digest_is_reported_as_info(self) -> None:
        add_evidence(self.root, self.write_input("one.txt", b"same bytes"))
        add_evidence(self.root, self.write_input("two.txt", b"same bytes"))
        result = analyze_case(self.root)
        self.assertTrue(result["ok"])
        self.assertTrue(any(item["code"] == "evidence.duplicate_digest" for item in result["observations"]))

    def test_integrity_failure_fails_analysis(self) -> None:
        record = add_evidence(self.root, self.write_input())
        (self.root / record["stored_path"]).write_bytes(b"tampered")
        result = analyze_case(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any(item["code"] == "integrity" for item in result["observations"]))
        code, _, _ = self.invoke(["analyze", str(self.root)])
        self.assertEqual(code, 2)


class MerkleTests(FeatureTestCase):
    def test_snapshot_is_deterministic_and_stored_snapshot_round_trips(self) -> None:
        first = merkle_snapshot(self.root)
        second = merkle_snapshot(self.root)
        self.assertEqual(first, second)
        self.assertEqual(first["format"], SNAPSHOT_FORMAT)
        self.assertEqual(first["algorithm"], MERKLE_ALGORITHM)
        self.assertEqual(first["tree_size"], 1)
        self.assertEqual(len(first["root"]), 64)
        output = self.base / "case.merkle.json"
        path, saved = save_merkle_snapshot(self.root, output)
        self.assertEqual(saved, first)
        self.assertEqual(load_merkle_snapshot(path), first)
        with self.assertRaises(FileExistsError):
            save_merkle_snapshot(self.root, output)
        for relative in (
            "evidence/originals/snap.json",
            "reports/snap.json",
            "snap.json",
            "linked.json",
        ):
            destination = self.root / relative
            if relative == "linked.json":
                try:
                    destination.symlink_to(self.base / "outside.json")
                except (OSError, NotImplementedError):
                    continue
            with self.subTest(relative=relative):
                with self.assertRaises(CasebookError):
                    save_merkle_snapshot(self.root, destination)
                if relative != "linked.json":
                    self.assertFalse(destination.exists())

    def test_inclusion_proofs_verify_for_evidence_finding_note_and_sequence(self) -> None:
        source = self.write_input("bundle.txt", b"proof bytes")
        evidence = add_evidence(self.root, source)
        finding = add_finding(self.root, "Proof finding", "medium", "Synthetic", evidence_ids=[evidence["evidence_id"]])
        note = add_note(self.root, "Proof note")
        audit = [json.loads(line) for line in (self.root / "audit" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        snapshot = merkle_snapshot(self.root)
        self.assertEqual(snapshot["root"], merkle_root_for_audit(audit))
        self.assertEqual(snapshot["tree_size"], len(audit))

        for selector in (
            {"evidence_id": evidence["evidence_id"]},
            {"finding_id": finding["finding_id"]},
            {"note_id": note["note_id"]},
        ):
            with self.subTest(selector=selector):
                proof = create_inclusion_proof(self.root, **selector)
                proof_path = self.base / f"proof-{next(iter(selector))}.json"
                proof_path.write_text(json.dumps(proof), encoding="utf-8")
                result = verify_inclusion_proof(proof_path, snapshot["root"])
                self.assertTrue(result["ok"], result["problems"])
                self.assertEqual(result["tree_size"], len(audit))
                self.assertEqual(result["event_hash"], proof["event_hash"])

        for sequence in range(1, len(audit) + 1):
            proof = create_inclusion_proof(self.root, sequence=sequence)
            proof_path = self.base / f"seq-{sequence}.json"
            proof_path.write_text(json.dumps(proof), encoding="utf-8")
            result = verify_inclusion_proof(proof_path, snapshot["root"])
            self.assertTrue(result["ok"], (sequence, result["problems"]))
            self.assertEqual(result["sequence"], sequence)

    def test_inclusion_proof_checks_artifact_bytes_and_size(self) -> None:
        source = self.write_input("artifact.bin", b"original artifact bytes")
        evidence = add_evidence(self.root, source)
        output = self.base / "evidence.proof.json"
        path, proof = save_inclusion_proof(self.root, output, evidence_id=evidence["evidence_id"])
        result = verify_inclusion_proof(path, proof["root"], source)
        self.assertTrue(result["ok"], result["problems"])
        self.assertTrue(result["artifact_checked"])
        self.assertEqual(result["artifact_sha256"], sha256_file(source))

        changed = self.write_input("changed.bin", b"different artifact bytes")
        result = verify_inclusion_proof(path, proof["root"], changed)
        self.assertFalse(result["ok"])
        self.assertTrue(any("SHA-256" in problem for problem in result["problems"]))

        same_bytes_link = self.input_dir / "linked-artifact.bin"
        try:
            same_bytes_link.symlink_to(source)
        except (OSError, NotImplementedError):
            pass
        else:
            result = verify_inclusion_proof(path, proof["root"], same_bytes_link)
            self.assertFalse(result["ok"])
            self.assertTrue(any("symbolic link" in problem for problem in result["problems"]))

    def test_inclusion_proof_detects_wrong_root_and_tampered_event(self) -> None:
        evidence = add_evidence(self.root, self.write_input())
        output = self.base / "proof.json"
        path, proof = save_inclusion_proof(self.root, output, evidence_id=evidence["evidence_id"])
        wrong_root = "0" * 64
        result = verify_inclusion_proof(path, wrong_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("trusted root" in problem for problem in result["problems"]))

        tampered = json.loads(path.read_text(encoding="utf-8"))
        tampered["event"]["details"]["record"]["filename"] = "rewritten.txt"
        tampered_path = self.base / "tampered-proof.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        result = verify_inclusion_proof(tampered_path, proof["root"])
        self.assertFalse(result["ok"])
        self.assertTrue(any("event_hash" in problem for problem in result["problems"]))

        malformed = json.loads(path.read_text(encoding="utf-8"))
        malformed["format"] = "unknown"
        malformed_path = self.base / "malformed-proof.json"
        malformed_path.write_text(json.dumps(malformed), encoding="utf-8")
        result = verify_inclusion_proof(malformed_path, proof["root"])
        self.assertFalse(result["ok"])
        self.assertTrue(any("format" in problem for problem in result["problems"]))

    def test_consistency_proof_extends_snapshots_of_various_sizes(self) -> None:
        snapshots: list[tuple[int, Path, dict]] = []
        for step in range(5):
            snapshot = merkle_snapshot(self.root)
            path = self.base / f"snapshot-{step}.json"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            snapshots.append((snapshot["tree_size"], path, snapshot))
            add_evidence(self.root, self.write_input(f"file-{step}.txt", f"payload {step}".encode()))
        final = merkle_snapshot(self.root)
        for old_size, snapshot_path, snapshot in snapshots:
            with self.subTest(old_size=old_size, new_size=final["tree_size"]):
                proof = create_consistency_proof(self.root, snapshot_path)
                self.assertEqual(proof["old_size"], old_size)
                self.assertEqual(proof["new_size"], final["tree_size"])
                proof_path = self.base / f"consistency-{old_size}.json"
                proof_path.write_text(json.dumps(proof), encoding="utf-8")
                result = verify_consistency_proof(proof_path, snapshot["root"], final["root"])
                self.assertTrue(result["ok"], result["problems"])
                wrong = verify_consistency_proof(proof_path, snapshot["root"], "f" * 64)
                self.assertFalse(wrong["ok"])
                wrong_old = verify_consistency_proof(proof_path, "e" * 64, final["root"])
                self.assertFalse(wrong_old["ok"])

    def test_consistency_proof_from_empty_snapshot(self) -> None:
        empty = {
            "format": SNAPSHOT_FORMAT,
            "algorithm": MERKLE_ALGORITHM,
            "case_id": self.meta["case_id"],
            "tree_size": 0,
            "root": EMPTY_ROOT_HEX,
            "audit_head_hash": "0" * 64,
        }
        snapshot_path = self.base / "empty-snapshot.json"
        snapshot_path.write_text(json.dumps(empty), encoding="utf-8")
        proof = create_consistency_proof(self.root, snapshot_path)
        self.assertEqual(proof["old_size"], 0)
        self.assertEqual(proof["proof"], [])
        proof_path = self.base / "empty-consistency.json"
        proof_path.write_text(json.dumps(proof), encoding="utf-8")
        result = verify_consistency_proof(proof_path, EMPTY_ROOT_HEX, proof["new_root"])
        self.assertTrue(result["ok"], result["problems"])

    def test_consistency_rejects_wrong_case_shorter_journal_and_diverged_prefix(self) -> None:
        add_evidence(self.root, self.write_input())
        snapshot_path = self.base / "early.merkle.json"
        save_merkle_snapshot(self.root, snapshot_path)

        other_root, _ = init_case(self.base / "OTHER-CASE", "Other")
        other_snapshot = merkle_snapshot(other_root)
        other_path = self.base / "other.merkle.json"
        other_path.write_text(json.dumps(other_snapshot), encoding="utf-8")
        with self.assertRaises(CasebookError):
            create_consistency_proof(self.root, other_path)

        audit_path = self.root / "audit" / "events.jsonl"
        original = audit_path.read_text(encoding="utf-8")
        audit_path.write_text(original.splitlines()[0] + "\n", encoding="utf-8")
        with self.assertRaises(CasebookError):
            create_consistency_proof(self.root, snapshot_path)

        # Divergent prefix that still has a valid hash chain is also rejected.
        rewritten = original.splitlines()[0]
        event = json.loads(rewritten)
        event["details"]["case_id"] = "CB-REWRITTEN"
        from casebook.integrity import GENESIS_HASH, audit_event_hash
        event["previous_hash"] = GENESIS_HASH
        event["event_hash"] = audit_event_hash({k: v for k, v in event.items() if k != "event_hash"})
        audit_path.write_text(json.dumps(event) + "\n" + original.splitlines()[1] + "\n", encoding="utf-8")
        with self.assertRaises(CasebookError):
            create_consistency_proof(self.root, snapshot_path)

    def test_cli_merkle_workflow(self) -> None:
        source = self.write_input("cli.zip", b"not-a-zip")
        evidence = add_evidence(self.root, source)
        snapshot_path = self.base / "cli.merkle.json"
        code, out, err = self.invoke(["merkle", "show", str(self.root), "--out", str(snapshot_path)])
        self.assertEqual(code, 0, (out, err))
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))

        proof_path = self.base / "cli.proof.json"
        code, out, err = self.invoke(
            ["merkle", "proof", str(self.root), "--evidence", evidence["evidence_id"], "--out", str(proof_path)]
        )
        self.assertEqual(code, 0, (out, err))
        code, out, err = self.invoke(
            ["merkle", "verify", str(proof_path), "--root", snapshot["root"], "--artifact", str(source)]
        )
        self.assertEqual(code, 0, (out, err))
        self.assertIn("PASSED", out)
        code, out, err = self.invoke(["merkle", "verify", str(proof_path), "--root", "0" * 64])
        self.assertEqual(code, 2)
        self.assertIn("FAILED", out + err)

        add_note(self.root, "Added after snapshot")
        new_snapshot = merkle_snapshot(self.root)
        consistency_path = self.base / "cli.consistency.json"
        code, out, err = self.invoke(
            ["merkle", "extend", str(self.root), "--since", str(snapshot_path), "--out", str(consistency_path)]
        )
        self.assertEqual(code, 0, (out, err))
        code, out, err = self.invoke(
            [
                "merkle", "verify-extend", str(consistency_path),
                "--old-root", snapshot["root"], "--new-root", new_snapshot["root"],
            ]
        )
        self.assertEqual(code, 0, (out, err))
        self.assertIn("PASSED", out)
        code, out, err = self.invoke(
            [
                "merkle", "verify-extend", str(consistency_path),
                "--old-root", snapshot["root"], "--new-root", "0" * 64,
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("FAILED", out + err)

    def test_merkle_snapshot_includes_verification_note_constraints(self) -> None:
        # A damaged journal must not silently produce an inclusion proof.
        audit_path = self.root / "audit" / "events.jsonl"
        audit_path.write_text("{broken\n", encoding="utf-8")
        with self.assertRaises(CasebookError):
            create_inclusion_proof(self.root, sequence=1)
        with self.assertRaises(CasebookError):
            create_inclusion_proof(self.root)


class DigestDeltaTests(FeatureTestCase):
    def test_delta_reports_unchanged_and_append_only_advances(self) -> None:
        first_evidence = add_evidence(self.root, self.write_input("first.txt", b"first"))
        add_note(self.root, "Initial note")
        manifest_path = self.base / "case.digest.json"
        export_digest(self.root, manifest_path)

        unchanged = diff_digest(self.root, manifest_path)
        self.assertTrue(unchanged["ok"], unchanged["problems"])
        self.assertTrue(unchanged["append_only"])
        self.assertEqual(sum(item["added"] for item in unchanged["summary"].values()), 0)
        self.assertTrue(unchanged["continuity"]["ok"])

        second_evidence = add_evidence(self.root, self.write_input("second.txt", b"second"))
        finding = add_finding(
            self.root, "New finding", "high", "Added after anchor", evidence_ids=[second_evidence["evidence_id"]]
        )
        add_note(self.root, "Later note")
        advanced = diff_digest(self.root, manifest_path)
        self.assertTrue(advanced["ok"], advanced["problems"])
        self.assertTrue(advanced["append_only"])
        self.assertEqual(advanced["summary"]["evidence"], {"before": 1, "after": 2, "added": 1, "removed": 0, "changed": 0})
        self.assertEqual(advanced["summary"]["findings"]["added"], 1)
        self.assertEqual(advanced["summary"]["notes"], {"before": 1, "after": 2, "added": 1, "removed": 0, "changed": 0})
        self.assertEqual(advanced["changes"]["evidence"]["added"][0]["evidence_id"], second_evidence["evidence_id"])
        self.assertEqual(advanced["changes"]["findings"]["added"][0]["finding_id"], finding["finding_id"])
        self.assertGreater(advanced["continuity"]["added_events"], 0)
        self.assertEqual(advanced["continuity"]["old_count"], unchanged["continuity"]["old_count"])

        # Existing digest verification still guards the anchored prefix.
        self.assertFalse(verify_digest(self.root, manifest_path)["ok"])

    def test_delta_reports_tampered_evidence_and_changed_records(self) -> None:
        evidence = add_evidence(self.root, self.write_input())
        manifest_path = self.base / "case.digest.json"
        export_digest(self.root, manifest_path)
        (self.root / evidence["stored_path"]).write_bytes(b"tampered after manifest")
        result = diff_digest(self.root, manifest_path)
        self.assertFalse(result["ok"])
        self.assertTrue(any("integrity" in problem.lower() for problem in result["problems"]))

        # Remove a record from the index to simulate a non-additive change.
        (self.root / evidence["stored_path"]).write_bytes(b"synthetic evidence\n")
        index_path = self.root / "evidence" / "index.jsonl"
        original_index = index_path.read_text(encoding="utf-8")
        index_path.write_text("", encoding="utf-8")
        removed = diff_digest(self.root, manifest_path)
        self.assertFalse(removed["ok"])
        self.assertFalse(removed["append_only"])
        self.assertEqual(len(removed["changes"]["evidence"]["removed"]), 1)
        index_path.write_text(original_index, encoding="utf-8")

    def test_delta_rejects_tampered_manifest_and_truncated_journal(self) -> None:
        add_evidence(self.root, self.write_input())
        first = self.base / "first.digest.json"
        export_digest(self.root, first)
        add_note(self.root, "After first manifest")
        second = self.base / "second.digest.json"
        export_digest(self.root, second)

        tampered = json.loads(second.read_text(encoding="utf-8"))
        tampered["case"]["title"] = "Rewritten"
        tampered_path = self.base / "tampered.digest.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        result = diff_digest(self.root, tampered_path)
        self.assertFalse(result["ok"])
        self.assertTrue(any("Manifest digest" in problem for problem in result["problems"]))

        audit_path = self.root / "audit" / "events.jsonl"
        lines = audit_path.read_text(encoding="utf-8").splitlines()
        audit_path.write_text("\n".join(lines[:1]) + "\n", encoding="utf-8")
        truncated = diff_digest(self.root, first)
        self.assertFalse(truncated["ok"])
        self.assertFalse(truncated["continuity"]["ok"])

    def test_cli_delta_output_and_exit_codes(self) -> None:
        evidence = add_evidence(self.root, self.write_input())
        manifest_path = self.base / "cli.digest.json"
        export_digest(self.root, manifest_path)
        # Exporting the digest itself appends one audit event after the snapshot.
        code, out, err = self.invoke(["delta", str(self.root), "--since", str(manifest_path)])
        self.assertEqual(code, 0, (out, err))
        self.assertIn("append-only", out)
        self.assertIn("+1 audit event(s)", out)
        add_finding(self.root, "CLI delta finding", "low", "Synthetic", evidence_ids=[evidence["evidence_id"]])
        code, out, err = self.invoke(["delta", str(self.root), "--since", str(manifest_path)])
        self.assertEqual(code, 0, (out, err))
        self.assertIn("append-only", out)
        self.assertIn("+1 record(s)", out)
        self.assertIn("New finding", out)

        (self.root / evidence["stored_path"]).write_bytes(b"changed")
        code, out, err = self.invoke(["delta", str(self.root), "--since", str(manifest_path)])
        self.assertEqual(code, 2)
        self.assertIn("diverged", out + err)


if __name__ == "__main__":
    unittest.main()
