"""Isolated regression tests. Run python3 -I -B -W error test_teardown.py -v."""

import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("teardown.py")
SID = "11111111-2222-4333-8444-555555555555"
EXCLUSIVE = "--exclusive-writers-stopped"
spec = importlib.util.spec_from_file_location("session_teardown_under_test", SCRIPT)
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)


class Fixture(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="teardown-test-")
        self.addCleanup(fixture.cleanup)
        self.base = Path(fixture.name).resolve()
        self.sp = self.base / SID / "scratchpad"
        self.sp.parent.mkdir(mode=0o700)
        self.sp.mkdir(mode=0o700)
        self.receipts = self.base / "receipts"
        self.manifest = self.base / "manifest.json"
        self.env = {"HOME": str(self.base), "TMPDIR": str(self.base), "PATH": "/usr/bin:/bin",
                    "SESSION_TEARDOWN_SESSION_ID": SID, "SESSION_TEARDOWN_SCRATCHPAD": str(self.sp),
                    "SESSION_TEARDOWN_ROOT": str(self.receipts)}
        self.m = {"schema_version": "session-teardown.manifest/v2", "session_id": SID,
                  "scratchpad": str(self.sp), "temporary": [], "durable": [], "retain": [],
                  "shared": [], "journals": [], "processes": [], "locks": [], "handoff": {"required": False}}

    def cli(self, *args, rc=0, env=None, data=None):
        run = subprocess.run([sys.executable, "-I", "-B", "-W", "error", SCRIPT, *args],
                             cwd=self.base, env=self.env if env is None else env,
                             capture_output=True, input=data, timeout=15)
        self.assertEqual(run.returncode, rc, (args, run.stderr, run.stdout))
        return json.loads(run.stdout) if run.stdout else run.stderr.decode()

    def write(self, path, data=b"content"):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def owned(self, name):
        path = self.write(self.sp / name)
        self.m["temporary"].append(self.cli("identify", path))
        return path

    def save(self):
        self.manifest.write_text(json.dumps(self.m), encoding="utf-8")

    def plan(self, exclusive=False, rc=0):
        self.save()
        return self.cli("plan", self.manifest, *([EXCLUSIVE] if exclusive else []), rc=rc)

    def apply(self, plan, exclusive=False, rc=0):
        return self.cli("apply", self.manifest, "--expect-plan", plan["plan_digest"],
                        *([EXCLUSIVE] if exclusive else []), rc=rc)

    def run_both(self, exclusive=False, rc=0):
        applied = self.apply(self.plan(exclusive, rc), exclusive, rc)
        receipt = Path(applied["receipt_path"])
        return receipt, json.loads(receipt.read_bytes())


class TeardownTests(Fixture):
    def test_owned_exact_file_removed_and_directory_preserved(self):
        tmp = self.owned("work/out.log")
        _, receipt = self.run_both(True)
        self.assertFalse(tmp.exists())
        self.assertTrue(tmp.parent.is_dir())
        self.assertEqual(receipt["final_status"], "TEARDOWN_COMPLETE")
        self.assertEqual([e["path"] for e in receipt["temporary_artifacts_removed"]], [str(tmp)])

    def test_durable_evidence_preserved(self):
        tmp = self.owned("temporary")
        result = self.write(self.base / "durable", b"result")
        h = hashlib.sha256(b"result").hexdigest()
        self.m["durable"] = [{"path": str(result), "role": "result", "sha256": h}]
        _, receipt = self.run_both(True)
        self.assertEqual(result.read_bytes(), b"result")
        self.assertEqual(receipt["durable"][0]["observed_sha256"], h)
        self.assertFalse(tmp.exists())

    def test_shared_file_and_protected_directories(self):
        shared = self.owned("peer/draft")
        retained = self.owned("recovery/only-copy")
        outside = self.write(self.base / "shared")
        self.m["shared"] = [str(shared.parent), str(outside)]
        self.m["retain"] = [{"path": str(retained.parent), "reason": "only copy"}]
        _, r = self.run_both(True)
        self.assertTrue(all(p.exists() for p in (shared, retained, outside)))
        self.assertEqual(r["temporary_artifacts_removed"], [])

    def test_unknown_outside_and_directory_declarations_preserved(self):
        unknown = self.write(self.sp / "mystery")
        outside = self.write(self.base / "outside")
        record = self.cli("identify", unknown)
        self.m["temporary"] = [dict(record, path=str(outside)), dict(record, path=str(self.sp))]
        _, r = self.run_both(True)
        self.assertTrue(outside.exists() and unknown.exists())
        self.assertEqual(r["final_status"], "COMPLETE_WITH_UNRESOLVED")

    def test_symlink_and_special_entries_preserved(self):
        real = self.write(self.base / "precious")
        (self.sp / "foreign").symlink_to(self.base, target_is_directory=True)
        (self.sp / "alias").symlink_to(real)
        os.mkfifo(self.sp / "pipe")
        _, r = self.run_both(True)
        self.assertEqual(real.read_bytes(), b"content")
        self.assertTrue((self.sp / "foreign").is_symlink() and (self.sp / "alias").is_symlink())
        self.assertTrue(stat.S_ISFIFO((self.sp / "pipe").stat().st_mode))
        self.assertEqual(r["temporary_artifacts_removed"], [])

    def test_cited_snapshot_and_inside_journal_preserved(self):
        keep = self.owned('evidence/quoted"note')
        free = self.owned("evidence/scratch")
        journal = self.write(self.sp / "journal", json.dumps(str(keep)).encode())
        self.m["temporary"].append(self.cli("identify", journal))
        self.m["journals"] = [str(journal)]
        _, r = self.run_both(True)
        self.assertTrue(journal.exists() and keep.exists())
        self.assertFalse(free.exists())
        self.assertTrue(any(str(keep) in u for u in r["unresolved_items"]))

    def test_bad_durable_evidence_blocks_batch(self):
        tmp = self.owned("t")
        for path, expected in ((self.base / "missing", None), (self.write(self.base / "bad"), "0"*64),
                               (tmp, None)):
            with self.subTest(path=path):
                self.m["durable"] = [{"path": str(path), "role": "result", "sha256": expected}]
                p, r = self.run_both(True, 2)
                self.assertEqual(r["final_status"], "HALTED")
                self.assertFalse(self.cli("verify-receipt", p, rc=2)["valid"])
                self.assertTrue(tmp.exists())

    def test_rerun_reconciles_absence_and_preserves_reappeared_name(self):
        tmp = self.owned("t")
        p = self.plan(True)
        self.apply(p, True)
        self.apply(p, True, 3)
        self.assertEqual(self.cli("status")["previously_removed_absent"], [str(tmp)])
        self.m["temporary"].clear()
        self.owned("t")
        newer = self.write(self.sp / "arrived")
        _, second = self.run_both(True)
        self.assertEqual(second["temporary_artifacts_removed"], [])
        self.assertEqual(second["reconciliation"]["previously_removed_present_again"], [str(tmp)])
        self.assertTrue(newer.exists() and tmp.exists())

    def test_unavailable_handoff_or_empty_ack_blocks_removal(self):
        tmp = self.owned("t")
        for status in ("UNREACHABLE", "ACKNOWLEDGED"):
            self.m["handoff"] = {"required": True, "target": "reviewer", "work": "review evidence",
                                 "status": status, "evidence": " "}
            _, r = self.run_both(True, 2)
            self.assertIn(r["handoff"]["status"], ("UNREACHABLE", "UNACKNOWLEDGED"))
            self.assertTrue(tmp.exists())

    def test_partial_failure_records_success_and_stops_batch(self):
        paths = [self.owned(n) for n in ("a", "b", "c")]
        p = self.plan(True)
        original = td.delete_one
        def simulated_failure(ctx, entry):
            if entry["path"] == str(paths[1]):
                raise OSError("simulated I/O failure")
            return original(ctx, entry)
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", simulated_failure):
            r = td.apply(td.binding(), str(self.manifest), p["plan_digest"], True)
        self.assertEqual((r["final_status"], r["removed"]), ("PARTIAL", 1))
        self.assertFalse(paths[0].exists())
        self.assertTrue(paths[1].exists() and paths[2].exists())
        _, second = self.run_both(True)
        self.assertEqual(len(second["temporary_artifacts_removed"]), 2)

    def test_process_observation_never_signals(self):
        tmp = self.owned("t")
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(45)"],
                              cwd=self.base, env=self.env) as proc:
            try:
                self.m["processes"] = [{"pid": proc.pid, "command": "fixture process"}]
                _, r = self.run_both(True, 2)
                self.assertIn(r["processes"][0]["observed"], ("UNOBSERVABLE", "PID_ALIVE_COMMAND_DIFFERS",
                                                             "NOT_VISIBLE"))
                self.assertIsNone(proc.poll())
                self.assertTrue(tmp.exists())
            finally:
                proc.terminate()

    def test_verify_receipt_tampering_and_later_drift(self):
        durable = self.write(self.base / "result")
        self.m["durable"] = [{"path": str(durable), "role": "result", "sha256": None}]
        path, r = self.run_both()
        self.assertEqual(r["durable"][0]["check"], "PRESENT_NO_DIGEST")
        self.assertTrue(self.cli("verify-receipt", path)["valid"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        self.write(durable, b"changed")
        self.assertFalse(self.cli("verify-receipt", path, rc=2)["valid"])
        path.chmod(0o600)
        path.write_text(json.dumps(dict(r, mode="other")), encoding="utf-8")
        self.assertIn("digest", self.cli("verify-receipt", path, rc=3))

    def test_drift_and_independent_binding(self):
        tmp = self.owned("t")
        p = self.plan(True)
        self.write(tmp, b"changed")
        self.assertIn("plan changed", self.apply(p, True, 3))
        self.assertFalse(self.receipts.exists())
        foreign = self.base / "other" / SID / "scratchpad"
        foreign.mkdir(parents=True)
        self.m["scratchpad"] = str(foreign)
        self.plan(True, 3)
        self.m["scratchpad"] = str(self.sp)
        self.save()
        for key in ("SESSION_TEARDOWN_SESSION_ID", "SESSION_TEARDOWN_SCRATCHPAD"):
            env = {k: v for k, v in self.env.items() if k != key}
            self.cli("plan", self.manifest, env=env, rc=3)
        self.assertTrue(tmp.exists())

    def test_preserve_default_and_mode_bound_to_digest(self):
        tmp = self.owned("exact")
        p = self.plan()
        self.assertEqual(p["plan"]["allowlist"], [])
        self.apply(p, True, 3)
        r = self.apply(p)
        self.assertEqual((r["final_status"], r["removed"]), ("COMPLETE_WITH_UNRESOLVED", 0))
        self.assertTrue(tmp.exists())

    def test_identical_replacement_and_hardlink_retained(self):
        same = self.owned("same")
        self.write(self.base / "replacement").replace(same)
        hard = self.owned("hard")
        os.link(hard, self.base / "other-name")
        _, r = self.run_both(True)
        self.assertEqual(r["temporary_artifacts_removed"], [])
        self.assertTrue(same.exists() and hard.exists())

    def test_broken_oversized_and_binary_citation_sources_halt(self):
        tmp = self.owned("t")
        journal = self.base / "journal"
        self.m["journals"] = [str(journal)]
        for data in (None, b"\xff", b"x" * (16*1024*1024 + 1)):
            if data is not None:
                self.write(journal, data)
            plan = self.plan(True, 2)["plan"]
            self.assertTrue(plan["halt"])
            self.assertEqual(plan["allowlist"], [])
        self.assertTrue(tmp.exists())

    def test_lock_inside_scratchpad_is_protected(self):
        lock = self.owned("active.lock")
        self.m["locks"] = [str(lock)]
        _, r = self.run_both(True, 2)
        self.assertEqual(r["temporary_artifacts_removed"], [])
        self.assertTrue(lock.exists())

    def test_insight_private_nonoverwriting_and_referenced(self):
        tmp = self.owned("only-copy")
        note = ("Keep " + str(tmp)).encode()
        first = self.cli("insight", data=note)
        second = self.cli("insight", data=b"second note")
        self.assertNotEqual(first["path"], second["path"])
        path = Path(first["path"])
        self.assertEqual(path.read_bytes(), note)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.m["durable"].append(first)
        _, r = self.run_both(True)
        self.assertEqual(r["temporary_artifacts_removed"], [])
        self.assertTrue(tmp.exists())

    def test_receipt_store_rejects_overlap_symlinks_and_public_permissions(self):
        tmp = self.owned("t")
        link = self.base / "redirect"
        target = self.base / "elsewhere"
        target.mkdir(mode=0o700)
        link.symlink_to(target, target_is_directory=True)
        public = self.base / "public"
        public.mkdir()
        public.chmod(0o755)
        for root in (link, self.sp / "receipts", self.base, public):
            self.env["SESSION_TEARDOWN_ROOT"] = str(root)
            self.plan(True, 3)
        self.assertEqual(list(target.iterdir()), [])
        self.assertTrue(tmp.exists())

    def test_scratchpad_symlink_or_loose_permissions_refused(self):
        alias = self.base / "via"
        alias.symlink_to(self.sp.parent.parent, target_is_directory=True)
        self.env["SESSION_TEARDOWN_SCRATCHPAD"] = str(alias / SID / "scratchpad")
        self.plan(True, 3)
        self.env["SESSION_TEARDOWN_SCRATCHPAD"] = str(self.sp)
        self.sp.chmod(0o755)
        self.plan(True, 3)

    def test_concurrent_executor_refused_across_receipt_roots(self):
        tmp = self.owned("t")
        p = self.plan(True)
        with contextlib.ExitStack() as stack:
            fd = os.open(self.sp, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("another teardown", self.apply(p, True, 3))
            self.env["SESSION_TEARDOWN_ROOT"] = str(self.base / "second-store")
            self.assertIn("another teardown", self.apply(p, True, 3))
        self.assertTrue(tmp.exists())
        self.assertFalse(self.receipts.exists())

    def test_interruption_after_intent_protects_surviving_candidates(self):
        tmp = self.owned("t")
        p = self.plan(True)
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                td.apply(td.binding(), str(self.manifest), p["plan_digest"], True)
        status = self.cli("status")
        self.assertEqual(status["previous_teardowns"][0]["final_status"], "INTERRUPTED")
        self.assertEqual(status["uncertain_candidates"], [str(tmp)])
        _, r = self.run_both(True)
        self.assertEqual(r["temporary_artifacts_removed"], [])
        self.assertTrue(tmp.exists())

    def test_corrupt_or_orphan_history_refuses_next_cleanup(self):
        path, _ = self.run_both()
        tmp = self.owned("new")
        intent = path.with_suffix(".intent.json")
        intent.unlink()
        self.plan(True, 3)
        self.assertTrue(tmp.exists())

    def test_invalid_json_duplicates_and_noncanonical_paths_refused(self):
        self.save()
        self.manifest.write_text(self.manifest.read_text().replace('{"schema_version"',
                                 '{"shared": [], "schema_version"'), encoding="utf-8")
        self.assertIn("duplicate", self.cli("plan", self.manifest, rc=3))
        self.m["shared"] = [str(self.sp) + "/../other"]
        self.plan(True, 3)
        self.m["shared"] = []
        self.m["handoff"] = {"required": 0}
        self.plan(True, 3)

    def test_creation_record_and_manifest_symlink_refusals(self):
        target = self.write(self.base / "external")
        alias = self.sp / "alias"
        alias.symlink_to(target)
        for path in (alias, self.sp, target):
            self.cli("identify", path, rc=3)
        self.save()
        link = self.base / "manifest-link"
        link.symlink_to(self.manifest)
        self.cli("plan", link, rc=3)

    def test_denied_process_query_is_explicit(self):
        with patch.object(td.subprocess, "run", side_effect=PermissionError):
            self.assertEqual(td.process_state({"pid": 42, "command": "fixture"}), "UNOBSERVABLE")

    def test_changed_journal_invalidates_approved_plan(self):
        tmp = self.owned("t")
        journal = self.write(self.base / "journal", b"initial")
        self.m["journals"] = [str(journal)]
        p = self.plan(True)
        self.write(journal, str(tmp).encode())
        self.apply(p, True, 3)
        _, r = self.run_both(True)
        self.assertEqual(r["temporary_artifacts_removed"], [])
        self.assertTrue(tmp.exists())

    def test_directory_replaced_by_symlink_after_intent(self):
        tmp = self.owned("nested/leaf")
        p = self.plan(True)
        original = td.delete_one
        def replace_parent(ctx, entry):
            tmp.parent.rename(self.base / "moved")
            tmp.parent.symlink_to(self.base / "moved", target_is_directory=True)
            return original(ctx, entry)
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", replace_parent):
            r = td.apply(td.binding(), str(self.manifest), p["plan_digest"], True)
        self.assertEqual(r["final_status"], "PARTIAL")
        self.assertTrue((self.base / "moved" / "leaf").exists())

    def test_symlink_citation_blocks_removal_of_real_target(self):
        target = self.owned("checkpoint")
        link = self.sp / "last-checkpoint"
        link.symlink_to(target)
        self.m["journals"] = [str(self.write(self.base / "log", str(link).encode()))]
        _, receipt = self.run_both(True, 2)
        self.assertEqual(receipt["temporary_artifacts_removed"], [])
        self.assertEqual(link.read_bytes(), b"content")

    def test_directory_citation_preserves_descendants(self):
        retained = self.owned("checkpoints/only")
        free = self.owned("unrelated")
        self.m["journals"] = [str(self.write(self.base / "log", str(retained.parent).encode()))]
        _, r = self.run_both(True)
        self.assertTrue(retained.exists())
        self.assertEqual([e["path"] for e in r["temporary_artifacts_removed"]], [str(free)])

    def test_reappeared_name_with_case_variant_preserved(self):
        self.owned("First")
        self.run_both(True)
        self.m["temporary"].clear()
        changed = self.owned("FIRST")
        _, r = self.run_both(True)
        self.assertTrue(changed.exists())
        self.assertEqual(r["temporary_artifacts_removed"], [])

    def test_unlink_success_followed_by_directory_sync_error(self):
        tmp = self.owned("t")
        other = self.owned("z")
        plan = self.plan(True)
        actual_delete = td.delete_one
        def fail_at_sync(ctx, entry):
            with patch.object(td.os, "fsync", side_effect=OSError("simulated sync failure")):
                return actual_delete(ctx, entry)
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", fail_at_sync):
            result = td.apply(td.binding(), str(self.manifest), plan["plan_digest"], True)
        self.assertEqual((result["final_status"], result["removed"]), ("PARTIAL", 1))
        self.assertTrue(other.exists())
        self.assertEqual(self.cli("status")["previously_removed_absent"], [str(tmp)])

    def test_uncertain_removal_from_partial_receipt_prevents_retry(self):
        tmp = self.owned("t")
        plan = self.plan(True)
        def lose_result(ctx, entry):
            tmp.unlink()
            raise OSError("simulated loss of result")
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", lose_result):
            result = td.apply(td.binding(), str(self.manifest), plan["plan_digest"], True)
        self.assertEqual(result["final_status"], "PARTIAL")
        self.assertEqual(self.cli("status")["uncertain_candidates"], [str(tmp)])
        self.m["temporary"].clear()
        self.owned("t")
        self.run_both(True)
        self.assertTrue(tmp.exists())

    def test_status_survives_scratchpad_loss(self):
        self.run_both()
        self.sp.rmdir()
        env = {k: v for k, v in self.env.items() if k != "SESSION_TEARDOWN_SCRATCHPAD"}
        self.assertEqual(self.cli("status", env=env)["previous_teardowns"][0]["final_status"],
                         "TEARDOWN_COMPLETE")

    def test_receipt_history_is_bound_to_original_scratchpad(self):
        self.run_both()
        self.sp.rename(self.sp.with_name("old-scratchpad"))
        self.sp.mkdir(mode=0o700)
        tmp = self.owned("t")
        self.plan(True, 3)
        self.cli("insight", data=b"wrong workspace", rc=3)
        self.assertTrue(tmp.exists())

    def test_postcheck_detects_external_change_and_new_arrival(self):
        self.owned("t")
        shared = self.write(self.base / "shared")
        self.m["shared"] = [str(shared)]
        plan = self.plan(True)
        original = td.delete_one
        def changed_during_run(ctx, entry):
            result = original(ctx, entry)
            self.write(shared, b"another writer")
            self.write(self.sp / "arrival")
            return result
        with patch.dict(os.environ, self.env, clear=True), patch.object(td, "delete_one", changed_during_run):
            result = td.apply(td.binding(), str(self.manifest), plan["plan_digest"], True)
        self.assertEqual(result["final_status"], "PARTIAL")
        self.assertTrue(any(str(shared) in e for e in result["exceptions"]))
        self.assertTrue((self.sp / "arrival").exists())
        self.assertTrue(any("arrival" in e for e in result["unresolved_items"]))

    def test_two_competing_applies_cannot_replay_a_review(self):
        tmp = self.owned("t")
        p = self.plan(True)
        args = [sys.executable, "-I", "-B", SCRIPT, "apply", self.manifest, EXCLUSIVE,
                "--expect-plan", p["plan_digest"]]
        with contextlib.ExitStack() as stack:
            procs = [stack.enter_context(subprocess.Popen(args, cwd=self.base, env=self.env,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)) for _ in range(2)]
            outputs = [proc.communicate(timeout=10) for proc in procs]
        self.assertEqual(sorted(proc.returncode for proc in procs), [0, 3], outputs)
        self.assertEqual(len(self.cli("status")["previous_teardowns"]), 1)
        self.assertFalse(tmp.exists())


if __name__ == "__main__":
    unittest.main()
