"""Focused consumer regressions using full production modules and synthetic evidence.

No Lean/Lake/runner child is started. Synthetic PIDs, lock identities, logs and
oleans test evidence consumption only; they are not compiler or theorem proof.
Program manifest/preflight and statement scope are fixed test boundaries. B3
request tests stop at a mocked enqueue boundary, with memory and Git probes
disabled. Set FPG_BUILD_CONSUMER_FIXTURE_ROOT to retain fixtures in an admitted
directory. The default also retains fixtures under work/ for diagnosis.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import build_reuse as reuse
import builds
import program

MODULE = "FinitePGroups.ConsumerFixture"
DECLARATION = "FinitePGroups.consumerFixture"
TASK = "TASK-LF-CONSUMER-FIXTURE"
RUN = "RUN-CONSUMER-FIXTURE"
BUILD = "B-CONSUMER-FIXTURE"
METHOD_IDS = {'test_fresh_b1_and_b2_pass_without_reuse_requirements': 'm01', 'test_unqualified_done_zero_is_rejected_without_rewriting_outcome': 'm02', 'test_full_fingerprint_and_missing_pass_fail_closed': 'm03', 'test_pass_cannot_claim_missing_execution_or_owned_release': 'm04', 'test_pass_and_original_grant_must_bind_same_execution': 'm05', 'test_actual_runner_child_terminal_evidence_is_required': 'm06', 'test_later_unqualified_observation_cannot_hide_behind_old_pass': 'm07', 'test_b2_current_reuse_keeps_original_provenance': 'm08', 'test_b2_reuse_keeps_original_target_artifact_checks': 'm09', 'test_b3_unqualified_done_zero_is_not_green_reuse': 'm10', 'test_b3_qualified_green_requires_current_full_input_and_window': 'm11', 'test_b3_existing_admission_gates_remain_in_force': 'm12', 'test_actual_request_consumer_enqueues_after_unqualified_observation': 'm13', 'test_actual_request_consumer_retains_qualified_green_shortcut': 'm14'}


class Fixture:
    def __init__(self, root, kind="LEAN_FILE", *, original=False, root_module=False,
                 provenance="MAIN_STRUCTURED_VALIDATED"):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.kind = kind
        self.cls = "B1" if kind == "LEAN_FILE" else "B3" if kind == "LAKE_PROJECT_CHECK" or root_module else "B2"
        self.target = "FinitePGroups/ConsumerFixture.lean" if kind == "LEAN_FILE" else "" if kind == "LAKE_PROJECT_CHECK" else "FinitePGroups" if root_module else MODULE
        self.command = builds.build_intent_to_command(kind, self.target)
        self.put("FinitePGroups/ConsumerFixture.lean", b"-- synthetic input; never compiled\n")
        self.put("FinitePGroups.lean", b"import FinitePGroups.ConsumerFixture\n")
        self.put("lean-toolchain", b"synthetic-pinned-toolchain-not-executed\n")
        self.put("lakefile.toml", b'name = "consumer-fixture"\n')
        self.put("lake-manifest.json", b"{}\n")
        self.db = sqlite3.connect(self.root / "fixture.sqlite", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
CREATE TABLE builds (
 build_id TEXT PRIMARY KEY, class TEXT, state TEXT, exit_code INTEGER, pid INTEGER,
 build_kind TEXT, validated_target TEXT, cmd TEXT, content_key TEXT,
 content_fingerprint TEXT, source_fingerprint TEXT, task_id TEXT, run_id TEXT,
 command_origin TEXT, provenance_status TEXT, admission_status TEXT,
 command_template_version TEXT, created_at TEXT, finished_at TEXT,
 source_request_id TEXT, source_request_sha256 TEXT, request_path TEXT,
 worker_id TEXT, lease_id TEXT, historical_predecessor_id TEXT, revalidation_reason TEXT);
CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT, owner_run_id TEXT, lane TEXT);
CREATE TABLE historical_builds (build_id TEXT PRIMARY KEY);
CREATE TABLE events (
 event_id INTEGER PRIMARY KEY, event_type TEXT, build_id TEXT,
 task_id TEXT, run_id TEXT, payload TEXT);
""")
        self.key, self.fp = builds.content_fingerprint_for_build(self.root, self.cls, self.command, self.target)
        self.owner_task = "TASK-ORIGINAL" if original else TASK
        self.owner_run = "RUN-ORIGINAL" if original else RUN
        self.artifact = None
        artifact_receipt = None
        if kind == "LAKE_MODULE" and not root_module:
            self.artifact = self.put(".lake/build/lib/lean/FinitePGroups/ConsumerFixture.olean",
                                     b"SYNTHETIC OLEAN BYTES; NOT KERNEL EVIDENCE\n")
        now = datetime.now(timezone.utc).isoformat()
        row = dict(build_id=BUILD, **{"class": self.cls}, state="DONE", exit_code=0, pid=200,
                   build_kind=kind, validated_target=self.target, cmd=json.dumps(self.command),
                   content_key=self.key, content_fingerprint=self.fp, source_fingerprint="synthetic-source",
                   task_id=self.owner_task, run_id=self.owner_run, command_origin="MAIN_CANONICAL_BUILDER",
                   provenance_status=provenance, admission_status="ACCEPTED",
                   command_template_version="BUILD_INTENT_V1", created_at=now, finished_at=now)
        self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)",
                        (self.owner_task, "RUNNING", self.owner_run, "source"))
        if provenance == "MAIN_REVALIDATION_VALIDATED":
            predecessor = "B-HISTORICAL-FIXTURE"
            reason = "synthetic authorized current-owner revalidation"
            request_payload = dict(historical_build_id=predecessor, task_id=self.owner_task,
                                   build_kind=kind, validated_target=self.target, reason=reason)
            row.update(source_request_id="REVALIDATE-" + predecessor,
                source_request_sha256=hashlib.sha256(json.dumps(request_payload,
                    ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
                request_path="", worker_id="", lease_id="",
                historical_predecessor_id=predecessor, revalidation_reason=reason)
            self.db.execute("INSERT INTO historical_builds VALUES(?)", (predecessor,))
        columns = list(row)
        self.db.execute("INSERT INTO builds (" + ",".join('"' + c + '"' for c in columns) +
                        ") VALUES (" + ",".join("?" for _ in columns) + ")", [row[c] for c in columns])
        if self.artifact:
            artifact_receipt = dict(schema="BUILD_RUNNER_ARTIFACT_V1", build_id=BUILD, target=self.target,
                command=self.command, artifact=self.artifact.relative_to(self.root).as_posix(),
                artifact_sha256=hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                artifact_bytes=self.artifact.stat().st_size, child_pid=201,
                captured_after_child_exit=True, observed_at_utc=now,
                scope="SYNTHETIC_FIXTURE_NOT_LEAN_EVIDENCE")
        self.metadata = dict(schema="BUILD_RUNNER_LOG_V1", state="FINISHED", command=self.command,
            command_origin="MAIN_CANONICAL_BUILDER", cwd=str(self.root), runner_pid=200, supervisor_pid=200,
            child_pid=201, child_returncode=0, returncode=0, returncode_kind="ACTUAL_CHILD_EXIT",
            child_start_observed_before_utc=now, child_start_observed_after_utc=now,
            child_exit_observed_after_utc=now, finished_at_utc=now, runner_error=None,
            artifact_receipt=artifact_receipt)
        self.metadata_path = self.put(".coord/build_exit/" + BUILD + ".metadata.json",
                                      json.dumps(self.metadata).encode("utf-8"))
        self.put(".coord/build_exit/" + BUILD + ".stdout",
                 b"SYNTHETIC fixture: Build completed successfully\n")
        holder = "BUILD:" + BUILD + ":" + self.cls
        self.grant = dict(**{"class": self.cls}, drain=True, resource_lock_receipt=dict(
            schema="LEAN_RESOURCE_LOCK_RECEIPT_V1", evidence_kind="ACQUIRED_HANDLE", holder=holder,
            identity=dict(dev=1, ino=2, size=len(holder.encode()), mtime_ns=3, ctime_ns=3)))
        self.event("BUILD_GRANTED", self.grant)
        self.passed = dict(kind="BUILD_RESULT", **{"class": self.cls}, exit_code=0,
            stale_input=False, execution_observed=True, process_started=True,
            supervisor_exit_observed=True, supervisor_exit_code=0, actual_process_exit_code=0,
            actual_process_kind="LAKE_CHILD", child_pid=201, child_termination_reason="",
            resource_lock_receipt_present=True, resource_lock_released=True, fingerprint_error="",
            content_key=self.key, admission_content_key=self.key, recomputed_content_key=self.key,
            content_fingerprint=self.fp, recomputed_content_fingerprint=self.fp, tree_health="TREE_GREEN",
            drain=True, effective_input_qualification="PARTIAL_NOT_BASELINE_ACCEPTANCE")
        self.event("BUILD_PASS", self.passed)

    def close(self):
        self.db.close()

    def put(self, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def event(self, kind, payload):
        self.db.execute("INSERT INTO events(event_type,build_id,task_id,run_id,payload) VALUES(?,?,?,?,?)",
                        (kind, BUILD, self.owner_task, self.owner_run, json.dumps(payload)))

    def change_event(self, kind, payload):
        self.db.execute("UPDATE events SET payload=? WHERE event_type=?", (json.dumps(payload), kind))

    def unqualified(self):
        self.db.execute("DELETE FROM events WHERE event_type='BUILD_PASS'")
        self.event("PROGRESS", {**self.passed, "kind": "BUILD_RESULT_UNQUALIFIED",
                               "execution_observed": False, "resource_lock_released": False})

    def row(self):
        return self.db.execute("SELECT * FROM builds WHERE build_id=?", (BUILD,)).fetchone()

    def finish(self, *, mode="EXECUTED_THIS_RUN", proof_kind="PROOF", fingerprint=None):
        witness = self.put("work/witness.txt", b"synthetic engineering evidence only\n")
        result = dict(schema="PROGRAM_TASK_RESULT_V1", task_id=TASK, run_id=RUN,
            task_sha256="synthetic-contract", outcome="PASS", limitations=["Not Lean evidence"],
            evidence=[dict(path="work/witness.txt", sha256=hashlib.sha256(witness.read_bytes()).hexdigest())],
            build_evidence_mode=mode, build_ids=[BUILD], lean_declarations=[DECLARATION])
        self.put(program.result_path(TASK), json.dumps(result).encode("utf-8"))
        task = dict(task_id=TASK, owner_run_id=RUN, state="RUNNING", jsonl_raw=json.dumps(dict(
            program_id=program.PROGRAM_ID, program_kind=proof_kind, program_task_sha256="synthetic-contract")))
        signature = dict(modules=[MODULE], declarations=[DECLARATION])
        with patch.object(program, "preflight_program_task", return_value=""), \
             patch.object(program, "load_manifest", return_value={"tasks": [{"task_id": TASK}]}), \
             patch.object(program, "statement_specification", return_value=signature):
            return program.validate_task_finish(self.root, self.db, task,
                fingerprint=fingerprint or builds.current_job_fingerprint)

    def admission(self, *, fingerprint=None, trigger="REGRESSION_SUSPECT",
                  checkpoint="fixture-checkpoint", tree="UNKNOWN", leases=0, cooldown=None):
        with patch.object(builds, "meta_get", return_value=tree), \
             patch.object(builds, "production_lease_count", return_value=leases), \
             patch.object(builds.bnc, "should_refuse", return_value=cooldown):
            return builds.b3_admission_reason(self.db, self.root, content_key=self.key,
                content_fingerprint=self.fp if fingerprint is None else fingerprint,
                trigger_type=trigger, checkpoint_ref=checkpoint)


class BuildResultConsumerTests(unittest.TestCase):
    def setUp(self):
        configured = os.environ.get("FPG_BUILD_CONSUMER_FIXTURE_ROOT")
        if configured:
            self.base = Path(configured).resolve() / METHOD_IDS[self._testMethodName]
            self.base.mkdir(parents=True, exist_ok=False)
        else:
            work = Path(__file__).resolve().parents[2] / "work"
            work.mkdir(exist_ok=True)
            self.base = Path(tempfile.mkdtemp(prefix="build-consumer-", dir=work))
        self.case_index = 0
        (self.base / "method_identity.json").write_text(json.dumps(
            {"method": self.id(), "directory": self.base.name}), encoding="utf-8")

    def fixture(self, label, kind="LEAN_FILE", **kwargs):
        self.case_index += 1
        if self.case_index > 99:
            raise ValueError("finite fixture case limit exceeded")
        value = Fixture(self.base / ("c%02d" % self.case_index), kind, **kwargs)
        value.put("case_identity.json", json.dumps(
            {"method": self.id(), "scenario": label, "case_directory": value.root.name,
             "scope": "SYNTHETIC_FIXTURE_NOT_COMPILER_EVIDENCE"}).encode("utf-8"))
        self.addCleanup(value.close)
        return value

    def test_fresh_b1_and_b2_pass_without_reuse_requirements(self):
        cases = (("LEAN_FILE", "PROOF", "MAIN_STRUCTURED_VALIDATED"),
                 ("LAKE_MODULE", "KERNEL", "MAIN_STRUCTURED_VALIDATED"),
                 ("LEAN_FILE", "PROOF", "MAIN_REVALIDATION_VALIDATED"),
                 ("LAKE_MODULE", "KERNEL", "MAIN_REVALIDATION_VALIDATED"))
        for kind, proof_kind, provenance in cases:
            with self.subTest(kind=kind, provenance=provenance):
                f = self.fixture(kind + "-" + provenance, kind, provenance=provenance)
                if provenance == "MAIN_REVALIDATION_VALIDATED":
                    self.assertEqual(builds._execution_guard_origin_and_task(f.db, f.root, f.row())[1], "")
                    self.assertEqual(builds._execution_guard_request_provenance(f.db, f.root, f.row()), "")
                self.assertEqual(f.finish(proof_kind=proof_kind), "")
                if kind == "LEAN_FILE":
                    self.assertFalse((f.root / ".lake/build/lib/lean/FinitePGroups/ConsumerFixture.olean").exists())

    def test_unqualified_done_zero_is_rejected_without_rewriting_outcome(self):
        for kind in ("LEAN_FILE", "LAKE_MODULE"):
            with self.subTest(kind=kind):
                f = self.fixture(kind, kind)
                f.unqualified()
                self.assertEqual(f.finish(), "RESULT_BUILD_NOT_QUALIFIED")
                self.assertEqual((f.row()["state"], f.row()["exit_code"]), ("DONE", 0))

    def test_full_fingerprint_and_missing_pass_fail_closed(self):
        for scenario in ("same-short-key-different-full-input", "command-only", "missing-pass"):
            with self.subTest(scenario=scenario):
                f = self.fixture(scenario)
                if scenario == "missing-pass":
                    f.db.execute("DELETE FROM events WHERE event_type='BUILD_PASS'")
                    provider = builds.current_job_fingerprint
                else:
                    changed = json.loads(f.fp)
                    if scenario == "command-only":
                        changed.pop("neg_cache")
                    else:
                        changed["neg_cache"]["options"] = "different-current-options"
                    provider = lambda root, row: (f.key, json.dumps(changed, sort_keys=True))
                self.assertEqual(f.finish(fingerprint=provider), "RESULT_BUILD_NOT_QUALIFIED")

    def test_pass_cannot_claim_missing_execution_or_owned_release(self):
        mutations = (("execution_observed", False), ("actual_process_exit_code", None),
                     ("supervisor_exit_observed", False), ("resource_lock_receipt_present", False),
                     ("resource_lock_released", False), ("stale_input", True),
                     ("recomputed_content_fingerprint", "mismatched"), ("child_pid", 999))
        for key, value in mutations:
            with self.subTest(field=key):
                f = self.fixture(key)
                f.change_event("BUILD_PASS", {**f.passed, key: value})
                self.assertEqual(f.finish(), "RESULT_BUILD_NOT_QUALIFIED")

    def test_pass_and_original_grant_must_bind_same_execution(self):
        for scenario in ("wrong-pass-run", "missing-grant", "recovery-receipt", "wrong-holder",
                         "invalid-identity", "grant-after-pass"):
            with self.subTest(scenario=scenario):
                f = self.fixture(scenario)
                if scenario == "wrong-pass-run":
                    f.db.execute("UPDATE events SET run_id='OTHER' WHERE event_type='BUILD_PASS'")
                elif scenario == "missing-grant":
                    f.db.execute("DELETE FROM events WHERE event_type='BUILD_GRANTED'")
                elif scenario == "grant-after-pass":
                    f.event("BUILD_GRANTED", f.grant)
                else:
                    changed = json.loads(json.dumps(f.grant))
                    receipt = changed["resource_lock_receipt"]
                    if scenario == "recovery-receipt": receipt["evidence_kind"] = "RECOVERY_SNAPSHOT"
                    elif scenario == "wrong-holder": receipt["holder"] = "BUILD:B-OTHER:B1"
                    else: receipt["identity"]["ino"] = 0
                    f.change_event("BUILD_GRANTED", changed)
                self.assertEqual(f.finish(), "RESULT_BUILD_NOT_QUALIFIED")

    def test_actual_runner_child_terminal_evidence_is_required(self):
        mutations = (("child_returncode", None), ("runner_pid", 999),
                     ("returncode_kind", "RUNNER_ERROR_CHILD_EXIT_UNOBSERVED"),
                     ("child_start_observed_after_utc", None))
        for key, value in mutations:
            with self.subTest(field=key):
                f = self.fixture(key)
                f.metadata_path.write_text(json.dumps({**f.metadata, key: value}), encoding="utf-8")
                self.assertEqual(f.finish(), "RESULT_BUILD_NOT_QUALIFIED")

    def test_later_unqualified_observation_cannot_hide_behind_old_pass(self):
        f = self.fixture("later-unqualified")
        f.event("PROGRESS", {**f.passed, "kind": "BUILD_RESULT_UNQUALIFIED",
                            "resource_lock_released": False})
        self.assertEqual(f.finish(), "RESULT_BUILD_NOT_QUALIFIED")

    def test_b2_current_reuse_keeps_original_provenance(self):
        f = self.fixture("reuse", "LAKE_MODULE", original=True)
        self.assertEqual(f.finish(mode="REUSED_CURRENT"), "")
        self.assertEqual(f.finish(), "RESULT_BUILD_TASK_MISMATCH")
        self.assertEqual((f.row()["task_id"], f.row()["run_id"]), ("TASK-ORIGINAL", "RUN-ORIGINAL"))
        revalidated = self.fixture("revalidation-reuse", "LAKE_MODULE", original=True,
                                   provenance="MAIN_REVALIDATION_VALIDATED")
        self.assertEqual(builds._execution_guard_origin_and_task(
            revalidated.db, revalidated.root, revalidated.row())[1], "")
        self.assertEqual(builds._execution_guard_request_provenance(
            revalidated.db, revalidated.root, revalidated.row()), "")
        self.assertTrue(reuse.qualified_build_pass(revalidated.db, revalidated.root,
            revalidated.row(), revalidated.key, revalidated.fp))
        self.assertEqual(revalidated.finish(mode="REUSED_CURRENT"), "RESULT_REUSED_OUTPUT_NOT_CURRENT")

    def test_b2_reuse_keeps_original_target_artifact_checks(self):
        for scenario in ("missing-artifact", "changed-bytes-same-mtime", "wrong-original-artifact-job"):
            with self.subTest(scenario=scenario):
                f = self.fixture(scenario, "LAKE_MODULE", original=True)
                if scenario == "missing-artifact":
                    f.artifact.unlink()
                elif scenario == "changed-bytes-same-mtime":
                    before = f.artifact.stat()
                    f.artifact.write_bytes(b"different synthetic bytes")
                    os.utime(f.artifact, ns=(before.st_atime_ns, before.st_mtime_ns))
                else:
                    changed = json.loads(json.dumps(f.metadata))
                    changed["artifact_receipt"]["build_id"] = "B-OTHER"
                    f.metadata_path.write_text(json.dumps(changed), encoding="utf-8")
                self.assertEqual(f.finish(mode="REUSED_CURRENT"), "RESULT_REUSED_OUTPUT_NOT_CURRENT")

    def test_b3_unqualified_done_zero_is_not_green_reuse(self):
        f = self.fixture("unqualified", "LAKE_PROJECT_CHECK")
        f.unqualified()
        self.assertEqual(f.admission(), "")
        self.assertEqual((f.row()["state"], f.row()["exit_code"]), ("DONE", 0))

    def test_b3_qualified_green_requires_current_full_input_and_window(self):
        for scenario in ("project", "root-module", "different-full-input", "missing-full-input",
                         "expired", "revalidated-project"):
            with self.subTest(scenario=scenario):
                f = self.fixture(scenario, "LAKE_MODULE" if scenario == "root-module" else "LAKE_PROJECT_CHECK",
                                 root_module=scenario == "root-module",
                                 provenance="MAIN_REVALIDATION_VALIDATED" if scenario == "revalidated-project"
                                            else "MAIN_STRUCTURED_VALIDATED")
                if scenario == "revalidated-project":
                    self.assertEqual(builds._execution_guard_origin_and_task(f.db, f.root, f.row())[1], "")
                    self.assertEqual(builds._execution_guard_request_provenance(f.db, f.root, f.row()), "")
                fp = f.fp
                expected = "B3_REUSE_GREEN:" + BUILD
                if scenario == "different-full-input":
                    changed = json.loads(fp); changed["neg_cache"]["options"] = "different-options"
                    fp = json.dumps(changed, sort_keys=True); expected = ""
                elif scenario == "missing-full-input":
                    fp = ""; expected = ""
                elif scenario == "expired":
                    stamp = (datetime.now(timezone.utc) - timedelta(seconds=builds.BUILD_REUSE_WINDOW_S + 60)).isoformat()
                    f.db.execute("UPDATE builds SET finished_at=?", (stamp,)); expected = ""
                self.assertEqual(f.admission(fingerprint=fp), expected)

    def test_b3_existing_admission_gates_remain_in_force(self):
        scenarios = (
            ("trigger", {"trigger": "INVALID"}, "B3_TRIGGER_INVALID"),
            ("checkpoint", {"checkpoint": ""}, "B3_CHECKPOINT_REF_REQUIRED"),
            ("tree-red", {"tree": "TREE_RED", "trigger": "MODE_CHECKPOINT"}, "TREE_RED_BLOCKS_B3"),
            ("production-lease", {"leases": 1}, "B3_PRODUCTION_LEASE_ACTIVE"),
            ("active", {}, "B3_DEDUP_ACTIVE:" + BUILD),
            ("cooldown", {"trigger": "MODE_CHECKPOINT", "cooldown": {"fail_class": "LEAN_PROOF"}},
             "B3_COOLDOWN_UNCHANGED_FAIL:LEAN_PROOF"))
        for label, kwargs, expected in scenarios:
            with self.subTest(gate=label):
                f = self.fixture(label, "LAKE_PROJECT_CHECK")
                if label == "active": f.db.execute("UPDATE builds SET state='QUEUED'")
                if label == "cooldown": f.unqualified()
                self.assertEqual(f.admission(**kwargs), expected)

    def test_actual_request_consumer_enqueues_after_unqualified_observation(self):
        for force in (False, True):
            with self.subTest(force_revalidate=force):
                f = self.fixture("force-" + str(force), "LAKE_PROJECT_CHECK")
                f.unqualified()
                rc, output, enqueue, admission = self.request(f, force)
                self.assertEqual(rc, 0)
                enqueue.assert_called_once()
                self.assertEqual(enqueue.call_args.kwargs["revalidation_reason"],
                                 "MAIN_EXPLICIT_FRESH" if force else "")
                self.assertIn("BUILD_STATE=QUEUED", output)
                admission.assert_not_called()

    def test_actual_request_consumer_retains_qualified_green_shortcut(self):
        for force in (False, True):
            with self.subTest(force_revalidate=force):
                f = self.fixture("force-" + str(force), "LAKE_PROJECT_CHECK")
                rc, output, enqueue, admission = self.request(f, force)
                self.assertEqual(rc, builds.CLAIM_FAIL)
                enqueue.assert_not_called()
                self.assertIn("BUILD_REQUEST_REFUSED=B3_REUSE_GREEN:" + BUILD, output)
                self.assertEqual(admission.call_args.kwargs["reason"], "B3_REUSE_GREEN:" + BUILD)

    def request(self, fixture, force):
        class NonClosingConnection:
            def __getattr__(self, name): return getattr(fixture.db, name)
            def close(self): pass
        args = argparse.Namespace(root=str(fixture.root), db=str(fixture.root / "fixture.sqlite"),
            actor="main", _control_plane="main", task="", run_id="", build_kind="LAKE_PROJECT_CHECK",
            target="", request_id="BR-CONSUMER-FIXTURE", trigger="REGRESSION_SUSPECT",
            checkpoint_ref="fixture-checkpoint", force_revalidate=force)
        output = io.StringIO()
        # Boundaries only: the actual command handler, fingerprint producer,
        # B3 gate and qualified-pass consumer run unchanged.
        with patch.object(builds, "connect", return_value=NonClosingConnection()), \
             patch.object(builds, "apply_memory_tick"), \
             patch.object(builds, "main_source_fingerprint", return_value="synthetic-main-source"), \
             patch.object(builds, "meta_get", return_value="UNKNOWN"), \
             patch.object(builds, "production_lease_count", return_value=0), \
             patch.object(builds.bnc, "should_refuse", return_value=None), \
             patch.object(builds, "record_build_admission") as admission, \
             patch.object(builds, "enqueue_build_job", return_value=dict(
                 build_id="B-QUEUED-FIXTURE", state="QUEUED", content_key=fixture.key,
                 memory_state="SYNTHETIC")) as enqueue, contextlib.redirect_stdout(output):
            rc = builds.cmd_build_request(args)
        return rc, output.getvalue(), enqueue, admission


if __name__ == "__main__":
    unittest.main(verbosity=2)
