"""Focused recovery SOURCE tests; Main must separately admit their execution.

Whole project modules execute only in the admitted snapshot. Native children are
explicit fake handles; SQLite is memory only. No host artifact/cache is inspected.
The original fresh fixture is reused as a generator of an honest synthetic failed
history, not as permission to rerun the paid fresh-tree suite.
"""
from __future__ import annotations
import build_resources
import build_terminal
import build_recovery

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
SQLITE_CONNECT = sqlite3.connect
import sys
from types import MappingProxyType
import unittest
from unittest.mock import patch

if os.environ.get("FPG_GR_SYNTHETIC") != "MAIN_GRANTED_SYNTHETIC_ONLY":
    raise RuntimeError("Main exact recovery synthetic grant is required")
SNAPSHOT = Path(os.environ["FPG_GR_SNAPSHOT_ROOT"]).resolve()
FIXTURES = Path(os.environ["FPG_GR_FIXTURE_ROOT"]).resolve()
COORD = SNAPSHOT / "tools/coordinator"
# Main canonical runs use an explicitly designated in-project synthetic area.
# Historical private snapshots retain their original sibling-only separation.
canonical_fixture = (
    SNAPSHOT == Path(__file__).resolve().parents[2]
    and bool(os.environ.get("FPG_STRUCTURAL_FIXTURE_ROOT"))
    and FIXTURES == Path(os.environ["FPG_STRUCTURAL_FIXTURE_ROOT"]).resolve()
    and FIXTURES.is_relative_to(SNAPSHOT / "work/session")
    and FIXTURES != SNAPSHOT / "work/session"
)
private_fixture = (FIXTURES.is_relative_to(SNAPSHOT.parent)
                   and not FIXTURES.is_relative_to(SNAPSHOT))
if Path(__file__).resolve().parent != COORD or not (canonical_fixture or private_fixture):
    raise RuntimeError("Invalid explicitly admitted synthetic fixture area")
from test_support import install_test_guard
install_test_guard()
if (os.environ.get("FPG_FT_SYNTHETIC") != "MAIN_GRANTED_SYNTHETIC_ONLY"
        or Path(os.environ["FPG_FT_SNAPSHOT_ROOT"]).resolve() != SNAPSHOT
        or Path(os.environ["FPG_FT_FIXTURE_ROOT"]).resolve() != FIXTURES):
    raise RuntimeError("Explicit compatible fresh fixture grant is also required")
sys.path.insert(0, str(COORD))
import generation_recovery as recovery
import generation_recovery_policy as recovery_policy
import build_dispatch
import test_fresh_full_tree as ft
from test_fresh_full_tree import (
    core, tree, fresh, runner, builds, reuse, neg_cache, worker_protocol,
)
for module in (recovery, ft, core, tree, fresh, runner, builds, build_dispatch, reuse, neg_cache, worker_protocol):
    if Path(module.__file__).resolve().parent != COORD:
        raise RuntimeError("Whole module escaped admitted snapshot: " + module.__name__)


class RecoveryFixture(ft.Fixture):
    def __init__(self, test):
        super().__init__(test)
        self.old_bid = self.bid
        self.original_generation = self.output
        # The ordinary fresh route creates actual synthetic old receipts via a
        # labelled synthetic phase wire, while its 351 good output groups stay in place.
        missing = [(1, module, "olean") for module in self.modules[:3]]
        test.assertEqual(ft.Fixture.run(self, codes=(1, 0), missing=missing), 1)
        self.original_generation.joinpath("b").mkdir()
        self.old_final = ft.Fixture.result(self)
        self.old_phase = ft.Fixture.phase_result(self, 1)
        old_row, kind, payload = ft.Fixture.finalize(self)
        test.assertEqual((old_row["state"], old_row["exit_code"], kind), ("FAILED", 1, "BUILD_FAIL"))
        self.old_event_id = self.conn.execute(
            "SELECT event_id FROM events WHERE event_type='BUILD_FAIL' AND build_id=?",
            (self.old_bid,)).fetchone()[0]
        self.old_row = dict(old_row)
        self.old_inputs = self.old_final["prepared"]["inputs_before"]
        self.old_tools = self.old_inputs["toolchain"]
        self.old_sources = self.old_inputs["sources"]
        self.old_seal_path = "history/failure_seal.json"
        self.vput(self.old_seal_path, self.dump({
            "actual_broker_row": {"build_id": self.old_bid, "state": "FAILED", "exit_code": 1}}))
        old_gen = self.original_generation.relative_to(self.root).as_posix()
        historical = {
            "failure_seal": self.bind_virtual(self.old_seal_path),
            "derived_config": fresh._binding(self.root, self.original_generation / "lakefile.toml"),
            **{"phase_" + key: fresh._binding(self.root, self.original_generation / ("p1." + suffix))
               for key, suffix in (("metadata", "metadata.json"), ("rc", "rc"),
                                   ("result", "result.json"), ("stderr", "stderr"), ("stdout", "stdout"))},
            "final_result": fresh._binding(self.root, self.original_generation / "result.json"),
            **{"outer_" + key: fresh._binding(self.root, self.exit.with_suffix("." + suffix))
               for key, suffix in (("metadata", "metadata.json"), ("rc", "rc"),
                                   ("stderr", "stderr"), ("stdout", "stdout"))},
        }
        self.old_immutable = dict(historical)
        deltas = []
        expected = copy.deepcopy(self.old_sources)
        for index in (1, 2):
            before = {key: expected[index][key] for key in ("path", "bytes", "sha256")}
            self.vput(before["path"], self.virtual[self.root / before["path"]] + b"-- approved repair\n")
            after = self.bind_virtual(before["path"])
            expected[index].update(after)
            deltas.append({"source_path": before["path"], "before": before, "after": after})
        self.expected_sources = expected
        self.source_sha = recovery.canonical_hash(expected)
        expected_path = "history/expected_sources.json"
        self.vput(expected_path, self.dump({"sources": expected, "canonical_json_sha256": self.source_sha}))
        for path in recovery.CHANGED_CONTROLLER_PATHS:
            self.vput(path, self.virtual[self.root / path] + b"# synthetic reviewed integration\n")
        for path in recovery.CURRENT_INPUT_PATHS[len(tree.INPUT_PATHS):]:
            self.vput(path, ("# SYNTHETIC " + path + "\n").encode())
        self.current_files = [self.bind_virtual(path) for path in recovery.CURRENT_INPUT_PATHS]
        for path in ("history/source_acceptance.json", "history/recipe_decision.json",
                     "history/implementation_review.json", "history/actual_test_raw.txt"):
            self.vput(path, b"SYNTHETIC IN-MEMORY FIXTURE EVIDENCE ONLY\n")
        test_ref_path = "history/test_acceptance.json"
        self.vput(test_ref_path, self.dump({
            "schema": "LOCAL_TREE_RECOVERY_SYNTHETIC_TEST_ACCEPTANCE_V1",
            "actual_return_code": 0, "all_tests_passed": True,
            "current_implementation_inputs": self.current_files,
            "actual_evidence": [self.bind_virtual("history/actual_test_raw.txt")],
        }))
        acceptance = {
            "schema": "LOCAL_TREE_RECOVERY_IMPLEMENTATION_ACCEPTANCE_V1",
            "decision": "SOURCE_AND_SYNTHETIC_ACCEPTED",
            "current_implementation_inputs": self.current_files,
            "source_review": self.bind_virtual("history/implementation_review.json"),
            "synthetic_test_result": self.bind_virtual(test_ref_path), "scope": recovery._SCOPE,
        }
        self.vput(recovery.ACCEPTANCE_PATH, self.dump(acceptance))
        self.manifest = {
            "schema": "LOCAL_TREE_INCREMENTAL_RECOVERY_MANIFEST_V1",
            "target": recovery.RECOVERY_TARGET, "canonical_mode": recovery.MODE,
            "request_id": recovery.REQUEST_ID, "origin_generation_build_id": self.old_bid,
            "origin_generation": old_gen, "origin_terminal_event_id": self.old_event_id,
            "historical_references": historical, "plan": self.old_inputs["plan"],
            "expected_source_vector": self.bind_virtual(expected_path), "source_deltas": deltas,
            "old_protected_inputs": self.old_inputs["files"],
            "current_implementation_inputs": self.current_files, "toolchain_identity": self.old_tools,
            "source_acceptance": self.bind_virtual("history/source_acceptance.json"),
            "implementation_acceptance": self.bind_virtual(recovery.ACCEPTANCE_PATH),
            "current_hash_recipe_decision": self.bind_virtual("history/recipe_decision.json"),
            "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE",
        }
        for name, value in (
            ("ORIGIN_BUILD_ID", self.old_bid), ("ORIGIN_GENERATION", old_gen),
            ("EXPECTED_SOURCE_SHA256", self.source_sha), ("_HISTORY", historical),
            ("_PLAN_REF", self.old_inputs["plan"]), ("_OLD_INPUTS", self.old_inputs["files"]),
            ("_TOOLS", self.old_tools),
            ("_LOCK_HELPER_REF", self.current_files[-1]),
        ):
            self.stack.enter_context(patch.object(recovery, name, value))
        # Current historical readers select immutable profiles. Bind this
        # synthetic history through the same data model; mutable R7 aliases no
        # longer alter the selected policy. All validators remain unpatched.
        source_policy = recovery.RecoverySourcePolicy(
            expected_source_sha256=self.source_sha,
            expected_ref=recovery.SourceBinding(**self.bind_virtual(expected_path)),
            source_deltas=tuple(recovery.ApprovedSourceDelta(
                item["source_path"], recovery.SourceBinding(**item["before"]),
                recovery.SourceBinding(**item["after"])) for item in deltas),
            source_approval_ref=recovery.SourceBinding(**self.manifest["source_acceptance"]),
            recipe_ref=recovery.SourceBinding(**self.manifest["current_hash_recipe_decision"]),
            import_graph_sha256=json.loads(self.plan_blob)["current_import_graph_sha256"])
        profile = recovery.RecoveryProfile(
            recovery.RECOVERY_TARGET, recovery.REQUEST_ID, recovery.MANIFEST_PATH,
            recovery.ACCEPTANCE_PATH, recovery.CURRENT_INPUT_PATHS,
            source_policy=source_policy)
        self.stack.enter_context(patch.object(recovery_policy, "_LEGACY_SOURCE_POLICY", source_policy))
        self.stack.enter_context(patch.object(recovery_policy, "_RECOVERY_PROFILES", MappingProxyType({
            **recovery_policy._RECOVERY_PROFILES, recovery.RECOVERY_TARGET: profile})))
        self.stack.enter_context(patch.object(recovery, "_read_regular", side_effect=self.read))
        self.save_manifest()
        self.bid = "B-GR-%03d" % ft.NEXT_FIXTURE
        self.exit = self.root / ".coord/build_exit" / (self.bid + ".rc")
        self.ckey, self.fp = recovery.recovery_fingerprint(self.root, recovery.RECOVERY_TARGET)
        values = dict(self.old_row)
        values.update(
            build_id=self.bid, state="RUNNING", tokens=1, exit_code=None, finished_at=None,
            cmd=json.dumps([recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET]),
            build_kind=recovery.RECOVERY_KIND, validated_target=recovery.RECOVERY_TARGET,
            content_key=self.ckey, content_fingerprint=self.fp, source_fingerprint=self.source_sha,
            source_request_id=recovery.REQUEST_ID, scheduling_policy="MAIN_EXCLUSIVE_GENERATION_RECOVERY",
            intent_key=builds.canonical_build_intent_key(
                values["task_id"], recovery.RECOVERY_KIND, recovery.RECOVERY_TARGET, self.source_sha))
        request = {"schema_version": "MAIN_STRUCTURED_BUILD_REQUEST_V1",
                   "request_id": recovery.REQUEST_ID, "task_id": values["task_id"], "run_id": values["run_id"],
                   "build_kind": recovery.RECOVERY_KIND, "validated_target": recovery.RECOVERY_TARGET,
                   "source_fingerprint": self.source_sha}
        values["source_request_sha256"] = recovery.canonical_hash(request)
        self.conn.execute("INSERT INTO builds (" + ",".join('"' + k + '"' for k in ft.BUILD_COLUMNS) +
                          ") VALUES (" + ",".join("?" for _ in ft.BUILD_COLUMNS) + ")",
                          [values[k] for k in ft.BUILD_COLUMNS])
        holder = "BUILD:" + self.bid + ":B3"
        lock = self.put("tools/coordinator/.lean_resource.lock", holder.encode())
        st = lock.stat()
        self.lock_receipt = {
            "schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE", "holder": holder,
            "identity": {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size,
                         "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns}}
        self.emit(self.conn, "BUILD_GRANTED", task_id=values["task_id"], run_id=values["run_id"], build_id=self.bid,
                  payload={"class": "B3", "drain": True, "resource_lock_receipt": self.lock_receipt})
        self.calls, self.live, self.commands, self.release_calls = 0, 0, [], 0
        self.stack.enter_context(patch.object(recovery.sqlite3, "connect", side_effect=self.ro_connection))

    @staticmethod
    def dump(value):
        return (json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")

    def save_manifest(self):
        self.vput(recovery.MANIFEST_PATH, self.dump(self.manifest))

    def ro_connection(self, database, *, uri=False):
        if database == ":memory:" and uri is False:
            return SQLITE_CONNECT(":memory:")
        if database != (self.root / ".coord/state.sqlite").as_uri() + "?mode=ro" or uri is not True:
            raise AssertionError("DB escaped synthetic read-only mapping")
        fixture = self
        class ReadOnlyView:
            @property
            def row_factory(inner):
                return sqlite3.Row
            @row_factory.setter
            def row_factory(inner, value):
                if value is not sqlite3.Row:
                    raise AssertionError("row factory changed")
            def execute(inner, sql, parameters=()):
                if sql == "BEGIN":
                    return fixture.conn.execute("SELECT 1")
                if not sql.startswith("SELECT "):
                    raise AssertionError("non-SELECT on read-only fixture view")
                return fixture.conn.execute(sql, parameters)
            def close(inner):
                pass
        return ReadOnlyView()

    def outputs(self, phase, missing):
        saved = self.bid
        self.bid = self.old_bid
        try:
            ft.Fixture.outputs(self, phase, missing)
        finally:
            self.bid = saved

    def emit(self, conn, kind, *, task_id="", run_id="", build_id="", payload=None, root=None, agent=None):
        # Only new private recovery fixtures use compact JSON; every event field
        # and the exact in-memory connection remain available to real readers.
        if conn is not self.conn:
            raise AssertionError("event escaped exact in-memory fixture")
        value = payload or {}
        encoded = json.dumps(value, separators=(",", ":"))
        self.test.assertEqual(json.loads(encoded), value)
        conn.execute("INSERT INTO events(event_type,build_id,task_id,run_id,payload) VALUES(?,?,?,?,?)",
                     (kind, build_id, task_id, run_id, encoded))

    def replace_event_payload(self, event_id, value):
        """Mutate one new private event without holding two overflow copies."""
        self.test.assertTrue(self.conn.in_transaction)
        self.test.assertEqual(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger'").fetchall(), [])
        schema = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='events'").fetchone()[0]
        self.test.assertEqual(schema,
            "CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,build_id TEXT,task_id TEXT,run_id TEXT,payload TEXT)")
        row = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
        encoded = json.dumps(value, separators=(",", ":"))
        self.test.assertEqual(json.loads(encoded), value)
        def pages():
            return {key: self.conn.execute("PRAGMA " + key).fetchone()[0]
                    for key in ("page_size", "page_count", "freelist_count", "max_page_count")}
        before = pages()
        # No commit, observer or validator runs between these two real writes.
        # The first short value releases the old overflow pages for reuse.
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", ("{}", event_id))
        released = pages()
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (encoded, event_id))
        after = pages()
        self.test.assertEqual(dict(self.conn.execute(
            "SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()), {**row, "payload": encoded})
        self.test.assertTrue(self.conn.in_transaction)
        self.test.assertEqual(before["max_page_count"], after["max_page_count"])
        self.test.assertLess(after["page_size"] * after["page_count"], 1 << 20)
        print("PRIVATE_EVENT_PAGE_REUSE=" + json.dumps({
            "event_id": event_id, "original_payload_bytes": len(row["payload"].encode()),
            "mutated_payload_bytes": len(encoded.encode()), "before": before,
            "released": released, "after": after}, separators=(",", ":")))

    def run(self, codes=(0, 0), missing=(), on_wait=None):
        return ft.synthetic_history_run(self, recovery, codes, missing, on_wait)


    def result(self):
        return recovery._loads((recovery.recovery_receipt_dir(self.root, self.bid) / "result.json").read_bytes())

    def phase_result(self, phase):
        return recovery._loads(recovery.recovery_phase_paths(self.root, self.bid, phase)["result.json"].read_bytes())

    def release(self, root, receipt):
        self.test.assertEqual(root, self.root)
        self.test.assertEqual(receipt, self.lock_receipt)
        self.release_calls += 1
        if getattr(self, "old_bid", self.bid) != self.bid:
            recovery._live_lock_matches(root, receipt)
            (root / "tools/coordinator/.lean_resource.lock").unlink()
        return True


    def reap_without_receipt(self, supervisor_rc):
        self.test.assertFalse(self.exit.exists())
        before = dict(self.row())
        events = [dict(row) for row in self.conn.execute("SELECT * FROM events ORDER BY event_id")]
        lock = self.root / "tools/coordinator/.lean_resource.lock"
        lock_bytes = lock.read_bytes()
        with ExitStack() as stack:
            stack.enter_context(patch.object(builds, "emit_event", side_effect=self.emit))
            stack.enter_context(patch.object(build_resources, 'release_lean_resource_lock', side_effect=self.release))
            stack.enter_context(patch.object(builds, "refresh_full_waiting"))
            changed_tree = stack.enter_context(patch.object(builds, "meta_set"))
            stack.enter_context(patch.object(builds, "bnc", None))
            stack.enter_context(patch.object(builds, "resolve_build_timeout_s", return_value=600))
            stack.enter_context(patch.object(builds, "_recover_terminal_build_resource_lock", return_value=0))
            stack.enter_context(patch.object(builds, "_recover_main_killed_build_resource_lock", return_value=0))
            poll = stack.enter_context(patch.object(builds, "poll_pid_exit",
                                                   return_value=("exited", supervisor_rc)))
            stack.enter_context(redirect_stdout(io.StringIO()))
            stack.enter_context(redirect_stderr(io.StringIO()))
            counts = build_recovery.reap_finished_and_sweep_ghosts(
                self.conn, self.root, self.root / ".coord/state.sqlite", timeout_s=600)
            self.test.assertEqual(counts, (0, 0, 0))
            poll.assert_not_called()  # A cached PID cannot replace the missing receipt.
            changed_tree.assert_not_called()
        self.test.assertEqual(dict(self.row()), before)
        self.test.assertEqual([dict(row) for row in self.conn.execute(
            "SELECT * FROM events ORDER BY event_id")], events)
        self.test.assertEqual(lock.read_bytes(), lock_bytes)
        self.test.assertEqual(self.release_calls, 0)
        event = self.conn.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT 1").fetchone()
        return self.row(), event["event_type"], json.loads(event["payload"])

    def immutable_unchanged(self):
        for ref in self.old_immutable.values():
            self.test.assertEqual(fresh._binding(self.root, self.root / ref["path"]), ref)
        old = dict(self.conn.execute("SELECT * FROM builds WHERE build_id=?", (self.old_bid,)).fetchone())
        self.test.assertEqual(old, self.old_row)


class RecoveryRoutingAndInputsTests(unittest.TestCase):
    def test_FR01_fixed_main_B3_policy_and_ordinary_controls(self):
        policy = builds._recorded_build_policy(recovery.RECOVERY_KIND, recovery.RECOVERY_TARGET)
        self.assertEqual(policy["command"], [recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET])
        self.assertEqual((policy["resource_class"], policy["exclusive"], policy["scheduling_policy"]),
                         ("B3", True, "MAIN_EXCLUSIVE_GENERATION_RECOVERY"))
        self.assertNotIn(recovery.RECOVERY_KIND, core.WORKER_BUILD_INTENT_KINDS)
        for kind, target, cls in (("LEAN_FILE", "FinitePGroups/Test.lean", "B1"),
                                  ("LAKE_MODULE", "FinitePGroups.Test", "B2"),
                                  ("LAKE_PROJECT_CHECK", "", "B3"),
                                  (tree.TREE_KIND, tree.TREE_TARGET, "B3")):
            self.assertEqual(builds._recorded_build_policy(kind, target)["resource_class"], cls)
            if cls == "B3":
                with self.assertRaisesRegex(ValueError, "FULL_BUILD_FORBIDDEN_R12"):
                    builds.build_policy(kind, target)
        with self.assertRaisesRegex(ValueError, "FULL_BUILD_FORBIDDEN_R12"):
            builds.build_policy(recovery.RECOVERY_KIND, recovery.RECOVERY_TARGET)
        with self.assertRaises(ValueError):
            builds.build_policy(recovery.RECOVERY_KIND, "other")
        with self.assertRaises(core.PolicyError):
            builds.popen_drain_job([recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET],
                                  cwd=str(FIXTURES), wait_sync=True,
                                  command_origin="MAIN_CANONICAL_BUILDER")

    def test_FR01_actual_guard_rejects_worker_class_trigger_and_checkpoint(self):
        f = RecoveryFixture(self)
        task = f.conn.execute("SELECT * FROM tasks").fetchone()
        row = dict(f.row())
        command, reason = builds._execution_guard_intent_policy(f.root, row, task)
        self.assertIsNone(command)
        self.assertTrue(reason)
        cases = (
            {"worker_id": "worker"}, {"lease_id": "fake"},
            {"provenance_status": "LEASE_AND_SCOPE_VALIDATED"},
            {"class": "B2"}, {"resource_class": "B2"}, {"exclusive": 0},
            {"scheduling_policy": "MAIN_EXCLUSIVE_FULL_PROJECT"},
            {"trigger_type": "BASELINE_CHECKPOINT"}, {"checkpoint_ref": ""},
            {"cmd": json.dumps(["lake", "build"])}, {"source_fingerprint": "a" * 64},
        )
        for update in cases:
            with self.subTest(update=update):
                command, reason = builds._execution_guard_intent_policy(f.root, {**row, **update}, task)
                self.assertIsNone(command)
                self.assertTrue(reason)

    def test_FR03_manifest_exact_keys_duplicate_json_and_false_original_rejected(self):
        f = RecoveryFixture(self)
        loaded = recovery.load_recovery_manifest(f.root)
        self.assertEqual(loaded["original_prepared"]["broker_job"]["build_id"], f.old_bid)
        for update in ({"argv": ["arbitrary"]}, {"origin_generation_build_id": f.bid},
                       {"canonical_mode": "CLEAN"}, {"origin_generation": "../escape"}):
            saved = copy.deepcopy(f.manifest)
            try:
                f.manifest.update(update)
                f.save_manifest()
                with self.assertRaises(ValueError):
                    recovery.load_recovery_manifest(f.root)
            finally:
                f.manifest = saved
                f.save_manifest()
        duplicate = f.dump(f.manifest).rstrip()[:-1] + b',"target":"duplicate"}'
        f.vput(recovery.MANIFEST_PATH, duplicate)
        with self.assertRaisesRegex(ValueError, "DUPLICATE"):
            recovery.load_recovery_manifest(f.root)

    def test_FR03_exact_two_source_changes_and_all_other651_bound(self):
        f = RecoveryFixture(self)
        snapshot = recovery.recovery_input_snapshot(f.root, recovery.RECOVERY_TARGET)
        self.assertEqual(snapshot["sources"], f.expected_sources)
        changed = [a["path"] for a, b in zip(f.expected_sources, f.old_sources) if a != b]
        self.assertEqual(changed, [f.modules[i].replace(".", "/") + ".lean" for i in (1, 2)])
        self.assertEqual(len(f.expected_sources) - len(changed), 651)
        path = f.expected_sources[50]["path"]
        f.vput(path, f.virtual[f.root / path] + b"-- unauthorized third source\n")
        with self.assertRaisesRegex(ValueError, "SOURCE_CHANGED"):
            recovery.recovery_input_snapshot(f.root, recovery.RECOVERY_TARGET)

    def test_FR03_original_failure_bytes_row_and_event_cannot_be_relabelled(self):
        for mutation in ("bytes", "row", "event"):
            with self.subTest(mutation=mutation):
                f = RecoveryFixture(self)
                if mutation == "bytes":
                    f.vput(f.old_immutable["phase_rc"]["path"], b"0")
                elif mutation == "row":
                    f.conn.execute("UPDATE builds SET state='DONE',exit_code=0 WHERE build_id=?", (f.old_bid,))
                else:
                    f.conn.execute("UPDATE events SET event_type='BUILD_PASS' WHERE event_id=?", (f.old_event_id,))
                with self.assertRaises(ValueError):
                    recovery.checked_recovery_job(f.root, recovery.RECOVERY_TARGET, f.bid)

    def test_FR04_controller_or_tool_delta_requires_exact_approval(self):
        for mutation in ("controller_bytes", "reviewed_vector", "unchanged_helper", "tool_bytes"):
            with self.subTest(mutation=mutation):
                f = RecoveryFixture(self)
                if mutation == "tool_bytes":
                    path = Path(f.old_tools["tools"]["lake"]["path"])
                    f.virtual[path] += b"tool drift"
                elif mutation == "controller_bytes":
                    f.virtual[f.root / "tools/coordinator/builds.py"] += b"unreviewed"
                elif mutation == "unchanged_helper":
                    f.manifest["current_implementation_inputs"][3] = {
                        **f.manifest["current_implementation_inputs"][3], "sha256": "f" * 64}
                    f.save_manifest()
                else:
                    f.manifest["current_implementation_inputs"] = f.manifest["current_implementation_inputs"][:-1]
                    f.save_manifest()
                with self.assertRaises(ValueError):
                    recovery.recovery_input_snapshot(f.root, recovery.RECOVERY_TARGET)

    def test_FR04_output_mutation_does_not_change_stable_fingerprint(self):
        f = RecoveryFixture(self)
        before = recovery.recovery_fingerprint(f.root, recovery.RECOVERY_TARGET)
        paths = tree.module_output_paths(f.root, f.old_bid, f.modules[30])
        f.virtual[paths["olean"]] += b"retained output drift"
        f.virtual[paths["trace"]] += b"trace drift"
        self.assertEqual(before, recovery.recovery_fingerprint(f.root, recovery.RECOVERY_TARGET))
        prepared = recovery.prepare_recovery_run(f.root, recovery.RECOVERY_TARGET, f.bid)
        self.assertEqual(prepared["retained_group_observations"][f.modules[30]]["status"], "REUSE_NOT_CONFIRMED")

    def test_FR05_new_receipts_and_original_locator_no_reuse_of_old_ID(self):
        f = RecoveryFixture(self)
        with self.assertRaisesRegex(ValueError, "NEW_BUILD_ID"):
            recovery.recovery_receipt_dir(f.root, f.old_bid)
        with self.assertRaises(ValueError):
            recovery.recovery_receipt_dir(f.root, "../../escape")
        new = recovery.recovery_receipt_dir(f.root, f.bid)
        self.assertNotEqual(new, f.original_generation)
        prepared = recovery.prepare_recovery_run(f.root, recovery.RECOVERY_TARGET, f.bid)
        self.assertEqual(prepared["original_prepared_locator"], f.old_final["prepared"])
        self.assertEqual(prepared["broker_job"]["build_id"], f.bid)
        self.assertTrue((new / "prepared.json").is_file())
        with self.assertRaisesRegex(ValueError, "PREEXISTING_RECEIPT"):
            recovery.require_recovery_receipts_absent(f.root, f.bid)
        f.immutable_unchanged()

    def test_FR05_outer_receipt_collision_and_public_path_escape_refused(self):
        f = RecoveryFixture(self)
        f.put(f.exit.relative_to(f.root).as_posix(), b"prior")
        with self.assertRaisesRegex(ValueError, "PREEXISTING_RECEIPT"):
            recovery.prepare_recovery_run(f.root, recovery.RECOVERY_TARGET, f.bid)
        self.assertEqual(f.exit.read_bytes(), b"prior")
        for name in ("../x", "/x", "C:/x", "work/../x", "work//x", "PRIVATE_key.json"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                recovery._relative(f.root, name)

    def test_FR05_grant_lock_requires_exact_original_instance_not_holder_only(self):
        f = RecoveryFixture(self)
        self.assertEqual(recovery.checked_recovery_job(
            f.root, recovery.RECOVERY_TARGET, f.bid)["build_id"], f.bid)
        lock = f.root / "tools/coordinator/.lean_resource.lock"
        raw = lock.read_bytes()
        lock.unlink()
        lock.write_bytes(raw)
        os.utime(lock, ns=(lock.stat().st_atime_ns, f.lock_receipt["identity"]["mtime_ns"] + 1000000000))
        # A recreated file with the same holder is not the recorded acquisition.
        with self.assertRaisesRegex(ValueError, "LOCK_INSTANCE"):
            recovery.checked_recovery_job(f.root, recovery.RECOVERY_TARGET, f.bid)


    def test_FR05_observed_reparse_ancestor_is_refused(self):
        f = RecoveryFixture(self)
        original = Path.lstat
        parent = f.root / "work"
        def observed(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if Path(path) == parent:
                from types import SimpleNamespace
                return SimpleNamespace(st_mode=result.st_mode, st_file_attributes=0x400)
            return result
        with patch.object(Path, "lstat", new=observed):
            with self.assertRaisesRegex(ValueError, "REPARSE"):
                recovery.recovery_receipt_dir(f.root, f.bid)


    def test_FR05_private_and_ADS_bindings_rejected_before_any_reader(self):
        names = ("_PRIVATE_key.json", "history/_PRIVATE_tokens.json",
                 "history/PRIVATE_key.json", "history/public.json:ads")
        with patch.object(recovery, "_read_regular") as reader, \
             patch.object(recovery, "_plain_path") as plain:
            for name in names:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    recovery._bound_raw(FIXTURES, {
                        "path": name, "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()})
            reader.assert_not_called()
            plain.assert_not_called()


class RecoveryExecutionTests(unittest.TestCase):
    def test_FR06_missing_retained_group_is_observed_not_clean_rebuild_requirement(self):
        f = RecoveryFixture(self)
        paths = tree.module_output_paths(f.root, f.old_bid, f.modules[40])
        del f.virtual[paths["olean"]]
        self.assertEqual(f.run(), 0)
        result = f.result()
        before = result["prepared"]["retained_group_observations"]
        self.assertEqual(before[f.modules[40]]["status"], "REUSE_NOT_CONFIRMED")
        self.assertEqual(sum(x["eligible_old_bound_group"] for x in before.values()), 351)
        self.assertEqual(f.calls, 2)
        f.immutable_unchanged()

    def test_FR06_replayed_and_equal_bytes_do_not_claim_new_native_proof(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(), 0)
        phase = f.phase_result(1)
        record = phase["reuse_accounting"][f.modules[40]]
        self.assertEqual(record["byte_comparison"], "UNCHANGED_OBSERVED")
        self.assertEqual(record["classification"], "REPORTED_REUSE_UNCHANGED")
        self.assertFalse(record["new_Lean_process_inferred"])
        self.assertTrue(record["Replayed_diagnostics_may_be_old"])
        self.assertTrue(phase["current_Lake_reported_events"])
        unresolved = recovery._reuse_after(f.result()["prepared"],
                                           phase["output_observation"], [])
        self.assertEqual(unresolved[f.modules[0]]["classification"],
                         "REOBSERVED_OR_CHANGED_STATUS_UNRESOLVED")

    def test_FR07_root_actual17_preserved_phase2_never_started(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(codes=(17, 0)), 17)
        self.assertEqual(f.calls, 1)
        self.assertEqual(f.exit.read_bytes(), b"17")
        self.assertEqual(f.result()["phases"][1],
                         {"phase": 2, "status": "NOT_STARTED_BY_PARENT", "reason": "PHASE1_ACTUAL_NONZERO"})
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 17, "BUILD_FAIL"))
        self.assertEqual(payload["actual_process_exit_code"], 17)
        self.assertEqual(payload["tree_health"], "TREE_UNCHANGED")
        self.assertEqual(f.release_calls, 1)
        f.immutable_unchanged()

    def test_FR08_root_zero_missing_output_blocks_phase2_and_is_broker_error(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(missing=[(1, f.modules[0], "olean")]), 0)
        self.assertEqual(f.calls, 1)
        self.assertEqual(f.result()["phases"][1]["reason"], "PHASE1_VALIDATION_FAILED")
        with patch.object(neg_cache, "record_failure") as recorded:
            row, kind, payload = f.finalize(cache=True)
        self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
        self.assertEqual((payload["actual_process_exit_code"], payload["supervisor_exit_code"]), (0, 0))
        self.assertEqual(recorded.call_args.kwargs["fail_class"], neg_cache.FAIL_BROKER_TOOL)
        self.assertEqual(f.exit.read_bytes(), b"0")

    def test_FR08_source_drift_after_root_wait_blocks_phase2(self):
        f = RecoveryFixture(self)
        def on_wait(phase):
            if phase == 1:
                path = f.expected_sources[20]["path"]
                f.vput(path, f.virtual[f.root / path] + b"drift")
        self.assertEqual(f.run(on_wait=on_wait), 0)
        self.assertEqual(f.calls, 1)
        self.assertFalse(f.phase_result(1)["phase_gate_passed"])
        with self.assertRaises(ValueError):
            recovery.validate_recovery_result(f.root, f.row())
        row, kind, payload = f.finalize()
        self.assertEqual(row["state"], "FAILED")
        self.assertEqual(kind, "PROGRESS")
        self.assertTrue(payload["stale_input"])

    def test_FR08_phase2_live_grant_recheck_prevents_second_native(self):
        f = RecoveryFixture(self)
        actual = recovery.observe_recovery_phase
        def observe(*args):
            result = actual(*args)
            if args[2] == 1:
                f.conn.execute("UPDATE builds SET state='FAILED' WHERE build_id=?", (f.bid,))
            return result
        with patch.object(recovery, "observe_recovery_phase", side_effect=observe):
            self.assertEqual(f.run(), 0)
        self.assertEqual(f.calls, 1)
        self.assertIn("PHASE_PRELAUNCH_GUARD", f.metadata()["phases"][1]["reason"])

    def test_FR09_two_actual_phases_current653_and_post_DONE_consumer(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(), 0)
        self.assertEqual(f.calls, 2)
        self.assertEqual(list(map(len, f.commands)), [10, 172])
        self.assertEqual(f.commands[1][9:], f.targets[1:])
        live_evidence = recovery.validate_recovery_result(f.root, f.row())
        self.assertEqual((live_evidence["root_coverage_count"], live_evidence["local_coverage_count"]), (354, 653))
        self.assertEqual(live_evidence["origin_generation_build_id"], f.old_bid)
        self.assertFalse(live_evidence["runtime_qualified"])
        self.assertFalse(live_evidence["baseline_qualified"])
        self.assertEqual(live_evidence["proof_kind"], "NONE")
        row, kind, payload = f.finalize()
        self.assertEqual((row["state"], row["exit_code"], kind), ("DONE", 0, "BUILD_PASS"))
        self.assertEqual(payload["generation_recovery_evidence"], live_evidence)
        self.assertEqual(payload["actual_process_kind"], "LAST_PHASE_LAKE_CHILD")
        self.assertEqual(payload["tree_health"], "TREE_UNCHANGED")
        self.assertFalse((f.root / "tools/coordinator/.lean_resource.lock").exists())
        self.assertEqual(recovery.validate_recovery_result(f.root, row), live_evidence)
        with self.assertRaises(ValueError):
            recovery.checked_recovery_job(f.root, recovery.RECOVERY_TARGET, f.bid)
        self.assertFalse(reuse.qualified_build_pass(f.conn, f.root, row, f.ckey, f.fp))
        f.immutable_unchanged()

    def test_FR09_post_DONE_missing_release_or_wrong_producer_is_rejected(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(), 0)
        row, _, payload = f.finalize()
        with self.assertRaises(ValueError):
            recovery.validate_recovery_result(f.root, f.old_row)
        event = f.conn.execute("SELECT event_id FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                               (f.bid,)).fetchone()
        payload["resource_lock_released"] = False
        f.replace_event_payload(event["event_id"], payload)
        with self.assertRaisesRegex(ValueError, "DONE_RELEASED_PASS"):
            recovery.validate_recovery_result(f.root, row)

    def test_FR09_post_DONE_raw_or_local_artifact_drift_refused(self):
        for mutation in ("raw", "output"):
            with self.subTest(mutation=mutation):
                f = RecoveryFixture(self)
                self.assertEqual(f.run(), 0)
                row, _, _ = f.finalize()
                if mutation == "raw":
                    path = recovery.recovery_phase_paths(f.root, f.bid, 2)["stdout"]
                    path.write_bytes(path.read_bytes() + b"changed")
                else:
                    path = tree.module_output_paths(f.root, f.old_bid, f.modules[600])["olean"]
                    f.virtual[path] += b"changed"
                with self.assertRaises(ValueError):
                    recovery.validate_recovery_result(f.root, row)

    def test_FR11_async_receipt_reap_or_missing_receipt_hold_keeps_raw_zero(self):
        for poll_branch in (False, True):
            with self.subTest(poll_branch=poll_branch):
                f = RecoveryFixture(self)
                self.assertEqual(f.run(missing=[(2, f.modules[600], "olean")]), 0)
                row, kind, payload = f.finalize(reap=True, poll_branch=poll_branch)
                if poll_branch:
                    self.assertEqual((row["state"], row["tokens"], kind), ("RUNNING", 1, "BUILD_GRANTED"))
                    self.assertIsNone(row["exit_code"])
                    self.assertEqual(f.release_calls, 0)
                    self.assertEqual(f.exit.read_bytes(), b"0")
                    f.immutable_unchanged()
                    continue
                self.assertEqual((row["state"], row["exit_code"], kind), ("FAILED", 2, "BUILD_FAIL"))
                self.assertEqual(payload["actual_process_exit_code"], 0)
                self.assertEqual(f.exit.read_bytes(), b"0")
                self.assertEqual(payload["tree_health"], "TREE_UNCHANGED")
                f.immutable_unchanged()


    def test_FR11_historical_settlement_reports_validator_exit_not_zero_supervisor(self):
        f = RecoveryFixture(self)
        supervisor_rc = f.run(missing=[(2, f.modules[600], "olean")])
        self.assertEqual(supervisor_rc, 0)
        f.conn.commit()
        class ConnectionView:
            def execute(inner, *args):
                return f.conn.execute(*args)
            def close(inner):
                pass
        view = ConnectionView()
        captured = []
        options = build_dispatch._DrainOptions(f.root, f.root / ".coord/state.sqlite",
                                               dry=False, wait_sync=True, reap_only=True)
        stats = build_dispatch._DrainStats()
        def emit_event(conn, kind, **kwargs):
            self.assertIs(conn, view)
            return f.emit(f.conn, kind, **kwargs)
        with ExitStack() as stack:
            stack.enter_context(patch.object(builds, "connect", return_value=view))
            stack.enter_context(patch.object(builds, "connect_read_only", return_value=view))
            stack.enter_context(patch.object(builds, "begin_immediate", side_effect=lambda c: f.conn.execute("BEGIN IMMEDIATE")))
            stack.enter_context(patch.object(builds, "refresh_full_waiting"))
            stack.enter_context(patch.object(builds, "apply_memory_tick"))
            stack.enter_context(patch.object(builds, "memory_state", return_value="GREEN"))
            stack.enter_context(patch.object(build_terminal, 'resume_resource_failures', return_value=[]))
            for name in ("recover_terminal_resource_lock", "recover_main_killed_resource_lock",
                         "recover_timeout_resource_lock"):
                stack.enter_context(patch.object(build_recovery, name, return_value=0))
            stack.enter_context(patch.object(build_recovery, "recover_interrupted_generation", return_value=0))
            stack.enter_context(patch.object(build_resources, 'release_lean_resource_lock', side_effect=f.release))
            stack.enter_context(patch.object(builds, "emit_event", side_effect=emit_event))
            stack.enter_context(patch.object(builds, "emit", side_effect=captured.append))
            stack.enter_context(patch.object(builds, "emit_err"))
            stack.enter_context(patch.object(builds, "bnc", None))
            stack.enter_context(patch.object(build_terminal, "connect", return_value=view))
            stack.enter_context(patch.object(build_terminal, "connect_read_only", return_value=view))
            stack.enter_context(patch.object(build_terminal, "begin_immediate", side_effect=lambda c: f.conn.execute("BEGIN IMMEDIATE")))
            stack.enter_context(patch.object(build_terminal, "refresh_full_waiting"))
            stack.enter_context(patch.object(build_terminal, "emit_event", side_effect=emit_event))
            stack.enter_context(patch.object(build_terminal, "emit_err"))
            stack.enter_context(patch.object(build_terminal, "bnc", None))
            launch = stack.enter_context(patch.object(builds, "popen_drain_job", side_effect=AssertionError("no new launch")))
            self.assertEqual(build_dispatch._select_candidates(options, stats), (None, 0))
        launch.assert_not_called()
        self.assertEqual((f.row()["state"], f.row()["exit_code"]), ("FAILED", 2))
        # Current retained-input qualification is deliberately absent from
        # this synthetic historical fixture. Its observed accounting result
        # must remain explicit and must never become mathematical evidence.
        terminal = f.conn.execute(
            "SELECT * FROM events WHERE build_id=? "
            "AND json_extract(payload,'$.kind') IN ('BUILD_RESULT','BUILD_RESULT_UNQUALIFIED')",
            (f.bid,)).fetchall()
        self.assertEqual(len(terminal), 1)
        event = terminal[0]
        payload = json.loads(event["payload"])
        self.assertEqual(event["event_type"], "PROGRESS")
        self.assertEqual(payload["kind"], "BUILD_RESULT_UNQUALIFIED")
        self.assertEqual(payload["exit_code"], 2)
        self.assertEqual(payload["actual_process_exit_code"], 0)
        self.assertEqual(payload["artifact_validation_exit_code"], 2)
        self.assertTrue(payload["artifact_validation_error"])
        self.assertFalse(payload["runtime_qualified"])
        self.assertFalse(payload["baseline_qualified"])
        self.assertEqual(payload["proof_kind"], "NONE")
        self.assertEqual((stats.reaped_n, stats.ghost_n, stats.timeout_n), (1, 0, 0))
        self.assertIn("REAPED_N=1", captured)
        self.assertIn("ADMITTED_N=0", captured)
        self.assertEqual(f.exit.read_bytes(), b"0")
        f.immutable_unchanged()


    def test_FR09_post_DONE_contradictory_artifact_result_is_rejected(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(), 0)
        row, _, payload = f.finalize()
        self.assertEqual(recovery.validate_recovery_result(f.root, row),
                         payload["generation_recovery_evidence"])
        event = f.conn.execute("SELECT event_id FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                               (f.bid,)).fetchone()
        for fields in ({"artifact_validation_error": "actual validation failure"},
                       {"artifact_validation_exit_code": 2},
                       {"artifact_validation_exit_code": False}):
            changed = {**payload, **fields}
            # A failed write aborts the method before any later subtest.
            f.replace_event_payload(event["event_id"], changed)
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ValueError, "DONE_RELEASED_PASS"):
                    recovery.validate_recovery_result(f.root, row)

    def test_FR09_empty_outer_raw_mapping_rebound_result_is_rejected(self):
        f = RecoveryFixture(self)
        self.assertEqual(f.run(), 0)
        path = recovery.recovery_receipt_dir(f.root, f.bid) / "result.json"
        result = f.result()
        result["supervisor_raw_streams"] = {}
        path.write_bytes(f.dump(result))
        metadata = f.metadata()
        metadata["artifact_receipt"] = fresh._binding(f.root, path)
        f.exit.with_suffix(".metadata.json").write_bytes(f.dump(metadata))
        # All other result/phase/input bindings remain valid: the empty mapping
        # itself must fail rather than skipping both raw reference checks.
        with self.assertRaisesRegex(ValueError, "OUTER_RAW_VECTOR"):
            recovery.validate_recovery_result(f.root, f.row())






if __name__ == "__main__":
    unittest.main()
