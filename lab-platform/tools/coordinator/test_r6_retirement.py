#!/usr/bin/env python3
"""Focused R6 retirement behavior tests with explicitly isolated fixtures.

This harness executes selected production function ASTs with named collaborators
injected. It does not import coordinator modules, run the real CLI, exercise the
program_snapshot_read decorator, or prove Lean/L2/L3/L4 integration. Transaction
admission cases import the actual owners and use a private SQLite schema. The doctor
check executes the original gate/READY diagnostic statements, not all doctor.

Usage: python -B -X utf8 tools/coordinator/test_r6_retirement.py
       --fixture-root <explicit isolated directory> -v
Fixtures are retained, including failures; no subprocess or network is used.
"""
from __future__ import annotations

import argparse
import ast
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import store
import transactions
import transaction_validation
from task_admission_identity import TASK_LEDGER

SOURCE = Path(__file__).resolve().parent
FIXTURE_ROOT = None
GATES = ("source_check", "semantic_check", "counterexample_check",
         "kernel", "dependency_closed", "provenance")
SOURCE_FILES = {"tasks.py", "main_cli.py", "operations.py", "store.py",
                "build_history.py", "build_history_revalidation.py", "transactions.py"}


def source_tree(filename):
    if filename not in SOURCE_FILES:
        raise AssertionError("source outside explicit harness closure")
    return ast.parse((SOURCE / filename).read_text(encoding="utf-8"),
                     filename=str(SOURCE / filename))


def load_functions(filename, names, namespace=None):
    namespace = dict(namespace or {})
    namespace.update({"Path": Path, "sqlite3": sqlite3, "json": json,
                      "program_snapshot_read": lambda fn: fn})
    selected = [node for node in source_tree(filename).body
                if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in selected} != set(names):
        raise AssertionError("missing function in " + filename)
    module = ast.Module(body=[
        ast.ImportFrom(module="__future__",
                       names=[ast.alias(name="annotations")], level=0),
        *selected,
    ], type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), str(SOURCE / filename), "exec"),
         namespace)
    return namespace


def read_records(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def fixture_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def op(card):
    return {"op": "CREATE_FOLLOWUP_TASK", "record": card}


def card(task_id="NEW", **updates):
    value = {"task_id": task_id, "task_class": "PROOF", "state": "READY",
             "write_set": ["FinitePGroups/Fixture.lean",
                           "FinitePGroups/Fixture.proof.md"],
             "promotion_candidate": "NO"}
    value.update(updates)
    return value


class IsolatedCase(unittest.TestCase):
    def setUp(self):
        if FIXTURE_ROOT is None:
            raise RuntimeError("explicit --fixture-root required")
        self.root = Path(tempfile.mkdtemp(prefix=self.__class__.__name__ + "-",
                                          dir=str(FIXTURE_ROOT)))
        self.lines = []
        self.errors = []

    def db(self, name="fixture.sqlite"):
        path = self.root / name
        conn = sqlite3.connect(str(path))
        conn.row_factory = sqlite3.Row
        return path, conn

    def readonly(self):
        return load_functions("store.py", ["connect_read_only"])["connect_read_only"]

    def gate_namespace(self):
        return load_functions("tasks.py",
                              ["promotion_gates_ok", "in_core_gate_unpaid",
                               "cmd_promote"], {
            "PROMOTION_GATES": GATES,
            "gate_bit_true": lambda value: str(value).lower() in {"true", "1", "yes"},
            "require_main_actor": lambda args, command: args.actor == "main",
            "CLAIM_FAIL": 2, "emit": self.lines.append,
            "emit_err": self.errors.append,
            "connect_read_only": self.readonly(),
            "connect": Mock(side_effect=AssertionError("writable connect")),
            "cited_build_pass_matches": Mock(side_effect=AssertionError("current build")),
        })


class BreakthroughTests(IsolatedCase):
    def test_progress_does_not_create_or_rewrite_historical_cards(self):
        _path, conn = self.db()
        conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT)")
        conn.execute("INSERT INTO tasks VALUES('TASK-BT-old-HAND','WAIT_PROMOTION')")
        old = [tuple(row) for row in conn.execute("SELECT * FROM tasks")]
        metadata, events = {}, []
        ns = load_functions("tasks.py", ["handle_breakthrough"], {
            "meta_set": lambda c, key, value: metadata.__setitem__(key, value),
            "emit_event": lambda *a, **kw: events.append(kw),
            "insert_task_row": Mock(side_effect=AssertionError("retired task creation")),
            "get_task": Mock(side_effect=AssertionError("legacy enumeration")),
        })
        self.assertEqual([], ns["handle_breakthrough"](
            conn, src_task="MATH", payload={}, root=self.root))
        self.assertEqual(old, [tuple(row) for row in conn.execute("SELECT * FROM tasks")])
        self.assertEqual("MATH", metadata["breakthrough_lake_priority"])
        self.assertEqual("1", metadata["suppress_low_ready"])
        self.assertTrue(events[0]["payload"]["legacy_fanout_retired"])
        self.assertEqual([], events[0]["payload"]["breakthrough_fanout"])
        conn.close()

    def test_explicit_suppress_false_is_respected(self):
        ns = load_functions("tasks.py", ["handle_breakthrough"], {
            "meta_set": Mock(), "emit_event": Mock(),
        })
        self.assertEqual([], ns["handle_breakthrough"](
            None, src_task="", payload={"suppress_low": False, "name": "result"}))
        self.assertNotIn("suppress_low_ready",
                         [call.args[1] for call in ns["meta_set"].call_args_list])


class PromotionTests(IsolatedCase):
    def make_gates(self, bits):
        path, conn = self.db()
        columns = ", ".join(name + " INTEGER" for name in GATES)
        conn.execute("CREATE TABLE object_gates(object_id TEXT PRIMARY KEY, "
                     + columns + ", unverified_legacy INTEGER)")
        conn.execute("INSERT INTO object_gates VALUES(?,?,?,?,?,?,?,?)",
                     ("OLD", *([bits] * len(GATES)), 1 - bits))
        conn.commit()
        conn.close()
        return path

    def test_old_gate_values_and_forged_payload_never_certify(self):
        for bits in (0, 1):
            with self.subTest(bits=bits):
                path = self.make_gates(bits)
                before = path.read_bytes()
                ns = self.gate_namespace()
                args = SimpleNamespace(actor="main", object_id="OLD",
                                       payload=json.dumps({**dict.fromkeys(GATES, True),
                                                           "build_id": "forged"}),
                                       db=str(path), root=str(self.root))
                self.assertEqual(0, ns["cmd_promote"](args))
                self.assertIn("PROMOTE_RETIRED", self.lines)
                self.assertIn("NON_CERTIFYING=TRUE", self.lines)
                self.assertFalse(any("PROMOTE_GATES_OK" in line for line in self.lines))
                self.assertEqual(before, path.read_bytes())
                path.rename(self.root / ("checked-" + str(bits) + ".sqlite"))

    def test_denied_actor_stops_before_database_open(self):
        ns = self.gate_namespace()
        ns["connect_read_only"] = Mock(side_effect=AssertionError("unauthorized read"))
        self.assertEqual(2, ns["cmd_promote"](SimpleNamespace(actor="worker")))

    def test_missing_corrupt_and_schema_less_database_are_honest_failures(self):
        for kind in ("missing", "corrupt", "schema-less"):
            with self.subTest(kind=kind):
                path = self.root / (kind + ".sqlite")
                if kind == "corrupt":
                    path.write_bytes(b"not a sqlite database")
                elif kind == "schema-less":
                    conn = sqlite3.connect(str(path)); conn.close()
                before = path.read_bytes() if path.is_file() else None
                ns = self.gate_namespace()
                self.assertEqual(2, ns["cmd_promote"](SimpleNamespace(
                    actor="main", object_id="OLD", payload="{}", db=str(path))))
                self.assertEqual(before, path.read_bytes() if path.is_file() else None)
                self.assertTrue(any("LOOKUP_UNAVAILABLE" in item for item in self.errors))

    def test_missing_object_is_not_a_pass(self):
        path = self.make_gates(1)
        ns = self.gate_namespace()
        self.assertEqual(2, ns["cmd_promote"](SimpleNamespace(
            actor="main", object_id="UNKNOWN", payload="{}", db=str(path))))
        self.assertIn("LEGACY_GATE_RECORD=MISSING", self.lines)


class MainObservationTests(IsolatedCase):
    def namespace(self, args):
        parser = SimpleNamespace(parse_args=lambda argv: args)
        return load_functions("main_cli.py", ["passive_main_observation", "main"], {
            "configure_stdio": lambda: None, "build_parser": lambda: parser,
            "resolve_paths": lambda value: value,
            "pending_stop_gate": lambda root: "", "pending_policy_update": lambda root: "",
            "PolicyError": type("PolicyError", (Exception,), {}),
            "ExecutionModeLockBusy": type("ExecutionModeLockBusy", (Exception,), {}),
            "reconcile_transaction_recovery": Mock(), "recover_transition": Mock(),
            "maybe_finalize_transition": Mock(return_value=0),
            "finalize_projection": Mock(), "SKIP_AUTO_REFRESH_CMDS": set(),
            "emit_err": self.errors.append,
        })

    def test_passive_commands_skip_all_hidden_mutations(self):
        db, conn = self.db(); conn.close()
        choices = [("promote", ""), ("status", ""), ("stop-gate-control", "")]
        choices += [("build-history", action) for action in
                    ("get", "search", "stats", "lineage", "revalidate-plan")]
        for cmd, action in choices:
            with self.subTest(cmd=cmd, action=action):
                args = SimpleNamespace(cmd=cmd, history_action=action,
                    stop_gate_action="status", sweep_stale=False,
                    db=str(db), root=str(self.root), jsonl=str(self.root / "tasks.jsonl"),
                    func=Mock(return_value=0))
                ns = self.namespace(args)
                ns["pending_stop_gate"] = lambda root: "pending stop"
                ns["pending_policy_update"] = lambda root: "pending policy"
                self.assertEqual(0, ns["main"]([]))
                args.func.assert_called_once_with(args)
                for name in ("reconcile_transaction_recovery", "recover_transition",
                             "maybe_finalize_transition", "finalize_projection"):
                    ns[name].assert_not_called()

    def test_certification_preparations_skip_shared_mutations_on_success_and_failure(self):
        db, conn = self.db(); conn.close()
        for phase in ("prepare-header", "prepare-leaf", "prepare-observe", "prepare-negative"):
            for result in (0, 1):
                with self.subTest(phase=phase, result=result):
                    args = SimpleNamespace(cmd="certify-leaf", phase=phase,
                        db=str(db), root=str(self.root), jsonl=str(self.root / "tasks.jsonl"),
                        func=Mock(return_value=result))
                    ns = self.namespace(args)
                    ns["pending_stop_gate"] = lambda root: "pending stop"
                    ns["pending_policy_update"] = lambda root: "pending policy"
                    self.assertEqual(result, ns["main"]([]))
                    args.func.assert_called_once_with(args)
                    for name in ("reconcile_transaction_recovery", "recover_transition",
                                 "maybe_finalize_transition", "finalize_projection"):
                        ns[name].assert_not_called()

    def test_header_qualification_keeps_its_actual_main_mutation_boundary(self):
        db, conn = self.db(); conn.close()
        args = SimpleNamespace(cmd="certify-leaf", phase="qualify-header",
            db=str(db), root=str(self.root), jsonl=str(self.root / "tasks.jsonl"),
            func=Mock(return_value=0))
        ns = self.namespace(args)
        self.assertEqual(0, ns["main"]([]))
        for name in ("reconcile_transaction_recovery", "recover_transition",
                     "maybe_finalize_transition", "finalize_projection"):
            ns[name].assert_called_once()
        args.func.reset_mock()
        ns["pending_policy_update"] = lambda root: "blocked"
        self.assertEqual(1, ns["main"]([]))
        args.func.assert_not_called()

    def test_unlisted_certification_phases_do_not_gain_passive_authority(self):
        ns = self.namespace(SimpleNamespace())
        for phase in ("prepare-future", "qualify-observe", "qualify-negative",
                      "mutate-negative-source", "qualify-negative-stale-olean", ""):
            with self.subTest(phase=phase):
                self.assertFalse(ns["passive_main_observation"](
                    SimpleNamespace(cmd="certify-leaf", phase=phase)))

    def test_revalidate_remains_a_mutating_command(self):
        db, conn = self.db(); conn.close()
        args = SimpleNamespace(cmd="build-history", history_action="revalidate",
            db=str(db), root=str(self.root), jsonl=str(self.root / "tasks.jsonl"),
            func=Mock(return_value=0))
        ns = self.namespace(args)
        self.assertFalse(ns["passive_main_observation"](args))
        self.assertEqual(0, ns["main"]([]))
        for name in ("reconcile_transaction_recovery", "recover_transition",
                     "maybe_finalize_transition", "finalize_projection"):
            ns[name].assert_called_once()
        ns["pending_policy_update"] = lambda root: "blocked"
        self.assertEqual(1, ns["main"]([]))
        self.assertFalse(ns["passive_main_observation"](
            SimpleNamespace(cmd="status", sweep_stale=True)))


class HistoryTests(IsolatedCase):
    names = ["_table_exists", "_history_record", "get_build", "_search_rows",
             "dependency_status", "cmd_build_history_get", "cmd_build_history_search",
             "cmd_build_history_stats", "cmd_build_history_lineage"]
    revalidation_names = ["_revalidation_plan", "cmd_build_history_revalidate_plan",
                          "cmd_build_history_revalidate"]

    def setup_history(self):
        path, conn = self.db()
        conn.execute("CREATE TABLE builds(build_id TEXT PRIMARY KEY, state TEXT, "
                     "exit_code INTEGER, created_at TEXT, task_id TEXT, run_id TEXT, "
                     "content_fingerprint TEXT, historical_predecessor_id TEXT)")
        conn.execute("CREATE TABLE historical_builds(build_id TEXT PRIMARY KEY, "
                     "state TEXT, created_at TEXT, task_id TEXT, run_id TEXT, "
                     "content_fingerprint TEXT, record_json TEXT)")
        old = {"build_id": "H", "state": "DONE", "created_at": "2000",
               "RECORD_CLASS": "HISTORICAL", "EXECUTABLE": False,
               "CURRENT_EVIDENCE": False}
        conn.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?)",
                     ("A", "DONE", 0, "2026", "T", "R", "fp", "H"))
        conn.execute("INSERT INTO historical_builds VALUES(?,?,?,?,?,?,?)",
                     ("H", "DONE", "2000", "T", "old", "old-fp", json.dumps(old)))
        conn.commit(); conn.close()
        return path

    def namespace(self):
        namespace = load_functions("build_history.py", self.names, {
            "ACTIVE_RECORD_CLASS": "ACTIVE", "DEFAULT_SEARCH_LIMIT": 100,
            "MAX_SEARCH_LIMIT": 500, "CLAIM_FAIL": 2,
            "connect_read_only": self.readonly(),
            "connect": Mock(side_effect=AssertionError("writable query")),
            "_emit_json": self.lines.append, "emit": self.lines.append,
            "emit_err": self.errors.append,
            "HISTORICAL_RECORD_CLASS": "HISTORICAL",
            "validate_build_target": lambda root, kind, target: (True, "", target, None),
            "build_policy": lambda kind, target: {"command":["lean", target], "resource_class":"B1"},
            "source_fingerprint_for_intent": lambda root, kind, target: "current-source",
            "require_main_actor": lambda args, command: args.actor == "main",
        })
        return load_functions("build_history_revalidation.py", self.revalidation_names, namespace)

    def test_five_queries_preserve_database_bytes_and_legacy_class(self):
        path = self.setup_history()
        before = path.read_bytes()
        ns = self.namespace()
        for name in ("get", "search", "stats", "lineage", "revalidate_plan"):
            with self.subTest(command=name):
                args = SimpleNamespace(db=str(path), root=str(self.root),
                                       build_id="H", scope="all", limit=100,
                                       build_kind="LEAN_FILE", target="FinitePGroups/Fixture.lean")
                self.assertEqual(0, ns["cmd_build_history_" + name](args))
                self.assertEqual(before, path.read_bytes())
        conn = self.readonly()(path)
        record = ns["get_build"](conn, "H")
        conn.close()
        self.assertFalse(record["CURRENT_EVIDENCE"])
        self.assertFalse(record["EXECUTABLE"])
        self.assertEqual("HISTORICAL", record["RECORD_CLASS"])

    def test_missing_corrupt_and_old_schema_fail_without_database_creation(self):
        for kind in ("missing", "corrupt", "old-schema"):
            path = self.root / (kind + ".sqlite")
            if kind == "corrupt":
                path.write_bytes(b"not sqlite")
            elif kind == "old-schema":
                conn = sqlite3.connect(str(path)); conn.close()
            before = path.read_bytes() if path.is_file() else None
            for name in ("get", "search", "stats", "lineage", "revalidate_plan"):
                with self.subTest(kind=kind, command=name):
                    ns = self.namespace()
                    # Use a real SQL operation in the plan collaborator as well.
                    ns["_revalidation_plan"] = lambda c, r, a: c.execute(
                        "SELECT * FROM historical_builds").fetchall()
                    self.assertEqual(2, ns["cmd_build_history_" + name](
                        SimpleNamespace(db=str(path), root=str(self.root),
                                        build_id="H", scope="all", limit=100)))
                    self.assertEqual(before, path.read_bytes() if path.is_file() else None)

    def test_historical_dependency_still_requires_current_revalidation(self):
        path = self.setup_history(); ns = self.namespace()
        conn = self.readonly()(path)
        self.assertEqual("HISTORICAL_REVALIDATION_REQUIRED", ns["dependency_status"](conn, "H"))
        self.assertEqual("ACTIVE_PASS", ns["dependency_status"](conn, "A"))
        self.assertEqual("UNKNOWN_BUILD", ns["dependency_status"](conn, "unknown"))
        conn.close()

    def test_real_revalidate_guards_still_precede_writable_connection(self):
        ns = self.namespace()
        for args in (
            SimpleNamespace(actor="worker"),
            SimpleNamespace(actor="main", build_id="H", confirm_id="wrong"),
            SimpleNamespace(actor="main", build_id="H", confirm_id="H", reason=""),
        ):
            self.assertEqual(2, ns["cmd_build_history_revalidate"](args))
        ns["connect"].assert_not_called()


class SyncTests(IsolatedCase):
    def test_init_and_sync_do_not_invoke_gate_migration(self):
        for name in ("cmd_init", "cmd_sync"):
            with self.subTest(command=name):
                conn = Mock()
                ns = load_functions("tasks.py", [name], {
                    "CLAIM_FAIL": 2, "require_main_actor": lambda *a: True,
                    "connect": lambda *a: conn, "begin_immediate": Mock(),
                    "sync_jsonl": lambda *a: (4, 0), "applied_thaw_task_ids": lambda *a: [],
                    "reconcile_applied_thaw": lambda *a: [],
                    "sweep_stale": lambda *a, **k: (0, 0, []),
                    "apply_memory_tick": Mock(),
                    "ensure_literature_scout_admissions": lambda *a: [],
                    "redirect_known_literature_tasks": lambda *a: [],
                    "park_unready": lambda *a: [], "dedup_tasks_jsonl": lambda *a: 0,
                    "writeback_runtime_states_to_jsonl": lambda *a, **k: 0,
                    "migrate_object_gate_rows": Mock(side_effect=AssertionError("implicit gate write")),
                    "rollback": Mock(), "emit": self.lines.append,
                })
                args = SimpleNamespace(root=str(self.root), db="fixture.sqlite", jsonl="tasks.jsonl")
                self.assertEqual(0, ns[name](args))
                ns["migrate_object_gate_rows"].assert_not_called()
                conn.execute.assert_called_once_with("COMMIT")
                self.assertIn("CORE_GATES_RETIRED=1", self.lines[-1])

    def test_runtime_owner_heartbeat_and_fence_survive_historical_upsert(self):
        path, conn = self.db()
        fields = ("blocker jsonl_raw parent_id lane target priority route_key depends_on "
                  "reopen_token read_set write_set deliverable acceptance build_class "
                  "promotion_candidate next_on_success next_on_failure session_label "
                  "theorem_id route_id hypothesis_slice task_class expected_artifact "
                  "novelty_key downstream_bearing independent_verification dispatch_value "
                  "build_depends_on literature_claim_id literature_action literature_route_ids "
                  "requires_proof_route owner_role value_basis value_ref").split()
        conn.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, owner_run_id TEXT, "
                     "heartbeat TEXT, claimed_at TEXT, fencing_generation INTEGER, "
                     + ", ".join(field + " TEXT" for field in fields) + ")")
        conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,heartbeat,claimed_at,"
                     "fencing_generation,blocker,owner_role) VALUES(?,?,?,?,?,?,?,?)",
                     ("OLD", "RUNNING", "live-owner", "new-heartbeat", "live-claim", 7,
                      "live-blocker", "live-role"))
        row = dict.fromkeys(fields, "")
        row.update(task_id="OLD", read_set='["expanded"]', state="READY",
                   owner_run_id="stale-owner", heartbeat="stale-heartbeat",
                   jsonl_raw='{"state":"READY"}', independent_verification=0,
                   requires_proof_route=-1, owner_role="stale-role")
        ns = load_functions("tasks.py", ["update_task_keep_runtime_state"], {
            "WAIT_REVIEW_EQUIV": {"WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK"},
        })
        ns["update_task_keep_runtime_state"](conn, row, "live-blocker", "READY")
        actual = dict(conn.execute("SELECT * FROM tasks").fetchone())
        for key, value in {"state":"RUNNING", "owner_run_id":"live-owner",
                           "heartbeat":"new-heartbeat", "claimed_at":"live-claim",
                           "fencing_generation":7, "blocker":"live-blocker",
                           "owner_role":"live-role", "read_set":'["expanded"]'}.items():
            self.assertEqual(value, actual[key], key)
        conn.close()


class AdmissionTests(IsolatedCase):
    def namespace(self):
        self.canonical = self.root / TASK_LEDGER
        self.canonical.parent.mkdir(parents=True, exist_ok=True)
        self.canonical.write_text("", encoding="utf-8")
        self.conn = store.connect(self.root / "admission.sqlite", self.root)
        self.addCleanup(self.conn.close)
        # This unit isolates retirement and actual file writes; stage contracts
        # have their own production-reader tests and are fixed fixture inputs here.
        stage = patch.object(transaction_validation.stage_policy, "preflight_error", return_value="")
        stage.start()
        self.addCleanup(stage.stop)
        return {
            "new_task_retirement_error": transaction_validation.new_task_retirement_error,
            "followup_task_retirement_errors": transaction_validation.followup_task_retirement_errors,
            "transaction_validate_record": transaction_validation.transaction_validate_record,
            "apply_transaction_operations": transactions.apply_transaction_operations,
            "transaction_upsert_jsonl": transactions.transaction_upsert_jsonl,
            "transaction_upsert_jsonl_many": transactions.transaction_upsert_jsonl_many,
        }

    def transaction(self, operations):
        return {"task_id":"AUDIT", "expected_writes":[TASK_LEDGER],
                "operations":operations}

    def test_new_retired_states_roles_and_outputs_are_refused_at_validate(self):
        ns = self.namespace()
        bad = [
            card(state="WAIT_PROMOTION"), card(state="IN_CORE"),
            card(task_class="HAND"), card(lane="PROMOTION"),
            card(task_class="BREAKTHROUGH_FANOUT"),
            card(promotion_candidate=True),
            card(write_set=["Research/Handoffs/"]),
            card(write_set=[r"Research\Scratch\Lemma.lean"]),
            card(expected_artifact="Research/Notes/result.proof.md"),
            card(write_set=["Research/Exploration/"]),
        ]
        for value in bad:
            with self.subTest(card=value):
                errors, _ = ns["transaction_validate_record"](
                    self.root, self.conn, self.transaction([op(value)]))
                self.assertTrue(any("RETIRED_NEW_" in reason for reason in errors), errors)

    def test_direct_math_and_legitimate_audit_references_are_allowed(self):
        ns = self.namespace()
        allowed = [
            card(),
            card(task_class="AUDIT", read_set=["Research/Handoffs/legacy.md"],
                 write_set=["work/audit/REPORT.md"],
                 target="Audit HAND PROMOTION references",
                 depends_on=["TASK-HAND-OLD"]),
            card(task_class="SOURCE_AUDIT", write_set=["work/source/REPORT.md"]),
            card(task_class="COUNTEREXAMPLE", write_set=["FinitePGroups/CE.lean"]),
        ]
        for value in allowed:
            errors, _ = ns["transaction_validate_record"](
                self.root, self.conn, self.transaction([op(value)]))
            self.assertEqual([], errors)

    def test_canonical_only_history_and_sqlite_existing_ids_are_upserts(self):
        ns = self.namespace()
        legacy = card("OLD-CANON", state="WAIT_PROMOTION", task_class="HAND",
                      write_set=["Research/Handoffs/"])
        self.canonical.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
        self.conn.execute("INSERT INTO tasks(task_id,state) VALUES('OLD-DB','RUNNING')")
        for value in (legacy, card("OLD-DB", state="IN_CORE", lane="PROMOTE")):
            self.assertEqual([], ns["followup_task_retirement_errors"](
                self.conn, self.root, [op(value)]))

    def test_apply_rechecks_new_id_before_pure_batch_or_mixed_writes(self):
        ns = self.namespace()
        original = b'# original history\n{"task_id":"OLD","state":"WAIT_PROMOTION"}\n'
        self.canonical.write_bytes(original)
        invalid = op(card("BAD", state="WAIT_PROMOTION"))
        batches = [[invalid], [op(card("GOOD")), invalid],
                   [{"op":"TASK_STATUS_UPDATE","task_id":"OLD"}, invalid]]
        for operations in batches:
            with self.subTest(operations=operations):
                with self.assertRaisesRegex(ValueError, "FOLLOWUP_TASK_RETIRED"):
                    ns["apply_transaction_operations"](
                        self.conn, self.root, self.transaction(operations))
                self.assertEqual(original, self.canonical.read_bytes())

    def test_historical_idempotent_batch_retains_exact_original_bytes(self):
        ns = self.namespace()
        legacy = card("OLD", state="WAIT_PROMOTION", task_class="HAND")
        original = ("# prior comment\r\n" + json.dumps(legacy, indent=None) + "\r\n").encode()
        self.canonical.write_bytes(original)
        changed, applied = ns["apply_transaction_operations"](
            self.conn, self.root, self.transaction([op(legacy)]))
        self.assertEqual([], changed)
        self.assertEqual(["CREATE_FOLLOWUP_TASK"], applied)
        self.assertEqual(original, self.canonical.read_bytes())

    def test_new_direct_math_is_written_then_idempotently_replayed(self):
        ns = self.namespace()
        record = self.transaction([op(card())])
        changed, _ = ns["apply_transaction_operations"](self.conn, self.root, record)
        self.assertEqual([TASK_LEDGER], changed)
        before = self.canonical.read_bytes()
        self.assertEqual(card(), read_records(self.canonical)[0])
        changed, _ = ns["apply_transaction_operations"](self.conn, self.root, record)
        self.assertEqual([], changed)
        self.assertEqual(before, self.canonical.read_bytes())

    def test_appending_new_id_preserves_every_original_byte_plus_separator(self):
        ns = self.namespace()
        original = (b'# comment\r\n  {"task_id":"OLD", "state":"WAIT_PROMOTION"}  \r\n'
                    b'\n# unterminated final comment')
        self.canonical.write_bytes(original)
        self.assertTrue(ns["transaction_upsert_jsonl_many"](
            self.canonical, "task_id", [card()]))
        result = self.canonical.read_bytes()
        self.assertTrue(result.startswith(original + b"\n"))
        self.assertEqual(card(), json.loads(result[len(original)+1:]))
        self.assertEqual(original, result[:len(original)])

    def test_unchanged_matched_row_keeps_original_spacing_in_mixed_batch(self):
        ns = self.namespace()
        old = {"task_id":"OLD", "state":"WAIT_PROMOTION"}
        original = b'# header\r\n  { "task_id" : "OLD", "state" : "WAIT_PROMOTION" } \r\n'
        self.canonical.write_bytes(original)
        self.assertTrue(ns["transaction_upsert_jsonl_many"](
            self.canonical, "task_id", [old, card()]))
        self.assertTrue(self.canonical.read_bytes().startswith(original))

    def test_single_semantic_update_changes_only_the_selected_line(self):
        ns = self.namespace()
        prefix = b'# keep \r\n  {"task_id":"OTHER","state":"WAIT_PROMOTION"}  \n'
        old_line = b' {"task_id":"OLD","state":"RUNNING","read_set":[]} \r\n'
        suffix = b'\n# keep trailing formatting\r'
        self.canonical.write_bytes(prefix + old_line + suffix)
        updated = {"task_id":"OLD", "state":"RUNNING", "read_set":["expanded"]}
        self.assertTrue(ns["transaction_upsert_jsonl"](
            self.canonical, "task_id", updated))
        expected_line = json.dumps(updated, separators=(",", ":")).encode() + b"\r\n"
        self.assertEqual(prefix + expected_line + suffix, self.canonical.read_bytes())

    def test_duplicate_existing_identity_is_refused_without_rewriting(self):
        ns = self.namespace()
        original = b'{"task_id":"OLD"}\r\n{"task_id":"OLD"}\n'
        self.canonical.write_bytes(original)
        for name, value in (("transaction_upsert_jsonl", {"task_id":"OLD","state":"READY"}),
                            ("transaction_upsert_jsonl_many", [{"task_id":"OLD","state":"READY"}])):
            with self.subTest(writer=name):
                with self.assertRaisesRegex(ValueError, "DUPLICATE_EXISTING_BATCH_IDENTITY"):
                    ns[name](self.canonical, "task_id", value)
                self.assertEqual(original, self.canonical.read_bytes())

    def test_malformed_operations_keep_original_validator_errors(self):
        ns = self.namespace()
        for operations, expected in (("bad", "operations_not_list"),
                                     ([None], "operation_0_not_object")):
            errors, _ = ns["transaction_validate_record"](
                self.root, self.conn, self.transaction(operations))
            self.assertIn(expected, errors)
        self.assertEqual("NEW_TASK_WRITE_SET_NOT_LIST",
                         ns["new_task_retirement_error"](card(write_set=9)))


class DoctorDiagnosticTests(IsolatedCase):
    def diagnostic_block(self, ready_bad):
        tree = source_tree("operations.py")
        doctor = next(node for node in tree.body
                      if isinstance(node, ast.FunctionDef) and node.name == "cmd_doctor")
        body = next(node for node in doctor.body if isinstance(node, ast.Try)).body
        def assigned(node, name):
            return isinstance(node, (ast.Assign, ast.AnnAssign)) and any(
                isinstance(item, ast.Name) and item.id == name
                for item in (node.targets if isinstance(node, ast.Assign) else [node.target]))
        a = next(i for i, node in enumerate(body) if assigned(node, "ready_bad"))
        b = next(i for i, node in enumerate(body) if assigned(node, "ghost_n"))
        c = next(i for i, node in enumerate(body) if assigned(node, "incomplete"))
        d = next(i for i, node in enumerate(body) if assigned(node, "arch_failures"))
        prefix = ast.parse("fail = 0\nwarn = 0\n").body
        suffix = ast.parse("result = (fail, warn)\n").body
        ns = self.gate_namespace()
        ns.update(conn=self.conn, root=self.root, args=SimpleNamespace(objects=str(self.objects)),
                  read_jsonl_records=read_records,
                  ready_not_claimable_rows=lambda conn, root: ready_bad)
        module = ast.Module(body=prefix + body[a:b] + body[c:d] + suffix, type_ignores=[])
        exec(compile(ast.fix_missing_locations(module), "doctor_actual_diagnostic_statements", "exec"), ns)
        return ns["result"]

    def test_legacy_debt_warns_while_real_ready_failure_still_fails(self):
        _path, self.conn = self.db()
        self.conn.execute("CREATE TABLE object_gates(object_id TEXT, "
                          + ", ".join(name+" INTEGER" for name in GATES)
                          + ", unverified_legacy INTEGER)")
        self.conn.execute("INSERT INTO object_gates VALUES(?,?,?,?,?,?,?,?)",
                          ("INCOMPLETE", *([0] * len(GATES)), 1))
        self.objects = self.root / "objects.jsonl"
        self.objects.write_text("\n".join(json.dumps({
            "object_id": name, "core_status": "IN_CORE"}) for name in
            ("MISSING", "INCOMPLETE")) + "\n", encoding="utf-8")
        self.assertEqual((0, 2), self.diagnostic_block([]))
        self.assertIn("CORE_GATES_MISSING=1", self.lines)
        self.assertIn("CORE_GATES_INCOMPLETE=1", self.lines)
        self.assertIn("CORE_GATES_ROLE=LEGACY_NON_CERTIFYING", self.lines)
        self.assertEqual((1, 2), self.diagnostic_block([("T", "AUTH", "bad")]))
        self.assertIn("FAIL=ready_not_claimable", self.lines)
        self.conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--fixture-root", required=True)
    supplied, remaining = parser.parse_known_args()
    FIXTURE_ROOT = Path(supplied.fixture_root).resolve()
    FIXTURE_ROOT.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[sys.argv[0], *remaining])
