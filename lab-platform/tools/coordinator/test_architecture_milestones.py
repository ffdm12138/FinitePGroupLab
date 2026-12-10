"""Small P2 producer tests. Synthetic verdicts never constitute live evidence."""
import ast
from contextlib import redirect_stdout
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS_ROOT = Path(__file__).resolve().parents[1]
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))
import check_coordinator_boundaries as checker

import architecture_milestones as arch
from test_support import synthetic_database


class ArchitectureMilestoneTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="p2-milestone-fixture-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name in (arch.CHECKER, arch.SOURCE, arch.SEAL_BASELINE, "tools/coordinator/target.py"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}\n" if name.endswith(".json") else "value = 1\n", encoding="utf-8")
        self.context = synthetic_database()
        self.conn = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        self.conn.executescript("""
            CREATE TABLE tasks(task_id TEXT,state TEXT,owner_run_id TEXT,owner_role TEXT);
            CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,event_type TEXT,agent TEXT,payload TEXT);
            INSERT INTO tasks VALUES('MAIN','RUNNING','run-main','MAIN_INLINE');
            INSERT INTO events(event_type,agent,payload) VALUES('PROGRESS','main','{}');
        """)
        self.conn.commit()
        self.governance = {"initialized": True, "authority": "MAIN_EVENT_LOG", "event_id": 1,
                           "state": {"user_requirement": "REQ-FPG-066",
                                     "authorized_route": "ARCHITECTURE_THEN_P02_THEN_STAGE_C",
                                     "authorization_event_id": 1, "last_progress_event_id": 0}}
        self.ids = ["test_fixture.Example.test_case_" + str(i) for i in range(15)]
        self.metrics = {key: 3 for key in arch.PRIMARY_METRICS + arch.OTHER_DEBTS}
        self.metrics["PARSE_ERROR_COUNT"] = 0
        self.metrics.update({key: "FAIL" for key in arch.CHECKS})
        self.metrics["RUNTIME_REGISTRY_ABSENT"] = "PASS"
        self.metrics = self.with_cycles(self.metrics, [["a", "b", "c"], ["d"], ["e"]],
                                        [["a"], ["d"], ["e"]])

    @staticmethod
    def with_cycles(metrics, full, deferred):
        names = sorted({name for part in full for name in part})
        indices = {name: index for index, name in enumerate(names)}
        partition = {"modules": names,
                     "full": sorted(sorted(indices[name] for name in part) for part in full),
                     "deferred": sorted(sorted(indices[name] for name in part) for part in deferred)}
        return {**metrics, "SCC_PARTITION": partition, "FULL_DEPENDENCY_SCC_COUNT": len(full),
                "CYCLIC_MODULE_TOTAL": sum(map(len, full)), "LARGEST_SCC_SIZE": max(map(len, full), default=0),
                "CYCLIC_RELATION_PAIRS": sum(len(part) ** 2 for part in full),
                "DEFERRED_IMPORT_CYCLES": len(deferred),
                "DEFERRED_CYCLIC_RELATION_PAIRS": sum(len(part) ** 2 for part in deferred)}

    def checker_run(self, metrics=None):
        metrics = self.metrics if metrics is None else metrics
        output = "\n".join(key + "=" + (json.dumps(value, sort_keys=True, separators=(",", ":"))
                                       if key == "SCC_PARTITION" else str(value))
                           for key, value in metrics.items()) + "\n"
        return {"returncode": 1, "output": output, "pid": 123,
                "output_sha256": hashlib.sha256(output.encode()).hexdigest()}

    def native_test_run(self, **changes):
        result = {"tests_run": 15, "failures": 0, "errors": 0, "skipped": 0,
                  "expected_failures": 0, "unexpected_successes": 0}
        result.update(changes)
        return {"returncode": 0, "output": arch.TEST_MARKER + json.dumps(result) + "\n", "pid": 124}

    def measure(self, request=None, runs=None):
        request = request or {"kind": arch.COMMAND_KIND, "action": "BASELINE"}
        with patch.object(arch, "_runtime"), \
             patch.object(arch, "_run", side_effect=runs or [self.checker_run()]) as measured, \
             patch.object(arch.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="a" * 40 + "\n")):
            prepared = arch.prepare(self.root, self.conn, request, self.governance, "MAIN", "run-main")
        self.assertEqual(measured.call_args_list[0].args[0], [
            arch.PYTHON, "-B", "-X", "utf8", str(self.root / arch.CHECKER),
            "--root", str(self.root), "--no-write",
        ])
        return prepared

    def append(self, record, *, agent="main"):
        eid = self.conn.execute("INSERT INTO events(event_type,agent,payload) VALUES(?,?,?)",
                                ("PROGRESS", agent, json.dumps(record))).lastrowid
        self.conn.commit()
        return eid

    def baseline(self):
        return self.append(self.measure()["record"])

    def accept_request(self, baseline):
        return {"kind": arch.COMMAND_KIND, "action": "ACCEPT", "baseline_event_id": baseline, "tests": self.ids}

    def test_runtime_requires_pinned_windows_python_and_loaded_source(self):
        with patch.object(arch.sys, "platform", "linux"), self.assertRaisesRegex(ValueError, "PINNED_WINDOWS"):
            arch._runtime(self.root)
        with patch.object(arch.sys, "platform", "win32"), patch.object(arch.sys, "executable", arch.PYTHON), \
             self.assertRaisesRegex(ValueError, "SOURCE_PATH_MISMATCH"):
            arch._runtime(self.root)

    def test_source_identity_is_bounded_to_checker_inputs_and_detects_bytes(self):
        before = arch._sources(self.root)
        (self.root / "work").mkdir()
        (self.root / "work/ignored.lean").write_text("ignored", encoding="utf-8")
        self.assertEqual(arch._sources(self.root), before)
        (self.root / "tools/coordinator/target.py").write_text("value = 2\n", encoding="utf-8")
        after = arch._sources(self.root)
        self.assertNotEqual(after["sha256"], before["sha256"])
        self.assertEqual(after["checker_sha256"], before["checker_sha256"])
        self.assertEqual(after["bytes"], before["bytes"])

    def test_checker_requires_complete_unique_metrics_and_actual_exit(self):
        self.assertEqual(arch._metrics(self.checker_run()), self.metrics)
        for update, expected in (({"returncode": 7}, "EXECUTION_FAILED"),
                                 ({"returncode": 0}, "EXIT_STATUS_MISMATCH"),
                                 ({"output": "FULL_DEPENDENCY_SCC_COUNT=0\n"}, "METRICS_INCOMPLETE"),
                                 ({"output": self.checker_run()["output"] + "FULL_DEPENDENCY_SCC_COUNT=0\n"}, "DUPLICATE_METRIC")):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, expected):
                arch._metrics({**self.checker_run(), **update})
        # Exercise the real canonical codec against the exact current checker
        # report fields, without opening the production repository.
        raw = {key: self.metrics[key] for key in (
            "FULL_DEPENDENCY_SCC_COUNT", "COORDINATOR_DEFERRED_INTERNAL_IMPORTS",
            "UNREGISTERED_MODULE_COUNT", "HIDDEN_COMMAND_SURFACE_COUNT", "WORKER_IMPORTS_MAIN_CONTROL",
            "MODULE_SIZE_GATE", "FUNCTION_SIZE_GATE", "MODULARITY_BOUNDARIES")}
        raw.update(import_cycles=[["a", "b", "c"], ["d"], ["e"]],
                   deferred_import_cycles=[["a"], ["d"], ["e"]],
                   directional_import_violations={"a": [], "b": [], "c": []},
                   unreferenced_top_level_functions={"x": [1, 2, 3]}, unused_import_aliases={"x": [1, 2, 3]},
                   undefined_global_names={"x": [1, 2, 3]}, parse_errors=[], strict_status="FAIL",
                   checks={"runtime_registry_absent": True, "global_namespace_injection_zero": False,
                           "core_star_imports_zero": False, "dynamic_coordinator_imports_zero": False,
                           "closeout_imports_coord_absent": False, "snapshot_imports_coord_absent": False})
        output = io.StringIO()
        output.write(checker.compact_report(raw))
        self.assertEqual(arch._metrics({"returncode": 1, "output": output.getvalue()}), self.metrics)
        self.assertLess(len(output.getvalue().encode()), 1400)
        # The real CLI consumes the same formatter, preserves exit status, and
        # passes --no-write to check. Only the finite report source is synthetic.
        cli_report = {**raw, "discovered_module_count": 5, "registered_module_count": 5,
                      "unregistered_modules": [], "COORDINATOR_IMPORT_CYCLES": 3,
                      "TOP_LEVEL_IMPORT_EDGES": 0, "DEFERRED_IMPORT_EDGE_TOTAL": 3,
                      "FULL_IMPORT_EDGES": 3, "MODULE_SIZE_EXCEPTION_COUNT": 0,
                      "FUNCTION_SIZE_EXCEPTION_COUNT": 0, "WORKER_COMMAND_COUNT": 3,
                      "ADMIN_OFFLINE_COMMAND_COUNT": 0, "HIDDEN_COMMAND_SURFACE": [],
                      "module_size_violations": [], "function_size_violations": []}
        for status, no_write in (("FAIL", True), ("PASS", False)):
            current = {**cli_report, "strict_status": status}
            argv = [str(self.root / arch.CHECKER), "--root", str(self.root)]
            if no_write:
                argv.append("--no-write")
            captured = io.StringIO()
            with patch.object(checker, "check", return_value=current) as checked, \
                 patch.object(sys, "argv", argv), redirect_stdout(captured):
                code = checker.main()
            checked.assert_called_once_with(self.root, write_report=not no_write)
            self.assertEqual(code, 0 if status == "PASS" else 1)
            expected = {**self.metrics, "COORDINATOR_MODULARITY_REPORT": status}
            self.assertEqual(arch._metrics({"returncode": code, "output": captured.getvalue()}), expected)
            self.assertIn("FAILED_CHECK_TOTAL=5\n", captured.getvalue())
            self.assertEqual(captured.getvalue().count("WORKER_IMPORTS_MAIN_CONTROL="), 1)
            self.assertLess(len(captured.getvalue().encode()), 14_000)

    def test_improvement_must_reduce_real_boundaries_without_other_regression(self):
        good = self.with_cycles(self.metrics, [["a", "b", "c"], ["d"]], [["a"], ["d"]])
        arch._improved(self.metrics, good)
        for after, expected in ((self.metrics, "NO_SUBSTANTIVE"),
                                ({**good, "COORDINATOR_DEFERRED_INTERNAL_IMPORTS": 4}, "REGRESSION"),
                                ({**good, "UNDEFINED_GLOBAL_NAMES": 4}, "REGRESSION"),
                                ({**good, "RUNTIME_REGISTRY_ABSENT": "FAIL"}, "REGRESSION")):
            with self.subTest(after=after), self.assertRaisesRegex(ValueError, expected):
                arch._improved(self.metrics, after)
        with self.assertRaisesRegex(ValueError, "PARSE_OR_REQUIRED_MODULE_ERROR"):
            arch._improved({**self.metrics, "PARSE_ERROR_COUNT": 1}, {**good, "PARSE_ERROR_COUNT": 1})

    def test_test_selection_requires_fifteen_to_forty_exact_distinct_methods(self):
        self.assertEqual(arch._test_ids(self.ids), self.ids)
        for ids in (True, self.ids[:14], self.ids + [self.ids[0]], ["test_module"] * 15,
                    ["outside.Test.test_x"] + self.ids[1:]):
            with self.subTest(ids=ids), self.assertRaisesRegex(ValueError, "EXACT_TEST_SELECTION"):
                arch._test_ids(ids)

    def test_native_test_summary_rejects_skips_expected_failures_and_missing_tests(self):
        self.assertEqual(arch._tests(self.native_test_run(), 15)["tests_run"], 15)
        for change in ({"skipped": 1}, {"expected_failures": 1}, {"tests_run": 14}, {"failures": 1}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "TEST_RESULT_INVALID"):
                arch._tests(self.native_test_run(**change), 15)
        with self.assertRaisesRegex(ValueError, "WINDOWS_TESTS_FAILED"):
            arch._tests({"returncode": 0, "output": "Ran 15 tests\nOK\n"}, 15)

    def test_baseline_is_generated_by_measurement_without_database_mutation(self):
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        prepared = self.measure()
        value = prepared["record"]
        self.assertEqual(value["metrics"], self.metrics)
        self.assertEqual(value["kind"], arch.BASELINE_KIND)
        self.assertEqual(value["source"], arch._sources(self.root))
        self.assertFalse(value["mathematical_acceptance"])
        self.assertLess(len(json.dumps(value).encode()), 24_000)
        self.assertEqual(count, self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        with self.assertRaisesRegex(ValueError, "COMMAND_FIELDS_INVALID"):
            self.measure({"kind": arch.COMMAND_KIND, "action": "BASELINE", "metrics": self.metrics})

    def test_acceptance_joins_baseline_new_measurement_and_real_test_result(self):
        baseline = self.baseline()
        good = self.with_cycles(self.metrics, [["a", "b", "c"], ["d"]], [["a"], ["d"]])
        prepared = self.measure(self.accept_request(baseline), [self.checker_run(good), self.native_test_run()])
        value = arch.verify_prepared(self.root, self.conn, prepared, self.governance)
        eid = self.append(value)
        verified = arch.verified_acceptance(self.conn, eid, value)
        self.assertEqual(verified["event_id"], eid)
        self.assertEqual(verified["milestone"], "P2_BOUNDARY_REDUCTION")
        self.assertEqual(verified["evidence_sha256"], value["evidence_sha256"])
        self.assertEqual(value["test_result"]["tests_run"], 15)

    def test_failed_tests_do_not_create_an_acceptance_or_clear_progress(self):
        baseline = self.baseline()
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        good = self.with_cycles(self.metrics, [["a", "b", "c"], ["d"]], [["a"], ["d"]])
        with self.assertRaisesRegex(ValueError, "WINDOWS_TESTS_FAILED"):
            self.measure(self.accept_request(baseline), [self.checker_run(good), {"returncode": 1, "output": "FAILED"}])
        self.assertEqual(count, self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def test_measurement_refuses_source_drift_and_changed_checker_instrument(self):
        original = arch._sources(self.root)
        with patch.object(arch, "_sources", side_effect=[original, {**original, "sha256": "0" * 64}]), \
             self.assertRaisesRegex(ValueError, "SOURCE_CHANGED_DURING"):
            self.measure()
        baseline = self.baseline()
        (self.root / arch.CHECKER).write_text("changed = 1\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "COMPARISON_INSTRUMENT_CHANGED"):
            self.measure(self.accept_request(baseline))

    def test_measurement_requires_running_owner_authorization_and_no_write_lock(self):
        self.conn.execute("UPDATE tasks SET owner_run_id='other'")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LIVE_MAIN_TASK_REQUIRED"):
            self.measure()
        self.conn.execute("UPDATE tasks SET owner_run_id='run-main'")
        with self.assertRaisesRegex(ValueError, "INSIDE_WRITE_TRANSACTION"):
            self.measure()
        self.conn.commit()
        self.conn.execute("UPDATE tasks SET owner_role='WORKER'")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "LIVE_MAIN_TASK_REQUIRED"):
            self.measure()
        self.conn.execute("UPDATE tasks SET owner_role='MAIN_INLINE'")
        self.conn.commit()
        self.governance["state"]["user_requirement"] = "REQ-FPG-065"
        with self.assertRaisesRegex(ValueError, "REQ066_AUTHORIZATION_REQUIRED"):
            self.measure()

    def test_baseline_is_bound_to_main_authorization_and_consumed_once(self):
        baseline = self.baseline()
        self.governance["state"]["last_architecture_progress_event_id"] = baseline
        with self.assertRaisesRegex(ValueError, "BASELINE_OLD_OR_CONSUMED"):
            self.measure(self.accept_request(baseline))
        self.governance["state"]["last_architecture_progress_event_id"] = 0
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=?", (baseline,))
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "MAIN_EVENT_REQUIRED"):
            self.measure(self.accept_request(baseline))

    def test_commit_rechecks_source_owner_governance_and_exact_prepared_record(self):
        prepared = self.measure()
        with self.assertRaisesRegex(ValueError, "GOVERNANCE_CHANGED"):
            arch.verify_prepared(self.root, self.conn, prepared, {**self.governance, "event_id": 2})
        changed = copy.deepcopy(prepared)
        changed["record"]["metrics"]["FULL_DEPENDENCY_SCC_COUNT"] = 0
        with self.assertRaisesRegex(ValueError, "PREPARED_RECORD_CHANGED"):
            arch.verify_prepared(self.root, self.conn, changed, self.governance)
        (self.root / "tools/coordinator/target.py").write_text("value = 9\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SOURCE_CHANGED_BEFORE_COMMIT"):
            arch.verify_prepared(self.root, self.conn, prepared, self.governance)

    def test_main_event_surface_rejects_direct_acceptance_and_requires_actor(self):
        source = Path(arch.__file__).with_name("tasks.py").read_text(encoding="utf-8")
        function = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.FunctionDef) and node.name == "cmd_event")
        # Exercise the actual early Main dispatch, without importing the large
        # lifecycle graph or connecting any production database.
        function.returns = None
        function.args.args[0].annotation = None
        namespace = {"json": json, "architecture_milestones": arch, "EVENT_TYPES": {"PROGRESS"},
                     "CLAIM_FAIL": 7, "emit_err": lambda message: None,
                     "require_main_actor": lambda args, operation: args.actor == "main",
                     "_cmd_architecture_milestone": lambda args, request: 123}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                     "actual-cmd-event", "exec"), namespace)
        for kind in arch.RESERVED_KINDS:
            args = SimpleNamespace(event_type="PROGRESS", actor="main", payload=json.dumps({"kind": kind}))
            self.assertEqual(namespace["cmd_event"](args), 7)
        args = SimpleNamespace(event_type="PROGRESS", actor="worker", payload=json.dumps({"kind": arch.COMMAND_KIND}))
        self.assertEqual(namespace["cmd_event"](args), 7)
        args.actor = "main"
        self.assertEqual(namespace["cmd_event"](args), 123)

    def test_v2_single_component_shrink_and_split_are_real_acceptances(self):
        names = ["m" + str(index).zfill(2) for index in range(49)]
        before = self.with_cycles(self.metrics, [names], [names[:36]])
        for after in (
            self.with_cycles(before, [names[:46]], [names[:36]]),
            self.with_cycles(before, [names[:38], names[38:43]], [names[:29], names[29:31]]),
        ):
            with self.subTest(sizes=[len(c) for c in after["SCC_PARTITION"]["full"]]):
                self.metrics = before
                baseline = self.baseline()
                prepared = self.measure(self.accept_request(baseline),
                                        [self.checker_run(after), self.native_test_run()])
                value = arch.verify_prepared(self.root, self.conn, prepared, self.governance)
                self.assertEqual(value["producer"], "MAIN_WINDOWS_P2_MEASUREMENT_V2")
                self.assertEqual(value["metrics"], after)
                self.assertFalse(value["mathematical_acceptance"])
                eid = self.append(value)
                self.assertEqual(arch.verified_acceptance(self.conn, eid, value)["event_id"], eid)
        # The requested 46 -> [38, 5] case has more components and fewer pairs.
        before = self.with_cycles(self.metrics, [names[:46]], [names[:36]])
        split = self.with_cycles(before, [names[:38], names[38:43]], [names[:29], names[29:31]])
        self.assertEqual((before["FULL_DEPENDENCY_SCC_COUNT"], split["FULL_DEPENDENCY_SCC_COUNT"]), (1, 2))
        self.assertEqual((before["CYCLIC_RELATION_PAIRS"], split["CYCLIC_RELATION_PAIRS"]), (2116, 1469))
        self.assertGreater(split["DEFERRED_IMPORT_CYCLES"], before["DEFERRED_IMPORT_CYCLES"])
        arch._improved(before, split)

    def test_v2_old_producer_baseline_stays_unchanged_and_cannot_be_reinterpreted(self):
        old = self.measure()["record"]
        old["producer"] = "MAIN_WINDOWS_P2_MEASUREMENT_V1"
        for key in ("CYCLIC_MODULE_TOTAL", "LARGEST_SCC_SIZE", "CYCLIC_RELATION_PAIRS",
                    "DEFERRED_CYCLIC_RELATION_PAIRS", "SCC_PARTITION"):
            del old["metrics"][key]
        old["evidence_sha256"] = arch._digest({k: v for k, v in old.items() if k != "evidence_sha256"})
        baseline = self.append(old)
        original = self.conn.execute("SELECT payload FROM events WHERE event_id=?", (baseline,)).fetchone()[0]
        count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        with (patch.object(arch, "_runtime"), patch.object(arch, "_run") as native,
              patch.object(arch.subprocess, "run") as git,
              self.assertRaisesRegex(ValueError, "PRODUCER_RECORD_REQUIRED")):
            arch.prepare(self.root, self.conn, self.accept_request(baseline),
                         self.governance, "MAIN", "run-main")
        native.assert_not_called()
        git.assert_not_called()
        self.assertEqual(self.conn.execute("SELECT payload FROM events WHERE event_id=?", (baseline,)).fetchone()[0],
                         original)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], count)

    def test_v2_comparison_refuses_changed_producer_even_when_checker_is_unchanged(self):
        baseline = self.baseline()
        old_checker = arch._sources(self.root)["checker_sha256"]
        (self.root / arch.SOURCE).write_text("changed_instrument = True\n", encoding="utf-8")
        self.assertEqual(arch._sources(self.root)["checker_sha256"], old_checker)
        with (patch.object(arch, "_runtime"), patch.object(arch, "_run") as native,
              patch.object(arch.subprocess, "run") as git,
              self.assertRaisesRegex(ValueError, "COMPARISON_INSTRUMENT_CHANGED")):
            arch.prepare(self.root, self.conn, self.accept_request(baseline),
                         self.governance, "MAIN", "run-main")
        native.assert_not_called()
        git.assert_not_called()

    def test_v2_partition_and_scalar_metrics_are_mandatory_unique_and_typed(self):
        for key in ("CYCLIC_MODULE_TOTAL", "LARGEST_SCC_SIZE", "CYCLIC_RELATION_PAIRS",
                    "DEFERRED_CYCLIC_RELATION_PAIRS", "SCC_PARTITION"):
            metrics = dict(self.metrics)
            del metrics[key]
            with self.subTest(key=key, kind="missing"), self.assertRaisesRegex(ValueError, "METRICS_INCOMPLETE"):
                arch._metrics(self.checker_run(metrics))
            duplicated = self.checker_run()
            duplicated["output"] += key + "=0\n"
            with self.subTest(key=key, kind="duplicate"), self.assertRaisesRegex(ValueError, "DUPLICATE_METRIC"):
                arch._metrics(duplicated)
            if key != "SCC_PARTITION":
                for value in (-1, 1.5, True):
                    with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "METRIC_INVALID"):
                        arch._metrics(self.checker_run({**self.metrics, key: value}))

    def test_v2_refinement_cannot_mask_any_other_debt_regression(self):
        after = self.with_cycles(self.metrics, [["a", "b"], ["d"]], [["a"], ["d"]])
        arch._improved(self.metrics, after)
        cycle_scalars = {"FULL_DEPENDENCY_SCC_COUNT", "CYCLIC_MODULE_TOTAL", "LARGEST_SCC_SIZE",
                         "CYCLIC_RELATION_PAIRS", "DEFERRED_IMPORT_CYCLES", "DEFERRED_CYCLIC_RELATION_PAIRS"}
        for key in arch.PRIMARY_METRICS + arch.OTHER_DEBTS:
            if key in cycle_scalars:
                continue
            bad = {**after, key: self.metrics[key] + 1}
            message = "PARSE_OR_REQUIRED_MODULE_ERROR" if key == "PARSE_ERROR_COUNT" else "BOUNDARY_REGRESSION"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, message):
                arch._improved(self.metrics, bad)
        for key in arch.CHECKS:
            with self.subTest(status=key), self.assertRaisesRegex(ValueError, "BOUNDARY_REGRESSION"):
                arch._improved({**self.metrics, key: "PASS"}, {**after, key: "FAIL"})

    def test_v2_smaller_totals_cannot_hide_new_members_or_cross_component_pairs(self):
        old = self.with_cycles(self.metrics, [["a", "b", "c", "d"], ["e", "f"]], [])
        bad_full = ([["a", "new"]], [["a", "e"]], [["new"]])
        for components in bad_full:
            after = self.with_cycles(old, components, [])
            self.assertLess(after["CYCLIC_RELATION_PAIRS"], old["CYCLIC_RELATION_PAIRS"])
            with self.subTest(components=components), self.assertRaisesRegex(ValueError, "NEW_CYCLIC_RELATION"):
                arch._improved(old, after)

    def test_v2_deferred_relation_must_independently_refine_old_deferred_partition(self):
        before = self.with_cycles(self.metrics, [["a", "b", "c", "d", "e", "f"]],
                                  [["a", "b", "c", "d"], ["e", "f"]])
        for deferred in ([["a", "e"]], [["c", "f"]]):
            after = self.with_cycles(before, [["a", "b", "c", "d", "e", "f"]], deferred)
            self.assertLess(after["DEFERRED_CYCLIC_RELATION_PAIRS"], before["DEFERRED_CYCLIC_RELATION_PAIRS"])
            with self.subTest(deferred=deferred), self.assertRaisesRegex(ValueError, "NEW_CYCLIC_RELATION"):
                arch._improved(before, after)

    def test_v2_singleton_loops_and_complete_cycle_elimination_are_measured(self):
        before = self.with_cycles(self.metrics, [["a", "b"], ["c"]], [["c"]])
        singleton = self.with_cycles(before, [["a"], ["c"]], [["c"]])
        empty = self.with_cycles(before, [], [])
        self.assertEqual(singleton["CYCLIC_RELATION_PAIRS"], 2)
        self.assertEqual(empty["LARGEST_SCC_SIZE"], 0)
        self.assertEqual(empty["CYCLIC_MODULE_TOTAL"], 0)
        arch._improved(before, singleton)
        arch._improved(before, empty)
        with self.assertRaisesRegex(ValueError, "NEW_CYCLIC_RELATION"):
            arch._improved(empty, self.with_cycles(empty, [["a"]], []))

    def test_v2_named_partition_rejects_malformed_or_ambiguous_structure(self):
        original = self.metrics["SCC_PARTITION"]
        malformed = [
            None, {**original, "extra": []}, {**original, "modules": ["a", "a", "b", "c", "d", "e"]},
            {**original, "modules": ["bad.name", "b", "c", "d", "e"]},
            {**original, "full": [[0, 1, 2], [2, 3], [4]]},
            {**original, "full": [[0, 1, 2], [], [3], [4]]},
            {**original, "full": [[0, 1, 2], [3], [5]]},
            {**original, "full": [[False, 1, 2], [3], [4]]},
            {**original, "full": [[2, 1, 0], [3], [4]]},
            {**original, "full": [[3], [0, 1, 2], [4]]},
            {**original, "full": [[0, 1, 2], [3]]},
            {**original, "deferred": [[0, 3]]},
        ]
        for value in malformed:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "ARCH_.*SCC_"):
                arch._metrics(self.checker_run({**self.metrics, "SCC_PARTITION": value}))
        line = "SCC_PARTITION=" + json.dumps(original, sort_keys=True, separators=(",", ":"))
        for bad in ("{oops", json.dumps(original),
                    '{"deferred":[],"deferred":[],"full":[],"modules":[]}'):
            run = self.checker_run()
            run["output"] = run["output"].replace(line, "SCC_PARTITION=" + bad)
            with self.subTest(json=bad), self.assertRaisesRegex(ValueError, "SCC_JSON_INVALID"):
                arch._metrics(run)

    def test_v2_scalars_must_match_the_bound_named_partition(self):
        for key in ("FULL_DEPENDENCY_SCC_COUNT", "CYCLIC_MODULE_TOTAL", "LARGEST_SCC_SIZE",
                    "CYCLIC_RELATION_PAIRS", "DEFERRED_IMPORT_CYCLES", "DEFERRED_CYCLIC_RELATION_PAIRS"):
            for change in (1, True):
                metrics = {**self.metrics, key: self.metrics[key] + change if change is not True else True}
                with self.subTest(key=key, change=change), self.assertRaisesRegex(ValueError, "SCC_METRIC_MISMATCH"):
                    arch._scc_components(metrics)

    def test_v2_empty_cycle_checker_codec_and_realistic_partition_stay_bounded(self):
        raw = {key: self.metrics[key] for key in (
            "FULL_DEPENDENCY_SCC_COUNT", "COORDINATOR_DEFERRED_INTERNAL_IMPORTS",
            "UNREGISTERED_MODULE_COUNT", "HIDDEN_COMMAND_SURFACE_COUNT", "WORKER_IMPORTS_MAIN_CONTROL",
            "MODULE_SIZE_GATE", "FUNCTION_SIZE_GATE", "MODULARITY_BOUNDARIES")}
        raw.update(FULL_DEPENDENCY_SCC_COUNT=0, import_cycles=[], deferred_import_cycles=[],
                   directional_import_violations={}, unreferenced_top_level_functions={},
                   unused_import_aliases={}, undefined_global_names={}, parse_errors=[], strict_status="FAIL",
                   checks={"runtime_registry_absent": True, "global_namespace_injection_zero": False,
                           "core_star_imports_zero": False, "dynamic_coordinator_imports_zero": False,
                           "closeout_imports_coord_absent": False, "snapshot_imports_coord_absent": False})
        output = io.StringIO()
        output.write(checker.compact_report(raw))
        metrics = arch._metrics({"returncode": 1, "output": output.getvalue()})
        self.assertEqual(metrics["SCC_PARTITION"], {"modules": [], "full": [], "deferred": []})
        self.assertEqual(metrics["CYCLIC_RELATION_PAIRS"], 0)
        names = ["coordinator_module_name_" + str(i).zfill(2) for i in range(49)]
        self.metrics = self.with_cycles(self.metrics, [names], [names[:36]])
        receipt = self.measure()["record"]
        self.assertLess(len(json.dumps(receipt, ensure_ascii=False).encode()), 24_000)
        self.assertLess(len(self.checker_run()["output"].encode()), 14_000)

    def test_owned_child_captures_actual_exit_pid_and_output(self):
        with patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True):
            result = arch._run([sys.executable, "-B", "-c", "print('actual-child'); raise SystemExit(7)"],
                               self.root, self.root / arch.SOURCE, "a" * 40)
        self.assertEqual(result["returncode"], 7)
        self.assertGreater(result["pid"], 0)
        self.assertEqual(result["output"].strip(), "actual-child")
        self.assertEqual(result["output_sha256"], hashlib.sha256(result["output"].encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
