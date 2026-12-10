"""Public advisory planner against the real issuer on an isolated, source-qualified project."""
from contextlib import ExitStack, closing, nullcontext, redirect_stdout
import argparse
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import arch7_acceptance
import operations
import stage_policy
import tasks
from store import connect_read_only
from test_performance_acceptance_r122 import IsolatedProject
from test_continuity_plan import scoped_plan


class AdvisoryDispatchTests(unittest.TestCase):
    def test_normal_plan_checks_source_once_and_rechecks_mutation_on_next_plan(self):
        with tempfile.TemporaryDirectory(prefix="r122-plan-") as temporary, ExitStack() as scope:
            f = IsolatedProject(Path(temporary))
            scope.callback(f.close)
            f.copy(stage_policy.CONTRACT)
            path = f.root / "tools/coordinator/stage_policy.py"
            path.write_bytes(Path(stage_policy.__file__).read_bytes())
            f.request["versions"] = [f.reference(p) for p in f.issuer.VERSIONS]
            f.payload = f.authorize()
            spec = importlib.util.spec_from_file_location("r122_isolated_plan_stage", path)
            isolated = importlib.util.module_from_spec(spec)
            scope.enter_context(patch.dict(sys.modules, {spec.name: isolated, "performance_acceptance_r122": f.issuer}))
            spec.loader.exec_module(isolated)
            scope.enter_context(patch.object(operations, "stage_policy", isolated))
            scope.enter_context(patch.object(tasks, "stage_policy", isolated))
            # The orthogonal ARCH7 prerequisite and strategy ranking are constant in this
            # fixture. All PERF source checks, original event checks and READY policy paths are real.
            arch = scope.enter_context(patch.object(arch7_acceptance, "validated_stage_authority", return_value={"event_id": 1}))
            scope.enter_context(patch.object(operations, "active_program", return_value=False))
            scope.enter_context(patch.object(operations, "planner_guidance", return_value={}))
            for name, value in (("load_direction", {}), ("findings_cluster_counts", {}),
                                ("plan_from_direction", scoped_plan(False))):
                scope.enter_context(patch.object(operations.architecture_policy, name, return_value=value))
            f.db.execute(f.original.execute("SELECT sql FROM sqlite_schema WHERE name='tasks'").fetchone()[0])
            f.db.executemany("INSERT INTO tasks(task_id,lane) VALUES(?, 'frontier')",
                             [(f"TASK-FRONTIER-P05-ISOLATED-{i}",) for i in range(12)])
            args = argparse.Namespace(root=str(f.root), db=str(f.root/".coord/state.sqlite"),
                                      jsonl=str(f.root/"docs/dispatch/tasks.jsonl"), findings=None)
            measured = scope.enter_context(patch.object(f.issuer, "unchanged", wraps=f.issuer.unchanged))
            preflight = scope.enter_context(patch.object(tasks, "claim_preflight", wraps=tasks.claim_preflight))

            def plan(label):
                measured.reset_mock()
                arch.reset_mock()
                preflight.reset_mock()
                out = io.StringIO()
                start = time.perf_counter()
                with redirect_stdout(out):
                    code = operations.cmd_plan(args)
                elapsed = time.perf_counter()-start
                self.assertEqual(code, 0, out.getvalue())
                self.assertIn("ACTIVE_STAGE=" + isolated.STAGE_B, out.getvalue())
                self.assertIn("FRONTIER_ACTIONABLE=FALSE", out.getvalue())
                counts = dict(case=label, wall_s=elapsed, ready_rows=12, stage_reads=arch.call_count,
                              accepted_source_checks=measured.call_count, candidate_preflights=preflight.call_count)
                print("ADVISORY_PLAN_OBSERVATION=" + json.dumps(counts, sort_keys=True))
                return out.getvalue(), counts

            out, first = plan("before_private_acceptance")
            self.assertIn(isolated.PERF_UNPAID, out)
            self.assertEqual(first["stage_reads"], 1)
            self.assertEqual(first["accepted_source_checks"], 0)
            eid = f.issuer.issue(f.root, f.db, f.payload)
            self.assertEqual(f.issuer.validated_performance_authority(f.root, f.db)["event_id"], eid)
            # Preserve the same planner, approved inputs, verifier and candidates, disabling
            # only its short report lifetime to observe independent current-authority costs.
            with patch.object(isolated, "read_only_plan", side_effect=lambda *args: nullcontext()):
                _, baseline = plan("independent_current_queries")
            _, actual = plan("single_read_only_plan")
            self.assertEqual(baseline["accepted_source_checks"], 13)
            self.assertEqual(actual["accepted_source_checks"], 1)
            self.assertEqual(actual["candidate_preflights"], baseline["candidate_preflights"])
            self.assertEqual(actual["candidate_preflights"], 12)
            self.assertEqual(actual["stage_reads"], 1)
            p02 = {"task_id": "TASK-FRONTIER-R122-P02-REVIEW", "lane": "frontier", "task_class": "PROOF"}
            with closing(connect_read_only(Path(args.db))) as reader, isolated.read_only_plan(f.root, reader):
                self.assertEqual(isolated.preflight_error(reader, f.root, p02), "")
                paid = isolated.current_stage(reader, f.root)
                self.assertEqual(paid.performance_gate, "PERF_ACCEPTED")
                with self.assertRaises(sqlite3.OperationalError):
                    reader.execute("UPDATE tasks SET state='RUNNING'")
                protected = f.root/"tools/coordinator/scoped_paid_windows_change_bindings_r12.py"
                protected.write_bytes(protected.read_bytes()+b"\n")
                self.assertEqual(isolated.current_stage(reader, f.root), paid)
                self.assertEqual(isolated.current_stage(f.db, f.root).performance_gate, isolated.PERF_UNPAID)
                self.assertIn(isolated.PERF_UNPAID, isolated.preflight_error(f.db, f.root, p02))
            out, changed = plan("next_plan_after_source_drift")
            self.assertIn(isolated.PERF_UNPAID, out)
            self.assertEqual(changed["stage_reads"], 1)
            self.assertEqual(f.db.execute("SELECT count(*) FROM tasks WHERE state='READY'").fetchone()[0], 12)
            self.assertEqual(f.db.execute("SELECT count(*) FROM events WHERE event_type='PERF_ACCEPTED'").fetchone()[0], 1)

    def test_writable_connection_cannot_enter_advisory_scope(self):
        with closing(sqlite3.connect(":memory:")) as conn:
            with self.assertRaisesRegex(stage_policy.StagePolicyError, "QUERY_ONLY"):
                with stage_policy.read_only_plan(Path.cwd(), conn):
                    self.fail("writable report opened")

        # A synthetic decision exercises the existing read-only report lifetime;
        # it is never issued or stored as performance/native evidence.
        import performance_acceptance_r122 as acceptance
        root = Path(tempfile.gettempdir()).resolve()
        with closing(sqlite3.connect(":memory:")) as conn, \
             closing(sqlite3.connect(":memory:")) as other:
            for db in (conn, other):
                db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
                db.execute("PRAGMA query_only=ON")
            actual = acceptance.validated_performance_authority
            decision = {"event_id": 7, "evidence_sha256": "a" * 64}
            before = acceptance._REPORT.get()
            with patch.object(acceptance, "validated_performance_authority", return_value=decision) as verify:
                with acceptance.read_only_report(root, conn):
                    self.assertTrue(conn.in_transaction)
                    self.assertIsNone(before)
                    self.assertEqual(actual(root, conn), decision)
                    copied = actual(root, conn)
                    copied["event_id"] = 99
                    self.assertEqual(actual(root, conn), decision)
                    with acceptance.read_only_report(root, conn):
                        self.assertEqual(actual(root, conn), decision)
                    self.assertIsNone(actual(root / "foreign", conn))
                    self.assertIsNone(actual(root, other))
                    with self.assertRaises(sqlite3.OperationalError):
                        conn.execute("INSERT INTO meta VALUES ('forbidden', 'write')")
                verify.assert_called_once_with(root, conn)
                self.assertFalse(conn.in_transaction)
                self.assertIs(acceptance._REPORT.get(), before)
                self.assertIsNone(actual(root, conn))
                with self.assertRaisesRegex(RuntimeError, "SYNTHETIC_REPORT_FAILURE"):
                    with acceptance.read_only_report(root, conn):
                        raise RuntimeError("SYNTHETIC_REPORT_FAILURE")
                self.assertEqual(verify.call_count, 2)
            self.assertFalse(conn.in_transaction)
            self.assertIs(acceptance._REPORT.get(), before)


if __name__ == "__main__":
    unittest.main()
