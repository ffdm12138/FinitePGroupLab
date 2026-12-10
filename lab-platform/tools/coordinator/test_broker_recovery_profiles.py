"""Current public refusals for retired recovery scheduling.

Historical profile consumers and allowed-leaf task scopes have separate debts.
These private synthetic tests grant no native or mathematical qualification.
"""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import builds
import build_runner as runner
import generation_recovery as recovery

RECOVERY_KIND = recovery.RECOVERY_KIND
RECOVERY_REFUSAL = "FULL_BUILD_FORBIDDEN_R12:" + RECOVERY_KIND


class BrokerRecoveryProfileTests(unittest.TestCase):
    def setUp(self):
        if os.environ.get("FPG_BR_PROFILE_SYNTHETIC") != "MAIN_GRANTED_SYNTHETIC_ONLY":
            raise RuntimeError("explicit Main synthetic-fixture grant required")
        temporary = tempfile.TemporaryDirectory(prefix="broker-policy-private-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.db = self.root / ".coord/state.sqlite"
        self.db.parent.mkdir()
        self.task = {"task_id": "TASK-SYNTHETIC", "owner_run_id": "RUN-SYNTHETIC",
            "state": "RUNNING", "lane": "engineering", "read_set": json.dumps(["FinitePGroups/"]),
            "write_set": json.dumps(["work/session/"]), "target": "work/session/policy-fixture/Leaf.lean"}

    def request_args(self, target):
        return SimpleNamespace(actor="main", _control_plane="main",
            root=str(self.root), db=str(self.db), build_kind=RECOVERY_KIND, target=target,
            task=self.task["task_id"], run_id="RUN-SYNTHETIC", request_id="BR-SYNTHETIC-0001",
            trigger="REGRESSION_SUSPECT", checkpoint_ref="SYNTHETIC-ONLY", force_revalidate=False)

    def recovery_row(self, target):
        # Later fingerprint/resource prerequisites are not asserted by these early refusals.
        return {"build_id": "B-SYNTHETIC-0001", "task_id": self.task["task_id"],
            "run_id": "RUN-SYNTHETIC", "worker_id": "", "lease_id": "", "class": "B3",
            "resource_class": "B3", "state": "RUNNING", "build_kind": RECOVERY_KIND,
            "validated_target": target, "command_origin": "MAIN_CANONICAL_BUILDER",
            "command_template_version": "UNIT_SYNTHETIC_ONLY",
            "cmd": json.dumps([recovery.RECOVERY_TAG, target]), "source_fingerprint": "0" * 64,
            "content_key": "UNIT_SYNTHETIC_ONLY", "content_fingerprint": "{}",
            "policy_version": "UNIT_SYNTHETIC_ONLY", "scheduling_policy": "UNIT_SYNTHETIC_ONLY",
            "provenance_status": "MAIN_STRUCTURED_VALIDATED", "intent_key": "0" * 64,
            "trigger_type": "REGRESSION_SUSPECT", "checkpoint_ref": "SYNTHETIC-ONLY", "exclusive": 1}

    def assert_request_refused(self, target):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(builds, "connect", side_effect=AssertionError("DB opened")) as connect, \
                patch.object(recovery, "load_recovery_manifest", side_effect=AssertionError("profile loaded")) as load, \
                patch.object(recovery, "recovery_fingerprint", side_effect=AssertionError("fingerprint computed")) as fingerprint, \
                patch.object(builds, "_commit_main_build_request", side_effect=AssertionError("request committed")) as commit, \
                redirect_stdout(out), redirect_stderr(err):
            rc = builds.cmd_build_request(self.request_args(target))
        self.assertEqual(rc, builds.CLAIM_FAIL)
        self.assertIn("BUILD_REQUEST_REFUSED=" + RECOVERY_REFUSAL,
                      (out.getvalue() + "\n" + err.getvalue()).splitlines())
        for spy in (connect, load, fingerprint, commit): spy.assert_not_called()
        self.assertFalse(self.db.exists())

    def runner_args(self, command, origin="MAIN_CANONICAL_BUILDER"):
        return [str(self.root / ".coord/build_exit/B-SYNTHETIC-0001.rc"), json.dumps(command),
            origin, runner.OWNED_LEAN_MODE, json.dumps(self.recovery_row(recovery.RECOVERY_TARGET))]

    def assert_runner_command_refused(self, command):
        # Require a real False, not an exception swallowed by the public entry.
        self.assertIs(runner._canonical_lake_command(command), False)
        with patch.object(runner, "_canonical_lake_command", wraps=runner._canonical_lake_command) as canonical, \
                patch.object(runner.Path, "cwd", side_effect=AssertionError("job root reached")) as cwd, \
                patch.object(runner, "_canonical_exit_path", side_effect=AssertionError("exit reached")) as exit_input, \
                patch.object(runner, "_ordinary_lean_job_input", side_effect=AssertionError("job reached")) as job_input, \
                patch.object(runner, "_owned_lean_main", side_effect=AssertionError("native reached")) as native:
            rc = runner.main(self.runner_args(command))
        self.assertEqual(rc, 2)
        canonical.assert_called_once_with(command)
        for spy in (cwd, exit_input, job_input, native): spy.assert_not_called()

    def test_public_requests_refuse_r7_and_r9_before_io_or_queue(self):
        for target in (recovery.RECOVERY_TARGET, recovery.R9_RECOVERY_TARGET):
            with self.subTest(target=target): self.assert_request_refused(target)

    def test_execution_guard_refuses_recovery_under_worker_and_class_variants(self):
        variants = (("WORKER-SYNTHETIC", "B3", "B3"), ("WORKER-SYNTHETIC", "B1", "B1"),
                    ("WORKER-SYNTHETIC", "B2", "B2"), ("", "B3", "B3"),
                    ("MAIN-SYNTHETIC", "B3", "B3"), ("WORKER-OTHER", "B3", "B1"))
        expected = "BUILD_EXECUTION_POLICY_REFUSED:TARGET_NOT_VALIDATED:" + RECOVERY_REFUSAL
        for target in (recovery.RECOVERY_TARGET, recovery.R9_RECOVERY_TARGET):
            for worker, cls, resource_class in variants:
                with self.subTest(target=target, worker=worker, cls=cls, resource_class=resource_class):
                    row = self.recovery_row(target)
                    row.update(worker_id=worker, resource_class=resource_class)
                    row["class"] = cls
                    self.assertEqual(builds._execution_guard_intent_policy(self.root, row, self.task),
                                     (None, expected))

    def test_current_runner_refuses_recovery_default_and_aggregate_commands(self):
        for command in ([recovery.RECOVERY_TAG, recovery.RECOVERY_TARGET],
                        [recovery.RECOVERY_TAG, recovery.R9_RECOVERY_TARGET],
                        ["lake", "build"], ["lake", "build", "FinitePGroups"],
                        ["lake", "env", "lean", "FinitePGroups.lean"]):
            with self.subTest(command=command): self.assert_runner_command_refused(command)

    def test_policy_refuses_full_intents_and_keeps_two_leaf_policies(self):
        for kind, target, reason in (
                (RECOVERY_KIND, recovery.RECOVERY_TARGET, RECOVERY_REFUSAL),
                ("LAKE_PROJECT_CHECK", "", "FULL_BUILD_FORBIDDEN_R12:LAKE_PROJECT_CHECK"),
                ("LAKE_MODULE", "FinitePGroups", "FULL_BUILD_FORBIDDEN_R12:AGGREGATE:FinitePGroups")):
            with self.subTest(kind=kind, target=target):
                with self.assertRaises(ValueError) as caught: builds.build_policy(kind, target)
                self.assertEqual(str(caught.exception), reason)
        for kind, target, command in (
                ("LEAN_FILE", "work/session/policy-fixture/Leaf.lean",
                 ["lake", "env", "lean", "work/session/policy-fixture/Leaf.lean"]),
                ("LAKE_MODULE", "FinitePGroups.PolicyFixtureLeaf",
                 ["lake", "build", "FinitePGroups.PolicyFixtureLeaf"])):
            with self.subTest(kind=kind, target=target):
                policy = builds.build_policy(kind, target)
                self.assertEqual(policy["command"], command)
                self.assertTrue(policy["policy_version"] and policy["scheduling_policy"])

    def test_unregistered_target_cannot_bypass_recovery_kind_ban(self):
        self.assert_request_refused(recovery.RECOVERY_TARGET + ".UNREGISTERED")

    def test_current_runner_rejects_malformed_or_nonmain_envelopes(self):
        command = ["lake", "build", "FinitePGroups.PolicyFixtureLeaf"]
        bad_json = self.runner_args(command); bad_json[1] = "{"
        bad_origin = self.runner_args(command, origin="WORKER")
        bad_mode = self.runner_args(command); bad_mode[3] = "INVALID_SYNTHETIC_MODE"
        for label, argv in (("invalid JSON", bad_json), ("non-Main origin", bad_origin), ("invalid mode", bad_mode)):
            with self.subTest(label=label):
                self.assertEqual(len(argv), 5)
                with patch.object(runner, "_canonical_lake_command", wraps=runner._canonical_lake_command) as canonical, \
                        patch.object(runner.Path, "cwd", side_effect=AssertionError("job root reached")) as cwd, \
                        patch.object(runner, "_owned_lean_main", side_effect=AssertionError("native reached")) as native:
                    self.assertEqual(runner.main(argv), 2)
                canonical.assert_not_called(); cwd.assert_not_called(); native.assert_not_called()


if __name__ == "__main__":
    unittest.main()
