"""Exercise production admission and denial before database, lock or child creation."""
import argparse
import contextlib
import io
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import builds
import build_runner
import full_build_guard_r12 as guard
import basis_inventory as source_grammar
import worker_protocol


class FullBuildScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        registry = self.root / "docs" / "registry"
        registry.mkdir(parents=True)
        (registry / "base_contracts.json").write_text('{"assets":[]}', encoding="utf-8")
        (registry / "base_certificates.jsonl").write_text("# fixture\n", encoding="utf-8")
        (self.root / "FinitePGroups").mkdir()
        self.write("Left", "import Mathlib.GroupTheory.PGroup\n")
        self.write("Right", "import Mathlib.Algebra.Group.Defs\n")
        self.write("NewLeaf", "import FinitePGroups.Left\n")
        self.write("Consumer", "import FinitePGroups.NewLeaf\n")
        self.write("Alias", "public meta import all FinitePGroups\n")
        self.write("Indirect", "import FinitePGroups.Alias\n")
        self.write("Clone", "import FinitePGroups.Left FinitePGroups.Right\n")
        (self.root / "FinitePGroups.lean").write_text(
            "import FinitePGroups.Left\nimport FinitePGroups.Right\n", encoding="utf-8")

    def write(self, name, source):
        (self.root / "FinitePGroups" / (name + ".lean")).write_text(source, encoding="utf-8")

    def runner_job(self, command):
        """Only a structural fixture; no grant, process, or Lean evidence."""
        is_file = len(command) == 4 and command[:3] == ["lake", "env", "lean"]
        target = command[-1]
        relative = target if is_file else target.replace(".", "/") + ".lean"
        source = self.root / relative
        return {"schema": build_runner.ORDINARY_LEAN_JOB_SCHEMA,
            "build_id": "B-bad", "build_kind": "LEAN_FILE" if is_file else "LAKE_MODULE",
            "validated_target": target, "command_origin": "MAIN_CANONICAL_BUILDER",
            "class": "B1" if is_file else "B2", "content_key": "fixture-content-key",
            "content_fingerprint_sha256": "a" * 64,
            "source_fingerprint": hashlib.sha256(source.read_bytes()).hexdigest()
                if source.is_file() else "b" * 64,
            "task_id": "TASK-GUARD-FIXTURE", "run_id": "RUN-GUARD-FIXTURE",
            "worker_id": "", "lease_id": "", "source_request_id": "BR-GUARD-FIXTURE",
            "source_request_sha256": "c" * 64,
            "provenance_status": "MAIN_STRUCTURED_VALIDATED", "command": command}

    def test_retired_runner_rejects_even_a_permitted_leaf(self):
        command = ["lake", "build", "FinitePGroups.NewLeaf"]
        self.assertEqual(guard.command_reason(self.root, command), "")
        with contextlib.chdir(self.root), patch.object(builds.subprocess, "Popen") as popen, \
                patch.object(build_runner, "_owned_lean_main") as launch:
            self.assertEqual(build_runner.main([
                ".coord/build_exit/B-bad.rc", json.dumps(command),
                "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"]), 2)
            launch.assert_not_called()
            popen.assert_not_called()
        self.assertFalse((self.root / ".coord").exists())

    def test_refuses_full_syntax_and_hidden_command_wrappers_before_popen(self):
        commands = [
            ["lake", "build"], ["lake", "build", "--all"], ["lake", "build", "-j", "1"],
            ["lake", "build", "FinitePGroups"], ["lake", "env", "lean", "FinitePGroups.lean"],
            ["lake", "build", "FinitePGroups.Audit.FullCertification"],
            ["lake", "env", "lean", "FinitePGroups/Audit/FullCertification.lean"],
            ["lake", "build", "FinitePGroups.Indirect"], ["lake", "build", "FinitePGroups.Clone"],
            ["powershell", "-Command", "lake build"], ["python", "build_wrapper.py"],
            ["LAKE_FRESH_BASELINE_V1", "R7_CURRENT_TREE_653_V1"],
            ["LAKE_GENERATION_RECOVERY_V1", "R9_FAILED_TREE_2094DA65_RECOVERY_V1"],
            ["BASIS_REPLAY_V1", "R9_ARCH2_FULL_ENVIRONMENT_V1"],
        ]
        for command in commands:
            with self.subTest(command=command), patch.object(builds.subprocess, "Popen") as popen:
                with self.assertRaisesRegex(Exception, guard.ERROR):
                    builds.popen_drain_job(command, cwd=str(self.root), wait_sync=False,
                                           command_origin="MAIN_CANONICAL_BUILDER")
                with self.assertRaisesRegex(ValueError, guard.ERROR):
                    builds.enqueue_build_job(None, root=self.root, cls="B2", argv=command)
                with contextlib.chdir(self.root), patch.object(build_runner, "_owned_lean_main") as launch:
                    # The retired four-argument entry rejects before parsing a
                    # command, so it has no scope-guard diagnostic contract.
                    self.assertEqual(build_runner.main([
                        ".coord/build_exit/B-bad.rc", json.dumps(command),
                        "MAIN_CANONICAL_BUILDER", "BUILD_RUNNER_V1"]), 2)
                    with contextlib.redirect_stderr(io.StringIO()) as errors:
                        rc = build_runner.main([
                            ".coord/build_exit/B-bad.rc", json.dumps(command),
                            "MAIN_CANONICAL_BUILDER", build_runner.OWNED_LEAN_MODE,
                            json.dumps(self.runner_job(command))])
                    self.assertEqual(rc, 2)
                    if command in (["lake", "build", "FinitePGroups.Indirect"],
                                   ["lake", "build", "FinitePGroups.Clone"]):
                        # These have valid single-module syntax; the live
                        # import-closure guard must reject their aggregation.
                        self.assertIn(guard.ERROR, errors.getvalue())
                    launch.assert_not_called()
                popen.assert_not_called()
                self.assertFalse((self.root / ".coord").exists())
        self.assertFalse((self.root / ".coord").exists())

    def test_main_and_worker_refuse_before_request_or_tokens(self):
        pairs = [("LAKE_PROJECT_CHECK", ""), ("LAKE_MODULE", "FinitePGroups"),
                 ("LEAN_FILE", "FinitePGroups.lean"), ("LAKE_MODULE", "FinitePGroups.Indirect"),
                 ("LAKE_MODULE", "FinitePGroups.Clone"),
                 ("LAKE_MODULE", "FinitePGroups.Audit.FullCertification")]
        for kind, target in pairs:
            with self.subTest(kind=kind, target=target):
                valid, why, *_ = builds.main_build_target(self.root, kind, target)
                self.assertFalse(valid)
                self.assertIn(guard.ERROR, why)
                valid, why, *_ = worker_protocol.validate_worker_request_target(self.root, kind, target)
                self.assertFalse(valid)
                self.assertIn(guard.ERROR, why)
                args = argparse.Namespace(root=self.root, db=self.root / "missing", actor="main",
                                          build_kind=kind, target=target)
                with patch.object(builds, "require_main_actor", return_value=True), \
                     patch.object(builds, "connect") as connect, \
                     contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertNotEqual(builds.cmd_build_request(args), 0)
                    self.assertIn(guard.ERROR, out.getvalue())
                    connect.assert_not_called()
        self.assertIn(guard.ERROR, worker_protocol.validate_worker_request_target(
            self.root, "REQUEST_PROJECT_VALIDATION", "")[1])
        for kind, target in pairs[:3]:
            with self.assertRaisesRegex(ValueError, guard.ERROR):
                builds.build_policy(kind, target)
        for cmd in (["lake", "build"], ["lake", "env", "lean", "FinitePGroups.lean"]):
            self.assertFalse(build_runner._canonical_lake_command(cmd))
            self.assertTrue(build_runner._recorded_lake_command(cmd))

    def test_accepts_bounded_leaf_consumer_and_fails_closed_on_unresolved_imports(self):
        for name in ("NewLeaf", "Consumer"):
            module = "FinitePGroups." + name
            path = "FinitePGroups/" + name + ".lean"
            for kind, target in (("LAKE_MODULE", module), ("LEAN_FILE", path)):
                self.assertTrue(builds.main_build_target(self.root, kind, target)[0])
                self.assertTrue(worker_protocol.validate_worker_request_target(self.root, kind, target)[0])
            self.assertFalse(guard.command_reason(self.root, ["lake", "build", module]))
        self.write("NewLeaf", "/- nested /- import FinitePGroups -/ -/\nimport\n  FinitePGroups\n")
        self.assertIn(guard.ERROR, guard.command_reason(self.root, ["lake", "build", "FinitePGroups.Consumer"]))
        self.write("NewLeaf", "import FinitePGroups.Missing\n")
        self.assertIn(guard.ERROR, guard.command_reason(self.root, ["lake", "build", "FinitePGroups.Consumer"]))

    def test_current_certificate_blocks_force_alias_and_worker_without_a_build(self):
        import hashlib
        import basis_portfolio as portfolio
        import theorem_tree_lineage as lineage
        module = "FinitePGroups.Left"
        rel = "FinitePGroups/Left.lean"
        asset = "R12-PAID-FIXTURE"
        c = {"asset_id": asset, "modules": [module], "accepted_scope": {"p": "odd"}}
        registry = self.root / "docs/registry"
        (registry / "base_contracts.json").write_text(json.dumps({"assets": [c]}))
        def put(name, value):
            raw = json.dumps(value).encode("utf-8")
            path = self.root / lineage.MAIN / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            return {"path": path.relative_to(self.root).as_posix(), "sha256": hashlib.sha256(raw).hexdigest()}
        scope = portfolio.canonical_hash(c["accepted_scope"])
        identity = {"asset_id": asset, "contract_sha256": portfolio.canonical_hash(c)}
        fixture = {**identity, "snapshot": {"asset_id": asset, "snapshot_sha256": "a"*64,
                   "files": {rel: hashlib.sha256((self.root/rel).read_bytes()).hexdigest()}},
                   "environment": {"dependency_tree": {"required_modules": [module]}}}
        env_ref = put("environment.json", fixture)
        ref = put("acceptance.json", {**identity, "environment_evidence": env_ref, "snapshot_sha256": "a"*64})
        (registry / "base_certificates.jsonl").write_text(json.dumps({"asset_id": asset, "acceptance": ref})+"\n")
        out = self.root / ".lake/build/lib/lean/FinitePGroups/Left.olean"
        out.parent.mkdir(parents=True)
        out.write_bytes(b"fixture-only")
        with patch.object(portfolio, "asset_check", return_value={
                "asset_reuse_ready": True, "blockers": [], "scope_sha256": scope}) as check:
            self.assertEqual(guard.intent_reason(self.root, "LAKE_MODULE", module),
                             guard.REUSE + ":" + asset + ":" + scope)
            check.assert_called_with(self.root, asset, profile=portfolio.PROFILE,
                                     contract_sha256=portfolio.canonical_hash(c), scope_sha256=scope)
            self.assertIn(guard.REUSE, worker_protocol.validate_worker_request_target(
                          self.root, "LEAN_FILE", rel)[1])
            args = argparse.Namespace(root=self.root, db=self.root / "none", actor="main",
                                      build_kind="LAKE_MODULE", target=module, force_revalidate=True)
            with patch.object(builds, "require_main_actor", return_value=True), \
                 patch.object(builds, "connect") as connect, contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(builds.cmd_build_request(args), 0)
                self.assertIn(guard.REUSE, output.getvalue())
                connect.assert_not_called()
            self.write("AliasCopy", (self.root / rel).read_text())
            self.assertIn("DUPLICATE_CERTIFIED_SOURCE_NO_LAKE", guard.intent_reason(
                self.root, "LAKE_MODULE", "FinitePGroups.AliasCopy"))
            self.assertFalse(guard.intent_reason(self.root, "LAKE_MODULE", "FinitePGroups.NewLeaf"))
        with patch.object(portfolio, "asset_check", side_effect=ValueError("missing original review")):
            self.assertIn(guard.UNKNOWN, guard.intent_reason(self.root, "LAKE_MODULE", module))
            self.write("Left", "import Mathlib.Algebra.Group.Defs\ntheorem newProof : True := True.intro\n")
            self.assertFalse(guard.intent_reason(self.root, "LAKE_MODULE", module))
            (self.root / env_ref["path"]).write_text("{}")
            self.assertIn(guard.UNKNOWN, guard.intent_reason(self.root, "LAKE_MODULE", module))

    def test_inputs_for_new_receipts_preserve_old_reader_contract(self):
        for kind in ("LAKE_MODULE", "LEAN_FILE"):
            old = build_runner._ordinary_lean_inputs(kind)
            new = build_runner._active_ordinary_lean_inputs(kind)
            self.assertEqual(new[:len(old)-1], old[:-1])
            self.assertEqual(new[-1], old[-1])
            self.assertIn("tools/coordinator/full_build_guard_r12.py", new[len(old)-1:-1])

    def test_ci_can_run_only_control_plane_tests_and_report_available_pins(self):
        workflows = Path(__file__).resolve().parents[2] / ".github" / "workflows"
        ci = (workflows / "lean_action_ci.yml").read_text()
        self.assertIn("test_full_build_guard_r12.py", ci)
        for name in ["lean_action_ci.yml", "update.yml"]:
            text = (workflows / name).read_text()
            for item in ("lean-action@", "docgen-action@", "mathlib-update-action", "lake build"):
                self.assertNotIn(item, text)


class DispositionHeaderReadsTests(unittest.TestCase):
    """Parse reuse only; each private source visit still reads actual bytes."""
    def setUp(self):
        self.fixture = FullBuildScopeTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.common = self.root / "FinitePGroups/Common.lean"
        self.common.write_text("import FinitePGroups.Left\n-- common import graph\n", encoding="utf-8")
        self.fixture.write("Subject", "import Mathlib.SubjectFixture\n-- independent subject\n")
        self.subject = self.root / "FinitePGroups/Subject.lean"
        contracts = []
        for name in ("PoolA", "PoolB", "PoolC"):
            self.fixture.write(name, "import FinitePGroups.Common\n-- " + name + "\n")
            contracts.append({"asset_id": name, "modules": ["FinitePGroups." + name]})
        registry = self.root / "docs/registry"
        (registry / "base_contracts.json").write_text(json.dumps({"assets": contracts}), encoding="utf-8")
        (registry / "base_certificates.jsonl").write_text("".join(
            json.dumps({"asset_id": c["asset_id"]}) + "\n" for c in contracts), encoding="utf-8")
        artifact = self.root / ".lake/build/lib/lean/FinitePGroups/Subject.olean"
        artifact.parent.mkdir(parents=True)
        artifact.write_bytes(b"private unit artifact, not a Lean output or certificate")

    def disposition(self):
        return guard.certified_disposition(self.root, "LEAN_FILE", "FinitePGroups/Subject.lean",
            [Path("FinitePGroups/Subject.lean")], {self.subject.resolve()})

    def test_shared_source_is_read_each_visit_but_parsed_once_per_disposition(self):
        original = Path.read_text
        reads = []
        def read(path, *args, **kwargs):
            reads.append(path)
            return original(path, *args, **kwargs)
        common_text = self.common.read_text(encoding="utf-8-sig")
        with patch.object(Path, "read_text", new=read), \
                patch.object(source_grammar, "lean_code", wraps=source_grammar.lean_code) as lexer:
            self.assertEqual(self.disposition(), "")
        self.assertEqual(reads.count(self.common), 3)
        self.assertEqual(sum(call.args == (common_text,) for call in lexer.call_args_list), 1)

    def test_next_disposition_reparses_and_never_reuses_a_prior_call_cache(self):
        common_text = self.common.read_text(encoding="utf-8-sig")
        with patch.object(source_grammar, "lean_code", wraps=source_grammar.lean_code) as lexer:
            self.assertEqual(self.disposition(), "")
            self.assertEqual(self.disposition(), "")
        self.assertEqual(sum(call.args == (common_text,) for call in lexer.call_args_list), 2)

    def test_same_size_mtime_import_change_during_pool_walk_cannot_hit_old_header(self):
        import os
        original = Path.read_text
        count = 0
        def read(path, *args, **kwargs):
            nonlocal count
            if path == self.common:
                count += 1
                if count == 2:
                    stat_before, raw = path.stat(), path.read_bytes()
                    changed = b"import FinitePGroups\n"
                    path.write_bytes(changed + b" " * (len(raw) - len(changed)))
                    os.utime(path, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", new=read):
            reason = self.disposition()
        self.assertIn(guard.UNKNOWN, reason)
        self.assertIn("AGGREGATE_IMPORT:FinitePGroups", reason)

    def test_aggregate_root_is_reread_and_new_equivalent_aggregation_is_refused(self):
        original = Path.read_text
        aggregate = self.root / "FinitePGroups.lean"
        count = 0
        def read(path, *args, **kwargs):
            nonlocal count
            if path == aggregate:
                count += 1
                if count == 2:
                    path.write_text("import FinitePGroups.Left\n", encoding="utf-8")
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", new=read):
            reason = self.disposition()
        self.assertIn(guard.UNKNOWN, reason)
        self.assertIn("EQUIVALENT_AGGREGATE:FinitePGroups", reason)

    def test_deleted_shared_source_is_not_hidden_by_earlier_parsed_edges(self):
        original = Path.read_text
        count = 0
        def read(path, *args, **kwargs):
            nonlocal count
            if path == self.common:
                count += 1
                if count == 2:
                    path.unlink()
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", new=read):
            self.assertIn(guard.UNKNOWN, self.disposition())

    def test_body_content_change_reparses_even_when_import_header_is_identical(self):
        import os
        original = Path.read_text
        old = self.common.read_text(encoding="utf-8-sig")
        changed = old.replace("common", "COMMON")
        count = 0
        def read(path, *args, **kwargs):
            nonlocal count
            if path == self.common:
                count += 1
                if count == 2:
                    stat_before = path.stat()
                    path.write_text(changed, encoding="utf-8")
                    os.utime(path, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", new=read), \
                patch.object(source_grammar, "lean_code", wraps=source_grammar.lean_code) as lexer:
            self.assertEqual(self.disposition(), "")
        for source in (old, changed):
            self.assertEqual(sum(call.args == (source,) for call in lexer.call_args_list), 1)

    def test_public_inspector_cannot_accept_a_caller_paid_or_header_cache(self):
        for key in ("read_imports", "header_cache", "already_validated"):
            with self.subTest(key=key), self.assertRaises(TypeError):
                guard.inspect_sources(self.root, [Path("FinitePGroups/Subject.lean")], **{key: {}})


if __name__ == "__main__":
    unittest.main()
