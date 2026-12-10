"""Static checker regressions using tiny disposable coordinator source trees."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import check_coordinator_boundaries as checker


class CompleteModuleCoverageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="coordinator-coverage-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.coordinator = self.root / "tools/coordinator"
        self.coordinator.mkdir(parents=True)
        baseline = self.root / checker.SIZE_BASELINE_REL
        baseline.parent.mkdir(parents=True)
        # The historical ledger bounds exception additions; the fixture itself
        # needs no size exceptions. Production limits remain 150 / 1500.
        baseline.write_text(json.dumps({"code": {
            "module_size_exception_names": ["historical_module"],
            "function_size_exceptions": {"historical_module": ["historical_function"]},
        }}), encoding="utf-8")
        self.names = ("core", "main_cli", "coord", "worker_protocol", "worker",
                      "readiness", "closeout", "snapshot", "release")
        for name in self.names:
            self.write(name, "")
        self.write("main_cli", "def main():\n    return 0\n")
        self.write("worker_protocol", "def main():\n    return 0\n")
        self.write("coord", "from main_cli import main\nif __name__ == '__main__':\n    raise SystemExit(main())\n")
        self.write("worker", "from worker_protocol import main\nif __name__ == '__main__':\n    raise SystemExit(main())\n")
        allowed = {name: set() for name in self.names}
        allowed["coord"] = {"main_cli"}
        allowed["worker"] = {"worker_protocol"}
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for name, value in {
            "MODULE_ORDER": self.names, "LOCAL_MODULES": set(self.names),
            "RESPONSIBILITIES": {name: "isolated fixture" for name in self.names},
            "ALLOWED_IMPORTS": allowed, "MODULE_SIZE_EXCEPTIONS": {},
            "FUNCTION_SIZE_EXCEPTIONS": {},
        }.items():
            stack.enter_context(mock.patch.object(checker, name, value))

    def write(self, name, source):
        (self.coordinator / (name + ".py")).write_text(source, encoding="utf-8")

    def check(self):
        return checker.check(self.root, write_report=False)

    def test_written_receipt_preserves_all_scalars_and_complete_diagnostics(self):
        report = checker.check(self.root)
        path = self.root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json"
        receipt = json.loads(path.read_bytes())
        self.assertLess(path.stat().st_size, 30000)
        self.assertEqual(receipt["schema_version"], "COORDINATOR_MODULARITY_SUMMARY_V2")
        self.assertEqual(receipt["strict_status"], "PASS")
        self.assertEqual(receipt["checks"], report["checks"])
        for name, value in report.items():
            if name != "schema_version" and isinstance(value, (str, bool, int, float, type(None))):
                self.assertEqual(receipt[name], value, name)
        for name in ("module_size_exceptions", "function_size_exceptions"):
            self.assertEqual(receipt[name], report[name])
        reference = receipt["full_report"]
        raw = (self.root / reference["path"]).read_bytes()
        self.assertEqual(len(raw), reference["bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), reference["sha256"])
        self.assertEqual(json.loads(raw), report)
        self.assertEqual(receipt["producer"]["sha256"], hashlib.sha256(Path(checker.__file__).read_bytes()).hexdigest())
        before = {p.relative_to(self.root).as_posix(): p.read_bytes()
                  for p in (self.root / "docs/architecture").rglob("*") if p.is_file()}
        self.assertEqual(checker.check(self.root, write_report=False), report)
        after = {p.relative_to(self.root).as_posix(): p.read_bytes()
                 for p in (self.root / "docs/architecture").rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual(list((self.root / "docs/architecture").rglob("*.tmp")), [])

    def test_large_failing_graph_is_kept_complete_outside_bounded_receipt(self):
        for index in range(128):
            self.write("unregistered_" + str(index), "")
        report = checker.check(self.root)
        path = self.root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json"
        receipt = json.loads(path.read_bytes())
        self.assertEqual(receipt["strict_status"], "FAIL")
        self.assertFalse(receipt["checks"]["all_production_modules_registered"])
        self.assertEqual(receipt["UNREGISTERED_MODULE_COUNT"], 128)
        self.assertLess(path.stat().st_size, 30000)
        self.assertNotIn("modules", receipt)
        self.assertNotIn("unregistered_modules", receipt)
        reference = receipt["full_report"]
        raw = (self.root / reference["path"]).read_bytes()
        self.assertGreater(len(raw), 30000)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), reference["sha256"])
        self.assertEqual(len(raw), reference["bytes"])
        self.assertEqual(json.loads(raw), report)
        self.assertEqual(len(json.loads(raw)["unregistered_modules"]), 128)

    def test_corrupt_existing_report_object_refuses_without_replacing_receipt(self):
        checker.check(self.root)
        path = self.root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json"
        before = path.read_bytes()
        reference = json.loads(before)["full_report"]
        detail = self.root / reference["path"]
        detail.write_bytes(b"corrupt preserved fixture")
        with self.assertRaisesRegex(ValueError, "COORDINATOR_MODULARITY_OBJECT_MISMATCH"):
            checker.check(self.root)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(detail.read_bytes(), b"corrupt preserved fixture")
        self.assertEqual(list((self.root / "docs/architecture").rglob("*.tmp")), [])

    def test_oversize_receipt_refuses_before_creating_output(self):
        report = self.check()
        report["root"] = "x" * 30000
        with self.assertRaisesRegex(ValueError, "COORDINATOR_MODULARITY_RECEIPT_TOO_LARGE"):
            checker._write_modularity_report(self.root, report)
        self.assertFalse((self.root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json").exists())
        self.assertFalse((self.root / "docs/architecture/modularity-objects").exists())

    def test_complete_registered_fixture_passes_without_report_write(self):
        report = self.check()
        self.assertEqual(report["strict_status"], "PASS", report["checks"])
        self.assertEqual(report["discovered_module_count"], len(self.names))
        self.assertEqual(report["unregistered_modules"], [])
        self.assertFalse((self.root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json").exists())

    def test_unknown_module_cannot_hide_registered_import_cycle(self):
        self.write("main_cli", "import shadow\ndef main():\n    return 0\n")
        self.write("shadow", "from main_cli import main\n")
        report = self.check()
        self.assertEqual(report["strict_status"], "FAIL")
        self.assertEqual(report["unregistered_modules"], ["shadow"])
        self.assertEqual(report["UNREGISTERED_MODULE_COUNT"], 1)
        self.assertIn("shadow", {row["module"] for row in report["modules"]})
        self.assertIn(["main_cli", "shadow"], report["import_cycles"])
        self.assertEqual(report["directional_import_violations"]["shadow"], ["main_cli"])
        self.assertFalse(report["checks"]["all_production_modules_registered"])

    def test_unknown_deferred_import_enters_full_graph(self):
        self.write("main_cli", "import shadow\ndef main():\n    return shadow.call()\n")
        self.write("shadow", "def call():\n    import main_cli\n    return main_cli.main()\n")
        report = self.check()
        self.assertEqual(report["deferred_import_edges"]["shadow"], ["main_cli"])
        self.assertIn(["main_cli", "shadow"], report["import_cycles"])
        self.assertFalse(report["checks"]["deferred_imports_zero"])

    def test_unknown_oversized_module_and_function_are_not_exempted(self):
        self.write("oversized", "# fixture\n" * 1501 + "def large():\n" + "    pass\n" * 151)
        report = self.check()
        self.assertEqual(report["strict_status"], "FAIL")
        self.assertTrue(any(item.startswith("oversized:over_limit_unregistered")
                            for item in report["module_size_violations"]))
        self.assertEqual(report["function_size_exception_gaps"]["oversized"], ["large"])
        self.assertEqual(report["module_recommended_limit"], 1500)
        self.assertEqual(report["function_recommended_limit"], 150)

    def test_registered_name_without_allowlist_is_still_incomplete(self):
        self.write("unreviewed", "")
        with mock.patch.object(checker, "MODULE_ORDER", (*self.names, "unreviewed")), \
             mock.patch.dict(checker.RESPONSIBILITIES, {"unreviewed": "fixture"}):
            report = self.check()
        self.assertEqual(report["unregistered_modules"], [])
        self.assertEqual(report["module_registry_gaps"]["unreviewed"], ["ALLOWED_IMPORTS"])
        self.assertEqual(report["strict_status"], "FAIL")

    def test_test_modules_do_not_become_production_or_trigger_dynamic_import_gate(self):
        self.write("test_probe", "import importlib\nfrom main_cli import main\n")
        report = self.check()
        self.assertEqual(report["strict_status"], "PASS", report["checks"])
        self.assertEqual(report["discovered_module_count"], len(self.names))
        self.assertNotIn("test_probe", report["effective_import_graph"])
        self.assertTrue(report["checks"]["dynamic_coordinator_imports_zero"])

    def test_relative_qualified_and_multi_imports_cannot_hide_edges(self):
        self.write("shadow", "import core, main_cli\nfrom tools.coordinator import worker_protocol\n"
                   "from . import snapshot\nfrom coordinator.release import anything\n")
        report = self.check()
        self.assertEqual(report["import_graph"]["shadow"],
                         ["core", "main_cli", "release", "snapshot", "worker_protocol"])

    def test_unparseable_unknown_file_remains_coverage_failure(self):
        self.write("broken", "def broken(\n")
        report = self.check()
        self.assertIn("broken", report["unregistered_modules"])
        self.assertTrue(any(item.startswith("broken:") for item in report["parse_errors"]))
        self.assertEqual(report["discovered_module_count"], len(self.names) + 1)
        self.assertEqual(report["strict_status"], "FAIL")

    def test_missing_size_baseline_is_reported_as_failure_not_typeerror(self):
        (self.root / checker.SIZE_BASELINE_REL).unlink()
        report = self.check()
        self.assertIn("baseline:module_exception_names_absent", report["module_size_violations"])
        self.assertIn("baseline:function_exception_ledger_absent", report["function_size_violations"])
        self.assertEqual(report["strict_status"], "FAIL")

    def test_worker_cannot_import_main_record_writer_even_if_an_edge_is_listed(self):
        self.write("build_records", "def inspect_record():\n    return None\n")
        self.write("worker_protocol", "import build_records\ndef main():\n    return 0\n")
        with mock.patch.dict(checker.ALLOWED_IMPORTS, {"worker_protocol": {"build_records"}}):
            report = self.check()
        self.assertEqual(report["WORKER_IMPORTS_MAIN_CONTROL"], 1)
        self.assertEqual(report["strict_status"], "FAIL")



    def test_real_module_factory_fails_the_dynamic_gate(self):
        self.write("main_cli", "import types\ndef main():\n    hidden = types.ModuleType('hidden')\n    exec('value = 1', hidden.__dict__)\n    return hidden.value\n")
        report = self.check()
        self.assertEqual(report["strict_status"], "FAIL")
        self.assertFalse(report["checks"]["dynamic_coordinator_imports_zero"])

    def test_factory_aliases_and_legacy_dynamic_forms_are_rejected(self):
        examples = (
            "from types import ModuleType as Make\nMake('hidden')",
            "import types as kinds\nAlias = kinds\nAlias.ModuleType('hidden')",
            "from types import ModuleType\nFirst = ModuleType\nSecond = First\nSecond('hidden')",
            "import types\nMaker: object = types.ModuleType\nMaker('hidden')",
            "import importlib\nimportlib.import_module('core')",
            "__import__('core')",
            "import_module('core')",
        )
        for source in examples:
            with self.subTest(source=source):
                self.assertTrue(checker.has_dynamic_import(source))

    def test_static_self_module_identity_is_not_a_module_factory(self):
        self.write("main_cli", "import sys\nfrom types import ModuleType\ndef main():\n    own = sys.modules.get(__name__)\n    return isinstance(own, ModuleType)\n")
        report = self.check()
        self.assertEqual(report["strict_status"], "PASS", report["checks"])
        self.assertTrue(report["checks"]["dynamic_coordinator_imports_zero"])


class BuildRecordBoundaryTests(unittest.TestCase):
    def test_protocol_and_main_records_have_exact_one_direction_dependencies(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        names = {path.stem for path in coordinator.glob("*.py")}
        for name, dependencies in {
                "build_request_protocol": {"core", "build_request_queue"},
                "build_records": {"core", "store", "build_request_protocol"}}.items():
            with self.subTest(module=name):
                source = (coordinator / (name + ".py")).read_text(encoding="utf-8")
                tree = ast.parse(source)
                self.assertEqual(checker.imports_from(tree, names), dependencies)
                self.assertEqual(checker.deferred_imports_from(tree, names), set())
                self.assertFalse(checker.has_dynamic_import(source))
                self.assertEqual(checker.ALLOWED_IMPORTS[name], dependencies)
                self.assertIn(name, checker.MODULE_ORDER)
                self.assertTrue(checker.RESPONSIBILITIES[name])

    def test_worker_sees_only_protocol_and_ingestion_is_below_existing_function_limit(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        helpers = {"build_request_protocol", "build_records"}
        for name, expected in {"worker_protocol": {"build_request_protocol"}, "builds": helpers}.items():
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(tree, helpers), expected)
                self.assertEqual(checker.deferred_imports_from(tree, helpers), set())
        tree = ast.parse((coordinator / "builds.py").read_text(encoding="utf-8"))
        ingest = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "ingest_build_request_file")
        self.assertLessEqual(ingest.end_lineno - ingest.lineno + 1, 150)
        self.assertNotIn("ingest_build_request_file", checker.FUNCTION_SIZE_EXCEPTIONS.get("builds", {}))
        self.assertIn("build_records", checker.FORBIDDEN_WORKER_IMPORTS)


class ProjectionJournalBoundaryTests(unittest.TestCase):
    def test_projection_journal_has_only_core_as_project_dependency(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        tree = ast.parse((coordinator / "projection_journal.py").read_text(encoding="utf-8"))
        names = {path.stem for path in coordinator.glob("*.py")}
        self.assertEqual(checker.imports_from(tree, names), {"core"})
        self.assertEqual(checker.deferred_imports_from(tree, names), set())

    def test_lifecycle_consumers_no_longer_import_high_level_projections(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        for name in ("tasks", "transactions", "policy_update"):
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                dependencies = checker.imports_from(tree, {"projection_journal", "projections"})
                self.assertEqual(dependencies, {"projection_journal"})
                self.assertEqual(checker.deferred_imports_from(tree, {"projection_journal", "projections"}), set())


class ResourceLayerBoundaryTests(unittest.TestCase):
    def test_native_layer_has_no_project_dependencies(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        names = {path.stem for path in coordinator.glob("*.py")}
        for name in ("build_resource_native",):
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(tree, names), set())
                self.assertEqual(checker.deferred_imports_from(tree, names), set())

    def test_owned_backends_depend_on_native_leaf_without_resource_monitor(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        names = {"build_resources", "build_resource_native"}
        for name in ("owned_job_controller", "owned_job_production_backend"):
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(tree, names), {"build_resource_native"})
                self.assertEqual(checker.deferred_imports_from(tree, names), set())


class CertificationInputBoundaryTests(unittest.TestCase):
    def test_shared_input_helpers_have_only_reviewed_lower_dependencies(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        names = {path.stem for path in coordinator.glob("*.py")}
        expected = {
            "leaf_command_profile": set(),
            "build_input_manifest": set(),
            "leaf_compilation_evidence": {"build_input_manifest", "leaf_command_profile"},
            "artifact_import_graph": set(),
            "artifact_header_inputs": {"artifact_import_graph", "build_input_manifest", "leaf_command_profile"},
            "bounded_metadata": {"build_input_manifest", "theorem_tree"},
            "certification_negative_inputs": {"artifact_header_inputs", "bounded_metadata", "build_input_manifest"},
            "metadata_observer_inputs": {"artifact_header_inputs", "bounded_metadata", "build_input_manifest",
                                         "certification_negative_inputs", "leaf_command_profile", "leaf_compilation_evidence"},
            "certification_task_contract": {"artifact_header_inputs", "build_input_manifest", "certification_negative_inputs", "metadata_observer_inputs"},
            "certification_scope": {"build_input_manifest", "certification_task_contract", "full_build_guard_r12", "leaf_command_profile"},
        }
        for name, dependencies in expected.items():
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(tree, names), dependencies)
                self.assertEqual(checker.deferred_imports_from(tree, names), set())
                self.assertEqual(checker.ALLOWED_IMPORTS[name], dependencies)
                self.assertIn(name, checker.MODULE_ORDER)
                self.assertTrue(checker.RESPONSIBILITIES[name])

    def test_runner_and_main_import_helpers_without_deferred_edges(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        helpers = {"build_input_manifest", "leaf_command_profile", "leaf_compilation_evidence", "metadata_observer_inputs"}
        expected = {"build_runner": helpers - {"leaf_command_profile"}, "builds": helpers}
        for name, dependencies in expected.items():
            with self.subTest(module=name):
                tree = ast.parse((coordinator / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(tree, helpers), dependencies)
                self.assertEqual(checker.deferred_imports_from(tree, helpers), set())
                self.assertTrue(dependencies <= checker.ALLOWED_IMPORTS[name])


class NegativeCacheBoundaryTests(unittest.TestCase):
    def test_cache_remains_stdlib_only_without_administrative_reexports(self):
        path=Path(__file__).resolve().parent/"coordinator/build_neg_cache.py"
        tree=ast.parse(path.read_text(encoding="utf-8"))
        names=set(checker.MODULE_ORDER)|{"arch2_acceptance","arch2_replay_settlement","build_resources"}
        self.assertEqual(checker.imports_from(tree,names),set())
        self.assertEqual(checker.deferred_imports_from(tree,names),set())
        self.assertEqual(checker.ALLOWED_IMPORTS["build_neg_cache"],set())
        functions={node.name for node in tree.body if isinstance(node,ast.FunctionDef)}
        self.assertNotIn("reclassify_oom",functions)
        self.assertNotIn("cmd_reclassify_oom",functions)

    def test_admin_has_reviewed_top_level_dependencies_and_main_cli_consumer(self):
        coordinator=Path(__file__).resolve().parent/"coordinator"
        expected={"arch2_acceptance","arch2_replay_settlement","build_neg_cache","build_resources","builds","core"}
        names=set(checker.MODULE_ORDER)|expected
        tree=ast.parse((coordinator/"build_neg_cache_admin.py").read_text(encoding="utf-8"))
        self.assertEqual(checker.imports_from(tree,names),expected)
        self.assertEqual(checker.deferred_imports_from(tree,names),set())
        self.assertEqual(checker.ALLOWED_IMPORTS["build_neg_cache_admin"],expected)
        self.assertNotIn("main_cli",checker.imports_from(tree,names))
        cli=ast.parse((coordinator/"main_cli.py").read_text(encoding="utf-8"))
        self.assertEqual(checker.imports_from(cli,{"build_neg_cache","build_neg_cache_admin"}),{"build_neg_cache_admin"})


class BuildDispatchBoundaryTests(unittest.TestCase):
    def test_dispatch_owns_complete_bounded_functions_without_reverse_edge(self):
        directory = Path(__file__).resolve().parent / "coordinator"
        names = {p.stem for p in directory.glob("*.py")}
        tree = ast.parse((directory / "build_dispatch.py").read_text(encoding="utf-8"))
        dependencies = {"builds", "build_runner", "build_observation"}
        self.assertEqual(checker.imports_from(tree, names), dependencies)
        self.assertEqual(checker.deferred_imports_from(tree, names), set())
        self.assertEqual(checker.ALLOWED_IMPORTS["build_dispatch"], dependencies)
        self.assertIn("build_dispatch", checker.FORBIDDEN_WORKER_IMPORTS)
        self.assertNotIn("build_dispatch", checker.FUNCTION_SIZE_EXCEPTIONS)
        self.assertNotIn("cmd_build_drain", checker.FUNCTION_SIZE_EXCEPTIONS.get("builds", {}))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("cmd_build_drain", functions)
        self.assertIn("_build_drain", functions)
        for node in functions.values():
            self.assertLessEqual(node.end_lineno - node.lineno + 1, 150, node.name)
        for name in ("builds", "build_runner", "build_observation"):
            with self.subTest(module=name):
                lower = ast.parse((directory / (name + ".py")).read_text(encoding="utf-8"))
                self.assertEqual(checker.imports_from(lower, {"build_dispatch"}), set())
                self.assertEqual(checker.deferred_imports_from(lower, {"build_dispatch"}), set())
                self.assertNotIn("cmd_build_drain", {n.name for n in lower.body if isinstance(n, ast.FunctionDef)})

    def test_main_cli_and_mutation_audit_keep_the_moved_handler_visible(self):
        directory = Path(__file__).resolve().parent / "coordinator"
        for name in ("main_cli", "surface_audit"):
            tree = ast.parse((directory / (name + ".py")).read_text(encoding="utf-8"))
            self.assertEqual(checker.imports_from(tree, {"build_dispatch"}), {"build_dispatch"})
            self.assertIn("build_dispatch", checker.ALLOWED_IMPORTS[name])
        tree = ast.parse((directory / "surface_audit.py").read_text(encoding="utf-8"))
        source = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "source")
        self.assertTrue(any(isinstance(n, ast.Name) and n.id == "build_dispatch" for n in ast.walk(source)))

    def test_versioned_vectors_keep_dispatch_out_of_unprofiled_history(self):
        directory = Path(__file__).resolve().parent / "coordinator"
        with mock.patch.object(sys, "path", [str(directory), *sys.path]):
            import build_runner
        self.assertEqual(Path(build_runner.__file__).resolve(), directory / "build_runner.py")
        vector = build_runner._owned_lean_inputs
        historical = vector("LEAN_FILE", "FinitePGroups/Test.lean", input_profile=None)
        current = vector("LEAN_FILE", "FinitePGroups/Test.lean")
        member = "tools/coordinator/build_dispatch.py"
        self.assertNotIn(member, historical)
        self.assertEqual(current.count(member), 1)
        self.assertEqual(current[-1], "FinitePGroups/Test.lean")
        self.assertEqual(tuple(p for p in current if p in historical), historical)


class Arch7HistoryBoundaryTests(unittest.TestCase):
    def test_complete_historical_reader_has_no_project_or_write_dependencies(self):
        directory = Path(__file__).resolve().parent / "coordinator"
        names = {p.stem for p in directory.glob("*.py")}
        tree = ast.parse((directory / "arch7_history.py").read_text(encoding="utf-8"))
        self.assertEqual(checker.imports_from(tree,names),set())
        self.assertEqual(checker.deferred_imports_from(tree,names),set())
        self.assertEqual(checker.ALLOWED_IMPORTS["arch7_history"],set())
        forbidden = {"connect","unlink","remove","write_bytes","write_text","Popen","run","system","_write_new"}
        for node in ast.walk(tree):
            if isinstance(node,ast.Call):
                name = node.func.id if isinstance(node.func,ast.Name) else node.func.attr if isinstance(node.func,ast.Attribute) else ""
                self.assertNotIn(name,forbidden)
                if name == "execute":
                    self.assertIsInstance(node.args[0],ast.Constant)
                    self.assertTrue(node.args[0].value.lstrip().upper().startswith("SELECT "))

    def test_stage_reads_history_and_issuer_dependencies_are_reviewed_top_level(self):
        directory = Path(__file__).resolve().parent / "coordinator"
        names = {p.stem for p in directory.glob("*.py")}
        stage = ast.parse((directory / "stage_policy.py").read_text(encoding="utf-8"))
        self.assertEqual(checker.imports_from(stage,{"arch7_history","arch7_acceptance"}),{"arch7_history"})
        self.assertEqual(checker.deferred_imports_from(stage,{"arch7_history","arch7_acceptance"}),set())
        issuer = ast.parse((directory / "arch7_acceptance.py").read_text(encoding="utf-8"))
        expected = {"ancestor_kernel","arch2_acceptance","arch2_replay_settlement","arch7_history",
                    "basis_generation","basis_portfolio","core","theorem_tree_lineage"}
        self.assertEqual(checker.imports_from(issuer,names),expected)
        self.assertEqual(checker.deferred_imports_from(issuer,names),set())
        self.assertEqual(checker.ALLOWED_IMPORTS["arch7_acceptance"],expected)



class SnapshotPipelineBoundaryTests(unittest.TestCase):
    def test_worker_submission_does_not_keep_a_stale_function_exception(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        tree = ast.parse((coordinator / "worker_protocol.py").read_text(encoding="utf-8"))
        submit = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "cmd_build_request_submit")
        self.assertLessEqual(submit.end_lineno - submit.lineno + 1, 150)
        self.assertNotIn("cmd_build_request_submit",
                         checker.FUNCTION_SIZE_EXCEPTIONS.get("worker_protocol", {}))

    def test_snapshot_tables_is_a_real_zero_dependency_layer(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        names = {path.stem for path in coordinator.glob("*.py")}
        source = (coordinator / "snapshot_tables.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        self.assertEqual(checker.imports_from(tree, names), set())
        self.assertEqual(checker.deferred_imports_from(tree, names), set())
        self.assertFalse(checker.has_dynamic_import(source))
        self.assertIn("snapshot_tables", checker.MODULE_ORDER)
        self.assertEqual(checker.ALLOWED_IMPORTS["snapshot_tables"], set())
        consumer = ast.parse((coordinator / "snapshot.py").read_text(encoding="utf-8"))
        self.assertEqual(checker.imports_from(consumer, {"snapshot_tables"}), {"snapshot_tables"})

    def test_snapshot_meets_the_unchanged_module_and_function_limits(self):
        coordinator = Path(__file__).resolve().parent / "coordinator"
        for name in ("snapshot", "snapshot_tables"):
            source = (coordinator / (name + ".py")).read_text(encoding="utf-8")
            self.assertLessEqual(len(source.splitlines()), 1500)
            for node in ast.parse(source).body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.assertLessEqual(node.end_lineno - node.lineno + 1, 150, node.name)
            self.assertNotIn(name, checker.MODULE_SIZE_EXCEPTIONS)
            self.assertNotIn(name, checker.FUNCTION_SIZE_EXCEPTIONS)

if __name__ == "__main__":
    unittest.main()
