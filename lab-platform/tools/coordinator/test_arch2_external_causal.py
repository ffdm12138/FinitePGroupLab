"""Unexecuted focused helper/contract tests for the external producer successor.

These tests do not run Lean, the Broker, the public success chain, or a genuine
Main acceptance. Passing them would provide component credit only. Synthetic
SQLite rows below test the strict private event reducer, never publish authority.
"""
from __future__ import annotations

from contextlib import closing
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

import arch2_direct_coverage as subject


def reference(path: str, raw: bytes = b"x") -> dict:
    return {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def import_row(name: str, *, meta: bool = False) -> dict:
    return {"module": name, "importAll": False, "isExported": True, "isMeta": meta}


def finite_plan() -> dict:
    return {"schema": subject.EXTERNAL_PLAN_SCHEMA, "method": subject.EXTERNAL_METHOD,
        "requested_modules": ["Pkg.Main"],
        "modules": [{"module": "Pkg.Main", "is_module": True,
                     "imports": [import_row("Init"), import_row("Init", meta=True)],
                     "source": reference("external/Pkg/Main.lean")}],
        "bootstrap_modules": [{"module": "Init", "is_module": True, "imports": [],
            "parts": [{"role": role, "reference": reference("sdk/Init." + role)}
                      for role in subject.EXTERNAL_PART_ROLES],
            "trust_basis": reference(subject.EXTERNAL_MAIN + "fixture-bootstrap.json")}],
        "toolchain": {"compiler": reference("sdk/bin/lean.exe"),
            "pinned_toolchain": reference("lean-toolchain"),
            "configuration_refs": [reference("settings.json")],
            "implementation_refs": [reference("tools/coordinator/arch2_direct_coverage.py")]}}


def wire_pair() -> tuple[dict, dict, bytes]:
    source = b"module\r\nprelude\r\npublic import Init\r\n"
    request = {"schema": "ARCH2_EXTERNAL_FRONTEND_INPUT_V1",
        "subject_sha256": "a" * 64, "module_name": "Pkg.Main",
        "source_path": r"C:\fixture\sources\Pkg\Main.lean",
        "source_root": r"C:\fixture\sources", "is_module": True,
        "imports": [{"module_name": "Init", "import_all": False,
                     "is_exported": True, "is_meta": False}],
        "package_id": "fixture",
        "parts": [{"module_name": "Init", "is_module": True, "imports": [],
            "olean_parts": [r"C:\sdk\Init.olean", r"C:\sdk\Init.olean.server",
                            r"C:\sdk\Init.olean.private"],
            "ir_parts": [r"C:\sdk\Init.ir.sig", r"C:\sdk\Init.ir"]}],
        "output_olean": r"C:\fixture\outputs\Pkg\Main.olean",
        "output_ilean": r"C:\fixture\outputs\Pkg\Main.ilean"}
    value = {key: request[key] for key in ("subject_sha256", "module_name", "source_path",
        "source_root", "is_module", "imports", "package_id", "output_olean", "output_ilean")}
    value.update({"schema": "ARCH2_EXTERNAL_FRONTEND_OUTPUT_V1",
        "source_utf8": source.decode("utf-8"),
        "part_headers": [{"module_name": "Init", "is_module": True, "imports": []}],
        "effective_modules": ["Init"], "region_paths": request["parts"][0]["olean_parts"],
        "search_path_after": [], "typed_setup_json": {"fixture": "typed observation only"}})
    return request, value, source


class ExternalCausalFrontendContractTests(unittest.TestCase):
    def setUp(self):
        base = os.environ.get("FPG_ARCH2_EXTERNAL_CAUSAL_TEST_ROOT")
        self.assertTrue(base, "Future exact component runner must provide its own fixture root")
        path = Path(base).resolve()
        self.assertTrue(path.is_dir())
        self.temp = tempfile.TemporaryDirectory(prefix="external-causal-", dir=path)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_ordered_dual_init_is_preserved_while_graph_deduplicates(self):
        plan = finite_plan()
        original = copy.deepcopy(plan)
        checked = subject._producer_plan(plan)
        self.assertEqual(plan, original)
        self.assertEqual(checked["plan"]["modules"][0]["imports"],
                         [import_row("Init"), import_row("Init", meta=True)])
        self.assertEqual(subject._producer_closure(checked["plan"], "Pkg.Main"), ["Init"])
        self.assertFalse(checked["causal_credit"])
        self.assertFalse(checked["authority_validated"])
        plan["modules"][0]["imports"][0]["isMeta"] = True
        self.assertFalse(checked["plan"]["modules"][0]["imports"][0]["isMeta"])

    def test_plan_rejects_graph_role_alias_and_boolean_substitutions(self):
        variants = []
        p = finite_plan(); p["modules"][0]["imports"].append(import_row("Missing")); variants.append(p)
        p = finite_plan(); p["bootstrap_modules"][0]["imports"] = [import_row("Pkg.Main")]; variants.append(p)
        p = finite_plan(); p["bootstrap_modules"][0]["imports"] = [import_row("Init")]; variants.append(p)
        p = finite_plan(); p["modules"][0]["imports"][0]["isMeta"] = 1; variants.append(p)
        p = finite_plan(); p["modules"][0]["source"]["bytes"] = True; variants.append(p)
        p = finite_plan(); p["bootstrap_modules"][0]["parts"][1]["reference"] = p["bootstrap_modules"][0]["parts"][0]["reference"]; variants.append(p)
        p = finite_plan(); p["modules"][0]["source"]["path"] = "external/../escape.lean"; variants.append(p)
        for number, plan in enumerate(variants):
            with self.subTest(case=number), self.assertRaises(ValueError):
                subject._producer_plan(plan)

    def test_canonical_outputs_use_actual_writeModule_roles_without_c(self):
        directory = self.root / ".coord" / "arch2_external" / "B-fixture"
        module = subject._producer_layout(directory, "Pkg.Main", True)
        ordinary = subject._producer_layout(directory, "Pkg.Legacy", False)
        self.assertEqual(list(module), ["olean", "olean.server", "olean.private", "ir.sig", "ir", "ilean"])
        self.assertEqual(list(ordinary), ["olean", "ilean"])
        self.assertNotIn("c", module)
        self.assertEqual(module["ir.sig"], directory / "outputs" / "Pkg" / "Main.ir.sig")
        with self.assertRaises(ValueError):
            subject._producer_layout(directory, "../Escape", True)

    def test_actual_wire_preserves_source_and_full_header_with_finite_regions(self):
        request, value, raw = wire_pair()
        text = "ordinary compiler diagnostic\n" + subject.EXTERNAL_WIRE + json.dumps(value) + "\n"
        observed = subject._producer_decode(text, request, raw)
        self.assertEqual(observed, value)
        self.assertEqual(observed["source_utf8"].encode("utf-8"), raw)
        self.assertNotIn("causal_credit", observed)  # private wire checking is not acceptance.

    def test_wire_tampering_cannot_hide_source_flags_fallback_or_alias(self):
        request, value, raw = wire_pair()
        changed = []
        v = copy.deepcopy(value); v["source_utf8"] += " "; changed.append(v)
        v = copy.deepcopy(value); v["imports"][0]["is_meta"] = True; changed.append(v)
        v = copy.deepcopy(value); v["is_module"] = 1; changed.append(v)
        v = copy.deepcopy(value); v["search_path_after"] = [r"C:\cache"]; changed.append(v)
        v = copy.deepcopy(value); v["region_paths"][0] = r"C:\cache\Init.olean"; changed.append(v)
        v = copy.deepcopy(value); v["region_paths"].append(v["region_paths"][0].upper()); changed.append(v)
        v = copy.deepcopy(value); v["effective_modules"] = ["Init", "Unapproved"]; changed.append(v)
        v = copy.deepcopy(value); v["part_headers"][0]["imports"] = request["imports"]; changed.append(v)
        for number, observation in enumerate(changed):
            with self.subTest(case=number), self.assertRaises(ValueError):
                subject._producer_decode(subject.EXTERNAL_WIRE + json.dumps(observation), request, raw)
        duplicate = subject.EXTERNAL_WIRE + json.dumps(value) + "\n"
        with self.assertRaises(ValueError):
            subject._producer_decode(duplicate + duplicate, request, raw)

    def test_public_causality_requires_actual_protected_index_before_credit(self):
        fake = reference(subject.EXTERNAL_MAIN + "synthetic-acceptance.json")
        # No test author writes a fake Main index or injects a prevalidated context.
        with self.assertRaises((OSError, ValueError)):
            subject.validate_external_causality(self.root, fake, "Pkg.Main")
        self.assertFalse((self.root / subject.EXTERNAL_ACCEPTANCE_INDEX).exists())

    def test_fresh_output_group_rejects_missing_extra_and_changed_bytes(self):
        directory = self.root / ".coord" / "arch2_external" / "B-fixture"
        row = {"module": "Pkg.Main", "is_module": True, "source": reference("external/Pkg/Main.lean")}
        layout = subject._producer_layout(directory, row["module"], True)
        for role, path in layout.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("synthetic " + role).encode())
        observed = subject._producer_outputs(self.root, directory, row)
        self.assertEqual([part["role"] for part in observed["parts"]], list(subject.EXTERNAL_PART_ROLES))
        before = observed["parts"][0]["reference"]
        layout["olean"].write_bytes(b"changed bytes")
        with self.assertRaises(ValueError):
            subject._external_file(self.root, before)
        layout["olean"].with_suffix(".c").write_bytes(b"unrequested")
        with self.assertRaises(ValueError):
            subject._producer_outputs(self.root, directory, row)
        layout["olean"].with_suffix(".c").unlink()
        layout["ir"].unlink()
        with self.assertRaises(OSError):
            subject._producer_outputs(self.root, directory, row)

    def test_event_reducer_binds_semantic_zero_and_exact_result_not_actor_flags(self):
        db = self.root / ".coord" / "state.sqlite"
        db.parent.mkdir()
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,task_id TEXT,run_id TEXT,build_id TEXT,payload TEXT)")
            conn.commit()
        job = {"build_id": "B-fixture", "task_id": "T-fixture", "run_id": "R-fixture",
               "content_key": "b" * 64, "content_fingerprint": "fixture exact raw"}
        result = reference(".coord/arch2_external/B-fixture/result.json", b"fixture result")
        payload = {"kind": "BUILD_RESULT", "actual_process_kind": "VALIDATED_REPLAY_SUPERVISOR",
            "class": "B2", "drain": True, "fingerprint_error": "", "stale_input": False,
            "exit_code": 0, "actual_process_exit_code": 0, "supervisor_exit_code": 0,
            "supervisor_exit_observed": True, "process_started": True, "execution_observed": True,
            "resource_lock_receipt_present": True, "resource_lock_released": True,
            "content_key": job["content_key"], "admission_content_key": job["content_key"],
            "recomputed_content_key": job["content_key"], "content_fingerprint": job["content_fingerprint"],
            "recomputed_content_fingerprint": job["content_fingerprint"],
            "basis_environment_evidence": {k: result[k] for k in ("path", "sha256")}}
        def install(value, *, event_type="BUILD_PASS"):
            event = {"event_id": 1, "event_type": event_type, "task_id": job["task_id"],
                     "run_id": job["run_id"], "build_id": job["build_id"],
                     "payload": json.dumps(value, sort_keys=True)}
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("INSERT OR REPLACE INTO events VALUES(?,?,?,?,?,?)", tuple(event.values()))
                conn.commit()
            return event, {"event": {"event_id": 1, "row_sha256": subject._sha(event)}}
        event, acceptance = install(payload)
        self.assertEqual(subject._producer_pass_event(self.root, {"job": job, "result": result}, acceptance), event)
        mutations = [
            ("exit_code", False), ("actual_process_exit_code", 1),
            ("resource_lock_released", False), ("stale_input", True),
            ("basis_environment_evidence", {"path": "elsewhere", "sha256": result["sha256"]}),
        ]
        for key, changed in mutations:
            value = copy.deepcopy(payload); value[key] = changed
            _, rebound = install(value)
            with self.subTest(field=key), self.assertRaises(ValueError):
                subject._producer_pass_event(self.root, {"job": job, "result": result}, rebound)
        _, rebound = install(payload, event_type="PROGRESS")
        with self.assertRaises(ValueError):
            subject._producer_pass_event(self.root, {"job": job, "result": result}, rebound)

        # The original exact event_id and row digest remain valid. A second
        # real PASS row for the same build must nevertheless refuse.
        _, unique_ref = install(payload)
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("INSERT INTO events VALUES(?,?,?,?,?,?)",
                         (2, "BUILD_PASS", job["task_id"], job["run_id"], job["build_id"],
                          json.dumps(payload, sort_keys=True)))
            conn.commit()
        with self.assertRaisesRegex(ValueError, "UNIQUE_REAL_PASS_EVENT"):
            subject._producer_pass_event(self.root, {"job": job, "result": result}, unique_ref)


if __name__ == "__main__":
    unittest.main()
