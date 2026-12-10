"""Private file/SQLite service regressions; synthetic seams never qualify Lean.

The actual manifest, header renderer and task contract run against temporary
bytes. Native execution is never started. Tests which replace a native callback
only exercise the service's subsequent joins and refusals, not native authority.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import certification_service as service
import main_cli
import test_build_input_manifest as fixtures


class CertificationServiceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ManifestTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.fixture.module("Lean", "module\npublic import Init\n", core=True)
        self.header_id = "TASK-FRONTIER-20261127-R122-P02-R140-HEADER-SERVICE-FIXTURE"
        self.leaf_id = self.header_id.replace("-HEADER-", "-LEAF-")
        self.directory = service._directory(self.header_id, "HEADER")
        self.build_id = "B-SERVICE-FIXTURE"
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
            CREATE TABLE builds(build_id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT,
                build_kind TEXT, class TEXT, validated_target TEXT, content_key TEXT,
                content_fingerprint TEXT, state TEXT);
            CREATE TABLE tasks(task_id TEXT PRIMARY KEY, jsonl_raw TEXT);
            CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
                event_type TEXT, task_id TEXT, run_id TEXT, build_id TEXT, agent TEXT,
                object_id TEXT, payload TEXT);
        """)

    def document(self, relative, value, *, raw=False):
        path = self.root / relative
        self.fixture.write(path, value if raw else service.inputs.canonical(value))
        return service.inputs.root_reference(self.root, path)

    def event(self, event_type, payload, *, task_id=None, build_id=None, agent="main", run_id="RUN-FIXTURE"):
        cursor = self.conn.execute(
            "INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,object_id,payload) "
            "VALUES(?,?,?,?,?,?,?,?)", ("fixture-only", event_type, task_id or self.header_id,
                run_id, self.build_id if build_id is None else build_id, agent, "",
                service.inputs.canonical(payload).decode()))
        return dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (cursor.lastrowid,)).fetchone())

    def emit_fixture_event(self, conn, event_type, **kwargs):
        self.assertIs(conn, self.conn)
        self.assertTrue(conn.in_transaction)
        return self.event(event_type, kwargs["payload"], task_id=kwargs["task_id"],
            build_id=kwargs.get("build_id", ""), agent=kwargs["agent"], run_id=kwargs["run_id"])["event_id"]

    def prepare(self):
        result = service.prepare_header(self.root, task_id=self.header_id, module=self.fixture.target,
                                         setup_paths=[self.fixture.setup_ref["path"]])
        package = service.inputs.strict_json(service.inputs.read_bound(self.root, result["package"]))
        admission = service.inputs.strict_json(service.inputs.read_bound(self.root, result["admission"]))
        return result, package, admission[0]["record"]

    def build(self, package, card):
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.header_id, json.dumps(card)))
        self.conn.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?)", (
            self.build_id, self.header_id, "RUN-FIXTURE", "LEAN_FILE", "B1",
            package["reader_source"]["path"], "fixture-content-key", "{}", "DONE"))
        return dict(self.conn.execute("SELECT * FROM builds").fetchone())

    def seam(self):
        """Minimum synthetic observation for join tests, never a native verifier."""
        prepared, package, card = self.prepare()
        row = self.build(package, card)
        prefix = ".coord/build_exit/" + self.build_id
        stdout = self.document(prefix + ".stdout", b"fixture-only stdout\n", raw=True)
        metadata = self.document(prefix + ".metadata.json", {"stdout": stdout})
        data = {"native_input_interval_qualified": True, "current": True,
                "mathematical_acceptance": False, "compilation_closure_qualified": False,
                "reader_tcb_observation": {"native_input_interval_qualified": True,
                    "current": True, "mathematical_acceptance": False}}
        observed = {"header_data_observation": data, "metadata_path": metadata["path"],
                    "verified_metadata": metadata, "verified_stdout": stdout}
        for key in ("original_wait", "controller", "main_ack", "main_job_closure"):
            observed[key] = self.document(prefix + "." + key + ".json", {"fixture_only": key})
        passed = self.event("BUILD_PASS", {"header_data_observation": data,
            "verified_metadata": metadata, "verified_stdout": stdout})
        return prepared, package, card, row, observed, passed

    def native_join(self, package, observed, *, qualified=True):
        with patch.object(service.build_terminal, "terminal_observation", return_value=observed), \
             patch.object(service.build_reuse, "qualified_build_pass", return_value=qualified):
            return service._native_header(self.root, self.conn, package, self.build_id)

    @staticmethod
    def protocol_bytes(value):
        return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                           allow_nan=False) + "\n").encode()

    def protocol_digest(self, value):
        return hashlib.sha256(self.protocol_bytes(value)).hexdigest()

    def legacy_seam(self):
        """Real private ACK parser/ledger; native execution is still replaced."""
        prepared, package, card, row, observed, initial_pass = self.seam()
        self.conn.execute("DELETE FROM events WHERE event_id=?", (initial_pass["event_id"],))
        prefix = ".coord/build_exit/" + self.build_id
        policy = self.document("config/coordinator.toml", b"fixture=true\n", raw=True)
        refs = copy.deepcopy(list(service._LEGACY_HEADER_EMITTERS)) + [policy]
        job = {key: row[key] for key in ("build_id", "task_id", "run_id", "class", "build_kind",
                                        "validated_target", "content_key")}
        job.update(schema="ORDINARY_LEAN_JOB_CONTEXT_V2", command_origin="MAIN_CANONICAL_BUILDER",
            source_fingerprint=package["reader_source"]["sha256"], worker_id="fixture-worker",
            lease_id="fixture-lease", source_request_id="BR-FIXTURE", source_request_sha256="1" * 64,
            provenance_status="LEASE_AND_SCOPE_VALIDATED",
            command=["lake", "env", "lean", row["validated_target"]],
            content_fingerprint_sha256=hashlib.sha256(row["content_fingerprint"].encode()).hexdigest())
        owner = {key: job[key] for key in ("task_id", "run_id", "worker_id", "lease_id")}
        owner.update(fencing_generation=0, attempt_id="fixture-attempt", task_contract_sha256="2" * 64,
                     admission_transaction_id="fixture-transaction", owner_role="CHILD_WORKER")
        lease = {key: owner[key] for key in
                 ("task_id", "run_id", "worker_id", "lease_id", "attempt_id", "fencing_generation")}
        lease.update(state="ACTIVE", invalidated_at="", issued_at="2026-11-27T00:00:00+00:00",
                     expires_at="2026-11-28T00:00:00+00:00")
        live = {key: value for key, value in job.items()
                if key not in {"schema", "command", "content_fingerprint_sha256"}}
        live.update(state="RUNNING", tokens=1, exit_code=None, content_fingerprint=row["content_fingerprint"],
                    cmd=json.dumps(job["command"]))
        holder = "BUILD:" + self.build_id + ":B1"
        lock = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                "holder": holder, "identity": {"dev": 1, "ino": 2, "size": len(holder),
                                                  "mtime_ns": 1, "ctime_ns": 1}}
        authority = {"owner": owner, "fence_record": None, "lease": lease, "build": live,
                     "original_lock": lock, "inputs": refs, "policy": policy}
        offer = {"nonce": "a" * 32, "job": job, "inputs": refs}
        custody = {"schema": "OWNED_JOB_MAIN_CUSTODY_V1", "same_named_job_object": True}
        offer_ref = self.document(prefix + ".owned.launch.offer.json", self.protocol_bytes(offer), raw=True)
        custody_ref = self.document(prefix + ".owned.main.custody.json", self.protocol_bytes(custody), raw=True)
        ack_payload = {"kind": "OWNED_JOB_MAIN_ACK_V1", "schema": "ORDINARY_LEAN_MAIN_ACK_EVENT_V3",
            "job_sha256": self.protocol_digest(job), "offer_sha256": self.protocol_digest(offer),
            "custody_sha256": self.protocol_digest(custody), "authority_sha256": self.protocol_digest(authority),
            "original_lock": lock, "owner": owner}
        ack_event = self.event("PROGRESS", ack_payload)
        self.conn.execute("UPDATE events SET ts=? WHERE event_id=?",
                          ("2026-11-27T01:00:00+00:00", ack_event["event_id"]))
        ack = {"schema": "OWNED_JOB_MAIN_PRODUCTION_ACK_V1", "nonce": offer["nonce"], "job": job,
            "offer_sha256": self.protocol_digest(offer), "custody_sha256": self.protocol_digest(custody),
            "authority": authority, "event_id": ack_event["event_id"],
            "committed_at_utc": "2026-11-27T01:00:01+00:00"}
        observed["main_ack"] = self.document(prefix + ".owned.main.ack.json", self.protocol_bytes(ack), raw=True)
        observed["original_wait"] = self.document(prefix + ".ordinary.wait.json", {"fixture_only": "wait"})
        observed["main_job_closure"] = self.document(prefix + ".owned.main.closure.json", {"fixture_only": "closure"})
        main_chain = {"main_ack": observed["main_ack"], "main_closure": observed["main_job_closure"],
                      "main_custody": custody_ref}
        observed["controller"] = self.document(prefix + ".ordinary.controller.json", {"owned_job": main_chain})
        metadata = {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "stdout": observed["verified_stdout"],
            "subject": {"schema": "ORDINARY_LEAN_COMMAND_SUBJECT_V3", "mode": "BUILD_RUNNER_ORDINARY_LEAN_V3",
                "input_profile": "OWNED_LEAN_HEADER_DATA_INPUTS_V1", "inputs_before": refs, "job": job},
            "original_wait": observed["original_wait"],
            "owned_job": {"main_ack": observed["main_ack"], "launch_offer": offer_ref}}
        observed["verified_metadata"] = self.document(observed["metadata_path"], metadata)
        payload = {"header_data_observation": observed["header_data_observation"],
            "verified_metadata": observed["verified_metadata"], "verified_stdout": observed["verified_stdout"],
            "ordinary_lean_original_wait": observed["original_wait"], "ordinary_lean_controller": observed["controller"],
            "owned_job_main_ack": observed["main_ack"], "owned_job_main_closure": observed["main_job_closure"]}
        passed = self.event("BUILD_PASS", payload, agent="")
        return prepared, package, card, row, observed, passed

    def rewrite_legacy_metadata(self, observed, passed, metadata):
        observed["verified_metadata"] = self.document(observed["metadata_path"], metadata)
        payload = json.loads(passed["payload"])
        payload["verified_metadata"] = observed["verified_metadata"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), passed["event_id"]))

    def leaf_proposal_inputs(self):
        """Synthetic ledger fixture tests consumption only, not the native issuer."""
        prepared, package, _card = self.prepare()
        basis_ref = package["binding"]["basis"]
        basis = service.inputs.strict_json(service.inputs.read_bound(self.root, basis_ref))
        graph = {"schema": service.inputs.GRAPH_SCHEMA, "toolchain": basis["toolchain"], "basis": basis_ref,
            "modules": {name: {"imports": item["imports"], "artifacts": item["artifacts"],
                "is_module": len(item["artifacts"]) == len(service.inputs.PARTS)}
                for name, item in basis["modules"].items()}}
        graph_ref = self.document(self.directory + "graph-fixture.json", graph)
        evidence = self.document(self.directory + "evidence-fixture.json", {"fixture_only": True})
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "schema": service.inputs.AUTHORITY_SCHEMA,
            "build_kind": "LAKE_MODULE", "target": self.fixture.target, "basis": basis_ref,
            "toolchain": basis["toolchain"], "actual_import_graph_ref": graph_ref,
            "actual_import_graph_sha256": hashlib.sha256(service.inputs.canonical(graph)).hexdigest(),
            "qualified_evidence_refs": [evidence]}
        event = self.event("PROGRESS", payload, build_id="")
        authority = {"event_id": event["event_id"], "event_sha256": service.inputs.authority_event_digest(event)}
        statement = self.document("work/session/frozen/statement-fixture.md", b"Fixture S; not a theorem.\n", raw=True)
        source = self.document("article/P02/route-fixture.md", b"Fixture source; not research evidence.\n", raw=True)
        rid = "PROOF-FIXTURE-P02-ORIGINAL"
        registry = {rid: {"route_id": rid, "applicable_task_classes": ["PROOF_RECONSTRUCTION"],
            "supported_domains": ["FINITE_P_GROUPS"], "source_artifacts": [service._pin(source)]}}
        arguments = {"task_id": self.leaf_id, "package_path": prepared["package"]["path"],
            "basis_authority": authority, "asset_id": "ASSET-P02-SERVICE-FIXTURE",
            "fqns": ["Different.Namespace.fixtureLemma"], "statement_path": statement["path"],
            "source_grade": "HIGH_RISK_STRUCTURE", "route_ids": [rid]}
        return arguments, registry

    def rebound_inputs(self, *, bind_package=True):
        """Private synthetic Main row plus real file checks; never native authority."""
        source = (b"import FinitePGroups.Parent\n/- source header /- nested -/ -/\n"
                  b"set_option autoImplicit false\ndef value : Nat := 0\n")
        self.fixture.source.write_bytes(source)
        arguments, registry = self.leaf_proposal_inputs()
        package_ref = service._current_ref(self.root, arguments["package_path"])
        if bind_package:
            event_id = arguments["basis_authority"]["event_id"]
            event = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
            payload = json.loads(event["payload"])
            payload["qualified_evidence_refs"].append(package_ref)
            self.conn.execute("UPDATE events SET payload=? WHERE event_id=?",
                              (service.inputs.canonical(payload).decode(), event_id))
            event = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
            arguments["basis_authority"]["event_sha256"] = service.inputs.authority_event_digest(event)
        snapshot = self.document("work/session/repaired/old-source.txt", source, raw=True)
        arguments["prior_source_snapshot"] = snapshot["path"]
        self.fixture.source.write_bytes(source.replace(b":= 0", b":= 1"))
        return arguments, registry, package_ref, snapshot

    def prepare_rebound(self, arguments, registry):
        with patch.object(service, "load_proof_route_registry", return_value=(registry, [])):
            return service.prepare_leaf(self.root, self.conn, **arguments)

    def test_rebinding_binds_new_source_in_card_and_manifest_without_rewriting_old_authority(self):
        arguments, registry, package_ref, snapshot = self.rebound_inputs()
        package_before = (self.root / package_ref["path"]).read_bytes()
        rows_before = [dict(row) for row in self.conn.execute("SELECT * FROM events ORDER BY event_id")]
        result = self.prepare_rebound(arguments, registry)
        self.assertEqual(self.prepare_rebound(arguments, registry), result)
        current = service.inputs.root_reference(self.root, self.fixture.source)
        card = service.inputs.strict_json(service.inputs.read_bound(self.root, result["admission"]))[0]["record"]
        manifest = service.inputs.strict_json(service.inputs.read_bound(self.root, card["certification_inputs"]["manifest"]))
        self.assertEqual(manifest["source"], {"location": "repository", **current})
        pins = {pin["path"]: pin["sha256"] for pin in card["source_bindings"]}
        self.assertEqual(pins[current["path"]], current["sha256"])
        self.assertNotEqual(current["sha256"], snapshot["sha256"])
        self.assertEqual(pins[snapshot["path"]], snapshot["sha256"])
        witness = service.inputs.strict_json(service.inputs.read_bound(self.root, result["source_rebinding"]))
        self.assertEqual(witness["current_source"], current)
        self.assertEqual(witness["header_package"], package_ref)
        self.assertEqual(witness["basis_authority"], arguments["basis_authority"])
        self.assertEqual(witness["current_input_verification"]["manifest"], card["certification_inputs"]["manifest"])
        self.assertGreater(witness["current_input_verification"]["file_count"], len(manifest["module_closure"]))
        self.assertFalse(witness["native_execution"])
        self.assertFalse(witness["mathematical_acceptance"])
        self.assertEqual((self.root / package_ref["path"]).read_bytes(), package_before)
        self.assertEqual([dict(row) for row in self.conn.execute("SELECT * FROM events ORDER BY event_id")], rows_before)

    def test_rebinding_is_explicit_and_qualify_header_keeps_original_source_gate(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs()
        ordinary = {key: value for key, value in arguments.items() if key != "prior_source_snapshot"}
        with self.assertRaisesRegex(ValueError, "SUBJECT_SOURCE_CHANGED"):
            self.prepare_rebound(ordinary, registry)
        with patch.object(service, "_native_header") as native:
            with self.assertRaisesRegex(ValueError, "SUBJECT_SOURCE_CHANGED"):
                service.qualify_header(self.root, self.conn, package_path=arguments["package_path"], build_id="absent")
        native.assert_not_called()

    def test_rebinding_rejects_package_not_in_bound_main_evidence(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs(bind_package=False)
        with self.assertRaisesRegex(ValueError, "REBINDING_PACKAGE_NOT_QUALIFIED"):
            self.prepare_rebound(arguments, registry)
        self.assertFalse((self.root / service._directory(self.leaf_id, "LEAF")).exists())

    def test_rebinding_cannot_replace_real_main_event_with_worker_or_wrong_digest(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs()
        event_id = arguments["basis_authority"]["event_id"]
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=?", (event_id,))
        row = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
        arguments["basis_authority"]["event_sha256"] = service.inputs.authority_event_digest(row)
        with self.assertRaisesRegex(ValueError, "MAIN_BASIS_AUTHORITY_EVENT"):
            self.prepare_rebound(arguments, registry)
        self.conn.execute("UPDATE events SET agent='main' WHERE event_id=?", (event_id,))
        with self.assertRaisesRegex(ValueError, "MAIN_BASIS_AUTHORITY_EVENT"):
            self.prepare_rebound(arguments, registry)

    def test_rebinding_rejects_same_header_snapshot_with_wrong_original_body_sha(self):
        arguments, registry, _package, snapshot = self.rebound_inputs()
        (self.root / snapshot["path"]).write_bytes(self.fixture.source.read_bytes())
        with self.assertRaisesRegex(ValueError, "REBINDING_OLD_SOURCE_SHA"):
            self.prepare_rebound(arguments, registry)

    def test_rebinding_rejects_changed_original_package_even_when_target_and_basis_match(self):
        arguments, registry, package_ref, _snapshot = self.rebound_inputs()
        package = json.loads((self.root / package_ref["path"]).read_bytes())
        package["subject"]["source"] = service.inputs.root_reference(self.root, self.fixture.source)
        self.document(package_ref["path"], package)
        with self.assertRaisesRegex(ValueError, "QUALIFIED_EVIDENCE_CHANGED"):
            self.prepare_rebound(arguments, registry)

    def test_rebinding_rejects_import_order_whitespace_and_comment_changes(self):
        arguments, registry, _package, snapshot = self.rebound_inputs()
        old = (self.root / snapshot["path"]).read_bytes()
        for changed in (old.replace(b"import ", b"import  ", 1),
                        old.replace(b"source header", b"changed header"),
                        b"import Init\n" + old):
            self.fixture.source.write_bytes(changed)
            with self.subTest(changed=changed[:60]), self.assertRaisesRegex(ValueError, "REBINDING_HEADER_BYTES_CHANGED"):
                self.prepare_rebound(arguments, registry)

    def test_rebinding_rejects_module_prelude_and_all_modifier_spellings(self):
        arguments, registry, _package, snapshot = self.rebound_inputs()
        old = (self.root / snapshot["path"]).read_bytes()
        prefixes = (b"module\n", b"prelude\n", b"public ", b"meta\n", b"all\n")
        candidates = [prefix + old for prefix in prefixes]
        candidates += [old.replace(b"import ", prefix, 1) for prefix in
                       (b"import all ", b"import\nall\n", b"public meta import ")]
        for changed in candidates:
            self.fixture.source.write_bytes(changed)
            with self.subTest(changed=changed[:60]), self.assertRaisesRegex(ValueError, "REBINDING_UNSUPPORTED_HEADER_SYNTAX"):
                self.prepare_rebound(arguments, registry)

    def test_rebinding_rejects_escaped_or_unicode_import_names(self):
        arguments, registry, _package, snapshot = self.rebound_inputs()
        old = (self.root / snapshot["path"]).read_bytes()
        for name in ("«FinitePGroups».Parent", "FinitePGroups.«Parent»", "FinitePGroups.父"):
            self.fixture.source.write_bytes(old.replace(b"FinitePGroups.Parent", name.encode()))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "REBINDING_IMPORT_NAME"):
                self.prepare_rebound(arguments, registry)

    def test_rebinding_header_lexer_preserves_bom_nested_and_line_comments(self):
        prefix = (b"\xef\xbb\xbf/- header /- nested -/ -/\r\nimport/- join -/FinitePGroups.Parent\r\n"
                  b"-- after imports\r\n/-! module documentation -/\r\n")
        old = prefix + b"set_option autoImplicit false\ndef text := \"/-\"\n"
        self.assertEqual(service._ordinary_header_prefix(old), prefix)
        self.assertEqual(service._ordinary_header_prefix(old.replace(b'\"/-\"', b'\"new body\"')), prefix)
        for raw, reason in ((b"/- unterminated", "REBINDING_UNTERMINATED_COMMENT"),
                            (b"/-" + b"x" * 65536 + b"-/\nnamespace X", "REBINDING_HEADER_SIZE"),
                            (b"import FinitePGroups.Parent\n", "REBINDING_BODY_BOUNDARY_UNSUPPORTED"),
                            (b"import FinitePGroups.Parent\nunknown_command x", "REBINDING_BODY_BOUNDARY_UNSUPPORTED")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                service._ordinary_header_prefix(raw)

    def test_rebinding_verifies_parent_artifact_and_runtime_sha_before_admission(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs()
        paths = [Path(self.fixture.groups("FinitePGroups.Parent")[0][0]), self.fixture.pinned / "bin/runtime.dll"]
        for path in paths:
            before, stat = path.read_bytes(), path.stat()
            path.write_bytes(bytes([before[0] ^ 1]) + before[1:])
            os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "INPUT_CONTENT_CHANGED"):
                self.prepare_rebound(arguments, registry)
            self.assertFalse((self.root / service._directory(self.leaf_id, "LEAF") / "admission.json").exists())
            path.write_bytes(before)

    def test_rebinding_rederives_current_parent_source_closure(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs()
        parent = self.root / "FinitePGroups/Parent.lean"
        parent.write_bytes(parent.read_bytes() + b"-- changed parent source\n")
        with self.assertRaisesRegex(ValueError, "BASIS_SOURCE_CHANGED:FinitePGroups.Parent"):
            self.prepare_rebound(arguments, registry)

    def test_rebinding_refuses_target_drift_during_manifest_preparation(self):
        arguments, registry, _package, _snapshot = self.rebound_inputs()
        original = service.inputs._expected_inputs
        before = self.fixture.source.read_bytes()
        self.assertIn(b":= 1", before)
        def mutate(*args, **kwargs):
            self.assertEqual(self.fixture.source.read_bytes(), before)
            self.fixture.source.write_bytes(before.replace(b":= 1", b":= 2"))
            return original(*args, **kwargs)
        # Mutate at current manifest derivation, after the source pin was captured.
        with patch.object(service.inputs, "_expected_inputs", side_effect=mutate) as derived:
            with self.assertRaisesRegex(ValueError, "PREPARATION_SOURCE_CHANGED"):
                self.prepare_rebound(arguments, registry)
            derived.assert_called_once()
        self.assertEqual(self.fixture.source.read_bytes(), before.replace(b":= 1", b":= 2"))
        self.assertFalse((self.root / service._directory(self.leaf_id, "LEAF") / "admission.json").exists())

    def test_source_snapshot_cli_flag_is_scoped_to_prepare_leaf_through_actual_router(self):
        parser = main_cli.argparse.ArgumentParser()
        main_cli.register_certification_command(parser.add_subparsers(dest="cmd"))
        for phase in ("qualify-header", "prepare-header", "prepare-observe", "qualify-negative"):
            args = parser.parse_args(["certify-leaf", phase, "--prior-source-snapshot", "work/session/x/old.txt"])
            with patch.object(main_cli, "cmd_certify_leaf") as routed, patch.object(main_cli, "emit_err") as error:
                self.assertEqual(args.func(args), 1)
            routed.assert_not_called()
            self.assertIn("PRIOR_SOURCE_SNAPSHOT_PHASE", error.call_args.args[0])
        args = parser.parse_args(["certify-leaf", "prepare-leaf", "--prior-source-snapshot", "work/session/x/old.txt"])
        with patch.object(main_cli, "cmd_certify_leaf", return_value=23) as routed:
            self.assertEqual(args.func(args), 23)
        self.assertEqual(routed.call_args.args[0].prior_source_snapshot, "work/session/x/old.txt")

    def test_header_preparation_is_repeatable_unsigned_data_with_all_reader_pins(self):
        prepared, package, card = self.prepare()
        self.assertEqual(card["authorization_ref"], service.contracts.CURRENT_PLAN)
        self.assertEqual(card["value_ref"], service.contracts.CURRENT_PLAN)
        self.assertIn("REQ-FPG-067", card["requirement_ids"])
        self.assertIn(service.contracts.CURRENT_PLAN, card["read_set"])
        self.assertNotIn(service.contracts.PLAN, card["read_set"])
        repeated, package2, card2 = self.prepare()
        self.assertEqual((prepared, package, card), (repeated, package2, card2))
        self.assertFalse(prepared["native_execution"])
        self.assertFalse(prepared["mathematical_acceptance"])
        self.assertFalse(package["native_qualification"])
        self.assertEqual(set(package["binding"]), {"schema", "basis", "query", "reader_toolchain", "reader_setup"})
        parsed = service.contracts.parse_task(card)
        self.assertFalse(parsed["main_commit_verified"])
        self.assertFalse(parsed["native_authority"])
        self.assertFalse(parsed["mathematical_acceptance"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_header_refuses_root_and_aggregate_targets_before_publication(self):
        for target in ("", "FinitePGroups", "FinitePGroups.Audit.FullCertification"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                service.prepare_header(self.root, task_id=self.header_id, module=target,
                                       setup_paths=[self.fixture.setup_ref["path"]])
        self.assertFalse((self.root / self.directory).exists())

    def test_header_refuses_missing_duplicate_or_untyped_setup_selection(self):
        for paths in (None, [], "setup.json", [self.fixture.setup_ref["path"]] * 2):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                service.prepare_header(self.root, task_id=self.header_id, module=self.fixture.target,
                                       setup_paths=paths)

    def test_package_rejects_schema_extensions_and_self_qualification_bits(self):
        prepared, package, _card = self.prepare()
        for key, value in (("schema", "other"), ("native_qualification", True),
                           ("mathematical_acceptance", True), ("unreviewed_authority", True)):
            changed = copy.deepcopy(package)
            changed[key] = value
            self.document(prepared["package"]["path"], changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "HEADER_PACKAGE"):
                service._read_package(self.root, prepared["package"]["path"])

    def test_package_path_and_source_sha_must_still_match(self):
        prepared, package, _card = self.prepare()
        other = self.document("work/session/copied-package.json", package)
        with self.assertRaisesRegex(ValueError, "HEADER_PACKAGE_PATH"):
            service._read_package(self.root, other["path"])
        source = self.fixture.source
        before = source.stat()
        source.write_bytes(source.read_bytes().replace(b"source bytes", b"source BYTES"))
        os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "SUBJECT_SOURCE_CHANGED"):
            service._read_package(self.root, prepared["package"]["path"])

    def test_immutable_output_is_byte_idempotent_and_never_overwrites_conflict(self):
        service._folder(self.root, "work/session/outputs/")
        relative = "work/session/outputs/result.json"
        ref = service._write(self.root, relative, {"a": 1})
        before = (self.root / relative).stat()
        self.assertEqual(ref, service._write(self.root, relative, {"a": 1}))
        self.assertEqual(before.st_mtime_ns, (self.root / relative).stat().st_mtime_ns)
        with self.assertRaisesRegex(ValueError, "EXISTING_OUTPUT_CONFLICT"):
            service._write(self.root, relative, {"a": 2})
        self.assertEqual(service.inputs.read_bound(self.root, ref), service.inputs.canonical({"a": 1}))

    def test_immutable_final_name_is_unpublished_until_fsync_completes(self):
        service._folder(self.root, "work/session/outputs/")
        target = self.root / "work/session/outputs/result.json"
        real_fsync = os.fsync

        def check_unpublished(fd):
            self.assertFalse(target.exists())
            real_fsync(fd)

        with patch.object(service.os, "fsync", side_effect=check_unpublished) as synced:
            service._write(self.root, target.relative_to(self.root).as_posix(), {"a": 1})
        self.assertEqual(synced.call_count, 1)
        self.assertEqual([path.name for path in target.parent.iterdir()], [target.name])

    def test_failed_output_flush_removes_only_own_temporary_and_no_final_file(self):
        service._folder(self.root, "work/session/outputs/")
        folder = self.root / "work/session/outputs"
        unrelated = folder / "keep.json"
        unrelated.write_bytes(b"preserve")
        with patch.object(service.os, "fsync", side_effect=OSError("fixture flush failure")), \
             self.assertRaisesRegex(OSError, "fixture flush failure"):
            service._write(self.root, "work/session/outputs/result.json", {"a": 1})
        self.assertEqual(list(folder.iterdir()), [unrelated])
        self.assertEqual(unrelated.read_bytes(), b"preserve")

    def test_publication_collision_is_no_overwrite_and_does_not_leave_own_temp(self):
        service._folder(self.root, "work/session/outputs/")
        target = self.root / "work/session/outputs/result.json"

        def concurrent_writer(_source, destination):
            Path(destination).write_bytes(b"independent writer\n")
            raise FileExistsError("fixture atomic collision")

        with patch.object(service.os, "link", side_effect=concurrent_writer), \
             self.assertRaisesRegex(ValueError, "EXISTING_OUTPUT_CONFLICT"):
            service._write(self.root, target.relative_to(self.root).as_posix(), {"a": 1})
        self.assertEqual(target.read_bytes(), b"independent writer\n")
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_output_traversal_and_empty_data_are_refused(self):
        for relative in ("../escape.json", "/absolute.json", "work/../escape.json", "C:/escape.json"):
            with self.subTest(relative=relative), self.assertRaises(ValueError):
                service._write(self.root, relative, {"a": 1})
        with self.assertRaisesRegex(ValueError, "OUTPUT_SIZE"):
            service._write(self.root, "empty.bin", b"", raw=True)

    def test_symlink_output_parent_is_refused_without_writing_outside(self):
        outside = self.fixture.base / "outside"
        outside.mkdir()
        link = self.root / "linked"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest("symlink privilege unavailable: " + str(exc))
        with self.assertRaises(ValueError):
            service._folder(self.root, "linked/child/")
        with self.assertRaises(ValueError):
            service._write(self.root, "linked/result.json", {"a": 1})
        self.assertEqual(list(outside.iterdir()), [])

    def test_missing_or_wrong_build_never_reaches_native_callback(self):
        _prepared, package, card = self.prepare()
        with patch.object(service.build_terminal, "terminal_observation") as observer:
            with self.assertRaisesRegex(ValueError, "HEADER_BUILD_BINDING"):
                service._native_header(self.root, self.conn, package, self.build_id)
            self.build(package, card)
            self.conn.execute("UPDATE builds SET class='B2'")
            with self.assertRaisesRegex(ValueError, "HEADER_BUILD_BINDING"):
                service._native_header(self.root, self.conn, package, self.build_id)
            observer.assert_not_called()

    def test_changed_signed_task_inputs_are_refused_before_native_callback(self):
        _prepared, package, card, _row, _observed, _passed = self.seam()
        key = "reader_setup"
        changed = card["artifact_header_inputs"][key]
        changed["sha256"] = "9" * 64
        for pin in card["source_bindings"]:
            if pin["path"] == changed["path"]:
                pin["sha256"] = changed["sha256"]
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(card),))
        with patch.object(service.build_terminal, "terminal_observation") as observer, \
             self.assertRaisesRegex(ValueError, "HEADER_TASK_PACKAGE_CHANGED"):
            service._native_header(self.root, self.conn, package, self.build_id)
        observer.assert_not_called()

    def test_shape_and_claimed_native_booleans_cannot_replace_execution_gate(self):
        _prepared, package, _card, _row, observed, _passed = self.seam()
        with self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
            self.native_join(package, observed, qualified=False)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_header_and_reader_must_both_qualify_without_mathematical_bits(self):
        _prepared, package, _card, _row, original, _passed = self.seam()
        for reader in (False, True):
            for key, value in (("native_input_interval_qualified", False), ("current", False),
                               ("mathematical_acceptance", True)):
                observed = copy.deepcopy(original)
                target = observed["header_data_observation"]
                if reader:
                    target = target["reader_tcb_observation"]
                target[key] = value
                reason = "READER_TCB_INTERVAL" if reader else "HEADER_DATA_INTERVAL"
                with self.subTest(reader=reader, key=key), self.assertRaisesRegex(ValueError, reason):
                    self.native_join(package, observed)
        observed = copy.deepcopy(original)
        observed["header_data_observation"]["compilation_closure_qualified"] = True
        with self.assertRaisesRegex(ValueError, "HEADER_DATA_INTERVAL"):
            self.native_join(package, observed)

    def test_main_pass_agent_and_exact_verified_refs_are_mandatory_after_stubbed_gate(self):
        _prepared, package, _card, _row, observed, passed = self.seam()
        self.conn.execute("UPDATE events SET agent='worker'")
        with self.assertRaisesRegex(ValueError, "MAIN_HEADER_OBSERVATION_JOIN"):
            self.native_join(package, observed)
        self.conn.execute("UPDATE events SET agent='main'")
        for key in ("verified_metadata", "verified_stdout", "header_data_observation"):
            payload = json.loads(passed["payload"])
            payload.pop(key)
            self.conn.execute("UPDATE events SET payload=?", (json.dumps(payload),))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "MAIN_HEADER_OBSERVATION_JOIN"):
                self.native_join(package, observed)

    def test_verified_stdout_and_metadata_replacement_fail_by_sha_after_stubbed_gate(self):
        _prepared, package, _card, _row, observed, _passed = self.seam()
        for key in ("verified_metadata", "verified_stdout"):
            path = self.root / observed[key]["path"]
            before, raw = path.stat(), path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                self.native_join(package, observed)
            path.write_bytes(raw)

    def test_read_bound_stdout_is_returned_only_after_all_fixture_joins(self):
        _prepared, package, _card, row, observed, passed = self.seam()
        joined = self.native_join(package, observed)
        self.assertEqual(joined, (row, observed, passed, b"fixture-only stdout\n", observed["verified_stdout"]))
        # This tests the service join only; the native validator was replaced.
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_legacy_fixed_issuer_rechecks_real_ack_and_preserves_original_pass(self):
        _prepared, package, _card, row, observed, passed = self.legacy_seam()
        before = [dict(r) for r in self.conn.execute("SELECT * FROM events ORDER BY event_id")]
        with patch.object(service.builds, "_owned_lean_ack_event",
                          wraps=service.builds._owned_lean_ack_event) as ack_reader:
            joined = self.native_join(package, observed)
        ack_reader.assert_called_once()
        self.assertEqual(joined[0], row)
        self.assertEqual(joined[2], passed)
        self.assertEqual(joined[3], b"fixture-only stdout\n")
        attribution = joined[1]["main_pass_attribution"]
        self.assertEqual(attribution["status"], "LEGACY_EMPTY_AGENT_REVERIFIED")
        self.assertEqual(attribution["original_pass_event_sha256"], service.inputs.authority_event_digest(passed))
        self.assertFalse(attribution["original_event_modified"])
        self.assertFalse(attribution["mathematical_acceptance"])
        self.assertNotIn("main_pass_attribution", observed)
        self.assertEqual(before, [dict(r) for r in self.conn.execute("SELECT * FROM events ORDER BY event_id")])

    def test_legacy_empty_agent_cannot_skip_real_native_or_qualified_pass_gates(self):
        _prepared, package, _card, _row, observed, _passed = self.legacy_seam()
        with patch.object(service, "_legacy_header_main_attribution") as legacy:
            with self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
                self.native_join(package, observed, qualified=False)
            with patch.object(service.build_terminal, "terminal_observation",
                              side_effect=ValueError("fixture-native-rejection")), \
                 self.assertRaisesRegex(ValueError, "fixture-native-rejection"):
                service._native_header(self.root, self.conn, package, self.build_id)
        legacy.assert_not_called()

    def test_legacy_worker_null_and_nonexact_agents_are_never_compatible(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        for agent in (None, "worker", "Main", " ", "/root/preprint_audit"):
            self.conn.execute("UPDATE events SET agent=? WHERE event_id=?", (agent, passed["event_id"]))
            with self.subTest(agent=agent), self.assertRaisesRegex(ValueError, "MAIN_HEADER_OBSERVATION_JOIN"):
                self.native_join(package, observed)

    def test_legacy_requires_exact_schema_mode_and_header_profile(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        original = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["verified_metadata"]))
        cases = ((False, "schema", "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2"),
                 (True, "schema", "ORDINARY_LEAN_COMMAND_SUBJECT_V2"),
                 (True, "mode", "BUILD_RUNNER_ORDINARY_LEAN_V2"),
                 (True, "input_profile", "OWNED_LEAN_METADATA_DATA_INPUTS_V1"))
        for nested, key, value in cases:
            changed = copy.deepcopy(original)
            (changed["subject"] if nested else changed)[key] = value
            self.rewrite_legacy_metadata(observed, passed, changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "LEGACY_HEADER_ISSUANCE_PROFILE"):
                self.native_join(package, observed)

    def test_legacy_requires_both_exact_issuer_refs_and_no_path_alias(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        original = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["verified_metadata"]))
        for index in (0, 1):
            for field, value in (("sha256", "f" * 64), ("bytes", 1), ("path", "tools/coordinator/other.py")):
                changed = copy.deepcopy(original)
                changed["subject"]["inputs_before"][index][field] = value
                self.rewrite_legacy_metadata(observed, passed, changed)
                with self.subTest(index=index, field=field), self.assertRaisesRegex(ValueError, "LEGACY_HEADER_ISSUER_INPUTS"):
                    self.native_join(package, observed)
        for refs in (original["subject"]["inputs_before"][1:],
                     original["subject"]["inputs_before"] + [original["subject"]["inputs_before"][0]]):
            changed = copy.deepcopy(original)
            changed["subject"]["inputs_before"] = refs
            self.rewrite_legacy_metadata(observed, passed, changed)
            with self.assertRaisesRegex(ValueError, "LEGACY_HEADER_ISSUER_INPUTS"):
                self.native_join(package, observed)

    def test_legacy_rejects_wrong_subject_job_even_with_stubbed_native_gate(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        original = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["verified_metadata"]))
        for key in ("build_id", "task_id", "run_id", "validated_target", "content_key"):
            changed = copy.deepcopy(original)
            changed["subject"]["job"][key] += "-wrong"
            self.rewrite_legacy_metadata(observed, passed, changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "LEGACY_HEADER_JOB_BINDING"):
                self.native_join(package, observed)

    def test_legacy_missing_or_worker_ack_ledger_event_is_rejected(self):
        _prepared, package, _card, _row, observed, _passed = self.legacy_seam()
        ack = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["main_ack"]))
        for field, value in (("agent", "worker"), ("agent", ""), ("event_type", "BUILD_PASS"),
                             ("task_id", "wrong"), ("run_id", "wrong"), ("build_id", "wrong")):
            self.conn.execute("SAVEPOINT fixture_change")
            self.conn.execute("UPDATE events SET " + field + "=? WHERE event_id=?", (value, ack["event_id"]))
            with self.subTest(field=field, value=value), self.assertRaisesRegex(Exception, "COMMITTED_MAIN_ACK_EVENT_REQUIRED"):
                self.native_join(package, observed)
            self.conn.execute("ROLLBACK TO fixture_change")
            self.conn.execute("RELEASE fixture_change")
        self.conn.execute("DELETE FROM events WHERE event_id=?", (ack["event_id"],))
        with self.assertRaisesRegex(Exception, "COMMITTED_MAIN_ACK_EVENT_REQUIRED"):
            self.native_join(package, observed)

    def test_legacy_ack_ledger_payload_drift_is_rejected(self):
        _prepared, package, _card, _row, observed, _passed = self.legacy_seam()
        ack = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["main_ack"]))
        self.conn.execute("UPDATE events SET payload='{}' WHERE event_id=?", (ack["event_id"],))
        with self.assertRaisesRegex(Exception, "COMMITTED_MAIN_ACK_EVENT_BINDING"):
            self.native_join(package, observed)

    def test_legacy_all_native_sidecar_bytes_and_pass_refs_remain_bound(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        for key in ("original_wait", "controller", "main_ack", "main_job_closure"):
            path = self.root / observed[key]["path"]
            before, raw = path.stat(), path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                self.native_join(package, observed)
            path.write_bytes(raw)
        payload = json.loads(passed["payload"])
        payload["owned_job_main_ack"] = observed["main_job_closure"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), passed["event_id"]))
        with self.assertRaisesRegex(ValueError, "LEGACY_HEADER_NATIVE_REFERENCE_JOIN"):
            self.native_join(package, observed)

    def test_legacy_wrong_controller_closure_join_is_rejected(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        controller = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["controller"]))
        controller["owned_job"]["main_closure"] = observed["main_ack"]
        observed["controller"] = self.document(observed["controller"]["path"], controller)
        payload = json.loads(passed["payload"])
        payload["ordinary_lean_controller"] = observed["controller"]
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), passed["event_id"]))
        with self.assertRaisesRegex(ValueError, "LEGACY_HEADER_NATIVE_CHAIN_JOIN"):
            self.native_join(package, observed)

    def test_legacy_wrong_ack_offer_job_is_rejected_after_bound_file_read(self):
        _prepared, package, _card, _row, observed, passed = self.legacy_seam()
        metadata = service.inputs.strict_json(service.inputs.read_bound(self.root, observed["verified_metadata"]))
        offer_ref = metadata["owned_job"]["launch_offer"]
        offer = service.inputs.strict_json(service.inputs.read_bound(self.root, offer_ref))
        offer["job"]["build_id"] = "B-OTHER-FIXTURE"
        metadata["owned_job"]["launch_offer"] = self.document(offer_ref["path"], offer)
        self.rewrite_legacy_metadata(observed, passed, metadata)
        with self.assertRaisesRegex(ValueError, "LEGACY_HEADER_ACK_JOB_BINDING"):
            self.native_join(package, observed)

    def test_legacy_qualification_records_attribution_without_changing_old_pass(self):
        prepared, _package, _card, _row, observed, passed = self.legacy_seam()
        package = service.inputs.strict_json(service.inputs.read_bound(self.root, prepared["package"]))
        basis_ref = package["binding"]["basis"]
        basis = service.inputs.strict_json(service.inputs.read_bound(self.root, basis_ref))
        graph = {"schema": service.inputs.GRAPH_SCHEMA, "toolchain": basis["toolchain"], "basis": basis_ref,
            "modules": {name: {"imports": item["imports"], "artifacts": item["artifacts"],
                "is_module": len(item["artifacts"]) == len(service.inputs.PARTS)}
                for name, item in basis["modules"].items()}}
        with patch.object(service.build_terminal, "terminal_observation", return_value=observed), \
             patch.object(service.build_reuse, "qualified_build_pass", return_value=True), \
             patch.object(service.graph, "parse_headers", return_value={"graph": graph}), \
             patch.object(service, "emit_event", side_effect=self.emit_fixture_event):
            result = service.qualify_header(self.root, self.conn, package_path=prepared["package"]["path"],
                                             build_id=self.build_id)
        recorded = json.loads((self.root / self.directory / "header_native_observation.json").read_bytes())
        self.assertEqual(recorded["observation"]["main_pass_attribution"]["status"], "LEGACY_EMPTY_AGENT_REVERIFIED")
        self.assertFalse(recorded["mathematical_acceptance"])
        original = json.loads((self.root / self.directory / "header_main_pass.json").read_bytes())
        self.assertEqual(original, passed)
        self.assertEqual(dict(self.conn.execute("SELECT * FROM events WHERE event_id=?",
                                               (passed["event_id"],)).fetchone()), passed)
        created = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?",
            (result["basis_authority"]["event_id"],)).fetchone())
        self.assertEqual(created["agent"], "main")

    def test_legacy_new_basis_event_uses_original_blank_pass_cas_without_rewriting_it(self):
        _prepared, package, _card, row, observed, passed = self.legacy_seam()
        joined = self.native_join(package, observed)
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "fixture_only": True,
                   "attribution": joined[1]["main_pass_attribution"]}
        with patch.object(service, "emit_event", side_effect=self.emit_fixture_event):
            authority = service._basis_event(self.conn, payload, row, self.root, passed)
        self.assertEqual(dict(self.conn.execute("SELECT * FROM events WHERE event_id=?",
                                               (passed["event_id"],)).fetchone()), passed)
        created = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (authority["event_id"],)).fetchone())
        self.assertEqual(created["agent"], "main")
        self.conn.execute("UPDATE events SET agent='main' WHERE event_id=?", (passed["event_id"],))
        with self.assertRaisesRegex(ValueError, "MAIN_PASS_CHANGED_BEFORE_QUALIFICATION"):
            service._basis_event(self.conn, payload, row, self.root, passed)

    def test_bad_header_stdout_never_issues_an_authority_event_after_stubbed_native_gate(self):
        prepared, _package, _card, _row, observed, _passed = self.seam()
        with patch.object(service.build_terminal, "terminal_observation", return_value=observed), \
             patch.object(service.build_reuse, "qualified_build_pass", return_value=True), \
             patch.object(service, "emit_event") as emitter, self.assertRaises(ValueError):
            service.qualify_header(self.root, self.conn, package_path=prepared["package"]["path"],
                                   build_id=self.build_id)
        emitter.assert_not_called()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertFalse((self.root / self.directory / "actual_import_graph.json").exists())

    def test_leaf_preparation_consumes_bound_ledger_data_but_remains_unsigned(self):
        arguments, registry = self.leaf_proposal_inputs()
        with patch.object(service, "load_proof_route_registry", return_value=(registry, [])):
            result = service.prepare_leaf(self.root, self.conn, **arguments)
        self.assertFalse(result["native_execution"])
        self.assertFalse(result["mathematical_acceptance"])
        admission = service.inputs.strict_json(service.inputs.read_bound(self.root, result["admission"]))
        card = admission[0]["record"]
        parsed = service.contracts.parse_task(card)
        self.assertEqual(card["authorization_ref"], service.contracts.CURRENT_PLAN)
        self.assertEqual(card["value_ref"], service.contracts.CURRENT_PLAN)
        self.assertIn("REQ-FPG-067", card["requirement_ids"])
        self.assertIn(service.contracts.CURRENT_PLAN, card["read_set"])
        self.assertNotIn(service.contracts.PLAN, card["read_set"])
        self.assertEqual(parsed["semantic_review"], "INDEPENDENT_DEEP")
        self.assertEqual(card["certification_subject"]["fqns"], ["Different.Namespace.fixtureLemma"])
        self.assertEqual(card["certification_inputs"]["basis_authority"], arguments["basis_authority"])
        self.assertEqual(parsed["build_target"], self.fixture.target)
        self.assertFalse(parsed["main_commit_verified"])
        self.assertFalse(parsed["native_authority"])
        self.assertFalse(parsed["mathematical_acceptance"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_leaf_preparation_refuses_missing_event_or_graph_content_drift(self):
        arguments, _registry = self.leaf_proposal_inputs()
        altered = copy.deepcopy(arguments)
        altered["basis_authority"]["event_id"] += 100
        with self.assertRaisesRegex(ValueError, "BASIS_EVENT_MISSING"):
            service.prepare_leaf(self.root, self.conn, **altered)
        path = self.root / self.directory / "graph-fixture.json"
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            service.prepare_leaf(self.root, self.conn, **arguments)
        self.assertFalse((self.root / service._directory(self.leaf_id, "LEAF")).exists())

    def test_basis_event_uses_real_inserted_row_and_is_exactly_idempotent(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "fixture_only": True}
        with patch.object(service, "emit_event", side_effect=self.emit_fixture_event) as emitter:
            first = service._basis_event(self.conn, payload, row, self.root, passed)
            second = service._basis_event(self.conn, payload, row, self.root, passed)
        self.assertEqual(first, second)
        self.assertEqual(emitter.call_count, 1)
        stored = dict(self.conn.execute("SELECT * FROM events WHERE event_id=?", (first["event_id"],)).fetchone())
        self.assertEqual(first["event_sha256"], service.inputs.authority_event_digest(stored))
        self.assertEqual(service._authority(self.conn, first)["payload"], payload)
        self.assertFalse(self.conn.in_transaction)

    def test_basis_event_refuses_changed_build_and_rolls_back(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()
        self.conn.execute("UPDATE builds SET state='FAILED'")
        with patch.object(service, "emit_event") as emitter, \
             self.assertRaisesRegex(ValueError, "BUILD_CHANGED_BEFORE_QUALIFICATION"):
            service._basis_event(self.conn, {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1"}, row, self.root, passed)
        emitter.assert_not_called()
        self.assertFalse(self.conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_basis_event_refuses_later_fail_and_progress_unqualified_without_row_change(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()
        for kind, payload in (("BUILD_FAIL", {}), ("PROGRESS", {"kind": "BUILD_RESULT_UNQUALIFIED"})):
            later = self.event(kind, payload)
            with self.subTest(kind=kind), patch.object(service, "emit_event") as emitter, \
                 self.assertRaisesRegex(ValueError, "MAIN_PASS_CHANGED_BEFORE_QUALIFICATION"):
                service._basis_event(self.conn, {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1"}, row, self.root, passed)
            emitter.assert_not_called()
            self.assertFalse(self.conn.in_transaction)
            self.conn.execute("DELETE FROM events WHERE event_id=?", (later["event_id"],))

    def test_basis_event_does_not_own_or_commit_callers_transaction(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()
        self.conn.execute("BEGIN")
        with patch.object(service, "emit_event") as emitter, \
             self.assertRaisesRegex(ValueError, "MAIN_TRANSACTION_ALREADY_OPEN"):
            service._basis_event(self.conn, {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1"}, row, self.root, passed)
        emitter.assert_not_called()
        self.assertTrue(self.conn.in_transaction)
        self.conn.rollback()

    def test_basis_event_rolls_back_if_event_emission_fails_after_insert(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()

        def fail_after_insert(*args, **kwargs):
            self.emit_fixture_event(*args, **kwargs)
            raise OSError("fixture append failure")

        with patch.object(service, "emit_event", side_effect=fail_after_insert), \
             self.assertRaisesRegex(OSError, "fixture append failure"):
            service._basis_event(self.conn, {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1"}, row, self.root, passed)
        self.assertFalse(self.conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_duplicate_authority_rows_are_not_arbitrarily_chosen(self):
        _prepared, _package, _card, row, _observed, passed = self.seam()
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "fixture_only": True}
        for _ in range(2):
            self.event("PROGRESS", payload, build_id="")
        with patch.object(service, "emit_event") as emitter, \
             self.assertRaisesRegex(ValueError, "DUPLICATE_BASIS_AUTHORITY"):
            service._basis_event(self.conn, payload, row, self.root, passed)
        emitter.assert_not_called()
        self.assertFalse(self.conn.in_transaction)

    def test_authority_requires_existing_main_progress_row_with_exact_digest(self):
        binding = {"event_id": 77, "event_sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "BASIS_EVENT_MISSING"):
            service._authority(self.conn, binding)
        for event_type, agent, build_id in (("PROGRESS", "worker", ""),
                                           ("BUILD_PASS", "main", ""),
                                           ("PROGRESS", "main", self.build_id)):
            event = self.event(event_type, {"fixture_only": True}, agent=agent, build_id=build_id)
            reference = {"event_id": event["event_id"], "event_sha256": service.inputs.authority_event_digest(event)}
            with self.subTest(event_type=event_type, agent=agent, build_id=build_id), \
                 self.assertRaisesRegex(ValueError, "MAIN_BASIS_AUTHORITY_EVENT"):
                service._authority(self.conn, reference)
        event = self.event("PROGRESS", {"fixture_only": True}, build_id="")
        reference = {"event_id": event["event_id"], "event_sha256": service.inputs.authority_event_digest(event)}
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=?", ('{"changed":true}', event["event_id"]))
        with self.assertRaisesRegex(ValueError, "MAIN_BASIS_AUTHORITY_EVENT"):
            service._authority(self.conn, reference)

    def test_proof_route_requires_registry_domain_and_current_source_sha(self):
        source = self.document("article/P02/fixture.txt", b"original route", raw=True)
        rid = "PROOF-FIXTURE-P02-ORIGINAL"
        registry = {rid: {"route_id": rid, "applicable_task_classes": ["PROOF_RECONSTRUCTION"],
            "supported_domains": ["FINITE_P_GROUPS"], "source_artifacts": [service._pin(source)]}}
        with patch.object(service, "load_proof_route_registry", return_value=(registry, [])):
            self.assertEqual(service._route_refs(self.root, [rid], "PROOF_RECONSTRUCTION")[1], [source])
            with self.assertRaisesRegex(ValueError, "PROOF_ROUTE_DOMAIN"):
                service._route_refs(self.root, [rid], "PROOF")
            path = self.root / source["path"]
            before = path.stat()
            path.write_bytes(b"modified route")
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, "PROOF_ROUTE_SOURCE_CHANGED"):
                service._route_refs(self.root, [rid], "PROOF_RECONSTRUCTION")
        with patch.object(service, "load_proof_route_registry", return_value=(registry, ["invalid registry"])):
            with self.assertRaisesRegex(ValueError, "PROOF_ROUTE_REGISTRY"):
                service._route_refs(self.root, [rid], "PROOF_RECONSTRUCTION")

    def test_shared_data_snapshots_skip_capture_without_granting_native_acceptance(self):
        _original, package, _card = self.prepare()
        reused_id = self.header_id.replace("SERVICE-FIXTURE", "SERVICE-REUSE")
        with patch.object(service.inputs, "capture_basis") as basis_capture, \
             patch.object(service.headers, "capture_reader_toolchain") as reader_capture:
            result = service.prepare_header(self.root, task_id=reused_id, module=self.fixture.target,
                setup_paths=[self.fixture.setup_ref["path"]], basis_snapshot=package["binding"]["basis"]["path"],
                reader_toolchain_snapshot=package["binding"]["reader_toolchain"]["path"])
        basis_capture.assert_not_called()
        reader_capture.assert_not_called()
        observed = service.inputs.strict_json(service.inputs.read_bound(self.root, result["package"]))
        self.assertEqual(observed["binding"]["basis"], package["binding"]["basis"])
        self.assertEqual(observed["binding"]["reader_toolchain"], package["binding"]["reader_toolchain"])
        self.assertFalse(observed["native_qualification"])
        self.assertFalse(observed["mathematical_acceptance"])

    def test_reused_basis_cannot_substitute_setup_reference(self):
        _original, package, _card = self.prepare()
        different = self.document("work/session/other-setup.json", b"{}", raw=True)
        with self.assertRaisesRegex(ValueError, "REUSED_BASIS_SETUP_BINDING"):
            service.prepare_header(self.root,
                task_id=self.header_id.replace("SERVICE-FIXTURE", "SERVICE-REUSE"), module=self.fixture.target,
                setup_paths=[different["path"]], basis_snapshot=package["binding"]["basis"]["path"],
                reader_toolchain_snapshot=package["binding"]["reader_toolchain"]["path"])

    def test_main_cli_refuses_actor_before_touching_any_connection(self):
        with patch.object(service, "require_main_actor", return_value=False), \
             patch.object(service, "connect") as connection, \
             patch.object(service, "connect_read_only") as reader:
            self.assertEqual(service.cmd_certify_leaf(SimpleNamespace()), 1)
        connection.assert_not_called()
        reader.assert_not_called()

    def test_main_cli_refuses_other_database_before_preparation_or_connection(self):
        args = SimpleNamespace(root=str(self.root), db=str(self.root / "other.sqlite"), phase="prepare-header")
        with patch.object(service, "require_main_actor", return_value=True), \
             patch.object(service, "prepare_header") as prepare, patch.object(service, "emit_err") as error, \
             patch.object(service, "connect") as connection:
            self.assertEqual(service.cmd_certify_leaf(args), 1)
        prepare.assert_not_called()
        connection.assert_not_called()
        self.assertIn("CANONICAL_MAIN_DATABASE", error.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
