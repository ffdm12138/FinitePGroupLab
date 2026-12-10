"""Regression coverage for historical native input custody at positive-use boundaries."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import asset_math_io as math_io
import fresh_full_tree as tree
import scoped_parent_setup_r12 as parent
import theorem_tree_leaf as leaf

policy = math_io.prior_native


class PriorNativeInputs(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.row = policy.EXPOSURES[0]
        self.module = self.row[1]
        self.path = self.root / ".lake/build/lib/lean" / (self.module.replace(".", "/") + ".olean")
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"different independently published fixture")
        self.binding = leaf.file_bytes(self.root, self.path)[1]
        self.clean = "B-20261122T062400Z-1234abcd"

    def sql(self, bid):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE builds(build_id TEXT)")
        conn.execute("INSERT INTO builds VALUES (?)", (bid,))
        conn.commit()
        return conn

    def test_both_producers_blocked_before_math_native_replay(self):
        for bid, module, _, _, _ in policy.EXPOSURES:
            with self.subTest(bid=bid), patch.object(math_io.lineage.io, "_open_db", return_value=self.sql(bid)):
                with self.assertRaisesRegex(ValueError, "CUSTODY_UNRESOLVED:" + bid):
                    math_io.module_producer(self.root, module, {"build_id": bid, "output": {}})

    def test_named_parent_blocks_both_originals_even_if_caller_relabels_module(self):
        for bid, _, _, _, _ in policy.EXPOSURES:
            with self.subTest(bid=bid), self.sql(bid) as db:
                with patch("build_records._execution_guard_request_provenance", return_value=None):
                    for module in (self.module, "FinitePGroups.Other"):
                        spec = SimpleNamespace(parent_build=bid, parent_module=module)
                        with self.assertRaisesRegex(ValueError, "CUSTODY_UNRESOLVED:" + bid):
                            parent.paid_parent(self.root, db, spec)

    def test_both_actual_b1_ids_blocked_at_positive_prerequisite(self):
        for _, _, _, _, bid in policy.EXPOSURES:
            with self.sql(bid) as db, self.assertRaisesRegex(ValueError, "CUSTODY_UNRESOLVED:" + bid):
                parent.original_b1(self.root, db, SimpleNamespace(b1=bid))

    def test_real_custody_edges_and_raw_audit_reference(self):
        for key in ("parent", "b1", "parents", "siblings"):
            entry = {"build_id": self.row[0]}
            inputs = {key: [entry] if key in ("parents", "siblings") else entry}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "CUSTODY_UNRESOLVED"):
                policy.require_recorded_inputs(inputs)
        policy.require_recorded_inputs({"audit": {"build_id": self.row[0]}, "b1": {"build_id": self.clean}})

    def test_clean_producer_still_passes_through_original_eligibility(self):
        with patch.object(math_io.lineage.io, "_open_db", return_value=self.sql(self.clean)):
            with self.assertRaises(KeyError):
                # This newly named row lacks even a build kind. It cannot grant custody.
                math_io.module_producer(self.root, self.module, {"build_id": self.clean, "output": {}})

    def test_independent_generation_exact_private_origin_and_old_id_substitution(self):
        _, name, size, digest, _ = self.row
        artifact = {"bytes": size, "sha256": digest}
        private = tree.module_output_paths(self.root, self.clean, name)["olean"]
        locator = {"broker_job": {"build_id": self.clean}}
        binding = {**artifact, "path": private.relative_to(self.root).as_posix()}
        policy.require_historical_origin(self.root, name, artifact, binding, locator)
        for origin in (self.path.relative_to(self.root).as_posix(), ".coord/fresh_artifacts/copy.olean"):
            with self.assertRaisesRegex(ValueError, "INDEPENDENT_TREE_OUTPUT_REQUIRED"):
                policy.require_historical_origin(self.root, name, artifact, dict(binding, path=origin), locator)
        with self.assertRaisesRegex(ValueError, "CUSTODY_UNRESOLVED"):
            policy.require_historical_origin(self.root, name, artifact, binding,
                                             {"broker_job": {"build_id": self.row[0]}})

    def test_unrelated_imports_bypass_extra_producer_checks(self):
        probe = Mock(side_effect=AssertionError)
        policy.require_inherited_setup(self.root, b'{"importArts":{"Mathlib.Other":[["X.olean"]]}}', {}, probe)
        probe.assert_not_called()

    def test_unbound_inherited_module_raw_alias_and_unicode_escaped_alias(self):
        for key, path in ((self.module, self.path), ("Alias", self.path), (self.module, self.root / "other.olean")):
            data = json.dumps({"importArts": {key: [[str(path)]]}}).encode()
            for raw in (data, data.replace(b"PGroup", b"\\u0050Group")):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "HISTORICAL_NATIVE_"):
                    policy.require_inherited_setup(self.root, raw, {}, Mock(side_effect=AssertionError))

    def test_same_module_independent_actual_producer_required(self):
        raw = json.dumps({"importArts": {self.module: [[str(self.path)]]}}).encode()
        edge = {"module": self.module, "build_id": self.clean, "output": {"path": "signed.json"},
                "olean": self.binding}
        producer = Mock(return_value={"artifacts": [self.binding]})
        policy.require_inherited_setup(self.root, raw, {"parent": edge}, producer)
        producer.assert_called_once_with(self.root, self.module, {"build_id": self.clean, "output": edge["output"]})
        for bad, pattern in ((dict(edge, build_id=self.row[0]), "CUSTODY_UNRESOLVED"),
                             (dict(edge, olean=dict(self.binding, bytes=0)), "PRODUCER_ARTIFACT")):
            with self.assertRaisesRegex(ValueError, pattern):
                policy.require_inherited_setup(self.root, raw, {"parent": bad}, producer)
        with self.assertRaisesRegex(ValueError, "fixture producer rejected"):
            policy.require_inherited_setup(self.root, raw, {"parent": edge}, Mock(side_effect=ValueError("fixture producer rejected")))

    def test_transitive_named_producer_and_tampered_intermediate_receipt(self):
        raw = json.dumps({"importArts": {self.module: [[str(self.path), str(self.path) + ".server"]]}}).encode()
        edge = {"module": self.module, "build_id": self.clean, "output": {"path": "signed.json"},
                "olean": self.binding}
        mid = "B-20261122T063400Z-3456cdef"
        p = self.root / ".coord/build_exit" / (mid + ".module.before.json")
        p.parent.mkdir(parents=True)
        p.write_text(json.dumps({"job": {"build_id": mid}, "inputs": {"parent": edge}}), encoding="utf8")
        parent_edge = {"module":"Other.Module", "build_id":mid, "before":leaf.file_bytes(self.root, p)[1]}
        proof = Mock(return_value={"artifacts":[self.binding]})
        policy.require_inherited_setup(self.root, raw, {"parent": parent_edge}, proof)
        proof.assert_called_once()
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):
            policy.require_inherited_setup(self.root, raw, {"parent": parent_edge}, proof)

    def test_historical_parents_normal_entry_cannot_use_exposed_public_as_independent_output(self):
        name = self.module
        data = self.root / "M.lean"
        data.write_bytes(b"section M")
        src = leaf.file_bytes(self.root, data)[1]
        current = dict(self.binding, bytes=self.row[2], sha256=self.row[3])
        selected = {"outputs": {"olean": {"status": "OBSERVED", "binding": current}}}
        history = {"inputs": {"sources":[dict(src, module=name)]}, "output":{"modules":{name:selected}},
                   "locator":{"broker_job":{"build_id":self.clean}}}
        def measure(root, path):
            return src if path == data else current
        with patch.object(math_io.lineage, "stream_ref", side_effect=measure), patch.object(math_io.lineage, "check_ref"), \
                patch.object(tree, "observe_tree_outputs", return_value={"errors":[],"modules":{name:selected}}):
            with self.assertRaisesRegex(ValueError,"INDEPENDENT_TREE_OUTPUT_REQUIRED"):
                math_io.historical_parents(self.root, history, {name:{"path":src["path"]}}, [name])

    def test_ordinary_paid_parent_without_native_inputs_keeps_original_checks(self):
        import scoped_leaf_producer_r12 as direct
        name = "FinitePGroups.ExistingOrdinary"
        files, _ = leaf.paths(self.root, self.clean, name)
        for key, raw in (("output", b"ordinary receipt"), ("setup", b'{"importArts":{}}')):
            path = files[key]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        output = leaf.file_bytes(self.root, files["output"])[1]
        setup = leaf.file_bytes(self.root, files["setup"])[1]
        path = direct._output(self.root, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"ordinary primary")
        primary = leaf.file_bytes(self.root, path)[1]
        observed = {"summary":{"setup_snapshot":setup,"event":{"event_id":3},"original_wait":{},
                                "before":{},"source":{}}, "artifacts":[primary],"before":{"configs":{}}}
        with self.sql(self.clean) as db:
            db.execute("ALTER TABLE builds ADD COLUMN build_kind TEXT")
            db.execute("UPDATE builds SET build_kind='LAKE_MODULE'")
            spec = SimpleNamespace(parent_build=self.clean,parent_module=name)
            with patch("build_records._execution_guard_request_provenance",return_value=None), \
                 patch.object(parent, "parent_bound", side_effect=leaf.bound), \
                 patch.object(parent, "parent_file_bytes", side_effect=leaf.file_bytes), \
                 patch.object(math_io,"module_producer",return_value=observed) as original:
                got = parent.paid_parent(self.root, db, spec)
                original.assert_called_once_with(self.root, name, {"build_id":self.clean,"output":output})
                self.assertEqual(got["olean"],primary)
                self.assertIsNone(got["historical_complete_map"])
                observed["artifacts"] = []
                with self.assertRaisesRegex(ValueError, "PARENT_OLEAN"):
                    parent.paid_parent(self.root, db, spec)
