"""Fail-closed controls for the registered-parent graph and scope boundary."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from basis_inventory import BasisError
import asset_extension_context_r12 as ext
import theorem_tree_lineage as lineage


class RegisteredParentExtensionTests(unittest.TestCase):
    def test_exact_disjoint_scope(self):
        ext.exact_scopes(["old", "x", "y"], ["old"], ["x", "y"], ["y", "x"])
        for old, new, full in [(["old", "x"], ["x", "y"], ["old", "x", "y"]),
                               (["old"], ["x", "y"], ["old", "x", "y", "unobserved"]),
                               (["old"], ["x", "x"], ["old", "x"]),
                               (["old"], ["x", "z"], ["old", "x", "z"])]:
            with self.subTest(new=new, full=full), self.assertRaises(BasisError):
                ext.exact_scopes(full, old, new, ["x", "y"])

    def test_cycle_and_depth_are_bounded_and_context_resets(self):
        with ext.enter("child"), ext.enter("parent"):
            with self.assertRaisesRegex(BasisError, "CYCLIC_OR_OVERDEEP"):
                with ext.enter("child"):
                    self.fail()
            with ext.enter("ancestor"):
                with self.assertRaisesRegex(BasisError, "CYCLIC_OR_OVERDEEP"):
                    with ext.enter("fourth"):
                        self.fail()
        with ext.enter("child"):
            self.assertEqual(ext.ACTIVE.get(), ("child",))

    def test_open_or_wrong_module_value_edge(self):
        x = {"X": {"declaring_module": "MX", "dependency_origins": [["Y", "MY"]]},
             "Y": {"declaring_module": "MY", "dependency_origins": []}}
        ext.verify_new_dag(x)
        x["Y"]["dependency_origins"] = [["X", "MX"]]
        with self.assertRaisesRegex(BasisError, "CYCLIC_CURRENT"):
            ext.verify_new_dag(x)
        x["Y"]["dependency_origins"] = []
        x["X"]["dependency_origins"] = [["Y", "Other"]]
        with self.assertRaisesRegex(BasisError, "WRONG_CURRENT_DEPENDENCY"):
            ext.verify_new_dag(x)

    def test_wrong_unregistered_or_self_parent_rejected(self):
        with self.assertRaisesRegex(BasisError, "WRONG_OR_UNREGISTERED_PARENT"):
            lineage.registered_extension_parent(Path("."), {}, {}, {}, "missing", True)
        with ext.enter("child"), self.assertRaisesRegex(BasisError, "WRONG_OR_UNREGISTERED_PARENT"):
            lineage.registered_extension_parent(Path("."), {"child": {}}, {"child": {}}, {"child": {}}, "child", True)
        with self.assertRaisesRegex(BasisError, "PARENT_CONTRACT_SCOPE"):
            lineage.registered_extension_parent(Path("."), {"p": {"accepted_scope": "original"}}, {"p": {}},
                                  {"p": {"accepted_scope": "broader"}}, "p", True)

    def test_legacy_public_dispatch_never_imports_extension_or_opens_a_second_evidence_stream(self):
        import builtins
        from unittest.mock import Mock
        original = builtins.__import__
        def no_extension(name, *args, **kwargs):
            if name == "asset_extension_context_r12":
                raise AssertionError("old public entry attempted to import the extension")
            return original(name, *args, **kwargs)
        spec = {"schema": ext.prior.SPEC_SCHEMA}
        ref = {"path": "work/session/R12-20261119/main/lower_kernel_current_environment02.json", "sha256": "a" * 64}
        root, contract = Path("."), {"asset_id":"previous"}
        old_build = Mock(return_value="old issuance")
        old_load = Mock(return_value="old reuse")
        with patch("builtins.__import__", side_effect=no_extension), patch.object(ext.prior, "build_context", old_build), \
             patch.object(ext.prior, "load_context", old_load), patch.object(ext.prior, "read_project_evidence", side_effect=AssertionError("double read")):
            self.assertEqual(lineage.reconstruct_context(root, contract, spec), "old issuance")
            self.assertEqual(lineage.load_asset_context(root, contract, ref), "old reuse")
            old_build.assert_called_once_with(root, contract, spec)
            old_load.assert_called_once_with(root, contract, ref)

    def test_recorded_parent_still_requires_current_snapshot_and_live_public_review(self):
        contract = {"accepted_scope": "scope"}
        key = ext.canonical_hash(contract)
        envref = {"path": "test", "sha256": "0" * 64}
        req = {"A": {"asset_id": "A", "profile": ext.semantics.PROFILE, "contract_sha256": key, "accepted_scope": "scope"}}
        cert = {"A": {"acceptance": envref}}
        approval = {"schema": ext.lineage_reads.CERTIFICATE_SCHEMA, "asset_id": "A", "contract_sha256": key,
                    "environment_evidence": envref, "main_event_id": 1, "snapshot_sha256": "snap"}
        tree = {"complete_required_ancestor_acceptance": True, "whole_environment_qualified": False, "fresh_kernel_replay": False}
        value = {"asset_id":"A","contract_sha256":key,"environment":{"snapshot_sha256":"snap","dependency_tree":tree},
                 "snapshot":{"snapshot_sha256":"stale"},"specification":{"schema":ext.prior.SPEC_SCHEMA}}
        with patch.object(ext.lineage_reads, "protected_json", return_value=approval), patch.object(ext.prior, "read_project_evidence", return_value=value):
            with self.assertRaisesRegex(BasisError, "PARENT_SNAPSHOT"):
                lineage.registered_extension_parent(Path("."), {"A":contract}, cert, req, "A", True)
            value["snapshot"]["snapshot_sha256"] = "snap"
            with patch.object(lineage, "validate_certificate", return_value={"status":"INVALID_OR_STALE_V2","reasons":["bad"]}):
                with self.assertRaisesRegex(BasisError, "PARENT_CURRENT_ACCEPTANCE"):
                    lineage.registered_extension_parent(Path("."), {"A":contract}, cert, req, "A", True)

    def test_persisted_pair_rows_are_already_the_exact_wire_type(self):
        evidence = ext.qualified_pair_rows({("b", "M"), ("a", "Z"), ("a", "L")})
        self.assertEqual(evidence, [["a", "L"], ["a", "Z"], ["b", "M"]])
        self.assertEqual(json.loads(json.dumps(evidence)), evidence)

    def test_qualified_ancestor_pairs_do_not_collapse_names(self):
        nodes = {0: (("root", "A"), [1, 2]), 1: (("helper", "B"), []), 2: (("helper", "C"), [])}
        self.assertEqual(ext.closure(nodes, [0]), {("root", "A"), ("helper", "B"), ("helper", "C")})
        nodes[2][1].append(12)
        with self.assertRaisesRegex(BasisError, "MISSING_ARCHIVE_ANCESTOR"):
            ext.closure(nodes, [0])

    def test_reuse_rehashes_protected_record_before_decoding(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            private = root / "work/session/R12-20261119/main/verified_extensions/new-evidence.json"
            private.parent.mkdir(parents=True)
            private.write_text("{}", encoding="utf8")
            ref = {"path": private.relative_to(root).as_posix(), "bytes": 2, "sha256": "0" * 64}
            with self.assertRaisesRegex(BasisError, "RECORD_REFERENCE_CHANGED"):
                ext.load_context(root, {}, ref)
            ref["sha256"] = ext.kernel.sha_bytes(private.read_bytes())
            with self.assertRaisesRegex(BasisError, "EXPLICIT_CUMULATIVE_ENVIRONMENT_REQUIRED"):
                ext.load_context(root, {}, ref)
            ref["path"] = "outside/private.json"
            with self.assertRaisesRegex(BasisError, "PROTECTED_EXTENSION_REFERENCE"):
                ext.load_context(root, {}, ref)

    def test_original_archive_must_be_checked_and_complete(self):
        header = {"record": "header", "mode": "REPLAY", "trust_level": 0}
        module = {"record": "module", "id": 1, "module": "M"}
        values = [0, "d", [], 1, "theorem", [], [], [], 0, 0, 0, 0, True, None, True, True, True]
        decl = {"record": "declaration", "values": values}
        footer = {"record": "footer", "complete": True, "fresh_kernel_replay": True, "declaration_count": 1, "module_count": 1}
        def read(root, records):
            p = root / "raw"
            raw = b"".join(b"FPG_ANCESTOR_COMPACT_V1 " + json.dumps(r).encode() + b"\n" for r in records)
            p.write_bytes(raw)
            return ext.archive_graph(root, {"original_kernel_stdout": {"path": p.name, "sha256": ext.kernel.sha_bytes(raw)}})
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(read(root, [header,module,decl,footer])[1], {("d", "M"):0})
            with self.assertRaisesRegex(BasisError, "UNCHECKED_ARCHIVE_ROW"):
                read(root, [header,module,dict(decl, values=values[:-1]+[False]),footer])
            with self.assertRaisesRegex(BasisError, "ARCHIVE_REPLAY"):
                read(root, [dict(header, trust_level=1025),module,decl,footer])
            with self.assertRaisesRegex(BasisError, "TRAILING_ARCHIVE_DATA"):
                read(root, [header,module,decl,footer,module])


if __name__ == "__main__":
    unittest.main()
