"""Bounded lineage contracts with synthetic bytes; never a Lean execution."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

import theorem_tree_lineage as lineage
import lineage_evidence as lineage_reads
import arch2_replay_settlement as io
import fresh_full_tree as tree


class LineageContracts(unittest.TestCase):
    def setUp(self):
        base=Path(os.environ["R11_TEST_TMP_ROOT"]).resolve();base.mkdir(parents=True,exist_ok=True)
        self.tmp=tempfile.TemporaryDirectory(prefix="lineage-",dir=base);self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.module="FinitePGroups.Example"
        self.source=self.write("FinitePGroups/Example.lean",b"theorem root : True := True.intro\n")
        self.roots=[self.write(p,b"synthetic fixed input\n") for p in lineage.ROOT_INPUTS]
        old=self.write("work/r7fb/fixture/Example.olean",b"SYNTHETIC_NOT_A_LEAN_ARTIFACT")
        self.current=self.write(".lake/build/lib/lean/FinitePGroups/Example.olean",b"SYNTHETIC_NOT_A_LEAN_ARTIFACT")
        outputs={p:{"status":"ABSENT","binding":None} for p in lineage.PARTS}
        outputs["olean"]={"status":"OBSERVED","binding":old}
        self.groups={self.module:{"outputs":outputs}}
        self.observed={"errors":[],"modules":self.groups,
            "selected_import_artifacts_deduplicated":[],"selected_libraries_deduplicated":[]}
        self.contract={"modules":[self.module],"declarations":["Example.root"],
                       "critical_declarations":["Example.dep"]}
        self.history={"inputs":{"sources":[{"module":self.module,**self.source}],"files":self.roots,
                        "toolchain":{"tools":{}}},
            "descriptor":{"declaration_origins":{"Example.root":self.module},
                          "local_output_groups_sha256":io.digest(self.groups),
                          "selected_external_artifacts":[],"selected_libraries":[]},
            "output":{"modules":self.groups},"locator":"work/r7fb/fixture"}
        self.local=None

    def write(self,path,raw):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        return lineage.stream_ref(self.root,p)

    def reuse(self):
        with patch.object(tree,"observe_tree_outputs",return_value=deepcopy(self.observed)):
            return lineage.current_local_reuse(self.root,self.contract,self.history)

    def test_current_same_bytes_reuse_preserves_original_identity(self):
        actual=self.reuse()
        self.assertEqual(actual["scope"],[self.module])
        self.assertEqual(actual["artifacts"][self.module],[self.current])
        self.assertNotEqual(actual["artifact_reuse"][0]["historical"]["path"],
                            actual["artifact_reuse"][0]["current"]["path"])

    def test_controller_only_change_does_not_invalidate_mathematical_reuse(self):
        before=self.reuse()
        self.write("tools/coordinator/build_resources.py",b"new independent controller code")
        self.assertEqual(before,self.reuse())

    def test_source_artifact_root_or_absent_part_change_invalidates(self):
        targets=(("FinitePGroups/Example.lean",b"theorem root : False := by contradiction\n"),
                 (self.current["path"],b"DIFFERENT_ARTIFACT"),
                 ("lean-toolchain",b"different pinned kernel"),
                 (".lake/build/lib/lean/FinitePGroups/Example.olean.private",b"unexpected private part"))
        for path,raw in targets:
            p=self.root/path;old=p.read_bytes() if p.exists() else None
            self.write(path,raw)
            with self.subTest(path=path),self.assertRaises(ValueError):self.reuse()
            if old is None:p.unlink()
            else:p.write_bytes(old)

    def kernel_fixture(self):
        local=self.reuse()
        decls={}
        for name,parents in (("Example.root",["Example.dep"]),("Example.dep",[])):
            decls[name]={"declaring_module":self.module,"kind":"theorem",
                "type_dependencies":[],"body_dependencies":parents,"structural_dependencies":[],
                "body_status":"PRESENT","type_checked":True,"body_checked":True,"structural_checked":True,
                "name_components":name.split(".")}
        observation={name:{**row,"name_components":[["s",p] for p in row["name_components"]],
                          "declaration_kind":row["kind"],
                          "dependencies":row["type_dependencies"]+row["body_dependencies"]}
                     for name,row in decls.items()}
        dependency=self.write(lineage.MAIN+"fixture_dependency.json",b'{"synthetic":true}\n')
        self.result={"schema":"BOUNDED_ANCESTOR_KERNEL_VALIDATED_V1",
            "requested_roots":["Example.dep","Example.root"],"declarations":decls,
            "artifacts_by_module":local["artifacts"],
            "current_inputs":{"root_inputs":local["root_inputs"],"module_sources":{self.module:self.source},
                              "toolchain_artifacts":[],"dependency_observation":self.write(
                                  lineage.MAIN+"fixture_replay_after.json",
                                  b'{"schema":"BOUNDED_ANCESTOR_KERNEL_INPUTS_V1","synthetic":true}\n')},
            "actual_build":{"synthetic_composition_only":True},
            "fresh_kernel_replay":True,"complete_required_ancestor_acceptance":True,
            "scope":"EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE","imported_extras_paid":False}
        self.specification={"ancestor_kernel":self.write(lineage.MAIN+"fixture_kernel.json",b'{"synthetic":true}\n'),
                            "dependency_applicability":dependency}
        self.inspection={"observation":{"declarations":observation}}
        self.local=local

    def consume_kernel(self):
        module=types.ModuleType("ancestor_kernel")
        def consume(root,reference):
            self.assertEqual(reference,self.specification["ancestor_kernel"])
            return deepcopy(self.result)
        module.validate_result=consume
        with patch.dict("sys.modules",{"ancestor_kernel":module}), \
             patch.object(lineage_reads,"dependency_applicability",return_value={"packages":{},"synthetic":True}):
            return lineage._current_kernel(self.root,self.contract,self.specification,
                                           self.history,self.local,self.inspection)

    def test_only_actual_validator_result_and_exact_requested_closure_consumed(self):
        self.kernel_fixture()
        result,paid,external,application=self.consume_kernel()
        self.assertEqual(paid,["Example.dep","Example.root"])
        self.assertEqual(external,{})
        self.assertEqual(result["requested_roots"],["Example.dep","Example.root"])

    def test_missing_ancestor_or_unpaid_original_check_refuses(self):
        self.kernel_fixture()
        for mutate in (
            lambda r:r["declarations"].pop("Example.dep"),
            lambda r:r["declarations"]["Example.root"].update(body_checked=False),
            lambda r:r.update(fresh_kernel_replay=False),
            lambda r:r.update(complete_required_ancestor_acceptance=False),
            lambda r:r.update(imported_extras_paid=True),
            lambda r:r["requested_roots"].pop()):
            old=deepcopy(self.result);mutate(self.result)
            with self.subTest(result=self.result.keys()),self.assertRaises((ValueError,KeyError)):
                self.consume_kernel()
            self.result=old

    def test_body_type_origin_and_artifact_substitution_refuse(self):
        self.kernel_fixture()
        mutators=(
            lambda r:r["declarations"]["Example.root"].update(body_dependencies=[]),
            lambda r:r["declarations"]["Example.root"].update(type_dependencies=["Example.dep"]),
            lambda r:r["declarations"]["Example.root"].update(declaring_module="Wrong"),
            lambda r:r["artifacts_by_module"][self.module][0].update(sha256="0"*64))
        for mutate in mutators:
            old=deepcopy(self.result);mutate(self.result)
            with self.assertRaises(ValueError):self.consume_kernel()
            self.result=old

    def test_external_selected_byte_binding_is_not_a_blanket_baseline(self):
        ref=self.write(".lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Fixture.olean",b"fixture external")
        self.history["descriptor"]["selected_external_artifacts"]=[{
            "selection":{"module":"Mathlib.Fixture","path":str(self.root/ref["path"]),"group":0,"index":0},
            "binding":ref}]
        out=lineage.current_external_reuse(self.root,self.history,{"Mathlib.Fixture"},{"Mathlib.Fixture":[ref]})
        self.assertEqual(out["Mathlib.Fixture"]["mapped_artifacts"],[ref])
        self.assertTrue(out["Mathlib.Fixture"]["historical_package_production"])
        with self.assertRaisesRegex(ValueError,"REQUIRED_EXTERNAL_ARTIFACT_NOT_IN_ORIGINAL_SETUP"):
            lineage.current_external_reuse(self.root,self.history,{"Mathlib.Unpaid"},{"Mathlib.Unpaid":[ref]})
        (self.root/ref["path"]).write_bytes(b"changed same selected part")
        with self.assertRaisesRegex(ValueError,"REQUIRED_EXTERNAL_ARTIFACT_CHANGED"):
            lineage.current_external_reuse(self.root,self.history,{"Mathlib.Fixture"},{"Mathlib.Fixture":[ref]})

    def test_package_ir_is_preserved_separately_from_mapped_olean(self):
        ole=self.write(".lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Fixture.olean",b"mapped")
        ir=self.write(".lake/packages/mathlib/.lake/build/ir/Mathlib/Fixture.ir",b"historical ir")
        self.history["descriptor"]["selected_external_artifacts"]=[
            {"selection":{"module":"Mathlib.Fixture","path":str(self.root/ref["path"]),"group":i,"index":0},
             "binding":ref} for i,ref in enumerate((ole,ir))]
        out=lineage.current_external_reuse(self.root,self.history,{"Mathlib.Fixture"},{"Mathlib.Fixture":[ole]})
        self.assertEqual(out["Mathlib.Fixture"]["mapped_artifacts"],[ole])
        self.assertEqual(out["Mathlib.Fixture"]["historical_non_kernel_observations"][0]["binding"],ir)
        self.assertFalse(out["Mathlib.Fixture"]["current_ir_or_library_qualification"])

    def test_core_requires_current_pinned_origin_without_inventing_old_package_scope(self):
        directory=self.root/"toolchain"
        lean=self.write("toolchain/bin/lean.exe",b"synthetic pinned binary")
        source=self.write("toolchain/src/lean/Init/Prelude.lean",b"synthetic core source")
        ole=self.write("toolchain/lib/lean/Init/Prelude.olean",b"synthetic core artifact")
        self.history["inputs"]["toolchain"]["tools"]["lean"]={**lean,"path":str(directory/"bin/lean.exe")}
        out=lineage.current_external_reuse(self.root,self.history,{"Init.Prelude"},{"Init.Prelude":[ole]},
                                           module_sources={"Init.Prelude":source})
        self.assertEqual(out["Init.Prelude"]["provenance"],"NEW_CURRENT_PINNED_CORE_REPLAY")
        self.assertFalse(out["Init.Prelude"]["historical_package_production"])
        outsider=self.write("untrusted/Init/Prelude.lean",b"synthetic core source")
        with self.assertRaisesRegex(ValueError,"PINNED_CORE_SOURCE_ORIGIN"):
            lineage.current_external_reuse(self.root,self.history,{"Init.Prelude"},{"Init.Prelude":[ole]},
                                           module_sources={"Init.Prelude":outsider})

    def test_native_edge_order_is_ignored_but_duplicate_edges_refuse(self):
        self.kernel_fixture()
        extra=deepcopy(self.result["declarations"]["Example.dep"])
        extra["name_components"]=["Example","helper"]
        self.result["declarations"]["Example.helper"]=extra
        observed=deepcopy(self.inspection["observation"]["declarations"]["Example.dep"])
        observed["name_components"]=[["s","Example"],["s","helper"]]
        self.inspection["observation"]["declarations"]["Example.helper"]=observed
        root=self.inspection["observation"]["declarations"]["Example.root"]
        root["body_dependencies"]=["Example.dep","Example.helper"]
        root["dependencies"]=["Example.dep","Example.helper"]
        self.result["declarations"]["Example.root"]["body_dependencies"]=["Example.helper","Example.dep"]
        self.assertEqual(self.consume_kernel()[1],["Example.dep","Example.helper","Example.root"])
        self.result["declarations"]["Example.root"]["body_dependencies"].append("Example.dep")
        with self.assertRaisesRegex(ValueError,"INSPECTION_KERNEL_FQN_OR_DEPENDENCY_MISMATCH"):
            self.consume_kernel()

    def test_numeric_name_component_is_not_stringified(self):
        self.kernel_fixture()
        self.result["declarations"]["Example.root"]["name_components"]=["Example",1]
        self.inspection["observation"]["declarations"]["Example.root"]["name_components"]=[["s","Example"],["s","1"]]
        with self.assertRaisesRegex(ValueError,"INSPECTION_KERNEL_FQN_OR_DEPENDENCY_MISMATCH"):
            self.consume_kernel()

    def test_new_certificate_dispatch_does_not_waive_legacy_reader(self):
        old=self.write(lineage.MAIN+"old.json",b'{"schema":"MATH_ASSET_ACCEPTANCE_RECORD_V2"}\n')
        new=self.write(lineage.MAIN+"new.json",b'{"schema":"MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1"}\n')
        old.pop("bytes");new.pop("bytes")  # Existing public semantic reference schema.
        self.assertFalse(lineage.is_incremental_certificate(self.root,{"acceptance":old}))
        self.assertTrue(lineage.is_incremental_certificate(self.root,{"acceptance":new}))
        self.assertEqual(lineage.protected_json(self.root,new)["schema"],lineage.CERTIFICATE_SCHEMA)

    def test_supplied_paid_boolean_cannot_replace_reconstructed_evidence(self):
        contract={"asset_id":"Fixture"}
        current={"schema":lineage.EVIDENCE_SCHEMA,"asset_id":"Fixture",
                 "contract_sha256":io.digest(contract),"specification":{"synthetic":True},
                 "snapshot":{"snapshot_sha256":"a"*64},"environment":{"paid":False}}
        modified=deepcopy(current);modified["environment"]["paid"]=True
        ref=self.write(lineage.MAIN+"lineage.json",io.canonical(modified)+b"\n")
        with patch.object(lineage,"reconstruct_context",return_value={"evidence_value":current}):
            with self.assertRaisesRegex(ValueError,"LINEAGE_CURRENT_CONTEXT_CHANGED"):
                lineage.load_asset_context(self.root,contract,ref)


if __name__=="__main__":
    unittest.main()
