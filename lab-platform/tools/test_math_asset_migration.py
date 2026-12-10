"""Focused byte-preservation and navigation tests; never call Lean or coordinator."""
from __future__ import annotations
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import math_asset_migration as m

class MigrationTests(unittest.TestCase):
    def setUp(self):
        base=os.environ.get("FPG_MIGRATION_TEST_ROOT")
        if base:Path(base).mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=base)
        self.root=Path(self.temp.name)/"repo";self.candidate=Path(self.temp.name)/"candidate"
        self.put(self.root,"FinitePGroups.lean",b"import FinitePGroups.A\n")
        self.put(self.root,"FinitePGroups/A.lean",b"theorem a : True := True.intro\n")
        self.put(self.root,"docs/registry/theorems.jsonl",b'{"theorem_id":"A"}\n')
        self.put(self.root,"docs/LITERATURE_LEDGER.jsonl",b'{"claim_id":"LIT-A"}\n')
        self.put(self.root,"work/program/LF00/original.md",b"Original concrete natural proof.\n")
        note=b"# Concrete proof\n\n[Original](../work/program/LF00/original.md)\n"
        self.put(self.candidate,"FinitePGroups/A.proof.md",note)
        self.plan={"schema":"MATH_ASSET_MIGRATION_PLAN_V1","mathematical_status_changes":[],"new_canonical_ids":[],
          "protected_sources":[m.bind(self.root,p) for p in sorted(m.protected_names(self.root))],
          "evidence_sources":[m.bind(self.root,"work/program/LF00/original.md")],
          "targets":[{"install_to":"FinitePGroups/A.proof.md","candidate_path":"FinitePGroups/A.proof.md",
                      "bytes":len(note),"sha256":m.sha256(note),"expected_before_sha256":None}],
          "verbatim_relocations":[]}
    def tearDown(self):self.temp.cleanup()
    def put(self,base,path,raw):
        target=base/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    def check(self,plan=None,installed=False):
        return m.validate_plan(self.root,plan or self.plan,candidate_root=self.candidate,installed=installed)
    def bad(self,reason,plan=None):
        with self.assertRaisesRegex(m.MigrationError,reason):self.check(plan)
    def rebind_target(self):
        entry=self.plan["targets"][0];raw=(self.candidate/entry["candidate_path"]).read_bytes()
        entry.update(bytes=len(raw),sha256=m.sha256(raw))

    def test_candidate_preserves_original_and_has_no_truth_claim(self):
        result=self.check()
        self.assertEqual(result["status"],"PASS")
        self.assertEqual(result["discharged_obligations"],[])
        self.assertFalse((self.root/"FinitePGroups/A.proof.md").exists())
    def test_installed_exact_bytes(self):
        entry=self.plan["targets"][0]
        self.put(self.root,entry["install_to"],(self.candidate/entry["candidate_path"]).read_bytes())
        self.assertEqual(self.check(installed=True)["phase"],"INSTALLED_BYTES_VERIFIED")
    def test_current_parent_changed(self):
        self.put(self.root,"FinitePGroups/A.lean",b"theorem changed : True := True.intro\n")
        self.bad("SOURCE_BYTES_CHANGED")
    def test_new_lean_not_silently_omitted(self):
        self.put(self.root,"FinitePGroups/B.lean",b"def b := 1\n")
        self.bad("PROTECTED_MATH_SOURCE_SET_MISMATCH")
    def test_canonical_original_changed(self):
        self.put(self.root,"docs/registry/theorems.jsonl",b'{"theorem_id":"WRONG"}\n')
        self.bad("SOURCE_BYTES_CHANGED")
    def test_original_proof_changed(self):
        self.put(self.root,"work/program/LF00/original.md",b"Changed historical original.\n")
        self.bad("SOURCE_BYTES_CHANGED")
    def test_duplicate_protected_source_rejected(self):
        self.plan["protected_sources"].append(self.plan["protected_sources"][0])
        self.bad("PROTECTED_MATH_SOURCE_SET_MISMATCH")
    def test_no_new_canonical_id(self):
        self.plan["new_canonical_ids"]=["FAKE"]
        self.bad("MIGRATION_CANNOT_CERTIFY_OR_CREATE_IDS")
    def test_no_paid_flag(self):
        self.plan["mathematical_status_changes"]=[{"id":"A","status":"PROVED"}]
        self.bad("MIGRATION_CANNOT_CERTIFY_OR_CREATE_IDS")
    def test_no_lean_rewrite(self):
        self.plan["targets"][0]["install_to"]="FinitePGroups/A.lean"
        self.bad("TARGET_OUTSIDE_DOCUMENTATION_SLICE")
    def test_no_registry_mutation(self):
        self.plan["targets"][0]["install_to"]="docs/registry/theorems.jsonl"
        self.bad("TARGET_OUTSIDE_DOCUMENTATION_SLICE")
    def test_no_case_alias(self):
        entry=copy.deepcopy(self.plan["targets"][0]);entry["install_to"]="FinitePGroups/a.proof.md"
        self.plan["targets"].append(entry)
        self.bad("DUPLICATE_OR_CASE_ALIAS_TARGET")
    def test_wrong_candidate_bytes(self):
        self.put(self.candidate,"FinitePGroups/A.proof.md",b"Changed candidate")
        self.bad("TARGET_BYTES_MISMATCH")
    def test_racing_existing_note_not_overwritten(self):
        self.put(self.root,"FinitePGroups/A.proof.md",b"Another author's note")
        self.bad("TARGET_BASELINE_CHANGED")
    def test_broken_local_link(self):
        self.put(self.candidate,"FinitePGroups/A.proof.md",b"[Missing](Missing.lean)\n")
        self.rebind_target();self.bad("BROKEN_DOCUMENT_LINK")
    def test_proposed_crosslink_is_allowed(self):
        raw=b"[Other](B.proof.md)\n";self.put(self.candidate,"FinitePGroups/A.proof.md",raw);self.rebind_target()
        other=b"Concrete second note\n";self.put(self.candidate,"FinitePGroups/B.proof.md",other)
        self.plan["targets"].append({"install_to":"FinitePGroups/B.proof.md","candidate_path":"FinitePGroups/B.proof.md",
            "bytes":len(other),"sha256":m.sha256(other),"expected_before_sha256":None})
        self.assertEqual(self.check()["status"],"PASS")
    def test_escaped_document_link(self):
        self.put(self.candidate,"FinitePGroups/A.proof.md",b"[Escape](../../outside.md)\n")
        self.rebind_target();self.bad("DOCUMENT_LINK_ESCAPES_ROOT")
    def test_encoded_escaped_document_link(self):
        self.put(self.candidate,"FinitePGroups/A.proof.md",b"[Escape](%2e%2e/%2e%2e/outside.md)\n")
        self.rebind_target();self.bad("DOCUMENT_LINK_ESCAPES_ROOT")
    def test_sensitive_reference_rejected_before_content(self):
        with patch.object(Path,"open",side_effect=AssertionError("content must not be read")):
            with self.assertRaisesRegex(m.MigrationError,"SENSITIVE_PATH"):
                m.bind(self.root,"work/session/another/worker_lease.json")
    def test_runtime_traversal_rejected(self):
        for name in [".coord/state.sqlite","../outside","work/a/../../outside","C:/outside","work\\secret.txt"]:
            with self.subTest(name=name), self.assertRaises(m.MigrationError):
                m.relative_path(name)
    def test_verbatim_relocation(self):
        original=(self.root/"work/program/LF00/original.md").read_bytes()
        self.put(self.candidate,"FinitePGroups/A.proof.md",b"# Exact relocation\n\n"+original);self.rebind_target()
        self.plan["verbatim_relocations"]=[{"original":m.bind(self.root,"work/program/LF00/original.md"),
                                          "install_to":"FinitePGroups/A.proof.md"}]
        self.assertEqual(self.check()["status"],"PASS")
    def test_rewritten_historical_proof_rejected(self):
        self.plan["verbatim_relocations"]=[{"original":m.bind(self.root,"work/program/LF00/original.md"),
                                          "install_to":"FinitePGroups/A.proof.md"}]
        self.bad("VERBATIM_ORIGINAL_NOT_PRESERVED")
    def test_malformed_binding(self):
        self.plan["protected_sources"][0]["sha256"]="truncated"
        self.bad("MALFORMED_BYTE_BINDING")
    def test_unknown_schema(self):
        self.plan["schema"]="MATH_STATUS_DB_V1";self.bad("MIGRATION_SCHEMA")
    def test_selected_canonical_fields_are_preserved(self):
        row={"source_literal":"Article source, p.4","root_debt":"Unproved exact premise",
             "counterexample":"C4 rejects surjectivity","proof_status":"VERIFIED","lease_token":"do not copy"}
        fields=m.source_contract_fields(row)
        self.assertEqual(fields["root_debt"],row["root_debt"])
        self.assertEqual(fields["counterexample"],row["counterexample"])
        self.assertNotIn("proof_status",fields);self.assertNotIn("lease_token",fields)

class EnrichmentTests(unittest.TestCase):
    def test_duplicate_ids_notes_and_sources_do_not_become_truth(self):
        index={"canonical_id_index":{"A":["r1","r2"]},"modules":[
            {"module":"FinitePGroups.A","canonical_record_keys":[],"proof_note":{"path":"FinitePGroups/A.proof.md"}}],
            "canonical_records":[{"canonical_id":"A","record_key":"r1","ledger_path":"docs/registry/objects.jsonl","modules":[],
                                  "original_status_fields":[{"value":"FORMAL_UNPAID"}]},
                                 {"canonical_id":"A","record_key":"r2","ledger_path":"docs/registry/objects.jsonl","modules":[],
                                  "original_status_fields":[{"value":"REFUTED"}]}]}
        raw={"FinitePGroups/A.proof.md":b"[ASSET:A]\n[ASSET:PROPOSED-UNREGISTERED]\n"}
        before=copy.deepcopy(index["canonical_records"])
        m.enrich_navigation(index,raw,{"FinitePGroups/A.proof.md":{"sha256":"a"*64}})
        self.assertEqual(index["canonical_id_index"],{"A":["r1","r2"]})
        self.assertEqual(index["modules"][0]["canonical_record_keys"],["r1","r2"])
        self.assertEqual(index["modules"][0]["proof_note"]["unregistered_historical_label_mentions"],["PROPOSED-UNREGISTERED"])
        self.assertFalse(index["modules"][0]["proof_note"]["complete_natural_proof_verified"])
        self.assertEqual([r["original_status_fields"] for r in index["canonical_records"]],
                         [r["original_status_fields"] for r in before])
        self.assertEqual(index["migration_navigation"]["discharged_obligations"],[])
    def test_historical_44_does_not_include_scalar(self):
        records=[{"canonical_id":cid,"record_key":cid,"ledger_path":"docs/registry/theorems.jsonl","modules":[]}
                 for cid in ["THESIS-L1.1","EXT-WEN1-TH11","EXT-R6-SCALAR-RADICAL-PROJECTION"]]
        index={"canonical_id_index":{r["canonical_id"]:[r["record_key"]] for r in records},
               "canonical_records":records,"modules":[]}
        m.enrich_navigation(index,{}, {})
        self.assertEqual(index["migration_navigation"]["historical_thesis_source_record_keys"],["THESIS-L1.1","EXT-WEN1-TH11"])
        self.assertTrue(all(not s["original_page_reverified"] for s in index["migration_navigation"]["source_catalog"]))


class DocumentationNavigationTests(unittest.TestCase):
    def test_relation_label_is_not_an_original_statement(self):
        self.assertFalse(m.has_source_statement({"source_contract_fields":{"source_relation":"PARTIAL_SUPPORT","proof_scope":"CONDITIONAL"}}))
        self.assertTrue(m.has_source_statement({"source_contract_fields":{"source_literal":"article/source.tex:L1-L2"}}))
    def test_selected_original_and_appendix_are_queryable_without_new_ids(self):
        import math_asset_index as nav
        empty={k:[] for k in ["canonical_records","modules","registered_fqns","additional_registered_fqn_texts","lexical_declaration_candidates","source_roles"]}
        empty["migration_navigation"]={"source_document_navigation":{"selected_documents":[{"path":"work/source.pdf","recorded_source_ids":[],"headings":[]}],
            "historical_exact_appendices":{"sources":[{"id":"G01","source_path":"work/original.md","appendix_path":"work/copy.md"}]}}}
        self.assertEqual(nav.lookup(empty,"work/source.pdf")["results"][0]["kind"],"selected_historical_source")
        self.assertEqual(nav.lookup(empty,"G01")["results"][0]["kind"],"historical_exact_appendix")

    def setUp(self):
        import math_asset_index as navigation
        self.navigation=navigation
        self.patchers=[patch.object(m,"NATURAL_DOCUMENT_PATHS",()),patch.object(m,"PDF_DOCUMENT_PATHS",())]
        for p in self.patchers:p.start()
    def tearDown(self):
        for p in reversed(self.patchers):p.stop()
    def fixture(self,text=None,root_module=False,note=True):
        text=text or "import Mathlib\nnamespace FPG\nvariable (n : Nat)\ntheorem concrete : n = n := by rfl\nend FPG\n"
        module="FinitePGroups" if root_module else "FinitePGroups.A"
        path=module.replace(".","/")+".lean"
        imports,ds=self.navigation.lexical_module(text,module,path)
        note_path=path[:-5]+".proof.md"
        raw={path:text.encode()}
        if note:raw[note_path]=(m.SOURCE_DEBT_MARKER+"\n").encode()
        record={"module":module,"path":path,"source_sha256":m.sha256(raw[path]),"source_bytes":len(raw[path]),
            "imports":imports,"parents":[],"consumers":[],"external_imports":imports,"canonical_record_keys":[],
            "registered_fqn_texts":[],"lexical_declaration_count":len(ds),"root_qualification":"IN_ROOT_IMPORT_CLOSURE",
            "proof_note":{"path":note_path,"sha256":None,"state":"PRESENT_UNREVIEWED" if note else "DEBT_MISSING"}}
        index={"modules":[record],"canonical_records":[],"canonical_id_index":{},"lexical_declaration_candidates":ds,"migration_navigation":{}}
        bindings={p:{"path":p,"bytes":len(b),"sha256":m.sha256(b)} for p,b in raw.items()}
        m.add_documentation_navigation(index,raw,bindings,self.navigation.strip_lean_comments_and_strings,[])
        if ds and note:raw[note_path]=m.render_module_debt_note(index,record)
        raw[m.TREE_SOURCE_MAP]=m.render_tree_source_map(index)
        raw[m.SOURCE_MATERIAL_MAP]=m.render_source_material_map(index)
        return index,raw,record
    def test_complete_specific_navigation_not_proof_payment(self):
        index,raw,record=self.fixture()
        result=m.validate_documentation(index,raw)
        self.assertEqual(result["status"],"PASS")
        self.assertEqual(result["discharged_mathematical_obligations"],[])
        page=raw[record["proof_note"]["path"]].decode()
        self.assertIn("FPG.concrete",page)
        self.assertIn("variable (n : Nat)",page)
        self.assertIn(record["source_sha256"],page)
        self.assertNotIn("by rfl",index["lexical_declaration_candidates"][0]["source_header"]["text"])
    def test_source_change_invalidates_rendered_debt_page(self):
        index,raw,record=self.fixture()
        record["source_sha256"]="f"*64
        with self.assertRaisesRegex(m.MigrationError,"DERIVED_DOCUMENTATION_STALE"):m.validate_documentation(index,raw)
    def test_missing_specific_math_page_rejected(self):
        index,raw,record=self.fixture();del raw[record["proof_note"]["path"]]
        with self.assertRaisesRegex(m.MigrationError,"ADJACENT_ENTRY_MISSING"):m.validate_documentation(index,raw)
    def test_generic_nonmarker_page_cannot_fake_coverage(self):
        index,raw,record=self.fixture()
        raw[record["proof_note"]["path"]]=b"# proof later\n"
        record["documentation"]["note_kind"]="EXISTING_NATURAL_NOTE_NOT_AUTOMATICALLY_CERTIFIED"
        with self.assertRaisesRegex(m.MigrationError,"UNCLASSIFIED_ADJACENT_NOTE"):m.validate_documentation(index,raw)
    def test_preserved_natural_note_and_source_both_bound(self):
        index,raw,record=self.fixture();path=record["proof_note"]["path"]
        original={path:{"note_sha256":m.sha256(raw[path]),"source_path":record["path"],"source_sha256":record["source_sha256"]}}
        with patch.object(m,"PRESERVED_NOTE_BINDINGS",original):
            self.assertEqual(m.validate_documentation(index,raw)["status"],"PASS")
            record["source_sha256"]="e"*64
            with self.assertRaisesRegex(m.MigrationError,"PRESERVED_NATURAL_NOTE_OR_SOURCE_CHANGED"):m.validate_documentation(index,raw)
    def test_import_aggregator_has_no_fabricated_proof_obligation(self):
        index,raw,record=self.fixture("import FinitePGroups.A\n",root_module=True,note=False)
        self.assertEqual(record["documentation"]["role"],"IMPORT_AGGREGATOR_NO_INDEPENDENT_STATEMENT")
        self.assertEqual(record["documentation"]["specific_unpaid_details"],[])
        self.assertEqual(m.validate_documentation(index,raw)["status"],"PASS")
    def test_check_commands_not_misclassified_as_pure_imports(self):
        index,raw,record=self.fixture("import Mathlib\n#check Nat.add\n",note=False)
        self.assertEqual(record["documentation"]["role"],"COMMAND_SOURCE_WITHOUT_LEXICAL_DECLARATIONS")
    def test_binder_default_assignment_not_outer_body_boundary(self):
        text="theorem t (n : Nat := 2) : n = n := by rfl\n"
        h=m.source_header_span(text,1,2,self.navigation.strip_lean_comments_and_strings)
        self.assertEqual(h["text"],"theorem t (n : Nat := 2) : n = n")
        self.assertFalse(h["complete_elaborated_type"])
    def test_comments_and_strings_do_not_terminate_header(self):
        text='theorem t /- := where /- nested -/ -/ : "where := " = "where := " := by rfl\n'
        h=m.source_header_span(text,1,2,self.navigation.strip_lean_comments_and_strings)
        self.assertTrue(h["text"].endswith('= "where := "'))
        self.assertNotIn("by rfl",h["text"])
    def test_fenced_original_links_are_not_followed(self):
        text="~~~text\n[historical prose](../../outside)\n~~~\n[actual](A.lean)\n"
        self.assertNotIn("historical prose",m.active_markdown_text(text))
        self.assertIn("[actual](A.lean)",m.active_markdown_text(text))
    def test_namespace_scope_does_not_capture_indented_proof_body(self):
        text="namespace A\n  theorem t : True := by\n    trivial\nend A\n"
        items=m.source_scope_material(text,self.navigation.strip_lean_comments_and_strings)
        self.assertEqual(items[0]["text"],"namespace A")
        self.assertTrue(all("trivial" not in x["text"] for x in items))
    def appendix_fixture(self):
        manifest="work/original/manifest.json";spec="work/original/spec.json"
        raw={spec:b"{}", "work/original/a.md":b"proof A", "work/appendix/a.md":b"proof A",
             "work/original/b.md":b"corrected boundary", "work/appendix/b.md":b"corrected boundary"}
        sources=[]
        for letter,kind,scope in [("a","STRICT_PROOF","Only section 1."),("b","CORRECTED_SCOPE","Old failed inference retained.")]:
            p="work/original/"+letter+".md";q="work/appendix/"+letter+".md"
            sources.append({"id":letter,"source_path":p,"appendix_path":q,"bytes":len(raw[p]),"sha256":m.sha256(raw[p]),
                            "kind":kind,"scope":scope,"group":"one","byte_identical":True})
        value={"sources":sources,"volumes":[],"spec_path":spec,"spec_sha256":m.sha256(raw[spec]),
               "proof_kind":"NONE","discharged_obligations":[]}
        import json
        raw[manifest]=json.dumps(value,sort_keys=True).encode()
        bindings={p:{"path":p,"bytes":len(b),"sha256":m.sha256(b)} for p,b in raw.items()}
        return manifest,raw,bindings,tuple(sorted(set(raw)-{manifest})),value
    def test_appendix_negative_and_corrected_scopes_preserved(self):
        manifest,raw,bindings,paths,value=self.appendix_fixture()
        with patch.object(m,"APPENDIX_MANIFEST",manifest),patch.object(m,"APPENDIX_MANIFEST_SHA256",m.sha256(raw[manifest])),patch.object(m,"APPENDIX_BOUND_PATHS",paths):
            result=m.appendix_navigation(raw,bindings)
            self.assertEqual(result["sources"],value["sources"])
            self.assertEqual(result["original_discharged_obligations"],[])
            self.assertEqual(result["sources"][1]["kind"],"CORRECTED_SCOPE")
    def test_appendix_changed_original_or_copy_rejected(self):
        manifest,raw,bindings,paths,_=self.appendix_fixture()
        with patch.object(m,"APPENDIX_MANIFEST",manifest),patch.object(m,"APPENDIX_MANIFEST_SHA256",m.sha256(raw[manifest])),patch.object(m,"APPENDIX_BOUND_PATHS",paths):
            raw["work/appendix/a.md"]=b"altered"
            with self.assertRaisesRegex(m.MigrationError,"APPENDIX_BYTE_BINDING_MISMATCH"):m.appendix_navigation(raw,bindings)
    def test_appendix_rewritten_scope_cannot_relabel_old_error(self):
        manifest,raw,bindings,paths,_=self.appendix_fixture();original_sha=m.sha256(raw[manifest])
        raw[manifest]=raw[manifest].replace(b"CORRECTED_SCOPE",b"STRICT_PROOF")
        with patch.object(m,"APPENDIX_MANIFEST",manifest),patch.object(m,"APPENDIX_MANIFEST_SHA256",original_sha),patch.object(m,"APPENDIX_BOUND_PATHS",paths):
            with self.assertRaisesRegex(m.MigrationError,"ORIGINAL_APPENDIX_MANIFEST_CHANGED"):m.appendix_navigation(raw,bindings)

if __name__=="__main__":unittest.main()
