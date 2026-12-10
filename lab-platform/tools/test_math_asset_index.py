#!/usr/bin/env python3
"""Focused navigation regressions. All persistent fixtures stay in the owned task directory."""
from __future__ import annotations
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import math_asset_index as index

class AssetNavigationTests(unittest.TestCase):
    def setUp(self):
        index.FIXTURE_BASE.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="case_", dir=index.FIXTURE_BASE))
        for path, _, _ in index.LEDGERS:
            self.put(path, '{"assets":[]}\n' if path.endswith("/base_contracts.json") else "[]\n")
        self.put(index.LITERATURE_MIRROR, "[]\n")
        self.put("FinitePGroups.lean", "import FinitePGroups.A\n")
        self.put("FinitePGroups/A.lean",
                 "import FinitePGroups.B\nimport Mathlib.Algebra.Group.Defs\n"
                 "namespace Demo\nsection s\nlemma alpha : True := by trivial\nend s\nend Demo\n")
        self.put("FinitePGroups/B.lean", "namespace Demo\nlemma beta : True := by trivial\nend Demo\n")
        self.put("FinitePGroups/C.lean", "import FinitePGroups.B\n")
        self.put("article/README.md", "Fixture source-role explanation.\n")

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
        return path

    def ledger(self, path, rows, comment=False):
        text = ("# retained header\n\n" if comment else "")
        text += "\n".join(json.dumps(row) for row in rows) + "\n"
        return self.put(path, text)

    def build(self):
        builder = index.IndexBuilder(self.root)
        result = builder.build()
        builder.verify_unchanged()
        return result

    def test_json_actual_format_and_exact_locators(self):
        raw = b'# header\n\n{"finding_id":"same","status":"OLD"}\n{"finding_id":"same","status":"NEW"}\n'
        form, rows = index.parse_records(raw, "docs/registry/findings.jsonl")
        self.assertEqual(form, "jsonl")
        self.assertEqual([r[0] for r in rows], [{"kind":"jsonl_line","line":3},{"kind":"jsonl_line","line":4}])
        form, rows = index.parse_records(b'{\n "claim_id":"case",\n "families":[]\n}\n', "docs/registry/L28_CASE_LEDGER.jsonl")
        self.assertEqual((form, rows[0][0]), ("json", {"kind":"json_pointer","pointer":""}))
        _, rows = index.parse_records(b'{"assets":[{"asset_id":"A"},{"asset_id":"B"}]}', "docs/registry/base_contracts.json")
        self.assertEqual([r[0]["pointer"] for r in rows], ["/assets/0","/assets/1"])

    def test_duplicate_id_preserves_all_original_addresses_and_statuses(self):
        path = "docs/registry/findings.jsonl"
        self.ledger(path,[{"finding_id":"FIND-same","status":"OLD"},
                          {"finding_id":"FIND-same","status":"NEW"}],comment=True)
        result=self.build()
        self.assertEqual(result["summary"]["canonical_record_count"],2)
        self.assertEqual(result["summary"]["unique_canonical_ids"],1)
        self.assertEqual(len(result["canonical_id_index"]["FIND-same"]),2)
        self.assertEqual(result["duplicate_id_groups"][0]["record_locators"],
                         [{"kind":"jsonl_line","line":3},{"kind":"jsonl_line","line":4}])
        rows=result["canonical_records"]
        self.assertEqual([r["original_status_fields"][0]["value"] for r in rows],["OLD","NEW"])
        self.assertTrue(all(r["ledger_sha256"]==index.digest((self.root/path).read_bytes()) for r in rows))

    def test_import_reverse_and_transitive_closure_excludes_comment_strings(self):
        self.put("FinitePGroups/A.lean",
                 "/- import FinitePGroups.Fake /- nested -/ -/\n"
                 "import FinitePGroups.B -- import FinitePGroups.AlsoFake\n"
                 'def text : String := "import FinitePGroups.StringFake"\n')
        result=self.build()
        modules={m["module"]:m for m in result["modules"]}
        self.assertEqual(result["summary"]["module_count"],4)
        self.assertEqual(result["summary"]["root_closure_count"],3)
        self.assertEqual(result["summary"]["root_unreached_count"],1)
        self.assertEqual(modules["FinitePGroups.A"]["parents"],["FinitePGroups.B"])
        self.assertEqual(modules["FinitePGroups.B"]["consumers"],["FinitePGroups.A","FinitePGroups.C"])
        self.assertEqual(modules["FinitePGroups.B"]["transitive_consumers"],
                         ["FinitePGroups","FinitePGroups.A","FinitePGroups.C"])
        self.assertFalse(modules["FinitePGroups.C"]["root_reachable"])
        self.assertEqual(result["summary"]["unresolved_local_import_count"],0)

    def test_namespace_sections_private_and_root_candidates_are_only_lexical(self):
        text=("namespace Demo\nsection localSection\nnamespace Inner\n"
              "private theorem hidden : True := by trivial\nend Inner\nend localSection\n"
              "lemma after : True := by trivial\n"
              "lemma _root_.Global.fact : True := by trivial\nend Demo\n")
        _, candidates=index.lexical_module(text,"Fixture","FinitePGroups/F.lean")
        self.assertEqual([r["candidate_fqn"] for r in candidates],["Demo.Inner.hidden","Demo.after","Global.fact"])
        self.assertTrue(candidates[0]["private_modifier"])
        self.assertTrue(all(r["qualification"]=="LEXICAL_CANDIDATE_ONLY" for r in candidates))

    def test_registered_fqn_unresolved_debt_is_not_deleted_or_promoted(self):
        self.ledger("docs/registry/objects.jsonl",[
            {"object_id":"OBJ-alpha","module":"FinitePGroups.A","lean_decl":"Demo.alpha; Demo.alias"},
            {"object_id":"OBJ-beta","lean_decls":["Demo.beta"],"core_status":"HISTORICAL"}])
        result=self.build()
        fqns={r["registered_fqn_text"]:r for r in result["registered_fqns"] + result["additional_registered_fqn_texts"]}
        self.assertEqual(set(fqns),{"Demo.alpha","Demo.alias","Demo.beta"})
        self.assertEqual(fqns["Demo.alias"]["status"],"DEBT_NO_LEXICAL_MATCH")
        self.assertFalse(fqns["Demo.alpha"]["elaborated_or_kernel_verified"])
        self.assertEqual(fqns["Demo.alpha"]["lexical_declaration_candidates"][0]["path"],"FinitePGroups/A.lean")
        self.assertTrue(fqns["Demo.alias"]["registry_references"])

    def test_deterministic_regeneration_and_check_is_read_only_on_stale_source(self):
        code,_=index.run("write",root=self.root)
        self.assertEqual(code,0)
        first={p:(self.root/p).read_bytes() for p in index.OUTPUTS}
        code,result=index.run("check",root=self.root)
        self.assertEqual((code,result["result"]),(0,"CURRENT"))
        index.run("write",root=self.root)
        self.assertEqual(first,{p:(self.root/p).read_bytes() for p in index.OUTPUTS})
        self.put("FinitePGroups/B.lean","namespace Demo\nlemma changed : True := by trivial\nend Demo\n")
        code,result=index.run("check",root=self.root)
        self.assertEqual((code,result["result"]),(1,"STALE"))
        self.assertEqual(first,{p:(self.root/p).read_bytes() for p in index.OUTPUTS})

    def test_privacy_and_arbitrary_source_rejected_before_read(self):
        builder=index.IndexBuilder(self.root)
        with patch.object(Path,"read_bytes",side_effect=AssertionError("content opened")) as opened:
            for bad in ("work/session/other/PRIVATE_CAPTURE.txt","docs/registry/../secret.json",
                        ".coord/state.sqlite","article/unknown.zip","/outside","C:/outside"):
                with self.subTest(path=bad):
                    with self.assertRaises(index.IndexErrorDetail):
                        builder.preflight(["FinitePGroups.lean",bad])
            opened.assert_not_called()

    def test_output_escape_rejected_before_any_input_content(self):
        builder=index.IndexBuilder(self.root)
        with patch.object(Path,"read_bytes",side_effect=AssertionError("content opened")) as opened:
            with self.assertRaises(index.IndexErrorDetail):
                builder.preflight(["FinitePGroups.lean"],["docs/registry/findings.jsonl"])
            opened.assert_not_called()

    def test_reference_targets_never_opened_private_paths_not_serialized(self):
        self.ledger("docs/registry/findings.jsonl",[
            {"finding_id":"FIND-safe","status":"CANDIDATE",
             "notes":"work/session/other/PRIVATE_CLAIM_CAPTURE_01.txt work/session/other/helper.py",
             "handoff":"work/handoffs/TASK-safe.json","lean_file":"FinitePGroups/A.lean"},
            {"finding_id":"FIND-other","status":"UNPAID"}])
        read_bytes=Path.read_bytes
        seen=[]
        def watched(path):
            seen.append(path)
            if "other" in path.parts or "handoffs" in path.parts:
                raise AssertionError("followed metadata reference")
            return read_bytes(path)
        with patch.object(Path,"read_bytes",watched):
            result=self.build()
        text=json.dumps(result)
        self.assertNotIn("PRIVATE_CLAIM_CAPTURE",text)
        self.assertNotIn("helper.py",text)
        row=result["canonical_records"][0]
        refs=row["references"]["paths"]
        self.assertTrue(any(r["path"]=="work/handoffs/TASK-safe.json" for r in refs))
        self.assertTrue(all(r["access"]=="METADATA_REFERENCE_ONLY_TARGET_NOT_OPENED" for r in refs))
        self.assertEqual(row["references"]["private_reference_occurrences_omitted"],2)

    def test_reparse_output_rejected_before_source_open(self):
        lstat=Path.lstat
        target=self.root/index.OUTPUTS[0]
        def fake_lstat(path,*args,**kwargs):
            if path==target:
                return SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=1024)
            return lstat(path,*args,**kwargs)
        with patch.object(Path,"lstat",fake_lstat), patch.object(Path,"read_bytes",side_effect=AssertionError("content opened")) as opened:
            with self.assertRaises(index.IndexErrorDetail):
                index.IndexBuilder(self.root).build()
            opened.assert_not_called()

    def test_literature_main_and_mirror_relation_and_mismatch_fail_closed(self):
        row=[{"claim_id":"LIT-one","literature_status":"UNVERIFIED"}]
        main=self.ledger(index.LITERATURE_MAIN,row)
        self.put(index.LITERATURE_MIRROR,main.read_bytes())
        result=self.build()
        self.assertEqual(result["summary"]["canonical_record_count"],1)
        self.assertTrue(result["literature_relation"]["byte_equal"])
        self.assertFalse(result["literature_relation"]["mirror_counted_as_canonical_records"])
        self.put(index.LITERATURE_MIRROR,"[]\n")
        with self.assertRaisesRegex(index.IndexErrorDetail,"mirror byte mismatch"):
            index.run("write",root=self.root)
        self.assertTrue(all(not (self.root/p).exists() for p in index.OUTPUTS))

    def test_opaque_archive_and_formula_crops_are_metadata_only(self):
        self.put("article/metacyclic-maximal-subgroup/raw.zip",b"opaque fixture: never open")
        self.put("article/metacyclic-maximal-subgroup/formula-images/a.jpg",b"opaque image fixture")
        read_bytes=Path.read_bytes
        def watched(path):
            if path.suffix in {".zip",".jpg"}: raise AssertionError("opened opaque source")
            return read_bytes(path)
        with patch.object(Path,"read_bytes",watched):
            result=self.build()
        roles={r["path"]:r for r in result["source_roles"]}
        archive=roles["article/metacyclic-maximal-subgroup/raw.zip"]
        crop=roles["article/metacyclic-maximal-subgroup/formula-images/a.jpg"]
        self.assertEqual(archive["access"],"METADATA_ONLY_NOT_OPENED")
        self.assertIsNone(archive["sha256"])
        self.assertEqual(crop["role"],"OCR_FORMULA_CROP_NOT_PAGE_SCAN")
        self.assertEqual(crop["original_page_verification"],"NOT_PERFORMED")

    def test_fixture_override_cannot_leave_owned_directory(self):
        with patch.object(Path,"read_bytes",side_effect=AssertionError("content opened")) as opened:
            with self.assertRaises(index.IndexErrorDetail):
                index.IndexBuilder(index.REPO_ROOT/"docs")
            with self.assertRaises(index.IndexErrorDetail):
                index.IndexBuilder(index.FIXTURE_BASE/".."/"escape")
            opened.assert_not_called()

    def test_present_root_note_not_certified_and_missing_identity_is_debt(self):
        self.put("FinitePGroups.proof.md","Fixture explanatory text; no mathematical proof.\n")
        result=self.build()
        root=next(m for m in result["modules"] if m["module"]=="FinitePGroups")
        self.assertEqual(root["proof_note"]["state"],"PRESENT_UNREVIEWED")
        self.assertFalse(root["proof_note"]["complete_natural_proof_verified"])
        self.assertEqual(root["canonical_identity"]["asset_id"]["state"],"DEBT_NOT_IDENTIFIED")

    def test_lookup_all_duplicate_ids_and_read_only_modes(self):
        self.ledger("docs/registry/findings.jsonl",[
            {"finding_id":"FIND-one","status":"OLD"},{"finding_id":"FIND-one","status":"NEW"}])
        code,result=index.run("lookup",root=self.root,query="FIND-one")
        self.assertEqual(code,0)
        self.assertEqual(result["total_matches"],2)
        self.assertEqual({x["value"]["canonical_id"] for x in result["results"]},{"FIND-one"})
        self.assertTrue(all(not (self.root/p).exists() for p in index.OUTPUTS))

    def test_malformed_record_fails_before_output_write(self):
        self.put("docs/registry/findings.jsonl",'# comment\n{"finding_id":"ok"}\nnot-json\n')
        with self.assertRaisesRegex(index.IndexErrorDetail,r"findings.jsonl:3"):
            index.run("write",root=self.root)
        self.assertTrue(all(not (self.root/p).exists() for p in index.OUTPUTS))

    def test_nonproject_registered_text_kept_separate_from_project_denominator(self):
        self.ledger("docs/registry/objects.jsonl",[
            {"object_id":"OBJ-project","lean_decl":"FinitePGroups.someActualRegisteredText"},
            {"object_id":"OBJ-other","lean_decl":"ExactGap.someHistoricalText"}])
        result=self.build()
        self.assertEqual(result["summary"]["registered_fqn_count"],1)
        self.assertEqual(result["summary"]["additional_registered_fqn_text_count"],1)
        self.assertEqual(result["registered_fqns"][0]["registered_fqn_text"],"FinitePGroups.someActualRegisteredText")
        self.assertEqual(result["additional_registered_fqn_texts"][0]["registered_fqn_text"],"ExactGap.someHistoricalText")
        self.assertFalse(result["additional_registered_fqn_texts"][0]["elaborated_or_kernel_verified"])

    def test_l28_original_display_alias_preserved_separately_from_json_pointer(self):
        self.put("docs/registry/L28_CASE_LEDGER.jsonl",
                 '{"claim_id":"LIT-case","families":[]}\n')
        result=self.build()
        record=next(r for r in result["canonical_records"] if r["kind"]=="historical_case")
        self.assertEqual(record["record_locator"],{"kind":"json_pointer","pointer":""})
        alias=record["legacy_navigation_locator"]
        self.assertEqual(alias["reported_text"],"/")
        self.assertEqual(alias["actual_json_pointer"],"")
        self.assertFalse(alias["current_ledger_matches_historical"])

    def test_input_added_during_generation_detected_without_writing_outputs(self):
        builder=index.IndexBuilder(self.root)
        builder.build()
        self.put("FinitePGroups/A.proof.md","New fixture note.\n")
        with self.assertRaisesRegex(index.IndexErrorDetail,"proof-note set changed"):
            builder.verify_unchanged()
        self.assertTrue(all(not (self.root/p).exists() for p in index.OUTPUTS))

    def test_reference_line_anchors_preserved_and_operational_suffixes_excluded(self):
        self.ledger("docs/registry/findings.jsonl",[
            {"finding_id":"FIND-lines","status":"UNPAID","lean_file":"FinitePGroups/C.lean:L7-L12",
             "evidence":"article/metacyclic-maximal-subgroup/source-faithful/main.tex#lemma",
             "notes":"work/session/other/helper.py:L1 work/session/other/tool.py#L12"},
            {"finding_id":"FIND-other","status":"UNPAID"}])
        result=self.build()
        row=next(r for r in result["canonical_records"] if r["canonical_id"]=="FIND-lines")
        refs={r["path"]:r for r in row["references"]["paths"]}
        self.assertEqual(refs["FinitePGroups/C.lean"]["original_reference_texts"],["FinitePGroups/C.lean:L7-L12"])
        self.assertIn("FinitePGroups.C",row["modules"])
        self.assertEqual(row["references"]["private_reference_occurrences_omitted"],2)
        self.assertNotIn("helper.py",json.dumps(result))
        self.assertNotIn("tool.py",json.dumps(result))
        self.assertEqual(index.lookup(result,"FinitePGroups/C.lean")["total_matches"],2)

    def test_workspace_python_suffixes_and_anchors_never_opened_or_serialized(self):
        suffixes=(".py",".pyw",".pyi",".pyc",".pyo",".pyz",".pyzw")
        references=[f"work/session/other/helper{suffix}{anchor}"
                    for suffix in suffixes for anchor in (":L1","#L1")]
        self.ledger("docs/registry/findings.jsonl",[
            {"finding_id":"FIND-python-suffixes","status":"UNPAID","notes":references},
            {"finding_id":"FIND-public-reference","status":"UNPAID",
             "handoff":"work/handoffs/TASK-safe.json"}])
        read_bytes=Path.read_bytes
        attempted_reference_reads=[]
        def watched(path):
            rel=path.relative_to(self.root).as_posix()
            if rel.startswith("work/"):
                attempted_reference_reads.append(rel)
                raise AssertionError("opened a metadata-only reference target")
            return read_bytes(path)
        with patch.object(Path,"read_bytes",watched):
            result=self.build()
        self.assertEqual(attempted_reference_reads,[])
        serialized=json.dumps(result)
        for reference in references:
            with self.subTest(reference=reference):
                self.assertTrue(index.private_reference(reference))
                self.assertNotIn(reference,serialized)
        for suffix in suffixes:
            self.assertNotIn("helper"+suffix,serialized)
        row=next(r for r in result["canonical_records"] if r["canonical_id"]=="FIND-python-suffixes")
        self.assertEqual(row["references"]["private_reference_occurrences_omitted"],len(references))
        self.assertEqual(row["references"]["paths"],[])
        self.assertIn("work/handoffs/TASK-safe.json",serialized)

if __name__=="__main__":
    unittest.main(verbosity=2)
