"""Negative controls for the regular embedding branch and its exact row restriction."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json
import unittest
from unittest.mock import patch, MagicMock
from contextlib import closing
import scoped_parent_setup_r12 as parent
import scoped_legacy_regular_parent_r12 as regular
import worker_protocol


class EvidenceTests(unittest.TestCase):
    root = Path(__file__).resolve().parents[0]
    def setUp(self):
        # Worktree is the independently chosen CLI cwd, not the location of a staged candidate.
        self.root = Path.cwd().resolve()
        self.spec = parent.Subject("PGroupRegularRightCoordinates", regular.SOURCE, regular.SOURCE_B1,
                                   "PGroupRegularEmbedding", regular.PARENT_BUILD, registration=60394)
        self.base = self.read(regular.CURRENT + "ir/" + regular.PART + ".setup.json")
        self.archive = self.read(regular.ARCHIVE + "ir/" + regular.PART + ".setup.json")
        self.witness = self.read(".coord/build_exit/" + regular.WITNESS_BUILD + ".module.setup.json")

    def read(self, relative):
        return json.loads((self.root / relative).read_bytes())

    def test_subject_scope(self):
        self.assertTrue(parent._qualified_regular(self.spec))
        for key, value in (("name","OtherLeaf"), ("digest","0"*64), ("b1","different"),
                           ("parent","OtherParent"), ("parent_build","wrong")):
            with self.subTest(field=key):
                self.assertFalse(parent._qualified_regular(replace(self.spec, **{key:value})))
        self.assertFalse(parent._qualified_legacy_m1(self.spec))
        self.assertFalse(parent._qualified_regular(parent.SUBJECTS[0]))

    def test_real_three_tables(self):
        regular.check_tables(self.root, self.base, self.archive, self.witness)

    def test_swapped_and_changed_contexts(self):
        for what in ("owner", "options", "archive", "witness row", "missing", "reordered", "own row"):
            with self.subTest(what=what):
                old, arc, witness = deepcopy(self.base), deepcopy(self.archive), deepcopy(self.witness)
                names = list(old["importArts"])
                if what == "owner": old["name"] = regular.CHILD
                if what == "options": witness["options"] = {}
                if what == "archive": arc["importArts"][names[0]] = []
                if what == "witness row": witness["importArts"][names[0]] = []
                if what == "missing": witness["importArts"].pop(names[0])
                if what == "reordered":
                    witness["importArts"][names[0]]=witness["importArts"].pop(names[0])
                if what == "own row": witness["importArts"][regular.PARENT]=witness["importArts"][names[0]]
                with self.assertRaises(ValueError):
                    regular.check_tables(self.root, old, arc, witness)

    def test_signed_rows_are_live_and_exact(self):
        content = (self.root/"docs/registry/base_certificates.jsonl").read_bytes()
        regular.signed_rows(content)
        lines = content.splitlines()
        selected = next(x for x in lines if regular.CERTS[0][0].encode() in x)
        for mutated in [b"\n".join(x for x in lines if x!=selected), content+b"\n"+selected,
                        content+b"\nnull", content.replace(regular.CERTS[0][2].encode(), b"0"*64)]:
            with self.assertRaises(ValueError):
                regular.signed_rows(mutated)

    def test_only_new_subject_is_rechecked_at_grant(self):
        with patch.object(parent, "_source_header", return_value={"source":True}), \
             patch.object(parent, "trusted_inputs", side_effect=ValueError("registration withdrawn")) as checker:
            with self.assertRaisesRegex(ValueError, "registration withdrawn"):
                parent.source(self.root, self.spec)
            self.assertEqual(parent.source(self.root, parent.SUBJECTS[0]), {"source":True})
            checker.assert_called_once_with(self.root,self.spec)

    def test_no_ordinary_fallback_on_unregistered(self):
        with patch.object(parent,"_source_header",return_value={"sha256":regular.SOURCE}), \
             patch.object(parent,"_trusted_inputs",side_effect=KeyError("malformed")):
            with self.assertRaisesRegex(ValueError,"MALFORMED_EVIDENCE"):
                parent.trusted_inputs(self.root,self.spec)

    def test_rejected_changes_to_actual_request_and_events(self):
        with closing(worker_protocol.connect_read_only(self.root/".coord/state.sqlite")) as ro:
            original = dict(ro.execute("SELECT * FROM builds WHERE build_id=?", (regular.PARENT_BUILD,)).fetchone())
            events = [dict(e) for e in ro.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id",
                                                   (regular.PARENT_BUILD,))]
        for what in ("old_source", "old_event", "created_at", "started_at", "finished_at"):
            db = MagicMock()
            before = dict(original)
            history = deepcopy(events)
            if what == "old_source": before["source_fingerprint"] = regular.SOURCE
            elif what == "old_event": history[-1]["event_id"] += 1
            else: before[what] = "2026-11-13T00:00:00Z"
            q, h = MagicMock(), MagicMock()
            q.fetchone.return_value = before
            h.fetchall.return_value = history
            db.execute.side_effect = [q, h]
            with self.subTest(what=what), patch("build_records._execution_guard_request_provenance",return_value=None):
                reason = {"old_source": "ORIGINAL_REQUEST", "old_event": "ORIGINAL_EVENTS"}.get(what, "ORIGINAL_ROW_TIMES")
                with self.assertRaisesRegex(ValueError,reason):
                    regular.original_run(self.root,db)

    def test_real_grant_rejects_changed_source_or_withdrawn_evidence(self):
        spec = parent.resolve(self.root,self.spec.target)
        old_read = regular.leaf.file_bytes
        for relative, reason in ((spec.target,"ORIGINAL_SOURCE"),(regular.PART+".lean","SOURCE_BYTES"),
                                 ("docs/registry/base_certificates.jsonl","REGISTERED_CERTIFICATE"),
                                 (regular.MAIN+regular.CERTS[0][1],"SOURCE_BYTES")):
            def changed(root, path, *args, **kwargs):
                raw, ref = old_read(root,path,*args,**kwargs)
                if Path(path) != self.root/relative:
                    return raw,ref
                if relative.endswith(".jsonl"):
                    raw = b"\n".join(line for line in raw.splitlines() if regular.CERTS[0][0].encode() not in line)
                else:
                    raw += b" "
                from hashlib import sha256
                return raw, dict(ref,sha256=sha256(raw).hexdigest(),bytes=len(raw))
            with self.subTest(relative=relative), patch.object(regular.leaf,"file_bytes",side_effect=changed):
                with self.assertRaisesRegex(ValueError,reason):
                    parent.source(self.root,spec)

    def test_cached_parent_cannot_be_substituted(self):
        # These are four actual production B1 fields; replacement of any provenance fails closed.
        with closing(worker_protocol.connect_read_only(self.root/".coord/state.sqlite")) as ro:
            b1 = parent.original_b1(self.root,ro,self.spec)
        self.assertEqual(regular.digest(b1),regular.B1_DIGEST)
        for field in ("source_owner","original_wait"):
            mutated=deepcopy(b1)
            mutated[field]["sha256" if field=="original_wait" else "actor"]="forged"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError,"FINGERPRINT_SUBJECT"):
                regular.bound_result(self.spec,mutated,{},regular.DERIVED,{})
        with self.assertRaisesRegex(ValueError,"FINGERPRINT_SUBJECT"):
            regular.bound_result(replace(self.spec,registration=60393),b1,{},regular.DERIVED,{})
        with self.assertRaisesRegex(ValueError,"FINGERPRINT_EVIDENCE"):
            regular.bound_result(self.spec,b1,{"module":regular.PARENT},regular.DERIVED,{})

    def test_real_grant_rejects_substituted_native_and_receipts(self):
        spec = parent.resolve(self.root, self.spec.target)
        inputs = parent.trusted_inputs(self.root, spec)
        entry = inputs["parent"]
        witness = entry["signed_reuse"]["qualified_modern_witness"]
        targets = [
            entry["olean"]["path"],
            entry["signed_reuse"]["archive_olean"]["path"],
            entry["setup"]["path"],
            entry["signed_reuse"]["archive_setup"]["path"],
            entry["signed_reuse"]["current_trace"]["path"],
            entry["signed_reuse"]["archive_trace"]["path"],
            entry["old_native"]["files"]["stdout"]["path"],
            witness["setup"]["path"],
            witness["original_wait"]["path"],
            inputs["b1"]["original_wait"]["path"],
        ]
        read_file = regular.leaf.file_bytes
        for relative in targets:
            matched = []
            def modified(base, path, *args, **kwargs):
                raw, ref = read_file(base, path, *args, **kwargs)
                if Path(path).resolve() == self.root / relative:
                    matched.append(relative)
                    ref = {**ref, "sha256": "0" * 64}
                    if raw is not None:
                        raw = raw + b" "
                return raw, ref
            import build_runner
            read_receipt = build_runner._ordinary_lean_read

            def modified_wait(base, path, *args, **kwargs):
                raw, ref = read_receipt(base, path, *args, **kwargs)
                if Path(path).resolve() == self.root / relative:
                    matched.append(relative)
                    return raw + b" ", {**ref, "sha256": "0" * 64, "bytes": len(raw) + 1}
                return raw, ref

            with (self.subTest(relative=relative),
                  patch.object(regular.leaf, "file_bytes", side_effect=modified),
                  patch.object(build_runner, "_ordinary_lean_read", side_effect=modified_wait)):
                with self.assertRaises(ValueError):
                    parent.source(self.root, spec)
                self.assertTrue(matched, relative)

    def test_extra_import_rejected_from_actual_child_source(self):
        spec = parent.resolve(self.root, self.spec.target)
        source = (self.root / spec.target).read_bytes()
        append = b"import Mathlib.Data.Nat.Basic\n"
        original = regular.leaf.file_bytes
        def injected(base, path, *args, **kwargs):
            raw, ref = original(base, path, *args, **kwargs)
            if Path(path).resolve() == self.root / spec.target:
                raw = append + source
                ref = {**ref, "bytes": len(raw), "sha256": regular.hashlib.sha256(raw).hexdigest()}
            return raw, ref
        with patch.object(regular.leaf, "file_bytes", side_effect=injected):
            with self.assertRaisesRegex(ValueError, "ORIGINAL_SOURCE"):
                parent.source(self.root, spec)

    def test_historical_witness_and_runtime_cannot_be_substituted(self):
        spec = parent.resolve(self.root, self.spec.target)
        inputs = parent.trusted_inputs(self.root, spec)
        self.assertIsNone(inputs["parent"]["historical_complete_map"])
        self.assertIs(inputs["historical_external_bytes_qualified"], False)
        for path in [
            ("parent", "old_native", "pass_event"),
            ("parent", "old_native", "original_wait_bound"),
            ("parent", "historical_complete_map"),
            ("parent", "signed_reuse", "qualified_modern_witness", "event", "event_id"),
            ("parent", "signed_reuse", "matching_rows_including_own_olean"),
            ("b1", "source_owner", "generation"),
            ("package_revisions", "mathlib"),
            ("toolchain", "pinned"),
            ("derived_setup", "sha256"),
        ]:
            changed = deepcopy(inputs)
            value = changed
            for key in path[:-1]:
                value = value[key]
            value[path[-1]] = "substituted"
            with self.subTest(path=path), self.assertRaises(ValueError):
                regular.bound_result(spec, changed["b1"], changed["parent"], changed["derived_setup"], changed)


if __name__=="__main__":
    unittest.main()
