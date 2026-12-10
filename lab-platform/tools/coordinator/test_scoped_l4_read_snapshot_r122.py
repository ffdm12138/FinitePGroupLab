import hashlib
import json
import mmap
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import asset_original_frontier_r12 as original
from basis_inventory import BasisError
import scoped_l4_read_snapshot_r122 as scoped
import theorem_tree_lineage as lineage


class ReadWindowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.file = self.root / ".lake/build/lib/lean/F.olean"
        self.file.parent.mkdir(parents=True)
        self.data = b"1" * 131072
        self.file.write_bytes(self.data)
        self.sha = hashlib.sha256(self.data).hexdigest()

    def test_nested_root_and_exception_cleanup(self):
        with self.assertRaisesRegex(RuntimeError, "test exit"):
            with scoped.evaluation(self.root) as outer:
                with scoped.evaluation(self.root) as inner:
                    self.assertIs(inner, outer)
                with scoped.evaluation(self.root.parent) as other:
                    self.assertIsNot(other, outer)
                    self.assertIsNone(scoped.current(self.root))
                self.assertIs(scoped.current(self.root), outer)
                raise RuntimeError("test exit")
        self.assertTrue(outer.closed)
        self.assertIsNone(scoped.current(self.root))

    def test_nested_transactions_isolate_their_sources_and_operation(self):
        with scoped.transaction_evaluation(self.root, "request A") as outer:
            with scoped.evaluation(self.root) as proposal:
                self.assertIs(proposal, outer)
            with scoped.transaction_evaluation(self.root, "request B") as other:
                self.assertIsNot(other, outer)
                with self.assertRaisesRegex(BasisError, "SCOPE_CHANGED"):
                    other.verify_for_commit("request A")
            self.assertIs(scoped.current(self.root), outer)
        self.assertTrue(outer.closed)
        self.assertIsNone(scoped.current(self.root))

    def test_latched_resource_stop_interrupts_large_hash_before_complete(self):
        from io import BytesIO
        stream = BytesIO(b"1" * (4 << 20))
        polls = []
        def check():
            polls.append(stream.tell())
            if len(polls) == 2:
                raise ValueError("latched reserve")
        with scoped.transaction_evaluation(self.root, "request", check_budget=check) as w:
            with patch.object(scoped.time, "monotonic", side_effect=[1.0,1.1,1.3]):
                with self.assertRaisesRegex(ValueError, "latched reserve"):
                    w._stream_hash(stream, 4 << 20)
        self.assertEqual(polls, [1 << 20,3 << 20])
        self.assertTrue(w.closed)

    def test_unguarded_fallback_rereads_mutating_file(self):
        with scoped.evaluation(self.root) as w:
            w.api = None
            first = lineage.stream_ref(self.root, self.file)
            self.file.write_bytes(b"2" * len(self.data))
            self.assertNotEqual(first, lineage.stream_ref(self.root, self.file))
            self.assertEqual(w.stats["pinned_files"], 0)

    def test_mutable_source_is_always_authenticated(self):
        source = self.file.with_suffix(".lean")
        source.write_bytes(self.data)
        with scoped.evaluation(self.root) as w:
            first = lineage.stream_ref(self.root, source)
            st = source.stat()
            source.write_bytes(b"2" * len(self.data))
            os.utime(source, ns=(st.st_atime_ns, st.st_mtime_ns))
            second = lineage.stream_ref(self.root, source)
            self.assertNotEqual(first["sha256"], second["sha256"])
            self.assertEqual(w.stats["pinned_files"], 0)

    def test_portfolio_live_bytes_duplicates_and_copy(self):
        path = self.root / "docs/registry/base_contracts.json"
        path.parent.mkdir(parents=True)
        c = dict(asset_id="C", dependency_asset_ids=["P"])
        p = dict(asset_id="P", value="a")
        def write(rows):
            path.write_text(json.dumps(dict(assets=rows)), encoding="utf-8")
        write([c, p])
        with scoped.evaluation(self.root) as w:
            first = w.contract_rows(c)
            first[1]["value"] = "wrong"
            self.assertEqual(w.contract_rows(c)[1]["value"], "a")
            st = path.stat()
            write([c, dict(p, value="b")])
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(w.contract_rows(c)[1]["value"], "b")
            self.assertEqual((w.stats["portfolio_parses"], w.stats["portfolio_hits"]), (2, 1))
            write([c, p, p])
            with self.assertRaises(BasisError):
                w.contract_rows(c)

    @unittest.skipUnless(os.name == "nt", "Windows mapped-file sharing")
    def test_current_vector_hits_and_same_mtime_replacement_after_close(self):
        expected = {self.file: [self.sha, len(self.data)]}
        control = original.current_replay_files(self.root, expected)
        with scoped.evaluation(self.root) as w:
            for _ in range(2):
                self.assertEqual(original.current_replay_files(self.root, expected), control)
            self.assertEqual((w.stats["hashed_bytes"], w.stats["reused_bytes"]), (len(self.data), len(self.data)))
        self.assertFalse(w.files)
        st = self.file.stat()
        self.file.write_bytes(b"2" * len(self.data))
        os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns))
        with scoped.evaluation(self.root), self.assertRaisesRegex(BasisError, "CURRENT_REPLAY_INPUT_CHANGED"):
            original.current_replay_files(self.root, expected)

    @unittest.skipUnless(os.name == "nt", "Windows mapped-file sharing")
    def test_hardlink_and_mapped_writer_conflict(self):
        other = self.file.with_name("hardlink.olean")
        os.link(self.file, other)
        with scoped.evaluation(self.root):
            self.assertEqual(lineage.stream_ref(self.root, self.file)["sha256"], self.sha)
            with self.assertRaises(OSError):
                other.open("r+b").close()
        with other.open("r+b") as out:
            writable = mmap.mmap(out.fileno(), 0, access=mmap.ACCESS_WRITE)
        with writable, scoped.evaluation(self.root), self.assertRaises(OSError):
            lineage.stream_ref(self.root, self.file)

    @unittest.skipUnless(os.name == "nt", "Windows native replay capture")
    def test_archive_binding_and_mutable_graph_copy(self):
        p = self.root / ".coord/build_exit/B-1.stdout"
        p.parent.mkdir(parents=True)
        p.write_bytes(self.data)
        binding = dict(build_id="B-1", original_kernel_stdout=dict(path=".coord/build_exit/B-1.stdout", sha256=self.sha))
        calls = []
        def reader(root, asset, binding):
            calls.append(asset)
            return {1: (("X", "Y"), [2])}, {("X", "Y"): 1}
        with patch.object(scoped, "_MAX_FILES", 0), scoped.evaluation(self.root) as w:
            first = w.decoded_archive("A", binding, reader, typed=True)
            first[0][1][1].append(999)
            second = w.decoded_archive("A", binding, reader, typed=True)
            self.assertEqual(second[0][1][1], [2])
            w.decoded_archive("B", binding, reader, typed=True)
            self.assertEqual(calls, ["A", "B"])
            damaged = dict(binding, original_kernel_stdout=dict(binding["original_kernel_stdout"], sha256="0" * 64))
            with self.assertRaisesRegex(BasisError, "BYTES_CHANGED"):
                w.decoded_archive("A", damaged, reader, typed=True)
            with self.assertRaisesRegex(BasisError, "PATH_BINDING"):
                w.decoded_archive("A", dict(binding, build_id="changed"), reader, typed=True)

    @unittest.skipUnless(os.name == "nt", "Windows native replay capture")
    def test_oversize_archive_rejects_before_any_hash_or_parser(self):
        p = self.root / ".coord/build_exit/B-1.stdout"
        p.parent.mkdir(parents=True)
        binding = dict(build_id="B-1", original_kernel_stdout=dict(path=".coord/build_exit/B-1.stdout", sha256=self.sha))
        for typed, cap in ((False, 32 << 20), (True, 64 << 20)):
            with p.open("wb") as stream:
                stream.truncate(cap + 1)
            with scoped.evaluation(self.root) as w, patch.object(w, "digest", side_effect=AssertionError), self.assertRaisesRegex(BasisError, "ARCHIVE_SIZE"):
                w.decoded_archive("A", binding, self.fail, typed=typed)

    @unittest.skipUnless(os.name == "nt", "Windows native replay capture")
    def test_saturated_file_budget_keeps_full_hash(self):
        with patch.object(scoped, "_MAX_FILES", 0), scoped.evaluation(self.root) as w:
            self.assertEqual(lineage.stream_ref(self.root, self.file)["sha256"], self.sha)
            self.assertEqual(w.stats["pinned_files"], 0)


@unittest.skipUnless(os.name == "nt", "requires the real Windows transaction owner")
class ObservedParentReportTests(unittest.TestCase):
    """Synthetic math boundary; real certificate dispatch, refs, owner and report flow."""

    def setUp(self):
        from contextlib import ExitStack
        from copy import deepcopy
        import asset_semantics_v2 as sem
        import basis_portfolio as portfolio
        self.sem, self.portfolio, self.deepcopy = sem, portfolio, deepcopy
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(
            tempfile.TemporaryDirectory(dir=os.environ.get("R11_TEST_TMP_ROOT")))).resolve()
        self.target = "SYNTHETIC-IF-SUCCESSOR"
        self.keys = ["P" + str(i) for i in range(7)] + [self.target]
        self.contracts, self.contexts, self.acceptances, self.rows = {}, {}, {}, {}
        self.loads, self.parent_results, self.handled_errors = [], [], []
        self.after_review = None
        self.handle_parent_failure = False
        for index, key in enumerate(self.keys):
            dependencies = [] if index == 0 else [self.keys[index - 1]]
            if key == self.target:
                dependencies.append("P0")  # The successful duplicate must agree.
            source = key + ".lean"
            source_bytes = ("synthetic source for " + key).encode()
            (self.root / source).write_bytes(source_bytes)
            contract = dict(asset_id=key, dependency_asset_ids=dependencies,
                dependency_requirements=[], consumer_theorem_ids=[], family="synthetic",
                statement_track="exact", accepted_scope={"domain": key},
                assurance_profile=sem.PROFILE, source_files=[source],
                declarations=[key + ".root"], critical_declarations=[])
            snapshot = dict(snapshot_sha256=lineage.canonical_hash({"asset": key}),
                files={source: hashlib.sha256(source_bytes).hexdigest()}, lexical_risks=[],
                registry_rows_sha256=lineage.canonical_hash({"object": {}, "gate": {}}))
            environment = dict(declarations=contract["declarations"],
                axioms_by_declaration={key + ".root": ["propext"]},
                dependency_tree={"synthetic": key},
                lineage={"mathematical_inputs_sha256": "7" * 64})
            self.contracts[key] = contract
            self.contexts[key] = dict(contract=contract, snapshot=snapshot, environment=environment)
            subject = dict(profile=sem.PROFILE, asset_id=key,
                contract_sha256=lineage.canonical_hash(contract),
                snapshot_sha256=snapshot["snapshot_sha256"],
                statement_track=contract["statement_track"], accepted_scope=contract["accepted_scope"])
            dossier = dict(subject, schema=sem.BOUNDED_DOSSIER_SCHEMA, identities={}, review={},
                source_reconstruction=dict(citations=[{"path": source}], quantifiers=[],
                    hypotheses=[], conclusion="synthetic", definitions=[]),
                formal_interpretation={}, critical_definitions={}, mathematical_adjudication={},
                consumers=[], new_findings=[], challenges=[])
            acceptance = dict(subject, schema=lineage.CERTIFICATE_SCHEMA,
                source_bindings=snapshot["files"],
                environment_evidence=self.file(key, "environment", environment),
                semantic_dossier=self.file(key, "dossier", dossier),
                dependency_evidence=self.file(key, "deps", {"synthetic": dependencies}),
                main_review=self.file(key, "review", {"synthetic": True}), main_event_id=117)
            self.acceptances[key] = acceptance
            self.rows[key] = dict(schema=sem.ACCEPTANCE_SCHEMA, profile=sem.PROFILE, asset_id=key,
                acceptance=self.file(key, "acceptance", acceptance))
        path = self.root / portfolio.PORTFOLIO
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"assets": list(self.contracts.values())}), encoding="utf-8")
        self.stack.enter_context(patch.object(lineage, "load_asset_context", side_effect=self.derive))
        self.stack.enter_context(patch.object(sem, "validate_profile_contract"))
        for name in ("validate_source_reconstruction", "_bounded_formal", "_challenges",
                     "_read_ledger", "_bounded_consumers"):
            self.stack.enter_context(patch.object(sem, name, return_value=[]))
        self.stack.enter_context(patch.object(sem, "_dependencies", side_effect=self.dependencies))
        self.stack.enter_context(patch.object(sem, "_official_review", side_effect=self.review))
        self.stack.enter_context(patch.object(portfolio, "validate_portfolio",
                                             side_effect=lambda value: value["assets"]))
        self.stack.enter_context(patch.object(portfolio, "read_rows", return_value={}))
        self.stack.enter_context(patch.object(portfolio, "read_rows_strict",
                                             side_effect=lambda *a: self.deepcopy(self.rows)))
        self.stack.enter_context(patch.object(portfolio.generation, "has_current_generation", return_value=True))

    def file(self, key, name, value):
        relative = lineage.MAIN + "observation-fixture/" + key + "-" + name + ".json"
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        path.write_bytes(raw)
        return {"path": relative, "sha256": hashlib.sha256(raw).hexdigest()}

    def derive(self, root, contract, reference):
        key = contract["asset_id"]
        self.assertEqual(root, self.root)
        self.assertEqual(contract, self.contracts[key])
        self.assertEqual(reference, self.acceptances[key]["environment_evidence"])
        self.loads.append(key)
        return self.contexts[key]

    def dependencies(self, root, reference, acceptance, contract, snapshot):
        for key in contract["dependency_asset_ids"]:
            # Exact reader mode used by registered_parent_context in the paid IF profile.
            _, verdict = lineage._certificate_evaluation(root, self.contracts[key],
                None, self.rows[key], None, for_report=True)
            self.parent_results.append((key, verdict["status"]))
            if verdict["status"] != self.sem.VALID and self.handle_parent_failure:
                self.handled_errors.extend(verdict["reasons"])
                continue
            lineage.need(verdict["status"] == self.sem.VALID,
                         "SYNTHETIC_PARENT_INVALID:" + key + ":" + str(verdict.get("reasons")))

    def review(self, root, acceptance, dossier, main, contract, snapshot, read_context, **kwargs):
        if self.after_review is not None:
            self.after_review(contract)

    def active(self):
        from contextlib import contextmanager
        import scoped_leaf_producer_r12 as producer
        import performance_resource_scheduling_r122 as scheduling
        @contextmanager
        def opened():
            check = lambda: None
            owner = (self.root, "L4", "synthetic-observed-report")
            with patch.object(scheduling._ACTIVE_LOCAL, "current", (owner, check), create=True):
                with producer.paid_l4_scope(self.root, owner[-1], check):
                    with scoped.transaction_evaluation(self.root, "a" * 64, check_budget=check) as window:
                        self.assertIsNotNone(window.transaction_assets)
                        self.assertTrue(window.transaction_assets.exact_owner())
                        yield window
        return opened()

    def observe(self, window):
        self.assertTrue(window.portfolio_input(self.root / self.portfolio.PORTFOLIO))
        return lineage.observed_parent_reports(self.root, self.target, self.rows[self.target],
            self.contracts, {k: lineage.canonical_hash(v) for k, v in self.contracts.items()}, self.rows)

    def test_successor_uses_actual_successful_detached_parents(self):
        with self.active() as window, window.proposal_portfolio():
            rows = self.observe(window)
            self.assertEqual(set(rows), set(self.keys))
            self.assertEqual(self.loads.count("P0"), 2)
            self.assertTrue(all(status == self.sem.VALID for _, status in self.parent_results))
            source = "P0.lean"
            before = rows["P0"][1]["files"][source]
            self.contexts["P0"]["snapshot"]["files"][source] = "changed after return"
            self.assertEqual(rows["P0"][1]["files"][source], before)
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())
        self.assertIsNone(scoped.current(self.root))

    def test_budget_fallback_keeps_report_and_final_parent_currentness(self):
        real = lineage.validate_certificate
        final = []
        def validate(root, contract, snapshot, row, **kwargs):
            if contract["asset_id"] == self.target and lineage._REPORT_PARENT_SINK.get() is None:
                final.append(contract["asset_id"])
                (self.root / "P0.lean").write_bytes(b"changed mutable parent source")
            return real(root, contract, snapshot, row, **kwargs)
        with self.active(), patch.object(lineage, "_MAX_OBSERVED_PARENT_BYTES", 0):
            with patch.object(lineage, "validate_certificate", side_effect=validate):
                with patch.object(lineage, "checked_report_certificate",
                                  wraps=lineage.checked_report_certificate) as checked:
                    with patch.object(self.portfolio, "_check_report_inputs",
                                      wraps=self.portfolio._check_report_inputs) as inputs:
                        errors = self.portfolio._validate_acceptance_proposal(
                            self.root, self.rows[self.target], observed=None)
            self.assertEqual([call.args[1]["asset_id"] for call in checked.call_args_list],
                             [self.target] + self.keys[:-1])
            inputs.assert_called_once()
            self.assertEqual(final, [self.target])
            self.assertIn("SYNTHETIC_PARENT_INVALID", str(errors))
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())

    def test_unknown_schema_never_creates_observation_credit(self):
        self.acceptances[self.target]["schema"] = "UNKNOWN_ACCEPTANCE_SCHEMA"
        self.rows[self.target]["acceptance"] = self.file(
            self.target, "acceptance", self.acceptances[self.target])
        with self.active() as window, window.proposal_portfolio():
            with patch.object(lineage, "checked_report_certificate",
                              wraps=lineage.checked_report_certificate) as checked:
                self.assertEqual(self.observe(window), {})
            checked.assert_not_called()
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())

    def test_handled_conflicting_duplicate_discards_every_parent(self):
        seen = []
        def change_second(contract):
            if contract["asset_id"] == "P0":
                seen.append("P0")
                if len(seen) == 2:
                    self.contexts["P0"]["snapshot"]["conflicting_observation"] = True
        self.after_review = change_second
        self.handle_parent_failure = True
        with self.active() as window, window.proposal_portfolio():
            self.assertEqual(self.observe(window), {})
            self.assertIn("REPORT_OBSERVED_PARENT_CHANGED:P0", str(self.handled_errors))
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())

    def test_real_owner_drift_discards_observations(self):
        with self.active() as window, window.proposal_portfolio():
            def change_owner(contract):
                if contract["asset_id"] == self.target:
                    window.transaction_binding = "b" * 64
            self.after_review = change_owner
            self.assertEqual(self.observe(window), {})
            self.assertFalse(window.transaction_assets.exact_owner())
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())
            window.transaction_binding = "a" * 64

    def test_protected_parent_envelope_exception_restores_sink(self):
        def change_envelope(contract):
            if contract["asset_id"] == self.target:
                path = self.root / self.rows["P0"]["acceptance"]["path"]
                path.write_bytes(path.read_bytes() + b" ")
        self.after_review = change_envelope
        with self.active() as window, window.proposal_portfolio():
            with patch.object(lineage, "protected_json", wraps=lineage.protected_json) as protected:
                self.assertEqual(self.observe(window), {})
            self.assertEqual(protected.call_args_list[-1].args[1], self.rows["P0"]["acceptance"])
            self.assertIsNone(lineage._REPORT_PARENT_SINK.get())


if __name__ == "__main__":
    unittest.main()
