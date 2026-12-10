"""Offline graph tests and optional mutations of genuine coordinator evidence in memory."""
import argparse
import copy
import io
import unittest
from pathlib import Path
from unittest.mock import patch

import cumulative_kernel_r12 as reader


def node(module, **parents):
    return {
        "module": module,
        "direct": {name: {"module": origin} for name, origin in parents.items()},
    }


class GraphChecks(unittest.TestCase):
    def setUp(self):
        self.nodes = {"Leaf": node("L", Parent="P"), "Parent": node("P", Old="O")}
        self.anchors = {"Old": ["asset", "build", 8, "O"]}

    def test_original(self):
        order, boundary = reader.resolve_graph(self.nodes, ["Leaf"], 2)
        self.assertEqual(order, ["Parent", "Leaf"])
        reader.check_cutoffs(boundary, self.anchors, 1)

    def test_cycle(self):
        self.nodes["Parent"]["direct"]["Leaf"] = {"module": "L"}
        with self.assertRaisesRegex(reader.Reject, "dependency cycle"):
            reader.resolve_graph(self.nodes, ["Leaf"], 2)

    def test_substituted_current_parent(self):
        self.nodes["Leaf"]["direct"]["Parent"]["module"] = "Substitute"
        with self.assertRaisesRegex(reader.Reject, "substituted current parent"):
            reader.resolve_graph(self.nodes, ["Leaf"], 2)

    def test_missing_old_edge(self):
        del self.nodes["Parent"]["direct"]["Old"]
        _, boundary = reader.resolve_graph(self.nodes, ["Leaf"], 2)
        with self.assertRaisesRegex(reader.Reject, "old cutoff"):
            reader.check_cutoffs(boundary, self.anchors, 1)

    def test_unused_declaration(self):
        with self.assertRaisesRegex(reader.Reject, "unreachable"):
            reader.resolve_graph(self.nodes, ["Parent"], 2)

    def test_budget(self):
        with self.assertRaisesRegex(reader.Reject, "budget"):
            reader.resolve_graph(self.nodes, ["Leaf"], 129)

    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(reader.Reject, "duplicate JSON key"):
            reader.parse(b'{"count": 0,"count": 1}')


def real_mutation_checks(root, profile):
    """Test downstream shape checks independently of the outer artifact digest."""
    failures = {}

    def rejected(name, operation, expected):
        try:
            operation()
        except reader.Reject as error:
            if expected not in str(error):
                raise
            failures[name] = str(error)
            return
        raise AssertionError(f"accepted negative case: {name}")

    def evidence(spec=None):
        return reader.Evidence(root, spec or profile)

    bad_profile = copy.deepcopy(profile)
    bad_profile["probes"]["two"]["source"]["sha256"] = "0" * 64
    instance = evidence(bad_profile)
    try:
        rejected("replaced_probe", lambda: instance.probe("two"), "unknown program version")
    finally:
        instance.db.close()

    for name, role, changed_field, value, expected in (
            ("local_false_control", "two", "wrong_value_decl_type_mismatch", False, "local controls"),
            ("cyclic_false_control", "cyclic", "mismatched_proof_rejected", False, "control absent"),
            ("frontier_false_control", "frontier", "negative_control_decl_type_mismatch", False, "frontier controls"),
            ("frontier_unresolved", "frontier", "unresolved", ["missing"], "frontier controls"),
            ("support_budget", "frontier", "body_nodes", 12001, "unchecked support"),
            ("support_wrong_kind_status", "frontier", "status", "UNSUPPORTED", "unchecked support"),
    ):
        instance = evidence()
        genuine = instance.single

        def modified(observed_role, token):
            raw = copy.deepcopy(genuine(observed_role, token))
            if observed_role == role:
                if changed_field in ("negative_control_decl_type_mismatch", "unresolved"):
                    raw[changed_field] = value
                else:
                    raw["rows" if role == "frontier" else "roots"][0][changed_field] = value
            return raw

        try:
            with patch.object(instance, "single", modified):
                if role == "two":
                    operation = lambda: reader.local_nodes(instance)
                else:
                    operation = lambda: reader.external_nodes(instance, 1025)
                rejected(name, operation, expected)
        finally:
            instance.db.close()

    instance = evidence()
    try:
        genuine_object = instance.obj
        wait_path = profile["probes"]["two"]["files"][".ordinary.wait.json"]["path"]

        def crossed_wait(binding, *args, **kwargs):
            raw = genuine_object(binding, *args, **kwargs)
            if binding["path"] == wait_path:
                raw["subject_sha256"] = "0" * 64
            return raw

        with patch.object(instance, "obj", crossed_wait):
            rejected("crossed_original_wait", lambda: instance.probe("two"), "mixed native subject")
    finally:
        instance.db.close()
    return failures



class ProtectedAcceptanceChecks(unittest.TestCase):
    """The acceptance reader can be tested without a live coordinator database."""

    def setUp(self):
        import tempfile
        import asset_cumulative_context_r12 as context

        self.context = context
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.area = self.root / context.PROTECTED_MAIN
        self.area.mkdir(parents=True)
        self.name = context.PROTECTED_MAIN + 'accept.json'
        self.hash = 'a' * 64
        self.payload = {
            'schema': context.lineage_reads.CERTIFICATE_SCHEMA, 'profile': 'CURRENT_MATH_ASSET_V2',
            'asset_id': 'fixture', 'contract_sha256': self.hash, 'snapshot_sha256': self.hash,
            'statement_track': 'CONDITIONAL', 'accepted_scope': 'one test source',
            'main_event_id': 22, 'source_bindings': {'FinitePGroups/T.lean': self.hash},
            **{k: {'path': context.PROTECTED_MAIN + k + '.json', 'sha256': self.hash}
               for k in ('environment_evidence', 'semantic_dossier', 'dependency_evidence', 'main_review')},
        }

    def ref(self):
        import json
        raw = json.dumps(self.payload).encode()
        (self.root / self.name).write_bytes(raw)
        return {'path': self.name, 'sha256': reader.sha_bytes(raw)}

    def test_exact_acceptance_read_at_portfolio_gate(self):
        self.assertEqual(self.context.lineage_reads.protected_json(self.root, self.ref()), self.payload)

    def test_unrelated_protected_json(self):
        self.payload['schema'] = self.context.ENV_SCHEMA
        with self.assertRaisesRegex(self.context.BasisError, 'EXACT_INCREMENTAL_ACCEPTANCE_REQUIRED'):
            self.context.lineage_reads.protected_json(self.root, self.ref())

    def test_extra_field(self):
        self.payload['subject'] = 'unexpected'
        with self.assertRaisesRegex(self.context.BasisError, 'EXACT_INCREMENTAL_ACCEPTANCE_REQUIRED'):
            self.context.read_project_acceptance(self.root, self.ref())

    def test_private_review_substitution(self):
        self.payload['main_review']['path'] = 'work/session/child/review.json'
        with self.assertRaisesRegex(self.context.BasisError, 'PROTECTED_ENVIRONMENT_AND_REVIEW'):
            self.context.read_project_acceptance(self.root, self.ref())

    def test_outer_hash_or_traversal(self):
        ref = self.ref()
        with self.assertRaisesRegex(self.context.BasisError, 'REFERENCE_CHANGED'):
            self.context.read_project_acceptance(self.root, dict(ref, sha256='0' * 64))
        with self.assertRaisesRegex(self.context.BasisError, 'NONCANONICAL_REFERENCE'):
            self.context.read_project_acceptance(self.root, dict(ref, path=self.context.PROTECTED_MAIN + '../accept.json'))

    def test_truthy_result_without_receipt(self):
        self.payload['main_event_id'] = True
        with self.assertRaisesRegex(self.context.BasisError, 'ACCEPTANCE_FIELD_TYPE'):
            self.context.read_project_acceptance(self.root, self.ref())


def real_context_mutation_checks(root, profile):
    """Reuse actual inspected wire bytes, without a new Lean run or a full byte sweep."""
    import json
    import theorem_tree as bounded
    import asset_cumulative_context_r12 as adapter

    directory = root / 'work/session/R12-20261119/cumulative-kernel-integration'
    specification = json.loads((directory / 'inspection01/specification01.json').read_bytes())
    log = root / '.coord/build_exit' / (specification['build_id'] + '.stdout')
    observation = bounded.parse_output(log.read_text(encoding='utf-8'), expected_exports=specification['exports'],
                                       expected_scope=specification['scope'], limits=specification['limits'])
    exceptions = (reader.Reject, adapter.BasisError)
    failures = {}

    def rejected(name, action, text):
        try:
            action()
        except exceptions as exc:
            if text not in str(exc):
                raise
            failures[name] = str(exc)
            return
        raise AssertionError(f"accepted negative case: {name}")

    evidence = reader.Evidence(root, profile)
    try:
        reader.local_nodes(evidence)
        root_name = profile['roots'][0]
        rows = {n: dict(observation['declarations'][n], body_artifact_identity=None) for n in profile['roots']}
        original = lambda: adapter.compare_observations(evidence, profile, {"observation": observation}, rows)
        original()
        rows[root_name]['type_expr_sha256'] = '0' * 64
        rejected('actual_current29_root_type', original, 'CHANGED_TYPED_ORIGINAL')
        rows[root_name]['type_expr_sha256'] = observation['declarations'][root_name]['type_expr_sha256']
        parent, flags = next(iter(evidence.nodes[root_name]['direct'].items()))
        original_module = flags['module']
        flags['module'] = original_module + '.Other'
        rejected('real_root_wrong_parent_origin', original, 'ROOT_KERNEL_OCCURRENCES')
        flags['module'] = original_module
        old = evidence.obj(profile['prior']['required'])
        signed = evidence.obj(profile['prior']['graphs'])
        raw_registry = (root/'docs/registry/base_certificates.jsonl').read_bytes().splitlines()
        registry = {j['asset_id']: j for j in (reader.parse(line) for line in raw_registry if line.startswith(b'{'))}
        asset = next(iter(signed))
        acceptance = evidence.obj(registry[asset]['acceptance'])
        env = evidence.obj(acceptance['environment_evidence'])
        older = env['environment']['declarations']
        item = next(n for n in older if n in observation['declarations'])
        changed = copy.deepcopy(older[item])
        changed['body_artifact_identity'] = {"sha256": '0' * 64}
        evidence.current_project_rows = {item: changed}
        rejected('signed_historical_body_artifact', lambda: reader.old_graph(evidence, asset, signed[asset],
                 old['selected'][asset], registry[asset], old['anchors']), 'differs from accepted record')
    finally:
        evidence.db.close()
    return failures


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path)
    ap.add_argument("--profile", type=Path)
    ap.add_argument("--profile-sha256")
    args = ap.parse_args()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (GraphChecks, ProtectedAcceptanceChecks))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    if any((args.root, args.profile, args.profile_sha256)):
        if not all((args.root, args.profile, args.profile_sha256)):
            ap.error("supply --root, --profile and --profile-sha256 together")
        reader.require(reader.digest(args.profile) == args.profile_sha256, "profile digest mismatch")
        profile = reader.parse(args.profile.read_bytes())
        results = {**real_mutation_checks(args.root, profile), **real_context_mutation_checks(args.root, profile)}
        for case, rejected_as in results.items():
            print(f"{case}: {rejected_as}")
