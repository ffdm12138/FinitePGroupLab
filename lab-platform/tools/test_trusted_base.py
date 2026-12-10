"""Synthetic contract tests only. Fixtures are NOT project proof certificates."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

COORD = Path(__file__).resolve().parent / 'coordinator'
if str(COORD) not in sys.path: sys.path.insert(0, str(COORD))
from basis_inventory import BasisError, canonical_hash, file_hash, inside_file, inventory, lean_code
from basis_evidence import KINDS, validate_portfolio
from basis_portfolio import assurance_plan, packet, planner_guidance, report
TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path: sys.path.insert(0, str(TOOLS))
from test_basis_environment import SyntheticEnvironmentFixture


class TrustedBaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.put('FinitePGroups.lean', 'import FinitePGroups.Foundations.A\n')
        self.put('FinitePGroups/Foundations/A.lean', 'import Mathlib\nnamespace FinitePGroups\ndef A : Nat := 1\nend FinitePGroups\n')
        self.put('FinitePGroups/Audit/FullCertification.lean', 'import FinitePGroups.Foundations.A\n')
        self.put('lean-toolchain', 'leanprover/lean4:test\n')
        self.put('lakefile.toml', 'name="FinitePGroups"\n')
        self.put('lake-manifest.json', '{"packages": []}\n')
        self.put('article/source.tex', 'A is the numeral one.\n')
        self.contract = {'asset_id': 'OBJ-A', 'legacy_object_id': 'OBJ-A', 'family': 'test',
                         'purpose': 'test fixture', 'domain': 'Nat', 'statement_track': 'INFRASTRUCTURE',
                         'claim_status': 'CONTRACT_ONLY_NOT_CERTIFIED',
                         'modules': ['FinitePGroups.Foundations.A'], 'declarations': ['FinitePGroups.A'],
                         'source_files': ['article/source.tex'], 'consumer_theorem_ids': ['THESIS-L3.8'],
                         'dependency_asset_ids': [], 'counterexample_questions': ['Is A actually one?']}
        self.portfolio = {'schema': 'TRUSTED_BASE_PORTFOLIO_V1', 'assets': [self.contract]}
        self.save_portfolio()
        self.jsonl('docs/registry/objects.jsonl', [{'object_id': 'OBJ-A', 'core_status': 'IN_CORE'}])
        self.jsonl('docs/registry/object_gates.jsonl', [{'object_id': 'OBJ-A', 'source_check': 1,
             'semantic_check': 1, 'counterexample_check': 1, 'kernel': 1, 'dependency_closed': 1,
             'provenance': 1, 'unverified_legacy': 0}])
        self.jsonl('docs/registry/theorems.jsonl', [{'theorem_id': 'THESIS-L3.8', 'proof_terminal_status': 'PARTIAL_PROOF',
                                                  'source_literal': 'original', 'root_debt': 'real gap'}])
        self.jsonl('docs/dispatch/tasks.jsonl', [{'task_id': 'T-1', 'state': 'READY', 'target': 'THESIS-L3.8'}])
        self.jsonl('docs/registry/base_certificates.jsonl', [])

    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def put_json(self, rel, value):
        self.put(rel, json.dumps(value, ensure_ascii=False, indent=2))

    def jsonl(self, rel, values):
        self.put(rel, ''.join(json.dumps(v) + '\n' for v in values))

    def save_portfolio(self):
        self.put_json('docs/registry/base_contracts.json', self.portfolio)

    def snapshot(self):
        return report(self.root)['assets']['OBJ-A']['snapshot']

    def acceptance(self):
        s = self.snapshot()
        if hasattr(self, "environment_fixture"):
            self.environment_fixture.close()
        # Only these known synthetic numeral outputs are simulated. This is
        # not production source inspection or a substitute for running Lean.
        source = (self.root / "FinitePGroups/Foundations/A.lean").read_text(encoding="utf-8")
        actual_definition = "0" if "def A : Nat := 0" in source else "1"
        self.environment_fixture = SyntheticEnvironmentFixture(self.root, self.contract, s, actual_definition)
        self.addCleanup(self.environment_fixture.close)
        self.environment = self.environment_fixture.environment
        types = {'FinitePGroups.A': self.environment["declarations"]["FinitePGroups.A"]["type_sha256"]}
        challenge_path = 'docs/architecture/receipts/test/challenge.json'
        self.put_json(challenge_path, {'schema':'TRUSTED_BASE_CHALLENGE_V1', 'asset_id':'OBJ-A',
             'snapshot_sha256':s['snapshot_sha256'], 'elaborated_type_sha256':types,
             'specifier_run_id':'synthetic-specifier', 'status':'FIXED_BEFORE_PROOF'})
        self.put('docs/architecture/receipts/test/replay.log', 'SYNTHETIC REPLAY ONLY\n')
        dossier_path = 'docs/architecture/receipts/test/semantic_dossier.json'
        self.dossier = {
            'schema': 'TRUSTED_BASE_SEMANTIC_DOSSIER_V1',
            'asset_id': 'OBJ-A', 'snapshot_sha256': s['snapshot_sha256'],
            'independent_source_reconstruction': {
                'run_id': 'synthetic-specifier', 'blind_to_lean_candidate': True,
                'citations': [{'path': 'article/source.tex', 'locator': 'line 1',
                               'exact_quote': 'A is the numeral one.'}],
                'quantifiers': [], 'hypotheses': [],
                'conclusion': 'The mathematical object is exactly the natural number one.',
                'definitions': [{'symbol': 'A',
                                 'meaning': 'A denotes the natural number one, without preconditions.'}]},
            'independent_lean_interpretation': {
                'run_id': 'synthetic-formal-reader', 'blind_to_source_reconstruction': True,
                'declarations': {'FinitePGroups.A': {
                    **copy.deepcopy(self.environment["declarations"]["FinitePGroups.A"]),
                    'type_sha256': types['FinitePGroups.A'],
                    'elaborated_type': 'Nat',
                    'quantifiers': [], 'hypotheses': [], 'typeclass_instances': [],
                    'conclusion': 'The declaration has value exactly one in the natural numbers.',
                    'definition_expansions': [{
                        'symbol': 'FinitePGroups.A',
                        'lean_definition': '1',
                        'declaration_kind': 'definition', 'body_status': 'PRESENT',
                        'definition_sha256': hashlib.sha256(b"1").hexdigest(),
                        'definition_expr': "Lean.Expr.lit (Lean.Literal.natVal 1)",
                        'definition_expr_sha256': hashlib.sha256(b"Lean.Expr.lit (Lean.Literal.natVal 1)").hexdigest(),
                        'mathematical_meaning': 'The constant one in the natural-number type, with no assumptions.'}]}}},
            'mathematical_adjudication': {
                'run_id': 'synthetic-reviewer', 'saw_prover_transcript': False,
                'statement_track': 'INFRASTRUCTURE',
                'relation': 'INTENDED_FOUNDATION_DEFINITION',
                'reasoned_comparison': ('The source denotes a natural-number constant with no variables; '
                                        'the expanded Lean declaration is exactly that numeral in Nat. '
                                        'No hidden typeclasses, vacuous premises, domain restrictions, '
                                        'or weaker conclusions occur in this controlled synthetic test.'),
                'accepted_scope': 'The fixed Nat constant one only, not any external theorem.',
                'added_hypotheses': [], 'omitted_hypotheses': [],
                'weakened_conclusions': [], 'restricted_domains': [],
                'definition_mismatches': [], 'open_questions': [],
                'adversarial_cases': [{
                    'question': 'Could this closed numeral secretly stand for zero?',
                    'mathematical_finding': 'The explicit definition is the numeral one, and no instantiation can change it.',
                    'disposition': 'NO_CONFLICT_FOUND'}],
                'all_declared_consumers_checked': True}}
        self.put_json(dossier_path, self.dossier)
        self.cert = {'schema': 'TRUSTED_BASE_ACCEPTANCE_V1', 'asset_id': 'OBJ-A',
                     'snapshot_sha256': s['snapshot_sha256'], 'contract_sha256': canonical_hash(self.contract),
                     'producer_run_id': 'synthetic-actor', 'reviewer_run_id': 'synthetic-reviewer',
                     'accepted_by': 'MAIN_VERIFIER', 'elaborated_type_sha256': types, 'receipts': {}}
        self.cert['challenge'] = {'path': challenge_path, 'sha256': file_hash(self.root, challenge_path)}
        self.receipts = {}
        for kind in KINDS:
            raw = f'docs/architecture/receipts/test/{kind}.log'
            self.put(raw, f'SYNTHETIC_TEST_ONLY {kind}; not actual Lean evidence\n')
            r = {'schema': 'TRUSTED_BASE_RECEIPT_V1', 'kind': kind, 'asset_id': 'OBJ-A',
                 'snapshot_sha256': s['snapshot_sha256'], 'contract_sha256': canonical_hash(self.contract),
                 'status': 'PASS', 'execution_status': 'EXECUTED', 'exit_code': 0,
                 'elaborated_type_sha256': types, 'raw_evidence': {'path': raw, 'sha256': file_hash(self.root, raw)},
                 'environment_evidence': copy.deepcopy(self.environment_fixture.reference)}
            if kind == 'kernel':
                r["raw_evidence"] = self.environment_fixture.raw_ref("inspection")
                r.update(build_id=self.environment_fixture.build_id, command_origin='MAIN_CANONICAL_BUILDER',
                         checked_modules=self.contract['modules'], replay_status='PASS', replay_checker='leanchecker',
                         replay_raw_evidence=self.environment_fixture.raw_ref("replay:" + self.contract["modules"][0]))
            elif kind == 'axioms':
                r['axioms_by_declaration'] = {'FinitePGroups.A': []}
                r["raw_evidence"] = self.environment_fixture.raw_ref("inspection")
            elif kind == 'semantic':
                r.update(producer_run_id='synthetic-actor', reviewer_run_id='synthetic-reviewer',
                         reviewer_had_actor_transcript=False, statement_track='INFRASTRUCTURE',
                         open_obligations=[], counterexample_review='PASS', definitions_and_instances_reviewed=True,
                         mathematical_dossier={'path':dossier_path, 'sha256':file_hash(self.root, dossier_path)})
            else:
                r.update(local_module_closure=s['local_module_closure'], external_dependencies_verified=True, open_proof_debts=[])
            self.receipts[kind] = r
        self.save_acceptance()

    def save_acceptance(self):
        for kind, r in self.receipts.items():
            path = f'docs/architecture/receipts/test/{kind}.json'
            self.put_json(path, r)
            self.cert['receipts'][kind] = {'path': path, 'sha256': file_hash(self.root, path)}
        self.jsonl('docs/registry/base_certificates.jsonl', [self.cert])

    def assert_rejected(self, reason=None):
        r = report(self.root)
        self.assertFalse(r['base_export_ready'])
        if reason: self.assertIn(reason, str(r['assets']['OBJ-A']['current_evidence']))

    def test_legacy_six_true_never_means_current_export(self):
        r = report(self.root)
        self.assertTrue(r['assets']['OBJ-A']['legacy_gates_complete'])
        self.assertFalse(r['base_export_ready'])
        self.assertEqual(r['counts']['scoped_export_ready'], 0)

    def test_complete_synthetic_evidence_does_not_certify_independence(self):
        self.acceptance()
        r = report(self.root)
        self.assertFalse(r['base_export_ready'])
        self.assertFalse(r['full_thesis_claim_allowed'])
        self.assertEqual(assurance_plan(r)[0]["asset_id"], "OBJ-A")
        self.assert_rejected("SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED")

    def test_malformed_jsonl_fails_closed(self):
        self.put('docs/registry/theorems.jsonl', '{broken}\n')
        with self.assertRaises(BasisError): report(self.root)

    def test_duplicate_ledger_ids_fail(self):
        row = {'object_id': 'OBJ-A'}
        self.jsonl('docs/registry/objects.jsonl', [row, row])
        with self.assertRaises(BasisError): report(self.root)

    def test_missing_certificate_ledger_is_not_clean(self):
        (self.root/'docs/registry/base_certificates.jsonl').unlink()
        with self.assertRaises(BasisError): report(self.root)

    def test_missing_contract_dependency_rejected(self):
        self.contract['dependency_asset_ids'] = ['UNKNOWN']
        with self.assertRaises(BasisError): validate_portfolio(self.portfolio)

    def test_self_cycle_contract_rejected(self):
        self.contract['dependency_asset_ids'] = ['OBJ-A']
        with self.assertRaises(BasisError): validate_portfolio(self.portfolio)

    def test_import_cycle_rejected(self):
        self.put('FinitePGroups/Foundations/A.lean', 'import FinitePGroups\n')
        with self.assertRaises(BasisError): inventory(self.root)

    def test_missing_local_import_rejected(self):
        self.put('FinitePGroups/Foundations/A.lean', 'import FinitePGroups.Missing\n')
        with self.assertRaises(BasisError): inventory(self.root)

    def test_lab_import_rejected(self):
        self.put('FinitePGroups/Foundations/A.lean', 'import work.Secret\n')
        with self.assertRaises(BasisError): inventory(self.root)

    def test_nested_comments_and_strings_not_code(self):
        c = lean_code('/- sorry /- axiom Fake -/ admit -/\n#check "sorry"\ndef a := 1\n')
        self.assertNotIn('sorry', c)
        self.assertIn('def a', c)

    def test_unterminated_comment_rejected(self):
        with self.assertRaises(BasisError): lean_code('/- unclosed')

    def test_unimported_production_file_is_visible(self):
        self.put('FinitePGroups/Thesis/Hidden.lean', 'def hidden := 1\n')
        r = report(self.root)
        self.assertIn('FinitePGroups.Thesis.Hidden', r['inventory']['outside_entrypoints'])
        self.assertEqual(r['inventory']['modules']['FinitePGroups.Thesis.Hidden']['role_review'], 'HEURISTIC_NOT_CERTIFICATION')

    def test_unrelated_document_does_not_stale_certificate(self):
        self.acceptance(); before = self.snapshot()['snapshot_sha256']
        self.put('docs/unrelated.md', 'new prose\n')
        self.assertEqual(before, self.snapshot()['snapshot_sha256'])
        self.assert_rejected("SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED")

    def test_changed_module_stales_certificate(self):
        self.acceptance(); self.put('FinitePGroups/Foundations/A.lean', 'def changed := 2\n')
        self.assert_rejected('STALE_SNAPSHOT')

    def test_changed_import_dependency_stales_certificate(self):
        self.put('FinitePGroups/Foundations/B.lean', 'def dependency := 1\n')
        self.put('FinitePGroups/Foundations/A.lean', 'import FinitePGroups.Foundations.B\ndef a := 1\n')
        self.acceptance(); self.put('FinitePGroups/Foundations/B.lean', 'def dependency := 2\n')
        self.assert_rejected('STALE_SNAPSHOT')

    def test_changed_source_stales_certificate(self):
        self.acceptance(); self.put('article/source.tex', 'changed informal statement\n')
        self.assert_rejected('STALE_SNAPSHOT')

    def test_changed_toolchain_stales_certificate(self):
        self.acceptance(); self.put('lean-toolchain', 'different-version\n')
        self.assert_rejected('STALE_SNAPSHOT')

    def test_changed_contract_domain_stales_certificate(self):
        self.acceptance(); self.contract['domain'] = 'Nat except zero'; self.save_portfolio()
        self.assert_rejected('STALE_SNAPSHOT')

    def test_bare_pass_receipt_rejected(self):
        self.acceptance(); self.receipts['semantic'] = {'status': 'PASS'}; self.save_acceptance()
        self.assert_rejected('RECEIPT_KIND_SCHEMA')

    def test_self_review_rejected(self):
        self.acceptance(); self.cert['reviewer_run_id'] = self.cert['producer_run_id']; self.save_acceptance()
        self.assert_rejected('INDEPENDENT_REVIEW_ID_REQUIRED')

    def test_review_actor_transcript_rejected(self):
        self.acceptance(); self.receipts['semantic']['reviewer_had_actor_transcript'] = True; self.save_acceptance()
        self.assert_rejected('REVIEW_IS_NOT_INDEPENDENT')

    def test_native_or_sorry_axioms_rejected(self):
        for ax in ('sorryAx', 'Lean.trustCompiler', '_private.foo_native', 'MyAxiom'):
            self.acceptance(); self.receipts['axioms']['axioms_by_declaration']['FinitePGroups.A'] = [ax]
            self.save_acceptance(); self.assert_rejected('NONSTANDARD_AXIOM')

    def test_missing_declaration_axiom_audit_rejected(self):
        self.acceptance(); self.receipts['axioms']['axioms_by_declaration'] = {}; self.save_acceptance()
        self.assert_rejected('AXIOM_SCOPE_INCOMPLETE')

    def test_not_run_replay_rejected(self):
        self.acceptance(); self.receipts['kernel']['replay_status'] = 'NOT_RUN'; self.save_acceptance()
        self.assert_rejected('INDEPENDENT_ENVIRONMENT_REPLAY_REQUIRED')

    def test_incomplete_build_target_rejected(self):
        self.acceptance(); self.receipts['kernel']['checked_modules'] = ['FinitePGroups.Other']; self.save_acceptance()
        self.assert_rejected('KERNEL_MODULE_SCOPE_INCOMPLETE')

    def test_pending_bridge_rejected(self):
        self.acceptance(); self.receipts['dependencies']['open_proof_debts'] = ['ExtensionDebt']; self.save_acceptance()
        self.assert_rejected('DEPENDENCY_OR_VENDOR_DEBT')

    def test_type_hash_mismatch_rejected(self):
        self.acceptance(); self.receipts['semantic']['elaborated_type_sha256'] = {'FinitePGroups.A':'b'*64}; self.save_acceptance()
        self.assert_rejected('RECEIPT_TYPE_MISMATCH')

    def test_raw_log_tamper_rejected(self):
        self.acceptance(); self.put(self.receipts["kernel"]["raw_evidence"]["path"], 'altered')
        self.assert_rejected('RAW_EVIDENCE_HASH')

    def test_path_traversal_rejected(self):
        for path in ('../secret', '/etc/passwd', 'C:/secret', 'docs/../secret', 'docs\\secret'):
            with self.assertRaises(BasisError): inside_file(self.root, path)

    def test_invalid_receipt_kind_rejected(self):
        self.acceptance(); self.receipts['semantic']['kind'] = 'kernel'; self.save_acceptance()
        self.assert_rejected('RECEIPT_KIND_SCHEMA')

    def test_unknown_consumer_rejected(self):
        self.contract['consumer_theorem_ids'] = ['THESIS-MISSING']; self.save_portfolio()
        with self.assertRaises(BasisError): report(self.root)

    def test_lexical_risk_rejected_even_with_fixture_pass(self):
        self.put('FinitePGroups/Foundations/A.lean', 'axiom hidden : False\n')
        self.acceptance(); self.assert_rejected('LEXICAL_TRUST_FLAGS_REQUIRE_RESOLUTION')

    def test_packet_and_plan_are_read_only(self):
        before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.rglob('*') if p.is_file()}
        r = report(self.root); p = packet(self.root, r, 'THESIS-L3.8'); q = assurance_plan(r)
        self.assertEqual(p['theorem']['root_debt'], 'real gap')
        self.assertIn('four-coordinate', p['route_warning'])
        self.assertIn('NONE', p['write_authorization'])
        self.assertEqual(q[0]['asset_id'], 'OBJ-A')
        self.assertEqual(before, {str(f): hashlib.sha256(f.read_bytes()).hexdigest() for f in self.root.rglob('*') if f.is_file()})

    def test_optional_planner_is_fail_closed_on_bad_input(self):
        self.put('docs/registry/base_contracts.json', '{bad}')
        self.assertEqual(planner_guidance(self.root)['BASE_ASSURANCE_STATE'], 'INPUT_ERROR')

    def test_empty_raw_log_rejected(self):
        self.acceptance()
        raw = 'docs/architecture/receipts/test/semantic.log'
        self.put(raw, '')
        self.receipts['semantic']['raw_evidence']['sha256'] = file_hash(self.root, raw)
        self.save_acceptance(); self.assert_rejected('EMPTY_RAW_EVIDENCE')

    def test_missing_frozen_challenge_rejected(self):
        self.acceptance(); self.cert.pop('challenge'); self.save_acceptance()
        self.assert_rejected('FROZEN_CHALLENGE_REQUIRED')

    def test_changed_frozen_type_is_not_proved_target(self):
        self.acceptance()
        ref = self.cert['challenge']; spec = json.loads((self.root/ref['path']).read_text())
        spec['elaborated_type_sha256'] = {'FinitePGroups.A':'b'*64}
        self.put_json(ref['path'], spec); ref['sha256'] = file_hash(self.root, ref['path'])
        self.save_acceptance(); self.assert_rejected('CHALLENGE_TYPE_OR_DEFINITION_MISMATCH')

    def test_replay_flag_without_actual_log_rejected(self):
        self.acceptance(); self.receipts['kernel'].pop('replay_raw_evidence'); self.save_acceptance()
        self.assert_rejected('REPLAY_LOG_REQUIRED')

    def test_changed_dependency_lock_stales_certificate(self):
        self.acceptance(); self.put('lake-manifest.json', '{"packages":["changed"]}')
        self.assert_rejected('STALE_SNAPSHOT')

    def test_asset_cannot_export_before_its_dependency(self):
        other = copy.deepcopy(self.contract)
        other.update(asset_id='OBJ-B', legacy_object_id=None, dependency_asset_ids=[])
        self.contract['dependency_asset_ids'] = ['OBJ-B']
        self.portfolio['assets'].append(other); self.save_portfolio()
        self.acceptance(); r = report(self.root)
        self.assertEqual(r['assets']['OBJ-A']['current_evidence']['status'], 'INVALID_OR_STALE')
        self.assertIn("SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED",
                      str(r['assets']['OBJ-A']['current_evidence']))
        self.assertFalse(r['assets']['OBJ-A']['export_ready'])
        self.assertEqual(r['assets']['OBJ-A']['blocking_asset_dependencies'], ['OBJ-B'])

    def test_replay_adapter_packet_does_not_claim_to_execute(self):
        p = packet(self.root, report(self.root), 'BASIS-REPLAY-ADAPTER')
        self.assertEqual(p['implementation_status'], 'IMPLEMENTED_REQUIRES_EXECUTED_PILOT')
        self.assertIn('NONE', p['write_authorization'])

    def test_main_transaction_rejects_bare_acceptance(self):
        import transactions
        r = {'task_id':'T-1', 'expected_writes':['docs/registry/base_certificates.jsonl'],
             'operations':[{'op':'ACCEPT_BASE_ASSET', 'record':{'asset_id':'OBJ-A'}}]}
        errors, _ = transactions.transaction_validate_record(self.root, None, r)
        self.assertTrue(any('base_acceptance:' in e for e in errors), errors)

    def test_main_transaction_rejects_synthetic_independence(self):
        import transactions
        self.acceptance()
        r = {'task_id':'T-1', 'expected_writes':['docs/registry/base_certificates.jsonl'],
             'operations':[{'op':'ACCEPT_BASE_ASSET', 'record':self.cert}]}
        errors, _ = transactions.transaction_validate_record(self.root, None, r)
        self.assertTrue(any("SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED" in e for e in errors), errors)

    def test_transaction_apply_rechecks_changed_candidate(self):
        import sqlite3
        import transactions
        self.acceptance()
        r = {'task_id':'', 'operations':[{'op':'ACCEPT_BASE_ASSET', 'record':self.cert}]}
        self.put('article/source.tex', 'changed after validation')
        with sqlite3.connect(':memory:') as conn:
            with self.assertRaisesRegex(ValueError, 'BASE_ACCEPTANCE_REFUSED'):
                transactions.apply_transaction_operations(conn, self.root, r)

    def rewrite_dossier(self) -> None:
        dossier_path = 'docs/architecture/receipts/test/semantic_dossier.json'
        self.put_json(dossier_path, self.dossier)
        self.receipts['semantic']['mathematical_dossier'] = {
            'path': dossier_path, 'sha256': file_hash(self.root, dossier_path)}
        self.save_acceptance()

    def test_semantic_receipt_without_mathematical_dossier_rejected(self):
        self.acceptance()
        self.receipts['semantic'].pop('mathematical_dossier')
        self.save_acceptance()
        self.assert_rejected('SEMANTIC_DOSSIER_REQUIRED')

    def test_source_reconstruction_fabricated_quote_rejected(self):
        self.acceptance()
        self.dossier['independent_source_reconstruction']['citations'][0]['exact_quote'] =             'The source explicitly proves an unrelated finite-group classification.'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_SOURCE_QUOTE_NOT_IN_ORIGINAL')

    def test_source_reconstruction_not_blind_rejected(self):
        self.acceptance()
        self.dossier['independent_source_reconstruction']['blind_to_lean_candidate'] = False
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_BLIND_REVIEW_BOUNDARY')

    def test_lean_reader_not_independent_rejected(self):
        self.acceptance()
        self.dossier['independent_lean_interpretation']['run_id'] = 'synthetic-actor'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_INDEPENDENT_ROLES_REQUIRED')

    def test_elaborated_type_mismatch_in_semantic_review_rejected(self):
        self.acceptance()
        self.dossier['independent_lean_interpretation']['declarations']['FinitePGroups.A']['type_sha256'] = 'b'*64
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_FORMAL_TYPE_MISMATCH')

    def test_no_actual_definition_expansion_rejected(self):
        self.acceptance()
        self.dossier['independent_lean_interpretation']['declarations']['FinitePGroups.A']['definition_expansions'] = []
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_FORMAL_DEFINITION_EXPANSION_REQUIRED')

    def test_launder_conditional_as_source_equivalence_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['relation'] = 'SOURCE_EQUIVALENT'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_RELATION_NOT_SUFFICIENT_FOR_TRACK')

    def test_unpaid_assumption_added_to_foundation_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['added_hypotheses'] = ['Assume a phantom property P holds']
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_NOT_SOURCE_EQUIVALENT')

    def test_weakened_conclusion_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['weakened_conclusions'] = ['Replace the entire result with True']
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_UNRESOLVED_MEANING_DELTA')

    def test_counterexample_or_open_issue_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['adversarial_cases'][0]['disposition'] = 'COUNTEREXAMPLE_FOUND'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_COUNTEREXAMPLE_OR_UNKNOWN')

    def test_formal_type_without_hidden_instances_list_rejected(self):
        self.acceptance()
        self.dossier['independent_lean_interpretation']['declarations']['FinitePGroups.A'].pop('typeclass_instances')
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_FORMAL_TYPECLASS_INSTANCES_REQUIRED')

    def test_empty_comparison_in_spite_of_pass_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['reasoned_comparison'] = 'PASS'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_ARGUMENT_MISSING')

    def test_unresolved_meaning_questions_rejected(self):
        self.acceptance()
        self.dossier['mathematical_adjudication']['open_questions'] = [
            'We do not know whether the meaning matches the printed original']
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_UNRESOLVED_MEANING_DELTA')

    def test_elaborated_type_text_must_match_frozen_hash(self):
        self.acceptance()
        self.dossier['independent_lean_interpretation']['declarations']['FinitePGroups.A']['elaborated_type'] = (
            'FinitePGroups.A : Prop')
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_ELABORATED_TYPE_BYTES_MISMATCH')

    def test_source_literal_requires_equivalence_without_extra_domain(self):
        self.contract['statement_track'] = 'SOURCE_LITERAL'
        self.save_portfolio()
        self.acceptance()
        self.dossier['mathematical_adjudication']['statement_track'] = 'SOURCE_LITERAL'
        self.dossier['mathematical_adjudication']['relation'] = 'SOURCE_EQUIVALENT'
        self.dossier['mathematical_adjudication']['restricted_domains'] = [
            'Only the finite case is actually formalized']
        self.receipts['semantic']['statement_track'] = 'SOURCE_LITERAL'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_NOT_SOURCE_EQUIVALENT')

    def test_application_domain_requires_declared_delta(self):
        self.contract['statement_track'] = 'APPLICATION_DOMAIN'
        self.save_portfolio()
        self.acceptance()
        self.dossier['mathematical_adjudication']['statement_track'] = 'APPLICATION_DOMAIN'
        self.dossier['mathematical_adjudication']['relation'] = 'APPLICATION_DOMAIN_ONLY'
        self.receipts['semantic']['statement_track'] = 'APPLICATION_DOMAIN'
        self.rewrite_dossier()
        self.assert_rejected('SEMANTIC_APPLICATION_DOMAIN_DELTA_UNDISCLOSED')


    def test_blind_role_packets_do_not_cross_contaminate(self):
        r = report(self.root)
        src = packet(self.root, r, 'OBJ-A', role='source')
        frm = packet(self.root, r, 'OBJ-A', role='formal')
        judge = packet(self.root, r, 'OBJ-A', role='judge')
        self.assertEqual(src['read_set'], ['article/source.tex'])
        self.assertNotIn('FinitePGroups.A', str(src))
        self.assertNotIn('EQUIVALENT_TO_SOURCE', str(src))
        self.assertIn('FinitePGroups.A', str(frm))
        self.assertNotIn('article/source.tex', str(frm))
        self.assertNotIn('source_literal', str(frm))
        self.assertTrue(judge['requires_two_blind_reports'])
        for role in (src, frm, judge):
            self.assertIn('NONE', role['write_authorization'])
            self.assertNotIn('contract', role)
            self.assertNotIn('current_evidence', role)

    def test_source_and_judge_packets_reject_production_code_as_primary_source(self):
        self.contract["source_files"] = ["FinitePGroups/Foundations/A.lean"]
        self.save_portfolio()
        current = report(self.root)
        for role in ("source", "judge"):
            with self.subTest(role=role), self.assertRaisesRegex(
                    BasisError, "SEMANTIC_SOURCE_BINDING_IS_FORMAL_CODE"):
                packet(self.root, current, "OBJ-A", role=role)
        # Formal and integrator packets remain available to diagnose the defect.
        self.assertEqual(packet(self.root, current, "OBJ-A", role="formal")["kind"],
                         "BLIND_LEAN_ELABORATION")
        self.assertEqual(packet(self.root, current, "OBJ-A")["kind"], "BASIS_REVALIDATION")

    def test_source_packet_rejects_lean_copied_outside_production_directory(self):
        self.put("article/formal-copy.lean", "def A : Nat := 1\\n")
        self.contract["source_files"] = ["article/source.tex", "article/formal-copy.lean"]
        self.save_portfolio()
        with self.assertRaisesRegex(BasisError, "SEMANTIC_SOURCE_BINDING_IS_FORMAL_CODE"):
            packet(self.root, report(self.root), "OBJ-A", role="source")

    def test_source_packet_rejects_production_path_with_text_extension(self):
        self.put("FinitePGroups/definition-copy.txt", "A is the numeral one.\\n")
        self.contract["source_files"] = ["FinitePGroups/definition-copy.txt"]
        self.save_portfolio()
        with self.assertRaisesRegex(BasisError, "SEMANTIC_SOURCE_BINDING_IS_FORMAL_CODE"):
            packet(self.root, report(self.root), "OBJ-A", role="source")

    def test_controlled_review_capability_is_explicit_and_not_an_acceptance(self):
        current = report(self.root)
        capability = current["semantic_review_capability"]
        self.assertEqual(capability["status"], "CONTROLLED_REVIEW_INTEGRATION_REQUIRED")
        self.assertEqual(capability["reason"],
                         "SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED")
        self.assertFalse(current["assets"]["OBJ-A"]["export_ready"])
        self.assertIn("validate_semantic_dossier", capability["authority"])

    def test_role_packet_rejects_non_basis_and_unknown_roles(self):
        r = report(self.root)
        with self.assertRaises(BasisError):
            packet(self.root, r, 'THESIS-L3.8', role='source')
        with self.assertRaises(BasisError):
            packet(self.root, r, 'OBJ-A', role='not_a_role')


    def test_nonobject_certificate_returns_invalid_not_exception(self):
        from basis_evidence import validate_asset_certificate
        snapshot = self.snapshot()
        for payload in ([], 7, "PASS", False):
            with self.subTest(payload=payload):
                result = validate_asset_certificate(self.root, self.contract, snapshot, payload)
                self.assertEqual(result["status"], "INVALID_OR_STALE")
                self.assertIn("CERTIFICATE_NOT_OBJECT", result["reasons"])

    def test_nonobject_semantic_dossier_returns_invalid_not_exception(self):
        self.acceptance()
        path = "docs/architecture/receipts/test/semantic_dossier.json"
        for payload in ([], None, 7, "PASS", False):
            with self.subTest(payload=payload):
                self.put_json(path, payload)
                self.receipts["semantic"]["mathematical_dossier"] = {
                    "path": path, "sha256": file_hash(self.root, path)}
                self.save_acceptance()
                self.assert_rejected("SEMANTIC_DOSSIER_NOT_OBJECT")


    def test_actual_zero_cannot_be_reported_as_one(self):
        self.put("FinitePGroups/Foundations/A.lean",
                 "import Mathlib\nnamespace FinitePGroups\ndef A : Nat := 0\nend FinitePGroups\n")
        self.acceptance()
        self.assertEqual(self.environment["declarations"]["FinitePGroups.A"]["definition"], "0")
        self.assert_rejected("SEMANTIC_DEFINITION_BODY_NOT_ACTUAL_ENVIRONMENT:FinitePGroups.A")

    def test_fully_coordinated_wrong_type_hashes_still_rejected(self):
        self.acceptance()
        false_types = {"FinitePGroups.A": hashlib.sha256(b"Prop").hexdigest()}
        self.cert["elaborated_type_sha256"] = false_types
        challenge = self.cert["challenge"]
        fixed = json.loads((self.root / challenge["path"]).read_text(encoding="utf-8"))
        fixed["elaborated_type_sha256"] = false_types
        self.put_json(challenge["path"], fixed)
        challenge["sha256"] = file_hash(self.root, challenge["path"])
        for receipt in self.receipts.values():
            receipt["elaborated_type_sha256"] = false_types
        self.save_acceptance()
        self.assert_rejected("CERTIFICATE_TYPES_NOT_ACTUAL_ENVIRONMENT")

    def test_formal_export_body_must_match_actual_body(self):
        self.acceptance()
        self.dossier["independent_lean_interpretation"]["declarations"]["FinitePGroups.A"]["definition"] = "0"
        self.rewrite_dossier()
        self.assert_rejected("SEMANTIC_FORMAL_NOT_ACTUAL_ENVIRONMENT:definition")

    def test_formal_type_expr_must_match_actual_full_expr(self):
        self.acceptance()
        self.dossier["independent_lean_interpretation"]["declarations"]["FinitePGroups.A"]["type_expr"] = "fake hidden type"
        self.rewrite_dossier()
        self.assert_rejected("SEMANTIC_FORMAL_NOT_ACTUAL_ENVIRONMENT:type_expr")

    def test_unknown_definition_expansion_is_not_self_asserted_truth(self):
        self.acceptance()
        self.dossier["independent_lean_interpretation"]["declarations"]["FinitePGroups.A"]["definition_expansions"][0]["symbol"] = "NotActuallyExtracted.D"
        self.rewrite_dossier()
        self.assert_rejected("SEMANTIC_DEFINITION_NOT_EXTRACTED:NotActuallyExtracted.D")

    def test_body_expr_mismatch_rejected_even_if_pretty_body_agrees(self):
        self.acceptance()
        self.dossier["independent_lean_interpretation"]["declarations"]["FinitePGroups.A"]["definition_expansions"][0]["definition_expr"] = "fake underlying expression"
        self.rewrite_dossier()
        self.assert_rejected("SEMANTIC_DEFINITION_NOT_ACTUAL_ENVIRONMENT:definition_expr")

    def test_kernel_claimed_build_id_must_be_actual_main_job(self):
        self.acceptance()
        self.receipts["kernel"]["build_id"] = "B-FORGED"
        self.save_acceptance()
        self.assert_rejected("KERNEL_BROKER_BUILD_ID_NOT_ACTUAL")

    def test_kernel_missing_actual_environment_rejected(self):
        self.acceptance()
        self.receipts["kernel"].pop("environment_evidence")
        self.save_acceptance()
        self.assert_rejected("ENVIRONMENT_EVIDENCE_REQUIRED")

    def test_axioms_cannot_disagree_with_actual_extraction(self):
        self.acceptance()
        self.receipts["axioms"]["axioms_by_declaration"] = {"FinitePGroups.A": ["propext"]}
        self.save_acceptance()
        self.assert_rejected("AXIOMS_NOT_ACTUAL_ENVIRONMENT")

if __name__ == '__main__': unittest.main()
