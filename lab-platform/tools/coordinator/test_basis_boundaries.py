"""Private current replay row joins and bounded named-source inventory."""
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest

import basis_inventory as inventory


class BasisReadBoundaryTests(unittest.TestCase):
    def test_real_small_sqlite_row_and_exact_fingerprint_lock_join(self):
        with tempfile.TemporaryDirectory(prefix='basis-row-') as directory:
            root = Path(directory).resolve()
            (root / '.coord').mkdir()
            (root / 'tools/coordinator').mkdir(parents=True)
            db = root / '.coord/state.sqlite'
            bid, asset = 'B-synthetic', 'synthetic-asset'
            row = dict.fromkeys(inventory.JOB_FIELDS, '')
            row.update(build_id=bid, task_id='TASK-synthetic', run_id='RUN-synthetic',
                build_kind='BASIS_REPLAY', validated_target=asset,
                command_origin='MAIN_CANONICAL_BUILDER', provenance_status='MAIN_STRUCTURED_VALIDATED',
                source_request_id='BR-synthetic', source_request_sha256='a'*64,
                source_fingerprint='b'*64, content_key='c'*64, content_fingerprint='{"original":true}',
                cmd=json.dumps(['BASIS_REPLAY_V1', asset]), state='RUNNING', tokens=1,
                worker_id='', lease_id='')
            conn = sqlite3.connect(db)
            try:
                conn.execute('CREATE TABLE builds (' + ','.join('"'+key+'" '+
                    ('INTEGER' if key == 'tokens' else 'TEXT') for key in row) + ')')
                conn.execute('INSERT INTO builds VALUES (' + ','.join('?' for _ in row) + ')', tuple(row.values()))
                conn.commit()
                self.assertLess(db.stat().st_size, 1024*1024)
                observed = inventory.read_running_replay_job(root, asset, bid)
                lock = root / 'tools/coordinator/.lean_resource.lock'
                lock.write_text('BUILD:' + bid + ':B2', encoding='utf-8')
                expected = {key: row[key] for key in ('source_fingerprint', 'content_key', 'content_fingerprint')}
                result = inventory.bind_running_replay_inputs(root, observed, **expected)
                self.assertEqual(result['build_id'], bid)
                self.assertNotIn('mathematical_pass', result)
                for key in expected:
                    with self.subTest(field=key), self.assertRaises(inventory.BasisError):
                        inventory.bind_running_replay_inputs(root, observed, **{**expected, key: 'changed'})
                lock.write_text('BUILD:OTHER:B2', encoding='utf-8')
                with self.assertRaisesRegex(inventory.BasisError, 'SHARED_TOKEN_NOT_HELD'):
                    inventory.bind_running_replay_inputs(root, observed, **expected)
                for key, value in (('state', 'PASSED'), ('tokens', 0), ('worker_id', 'worker'),
                                   ('provenance_status', 'LEASE_AND_SCOPE_VALIDATED'),
                                   ('cmd', '["lake","build","FinitePGroups"]')):
                    conn.execute('UPDATE builds SET "'+key+'"=?', (value,)); conn.commit()
                    with self.subTest(field=key), self.assertRaises(inventory.BasisError):
                        inventory.read_running_replay_job(root, asset, bid)
                    conn.execute('UPDATE builds SET "'+key+'"=?', (row[key],)); conn.commit()
            finally:
                conn.close()

    def test_named_source_inventory_follows_ancestors_and_rejects_lab_import(self):
        with tempfile.TemporaryDirectory(prefix='basis-sources-') as directory:
            root = Path(directory).resolve()
            (root / 'FinitePGroups').mkdir()
            child, parent = 'FinitePGroups.Child', 'FinitePGroups.Parent'
            source = root / 'FinitePGroups/Child.lean'
            source.write_text('import FinitePGroups.Parent\n', encoding='utf-8')
            (root / 'FinitePGroups/Parent.lean').write_text('import Lean\n', encoding='utf-8')
            # An unrelated broken source proves selection remains a named slice.
            (root / 'FinitePGroups/Unselected.lean').write_text('import work.Private\n', encoding='utf-8')
            declaration = child + '.theorem'
            query = {'modules': [child], 'declarations': [declaration],
                     'declaration_origins': {declaration: child}}
            descriptor = {'schema': inventory.CURRENT_LEAF_DESCRIPTOR_SCHEMA,
                'historical_anchor': {'path': inventory.CURRENT_LEAF_HISTORICAL_MAIN+'fixture.json',
                    'bytes': 1, 'sha256': 'a'*64},
                'producer_modules': {child: {'build_id': 'B-private', 'output': {
                    'path': '.coord/build_exit/B-private.module.outputs.json', 'bytes': 1, 'sha256': 'b'*64}}},
                'declaration_origins': query['declaration_origins'], 'query_sha256': inventory.canonical_hash(query)}
            contract = {**query, 'artifact_generation': descriptor, 'bounded_inspection': {
                'schema': inventory.BOUNDED_POLICY_SCHEMA, 'limits': dict(max_declarations=64,
                    max_expression_nodes=2000000, max_type_nodes=100000, max_type_depth=256,
                    max_record_bytes=1048576, max_batch_bytes=8388608, max_dependencies=20000,
                    pp_steps=200000, recursion_depth=1024)}}
            observed = inventory.current_leaf_source_inventory(root, contract)
            self.assertEqual(set(observed['modules']), {child, parent})
            source.write_text('import work.Private\n', encoding='utf-8')
            with self.assertRaisesRegex(inventory.BasisError, 'LAB_IMPORT_IN_PRODUCTION'):
                inventory.current_leaf_source_inventory(root, contract)
            source.write_text('import FinitePGroups.Parent\n', encoding='utf-8')
            descriptor['paid'] = True
            with self.assertRaisesRegex(inventory.BasisError, 'DESCRIPTOR_FIELDS'):
                inventory.current_leaf_source_inventory(root, contract)


class LeanRawStringBoundaryTests(unittest.TestCase):
    def test_raw_delimiter_counts_and_unicode_preserve_positions(self):
        for hashes in ("", "#", "####"):
            with self.subTest(hashes=hashes):
                literal = "r" + hashes + '"' + "中文\\n\nsorry /- --" + '"' + hashes
                source = "def payload := " + literal + "\naxiom visible : False\n"
                masked = inventory.lean_code(source)
                self.assertEqual(len(masked), len(source))
                self.assertEqual([i for i, c in enumerate(masked) if c == "\n"],
                                 [i for i, c in enumerate(source) if c == "\n"])
                self.assertEqual([m.group() for m in inventory._RISK.finditer(masked)], ["axiom"])
                self.assertEqual(masked.index("axiom"), source.index("axiom"))

    def test_shorter_quote_hash_collisions_stay_inside_raw_payload(self):
        source = 'def payload := r###"one "# sorry "## native_decide"###\naxiom visible : False'
        masked = inventory.lean_code(source)
        self.assertEqual([m.group() for m in inventory._RISK.finditer(masked)], ["axiom"])

    def test_raw_backslash_does_not_escape_closing_quote(self):
        source = 'def payload := r#"tail' + "\\" + '"#\naxiom visible : False'
        masked = inventory.lean_code(source)
        self.assertEqual([m.group() for m in inventory._RISK.finditer(masked)], ["axiom"])

    def test_unterminated_raw_or_ordinary_literals_fail_closed(self):
        for source in ('r"', 'r#"payload"', 'r##"payload"#', '"payload', '/- payload'):
            with self.subTest(source=source), self.assertRaisesRegex(
                    inventory.BasisError, "UNTERMINATED_LEAN_COMMENT_OR_STRING"):
                inventory.lean_code(source)

    def test_nested_comments_and_ordinary_strings_keep_existing_behavior(self):
        source = '/- r##" /- nested -/ -/\n' + json.dumps('r#"not a raw string"') + '\naxiom visible : False'
        masked = inventory.lean_code(source)
        self.assertEqual([m.group() for m in inventory._RISK.finditer(masked)], ["axiom"])

    def test_identifier_suffix_is_not_a_raw_prefix(self):
        for prefix in ("foo", "foo_", "foo'", "foo!", "foo?", "Foo.",
                       "α", "É", "₀", "ℝ", "𝒜", "«q»"):
            with self.subTest(prefix=prefix):
                source = prefix + 'r"x\\"y"'
                masked = inventory.lean_code(source)
                self.assertEqual(masked, prefix + "r" + " " * 6)

    def test_raw_fake_imports_are_masked_and_real_import_survives(self):
        source = 'import Lean\n#check r#"\nimport work.Private\nnative_decide\n"#\n'
        masked = inventory.lean_code(source)
        self.assertEqual([m.group(1) for m in inventory._IMPORT.finditer(masked)], ["Lean"])
        self.assertEqual(list(inventory._RISK.finditer(masked)), [])

    def test_r_without_a_raw_opening_preserves_original_code(self):
        source = "import Mathlib\nnamespace r\n theorem result : True := by trivial\nend r\n"
        self.assertEqual(inventory.lean_code(source), source)


if __name__ == '__main__':
    unittest.main()
