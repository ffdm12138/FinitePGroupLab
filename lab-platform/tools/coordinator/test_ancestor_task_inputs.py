"""Private files and in-memory ledgers only; no Lean or mathematical acceptance."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import ancestor_kernel as ancestor
import ancestor_query_contract as query_contract
import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import parent_delta_evidence as delta_evidence
import parent_delta_inputs as delta_inputs
import test_parent_delta as delta_fixtures
import test_ancestor_kernel as old_tests
import test_metadata_observer_inputs as metadata_tests


class AncestorFixture(metadata_tests.ObserverFixture):
    def setUp(self):
        super().setUp()
        self.ancestor_id = self.observe_id.replace('-OBSERVE-', '-ANCESTOR-')
        self.main_dir = self.root / 'work/session/R14-20261127/main' / self.ancestor_id
        self.main_dir.mkdir(parents=True)
        for name in query_contract.LEAN_TEMPLATE_PATHS:
            self.files.write(self.root / name, (Path(__file__).parent / Path(name).name).read_bytes())
        with inputs.planning_paths._planning_scope():
            context = capsule.headers._reader_context(self.root, self.reader_ref)
            self.aq = capsule.ancestor_query_from_context(self.root, producer=self.producer, setup=self.setup,
                reader_reference=self.reader_ref, context=context, limits=copy.deepcopy(old_tests.LIMITS))
        self.phase = {'schema': capsule.ANCESTOR_PHASE_SCHEMA, 'mode': 'DISCOVER',
            'discovery_build_id': None, 'discovery_query': None, 'discovery_target': None,
            'discovery_stdout': None, 'before': None}
        self.aquery_ref = self.main_document('query.json', self.aq)
        self.phase_ref = self.main_document('phase_context.json', self.phase)
        template = (self.root / ancestor.template_path(self.aq)).read_text(encoding='utf-8')
        self.asource_ref = self.document('bounded_inspector.lean', ancestor.render_target(template, self.aq).encode())
        self.abinding = {**self.binding, 'schema': capsule.ANCESTOR_TASK_SCHEMA,
            'query': self.aquery_ref, 'phase_context': self.phase_ref}
        self.aarguments = {'build_kind': 'LEAN_FILE', 'target': self.asource_ref['path'],
                           'source_fingerprint': self.asource_ref['sha256']}
        self.sync_card()

    def main_document(self, name, value):
        path = self.main_dir / name
        self.files.write(path, value if type(value) is bytes else inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def sync_card(self):
        refs = [self.asource_ref, *(self.abinding[k] for k in capsule.ANCESTOR_REFERENCE_FIELDS)]
        self.acard = {'artifact_ancestor_inputs': self.abinding, 'read_set': [r['path'] for r in refs],
            'source_bindings': [{k: r[k] for k in ('path','sha256')} for r in refs]}

    def aplan(self):
        capsule.ancestor_task_binding(self.acard, **self.aarguments)
        return capsule.plan(self.root, binding_value=self.abinding, **self.aarguments, environment={})

    def replace_query(self, query):
        self.aq = query
        self.abinding['query'] = self.main_document('query.json', query)
        self.sync_card()

    def replay(self):
        original_query = self.main_document('original_query.json', self.aq)
        self.before_ref = self.main_document('before.json', {
            'schema': ancestor.SNAPSHOT_SCHEMA_V2, 'closure_sha256': 'b' * 64})
        stdout = self.root / '.coord/build_exit/B-discovery-fixture.stdout'
        self.files.write(stdout, b'parser fixture only; this is not a native interval\n')
        self.replay_phase = {'schema': capsule.ANCESTOR_PHASE_SCHEMA, 'mode': 'REPLAY',
            'discovery_build_id': 'B-discovery-fixture', 'discovery_query': original_query,
            'discovery_target': self.asource_ref, 'discovery_stdout': inputs.root_reference(self.root, stdout),
            'before': self.before_ref}
        self.original_binding = copy.deepcopy(self.abinding)
        self.original_binding['query'] = original_query
        # Preserve the original DISCOVER context instead of relabeling it.
        self.original_binding['phase_context'] = self.main_document('original_phase.json', self.phase)
        self.abinding['phase_context'] = self.main_document('phase_context.json', self.replay_phase)
        self.replace_query({**self.aq, 'mode': 'REPLAY', 'expected_closure_sha256': 'b' * 64,
                            'before_snapshot_sha256': self.before_ref['sha256']})
        template = (self.root / ancestor.template_path(self.aq)).read_text(encoding='utf-8')
        self.asource_ref = self.document('replay/bounded_inspector.lean', ancestor.render_target(template, self.aq).encode())
        self.aarguments = {**self.aarguments, 'target': self.asource_ref['path'],
                           'source_fingerprint': self.asource_ref['sha256']}
        self.sync_card()

    def phase_ledger(self):
        db = sqlite3.connect(':memory:')
        db.row_factory = sqlite3.Row
        self.addCleanup(db.close)
        db.execute('CREATE TABLE builds(build_id TEXT,class TEXT,build_kind TEXT,state TEXT,exit_code INTEGER,'
                   'validated_target TEXT,source_fingerprint TEXT,task_id TEXT,run_id TEXT)')
        db.execute('CREATE TABLE events(event_id INTEGER,event_type TEXT,agent TEXT,build_id TEXT,task_id TEXT,run_id TEXT,payload TEXT)')
        db.execute('CREATE TABLE tasks(task_id TEXT,jsonl_raw TEXT)')
        phase = self.replay_phase
        row = (phase['discovery_build_id'],'B1','LEAN_FILE','DONE',0,
               phase['discovery_target']['path'],phase['discovery_target']['sha256'],'TASK-DISCOVER','RUN-DISCOVER')
        db.execute('INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?)',row)
        refs = [phase['discovery_target'], *(self.original_binding[k] for k in capsule.ANCESTOR_REFERENCE_FIELDS)]
        card = {'artifact_ancestor_inputs': self.original_binding, 'read_set': [r['path'] for r in refs],
                'source_bindings': [{k:r[k] for k in ('path','sha256')} for r in refs]}
        db.execute('INSERT INTO tasks VALUES(?,?)',('TASK-DISCOVER',json.dumps(card)))
        raw_data = {'schema':capsule.ANCESTOR_OBSERVATION_SCHEMA,'scope':capsule.ANCESTOR_SCOPE,'current':True,
            'binding':self.original_binding,'native_input_interval_qualified':False,
            'mathematical_acceptance':False,'compilation_closure_qualified':False,'parent_l2_qualified':False,
            'reader_tcb_observation':{'schema':'LEAN_ANCESTOR_READER_TCB_OBSERVATION_V1','current':True,
                'native_input_interval_qualified':False,'mathematical_acceptance':False}}
        # This test exercises the ledger JOIN only. No fixture is presented to
        # the original native validator or interpreted as mathematical evidence.
        subject = {'input_profile':capsule.ANCESTOR_PROFILE,'artifact_ancestor_inputs':self.original_binding,
                   'ancestor_recipe':{},'ancestor_workspace':{}}
        raw = {'subject':subject,'stdout':phase['discovery_stdout'],'ancestor_data_observation':raw_data}
        native_ref = self.document('discovery_raw_fixture.json',raw)
        qualified = {**raw_data,'native_input_interval_qualified':True,
            'reader_tcb_observation':{**raw_data['reader_tcb_observation'],'native_input_interval_qualified':True}}
        self.phase_payload = {'kind':'BUILD_RESULT','strict_inputs_current':True,'resource_quiescence_qualified':True,
            'verified_stdout':phase['discovery_stdout'],'verified_metadata':native_ref,'ancestor_data_observation':qualified}
        db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',(10,'BUILD_PASS','main',row[0],row[7],row[8],json.dumps(self.phase_payload)))
        return db


class AncestorInputTests(AncestorFixture):
    def test_complete_explicit_map_and_all_inputs_use_separate_native_mode(self):
        selection = self.aplan()
        self.assertEqual(selection['schema'], capsule.ANCESTOR_SELECTION_SCHEMA)
        self.assertFalse(selection['mathematical_acceptance'])
        paths = {r['path'] for r in selection['files'] if r['location']=='repository'}
        self.assertIn(self.phase_ref['path'], paths)
        self.assertIn(ancestor.template_path(self.aq), paths)
        # Compare with the original setup/core algorithm, not another new map.
        original_setup = {**self.setup,'name':self.files.target}
        ref = self.document('original_setup.json',original_setup)
        expected = ancestor.query_from_setup(self.root, ref['path'],requested_roots=self.subject['fqns'],
                                              limits=self.aq['limits'],target_module=self.files.target)
        expected = ancestor.query_with_compact_wire(ancestor.query_with_chunked_encoding(expected))
        self.assertEqual(self.aq,expected)
        recipe = capsule.ANCESTOR_API.execution_recipe(self.root,selection,build_id='B-ancestor-fixture')
        self.assertEqual(recipe['workspace'],'.coord/ancestor_bootstrap/B-ancestor-fixture')
        self.assertNotIn('build',recipe['actual_command'])

    def test_omitted_module_part_or_root_and_wrong_source_fail_closed(self):
        original = copy.deepcopy(self.aq)
        changed = copy.deepcopy(original)
        changed['import_artifacts'] = [r for r in changed['import_artifacts'] if r['module']!='Lean.Unrelated']
        self.replace_query(changed)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_COMPLETE_PRODUCER_QUERY'): self.aplan()
        changed=copy.deepcopy(original)
        next(r for r in changed['import_artifacts'] if r['module']=='Lean')['olean_parts'].pop()
        self.replace_query(changed)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_COMPLETE_PRODUCER_QUERY'): self.aplan()
        changed=copy.deepcopy(original);changed['requested_roots']=['FinitePGroups.Leaf.other']
        self.replace_query(changed)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_COMPLETE_PRODUCER_QUERY'): self.aplan()
        self.replace_query(original)
        self.files.write(self.root/self.asource_ref['path'],b'import Lean\n-- not the fixed ancestor program\n')
        self.asource_ref=inputs.root_reference(self.root,self.root/self.asource_ref['path'])
        self.aarguments['source_fingerprint']=self.asource_ref['sha256'];self.sync_card()
        with self.assertRaisesRegex(ValueError,'FIXED_ANCESTOR_SOURCE'): self.aplan()

    def test_typed_exclusivity_exact_pins_and_v6_only(self):
        for profile in (None,capsule.INPUT_PROFILE,capsule.OWNER_CODEC_PRODUCER_INPUT_PROFILE):
            self.assertFalse(capsule.input_profile_allows(self.abinding,profile))
        self.assertTrue(capsule.input_profile_allows(self.abinding,capsule.ANCESTOR_PROFILE))
        for field in ('artifact_metadata_inputs','artifact_header_inputs','artifact_negative_inputs','certification_inputs'):
            bad={**self.acard,field:{}}
            with self.assertRaisesRegex(ValueError,'EXCLUSIVE_TYPED_CONTRACT'):
                capsule.ancestor_task_binding(bad,**self.aarguments)
        bad={**self.acard,'source_bindings':self.acard['source_bindings'][:-1]}
        with self.assertRaisesRegex(ValueError,'EXACT_SIGNED_INPUTS'):
            capsule.ancestor_task_binding(bad,**self.aarguments)
        with self.assertRaisesRegex(ValueError,'TYPED_FIELD_SCHEMA'):
            capsule.task_binding({k:v for k,v in {**self.acard,'artifact_metadata_inputs':self.abinding}.items()
                if k!='artifact_ancestor_inputs'},**self.aarguments)

    def test_phase_context_is_protected_exact_and_retained_with_nested_replay_refs(self):
        self.replay();selection=self.aplan()
        paths={r['path'] for r in selection['files']}
        for name in ('discovery_query','discovery_target','discovery_stdout','before'):
            self.assertIn(self.replay_phase[name]['path'],paths)
        changed={**self.replay_phase,'before':{**self.before_ref,'sha256':'c'*64}}
        self.abinding['phase_context']=self.main_document('phase_context.json',changed);self.sync_card()
        with self.assertRaisesRegex(ValueError,'ANCESTOR_REPLAY_DOMAIN_CHANGED'): self.aplan()
        self.abinding['phase_context']=self.document('caller_context.json',self.replay_phase);self.sync_card()
        with self.assertRaisesRegex(ValueError,'ANCESTOR_MAIN_PROTECTED_REFERENCE'): self.aplan()

    def test_replay_original_domain_and_mode_cannot_be_relabelled(self):
        self.replay();q=copy.deepcopy(self.aq);q['mode']='DISCOVER';q['expected_closure_sha256']=None;q['before_snapshot_sha256']=None
        self.replace_query(q)
        with self.assertRaisesRegex(ValueError,'ANCESTOR_PHASE_FIELDS'): self.aplan()
        self.replace_query({**q,'mode':'REPLAY','expected_closure_sha256':'b'*64,'before_snapshot_sha256':self.before_ref['sha256']})
        original=inputs.strict_json(inputs.read_bound(self.root,self.replay_phase['discovery_query']))
        original['limits']['max_edges']+=1
        self.replay_phase['discovery_query']=self.main_document('original_query.json',original)
        self.abinding['phase_context']=self.main_document('phase_context.json',self.replay_phase);self.sync_card()
        with self.assertRaisesRegex(ValueError,'ANCESTOR_REPLAY_DOMAIN_CHANGED'):self.aplan()

    def test_real_ledger_join_rejects_fake_main_owner_failure_and_stdout(self):
        self.replay();db=self.phase_ledger()
        capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)
        for field,bad in [('agent','worker'),('run_id','OTHER'),('task_id','OTHER'),('event_type','BUILD_FAIL')]:
            old=db.execute('SELECT '+field+' FROM events').fetchone()[0]
            db.execute('UPDATE events SET '+field+'=?',(bad,))
            with self.assertRaisesRegex(ValueError,'ANCESTOR_REAL_DISCOVERY_MAIN_PASS'):
                capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)
            db.execute('UPDATE events SET '+field+'=?',(old,))
        bad={**self.phase_payload,'verified_stdout':{**self.replay_phase['discovery_stdout'],'sha256':'d'*64}}
        db.execute('UPDATE events SET payload=?',(json.dumps(bad),))
        with self.assertRaisesRegex(ValueError,'ANCESTOR_REAL_DISCOVERY_MAIN_PASS'):
            capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)
        db.execute('UPDATE events SET payload=?',(json.dumps(self.phase_payload),))
        for kind,payload in [('BUILD_FAIL',{'kind':'BUILD_RESULT'}),
                             ('PROGRESS',{'kind':'BUILD_RESULT_UNQUALIFIED'})]:
            db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',
                (11,kind,'main','B-discovery-fixture','TASK-DISCOVER','RUN-DISCOVER',json.dumps(payload)))
            with self.assertRaisesRegex(ValueError,'ANCESTOR_REAL_DISCOVERY_MAIN_PASS'):
                capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)
            db.execute('DELETE FROM events WHERE event_id=11')

    def test_raw_and_main_native_observations_must_match_without_math_upgrade(self):
        self.replay();db=self.phase_ledger()
        for field in ('parent_l2_qualified','mathematical_acceptance','native_input_interval_qualified'):
            bad=copy.deepcopy(self.phase_payload)
            bad['ancestor_data_observation'][field]=not bad['ancestor_data_observation'][field]
            db.execute('UPDATE events SET payload=?',(json.dumps(bad),))
            with self.assertRaisesRegex(ValueError,'ANCESTOR_MAIN_DATA_JOIN'):
                capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)
        bad=copy.deepcopy(self.phase_payload)
        bad['ancestor_data_observation']['reader_tcb_observation']['native_input_interval_qualified']=False
        db.execute('UPDATE events SET payload=?',(json.dumps(bad),))
        with self.assertRaisesRegex(ValueError,'ANCESTOR_MAIN_DATA_JOIN'):
            capsule.validate_ancestor_phase_ledger(db,self.root,self.abinding)

    @unittest.skipUnless(os.name=='nt','actual Windows sharing handles required')
    def test_native_plan_retains_original_ancestor_source_and_olean(self):
        from ctypes import WinError,get_last_error
        import ctypes
        native=ctypes.WinDLL('kernel32',use_last_error=True)
        native.CreateFileW.argtypes=[ctypes.c_wchar_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p]
        native.CreateFileW.restype=ctypes.c_void_p
        native.CloseHandle.argtypes=[ctypes.c_void_p];native.CloseHandle.restype=ctypes.c_int
        paths=[self.root/self.asource_ref['path'],self.root/self.module['outputs']['olean']['binding']['path']]
        with capsule._native_plan(self.root,binding_value=self.abinding,**self.aarguments,environment={}) as (selected,scope):
            self.assertIs(scope,inputs.planning_paths._current())
            for path in paths:
                handle=native.CreateFileW(str(path),0x40000000,7,None,3,0,None)
                if handle!=ctypes.c_void_p(-1).value:
                    native.CloseHandle(handle);self.fail('retained original permitted a writer: '+str(path))
                self.assertEqual(get_last_error(),32)
        for path in paths:
            handle=native.CreateFileW(str(path),0x40000000,7,None,3,0,None)
            if handle==ctypes.c_void_p(-1).value:raise WinError(get_last_error())
            self.assertTrue(native.CloseHandle(handle))


class AncestorSnapshotVersionTests(unittest.TestCase):
    def test_original_three_render_versions_and_error_identity_are_preserved(self):
        self.assertIs(ancestor.query_checked,query_contract.query_checked)
        self.assertIs(ancestor.AncestorKernelError,query_contract.AncestorKernelError)
        q=old_tests.query();queries=[q,ancestor.query_with_chunked_encoding(q)]
        queries.append(ancestor.query_with_compact_wire(queries[-1]))
        goldens=[(16529,'bd24af81ae9976c5d6cf80518de4433ce34faacf4d8a98b7f47b1bd11519fc4c'),
                 (16713,'8f641f1ee3394b06109b79ac735bb08d4e35fd4a5d421606dc3ca8e8f7c6c2fa'),
                 (19078,'d7ec6067b68d58df1a72c5ea8e6831bdf930ee7824797c0f1a39dc3026eaab30')]
        for q,expected in zip(queries,goldens,strict=True):
            template=(Path(__file__).parent/Path(ancestor.template_path(q)).name).read_text(encoding='utf-8')
            raw=ancestor.render_target(template,q).encode('utf-8')
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),expected)

    def test_versions_preserve_exact_implementation_and_reject_math_or_version_drift(self):
        q,mods,rows=old_tests.fixture()
        observation=ancestor.parse_output(old_tests.wire(q,mods,rows),query=q,require_replay=False)
        v1=old_tests.snapshot(observation);v2=copy.deepcopy(v1)
        v2['schema']=ancestor.SNAPSHOT_SCHEMA_V2;v2['implementation']=v2['implementation'][1:]
        v2['relevant_sha256']=ancestor.digest(ancestor.snapshot_relevant_payload(v2))
        for snap in (v1,v2):
            with patch.object(ancestor,'capture_inputs',return_value=snap) as capture:
                ancestor.validate_input_snapshots(Path('.'),observation,snap,copy.deepcopy(snap))
                capture.assert_called_once_with(Path('.'),observation,schema=snap['schema'])
            for key in ('module_sources','artifacts_by_module','root_inputs','toolchain_artifacts','implementation'):
                current=copy.deepcopy(snap);container=current[key]
                item=next(iter(container.values())) if isinstance(container,dict) else container
                if isinstance(item,list):item=item[0]
                item['sha256']='e'*64
                with patch.object(ancestor,'capture_inputs',return_value=current):
                    with self.assertRaisesRegex(ValueError,'CURRENT_RELEVANT_INPUT_CHANGED'):
                        ancestor.validate_input_snapshots(Path('.'),observation,snap,copy.deepcopy(snap))
        with self.assertRaisesRegex(ValueError,'SNAPSHOT_VERSION_CHANGED'):
            ancestor.validate_input_snapshots(Path('.'),observation,v1,v2)
        wrong=copy.deepcopy(v2);wrong['implementation']=v1['implementation']
        wrong['relevant_sha256']=ancestor.digest(ancestor.snapshot_relevant_payload(wrong))
        with self.assertRaisesRegex(ValueError,'SNAPSHOT_REQUIRED_INPUTS'):ancestor._snapshot_checked(wrong,observation)

    def test_actual_v2_capture_ignores_python_only_but_v1_binds_it(self):
        f=metadata_tests.ObserverFixture();f.setUp();self.addCleanup(f.doCleanups)
        for path in ancestor.IMPLEMENTATION_PATHS:
            f.files.write(f.root/path,b'actual private fixture '+path.encode())
        for path in ('Lean/Replay.lean','Lean/Setup.lean','Lean/Util/FoldConsts.lean'):
            f.files.write(f.files.pinned/'src/lean'/path,b'fixture support\n')
        for name in ('lean','lake','leanchecker'):
            f.files.write(f.files.pinned/'bin'/name,('fixture '+name).encode())
        observation={'closure_sha256':'b'*64,'modules':{f.files.target:{'artifacts':[
            {'path':str(f.root/f.module['outputs']['olean']['binding']['path'])}]}}}
        suffix='.exe' if os.name=='nt' else ''
        with patch.object(ancestor.shutil,'which',side_effect=lambda n:str(f.files.pinned/'bin'/(n+suffix))):
            v1=ancestor.capture_inputs(f.root,observation)
            v2=ancestor.capture_inputs(f.root,observation,schema=ancestor.SNAPSHOT_SCHEMA_V2)
            f.files.write(f.root/ancestor.IMPLEMENTATION_PATHS[0],b'changed only Python consumer\n')
            after1=ancestor.capture_inputs(f.root,observation)
            after2=ancestor.capture_inputs(f.root,observation,schema=ancestor.SNAPSHOT_SCHEMA_V2)
        self.assertNotEqual(ancestor.snapshot_relevant_payload(v1),ancestor.snapshot_relevant_payload(after1))
        self.assertEqual(ancestor.snapshot_relevant_payload(v2),ancestor.snapshot_relevant_payload(after2))
        self.assertEqual([r['path'] for r in v2['implementation']],list(ancestor.IMPLEMENTATION_PATHS[1:]))



class CurrentDeltaClosureTests(AncestorFixture):
    """Real byte/query/custody owners; original native authority is one unit seam."""

    def setUp(self):
        super().setUp()
        self.parent_module = "FinitePGroups.Parent"
        self.parent_name = self.parent_module + ".old"
        self.files.write(self.root / delta_inputs.SOURCE_PATH,
                         (Path(__file__).parent / Path(delta_inputs.SOURCE_PATH).name).read_bytes())
        self.current_roots = [self._absolute(ref) for ref in self.basis["root_inputs"]
                              if ref["path"] in ancestor.ROOT_INPUTS]
        self.current_tools = [self._absolute(ref) for ref in self.basis["toolchain_files"]]
        parent_record = self.basis["modules"][self.parent_module]
        parent_parts = [self._absolute(ref) for ref in parent_record["artifacts"]
                        if ref["path"].endswith((".olean", ".olean.server", ".olean.private"))]
        parent_rows = {self.parent_name: delta_fixtures.row(self.parent_name, self.parent_module)}
        self.parent_imports = [{"module": name, "import_all": False, "exported": True, "meta": False}
                               for name in parent_record["imports"]]
        parent_kernel = {"complete_required_ancestor_acceptance": True, "fresh_kernel_replay": True,
            "requested_roots": [self.parent_name], "declarations": parent_rows,
            "artifacts_by_module": {self.parent_module: parent_parts},
            "module_imports": {self.parent_module: self.parent_imports},
            "current_inputs": {"module_sources": {self.parent_module: self._absolute(parent_record["source"])},
                "root_inputs": self.current_roots, "toolchain_artifacts": self.current_tools}}
        certificate = self.main_document("parent-certificate.json", {"fixture": "certificate"})
        environment = self.main_document("parent-environment.json", {"fixture": "environment"})
        self.parent = {"context": {"required_kernel": parent_kernel,
            "environment": {"dependency_tree": {"whole_environment_qualified": False}},
            "snapshot": {"snapshot_sha256": "b" * 64}},
            "acceptance": {"environment_evidence": environment, "contract_sha256": "c" * 64},
            "certificate": {"acceptance": certificate}, "contract": {"asset_id": "synthetic-parent"},
            "transaction_id": "TX-SYNTHETIC-PARENT"}
        self.parent_scope = delta_evidence.scope_from_parent(self.root, self.parent)
        scope_ref = self.main_document("parent-scope.json", self.parent_scope)
        self.phase = {"schema": delta_inputs.PHASE_SCHEMA, "mode": "DELTA", "parent_scope": scope_ref}
        self.abinding["phase_context"] = self.main_document("phase_context.json", self.phase)
        self.aq = query_contract.parent_delta_query(self.aq, query_contract.digest(self.parent_scope), parent_rows)
        self.abinding["query"] = self.main_document("query.json", self.aq)
        self.files.write(self.root / query_contract.PARENT_DELTA_TEMPLATE,
                         (Path(__file__).parent / Path(query_contract.PARENT_DELTA_TEMPLATE).name).read_bytes())
        template = (self.root / ancestor.template_path(self.aq)).read_text(encoding="utf-8")
        self.asource_ref = self.document("bounded_inspector.lean",
                                         ancestor.render_target(template, self.aq).encode())
        self.aarguments = {"build_kind": "LEAN_FILE", "target": self.asource_ref["path"],
                           "source_fingerprint": self.asource_ref["sha256"]}
        self.sync_card()
        self.selection = self.aplan()
        self._native_records(scope_ref)

    def _absolute(self, ref):
        return {key: (str(self.files.pinned / ref[key]) if key == "path"
                      and ref["location"] == "toolchain" else ref[key])
                for key in ("path", "bytes", "sha256")}

    def _native_records(self, scope_ref):
        build = "B-current-delta-fixture"
        recipe = capsule.execution_recipe(self.root, self.selection, build_id=build)
        marker = self.document("workspace.json", capsule.workspace_marker(self.abinding, recipe))
        before = [self.asource_ref, *(self.abinding[k] for k in capsule.ANCESTOR_REFERENCE_FIELDS),
                  inputs.root_reference(self.root, self.root / "lean-toolchain")]
        subject = {"input_profile": capsule.ANCESTOR_PROFILE, "inputs_before": before,
            capsule.ANCESTOR_KEYS["binding"]: self.abinding, capsule.ANCESTOR_KEYS["recipe"]: recipe,
            capsule.ANCESTOR_KEYS["workspace"]: marker}
        observed = capsule._observation_fields(self.selection, recipe=recipe)
        qualified = {**observed, "native_input_interval_qualified": True,
            "reader_tcb_observation": {**observed["reader_tcb_observation"],
                                       "native_input_interval_qualified": True}}
        controller = self.document("delta-controller.json", {capsule.ANCESTOR_KEYS["observation"]: observed})
        self.package = {"binding": self.abinding, "source": self.asource_ref}
        package_ref = self.document("delta-package.json", self.package)
        modules = {}
        for name in (self.parent_module, self.files.target):
            record = self.basis["modules"][name]
            parts = [self._absolute(ref) for ref in record["artifacts"]
                     if ref["path"].endswith((".olean", ".olean.server", ".olean.private"))]
            modules[name] = {"artifacts": [{"path": str(self.root / ref["path"])} for ref in parts],
                "imports": [{"module": item, "import_all": False, "exported": True, "meta": False}
                            for item in record["imports"]]}
        self.native_values = [{"name": self.subject["fqns"][0], "module": self.files.target,
                               "deps": [self.parent_name]},
                              {"name": self.parent_name, "module": self.parent_module, "cut": True}]
        self.wire_modules = modules
        stdout = self.document("delta.stdout", delta_fixtures.encoded(
            delta_fixtures.wire(self.aq, self.native_values, modules)))
        self.native = {"row": {"build_id": build, "task_id": self.ancestor_id, "run_id": "RUN-UNIT",
            "build_kind": "LEAN_FILE", "validated_target": self.asource_ref["path"],
            "source_fingerprint": self.asource_ref["sha256"]}, "stdout": stdout,
            "metadata": {"subject": subject, capsule.ANCESTOR_KEYS["observation"]: observed},
            "terminal": {"controller": controller, "original_wait": {"fixture": True},
                         "resource_observation": {"fixture": True}},
            "build_pass_event": {"event_id": 11, "payload": {capsule.ANCESTOR_KEYS["observation"]: qualified}},
            "controller_drift": []}
        self.current = {"root_inputs": self.current_roots, "toolchain_artifacts": self.current_tools,
            "artifacts_by_module": {name: [self._absolute(ref) for ref in self.basis["modules"][name]["artifacts"]
                if ref["path"].endswith((".olean", ".olean.server", ".olean.private"))] for name in modules},
            "module_sources": {name: self._absolute(self.basis["modules"][name]["source"]) for name in modules},
            "relevant_sha256": "d" * 64, "packages": {}}
        self.delta_ref = self.main_document("delta-evidence.json", {"schema": delta_inputs.EVIDENCE_SCHEMA,
            "preparation": package_ref, "build_id": build, "parent_scope": scope_ref})

    def recorded_selection(self):
        with inputs.planning_paths._reading_scope():
            return capsule._recorded_ancestor_selection(self.root, self.package, self.native)

    def consume_delta(self, *, strict=False):
        # The native proof and Git capture are explicit synthetic seams. Fresh
        # source/olean resolution, hashes, original manifest and parser are real.
        with patch.object(delta_evidence, "_native_package", return_value=(self.package, self.native)), \
             patch.object(ancestor, "capture_inputs", return_value=copy.deepcopy(self.current)):
            function = delta_evidence.validate_result if strict else delta_evidence.validate_current_closure
            return function(self.root, self.delta_ref, self.parent)

    def test_recorded_vector_matches_full_original_plan_without_current_plan(self):
        with patch.object(capsule, "_plan", side_effect=AssertionError("no current full plan")), \
             patch.object(capsule, "_derive_basis", side_effect=AssertionError("no current basis")), \
             patch.object(capsule.headers, "_reader_plan", side_effect=AssertionError("no current reader tree")):
            recorded = self.recorded_selection()
        self.assertEqual(recorded, {key: value for key, value in self.selection.items() if key != "paths"})
        self.assertGreater(len(recorded["files"]), len(self.native["metadata"]["subject"]["inputs_before"]))
        self.assertFalse(recorded["mathematical_acceptance"])
        self.assertFalse(recorded["compilation_closure_qualified"])
        self.assertFalse(recorded["parent_l2_qualified"])

    def test_recorded_vector_refuses_mixed_manifest_recipe_and_controller(self):
        binding = copy.deepcopy(self.abinding)
        binding["basis"] = self.document("other-basis.json", self.basis)
        original = self.package["binding"]
        self.package["binding"] = binding
        try:
            with self.assertRaisesRegex(ValueError, "RECORDED_DELTA_SIGNED_REFERENCE"):
                self.recorded_selection()
        finally:
            self.package["binding"] = original
        subject = self.native["metadata"]["subject"]
        recipe = subject[capsule.ANCESTOR_KEYS["recipe"]]
        changed_recipe = copy.deepcopy(recipe)
        changed_recipe["actual_command"].append("--unapproved")
        subject[capsule.ANCESTOR_KEYS["recipe"]] = changed_recipe
        try:
            with self.assertRaisesRegex(ValueError, "RECORDED_DELTA_RECIPE"):
                self.recorded_selection()
        finally:
            subject[capsule.ANCESTOR_KEYS["recipe"]] = recipe
        self.assertEqual(self.recorded_selection(),
                         {key: value for key, value in self.selection.items() if key != "paths"})
        old = self.native["terminal"]["controller"]
        for field in ("selection_sha256", "reader_tcb_observation"):
            observed = copy.deepcopy(self.native["metadata"][capsule.ANCESTOR_KEYS["observation"]])
            if field == "reader_tcb_observation":
                observed[field]["input_set_sha256"] = "f" * 64
            else:
                observed[field] = "f" * 64
            self.native["terminal"]["controller"] = self.document(
                field + "-controller.json", {capsule.ANCESTOR_KEYS["observation"]: observed})
            with self.assertRaisesRegex(ValueError, "RECORDED_DELTA_FULL_SELECTION_CHANGED"):
                self.recorded_selection()
        self.native["terminal"]["controller"] = old

    def test_recorded_vector_rejects_noncanonical_original_query(self):
        old_ref = self.abinding["query"]
        query_ref = self.document("noncanonical-query.json", b" " + inputs.canonical(self.aq))
        self.abinding["query"] = query_ref
        subject = self.native["metadata"]["subject"]
        subject["inputs_before"] = [query_ref if ref == old_ref else ref for ref in subject["inputs_before"]]
        previous = subject[capsule.ANCESTOR_KEYS["recipe"]]
        subject[capsule.ANCESTOR_KEYS["recipe"]] = capsule._recipe(self.root, self.asource_ref,
            self.abinding, self.native["row"]["build_id"], previous["toolchain"])
        with self.assertRaisesRegex(ValueError, "ANCESTOR_QUERY_VERSION"):
            self.recorded_selection()

    def test_original_history_does_not_qualify_unrelated_current_reader_bytes(self):
        baseline = self.recorded_selection()
        path = self.files.pinned / "lib/lean/Lean/Unrelated.olean"
        old = path.read_bytes()
        path.write_bytes(old[:-1] + bytes([old[-1] ^ 1]))
        try:
            self.assertEqual(self.recorded_selection(), baseline)
            with self.assertRaises(ValueError):
                capsule.verify_files(self.root, self.selection)
        finally:
            path.write_bytes(old)

    def test_current_closure_preserves_exact_original_result_and_full_public_entry(self):
        current = self.consume_delta()
        strict = self.consume_delta(strict=True)
        self.assertEqual(current, strict)
        self.assertFalse(current["fresh_kernel_replay"])
        self.assertTrue(current["complete_required_ancestor_acceptance"])
        self.assertFalse(current["historical_source_artifact_lineage_validated"])
        self.assertFalse(current["mathematical_semantics_reviewed"])
        self.assertEqual(set(current["artifacts_by_module"]), set(self.wire_modules))

    def test_current_closure_rejects_source_and_olean_bytes_with_stale_capture(self):
        refs = [self.current["module_sources"][self.parent_module],
                self.current["artifacts_by_module"][self.parent_module][0]]
        first = self.consume_delta()
        for index, ref in enumerate(refs):
            path = self.root / ref["path"]
            raw = path.read_bytes()
            info = path.stat()
            changed = raw.replace(b"Basic", b"BasiC") if index == 0 else raw[:-1] + bytes([raw[-1] ^ 1])
            self.assertNotEqual(changed, raw)
            self.assertEqual(len(changed), len(raw))
            path.write_bytes(changed)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            try:
                with self.assertRaisesRegex(ValueError, "REQUIRED_SOURCE_OR_OLEAN_CHANGED"):
                    self.consume_delta()
            finally:
                path.write_bytes(raw)
                os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            self.assertEqual(self.consume_delta(), first)

    def test_current_closure_rejects_missing_domain_optional_member_and_toolchain(self):
        original = copy.deepcopy(self.current)
        del self.current["module_sources"][self.parent_module]
        with self.assertRaisesRegex(ValueError, "DELTA_CURRENT_MODULE_DOMAIN"):
            self.consume_delta()
        self.current = copy.deepcopy(original)
        path = self.root / self.current["artifacts_by_module"][self.parent_module][0]["path"]
        optional = Path(str(path) + ".server")
        optional.write_bytes(b"new optional member")
        try:
            with self.assertRaisesRegex(ValueError, "REQUIRED_OPTIONAL_PART_CHANGED"):
                self.consume_delta()
        finally:
            optional.unlink()
        self.current = copy.deepcopy(original)
        self.current["toolchain_artifacts"][0]["sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "DELTA_PARENT_TOOLCHAIN_CHANGED"):
            self.consume_delta()
        self.current = original

    def test_current_closure_rejects_parent_drift_and_native_failure_before_reuse(self):
        old = self.parent["context"]["snapshot"]["snapshot_sha256"]
        self.parent["context"]["snapshot"]["snapshot_sha256"] = "e" * 64
        with patch.object(delta_evidence, "_native_package") as native:
            with self.assertRaisesRegex(ValueError, "DELTA_CURRENT_PARENT_CHANGED"):
                delta_evidence.validate_current_closure(self.root, self.delta_ref, self.parent)
        native.assert_not_called()
        self.parent["context"]["snapshot"]["snapshot_sha256"] = old
        with patch.object(delta_evidence, "_native_package", side_effect=ValueError("original wait refused")):
            with self.assertRaisesRegex(ValueError, "original wait refused"):
                delta_evidence.validate_current_closure(self.root, self.delta_ref, self.parent)
        self.assertTrue(self.consume_delta()["complete_required_ancestor_acceptance"])

    def test_current_closure_never_accepts_inserted_or_omitted_parent_cut(self):
        original = self.native["stdout"]
        records = delta_fixtures.wire(self.aq, self.native_values, self.wire_modules)
        cut = next(record for record in records if record["record"] == "cut")
        changed = copy.deepcopy(records)
        next(record for record in changed if record["record"] == "cut")["name"] = self.parent_name + ".absent"
        self.native["stdout"] = self.document("wrong-cut.stdout", delta_fixtures.encoded(changed))
        with self.assertRaises(ValueError):
            self.consume_delta()
        changed = [record for record in records if record is not cut]
        self.native["stdout"] = self.document("missing-cut.stdout", delta_fixtures.encoded(changed))
        with self.assertRaises(ValueError):
            self.consume_delta()
        self.native["stdout"] = original
        self.assertTrue(self.consume_delta()["complete_required_ancestor_acceptance"])


if __name__=='__main__':unittest.main()
