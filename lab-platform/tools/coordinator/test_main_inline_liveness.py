"""Private in-memory task/lease tests; no host process, production DB or clock waits.

The production sweep/start bodies and orphan/slot cleanup SQL run unchanged.
Native build settlement and full task-transition policy are explicit seams; these
tests only decide whether heartbeat age permits entering those existing paths.
"""
from __future__ import annotations
import __future__
import ast
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from core import age_seconds

HERE = Path(__file__).resolve().parent
OLD = '2000-01-01T00:00:00Z'


def extract(filename, name, env):
    tree = ast.parse((HERE / filename).read_bytes())
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(HERE / filename), 'exec',
                 flags=__future__.annotations.compiler_flag), env)
    return env[name]


class KeepOpen:
    def __init__(self, conn):
        self.conn = conn
    def __getattr__(self, name):
        return getattr(self.conn, name)
    def close(self):
        pass


class MainInlineLivenessTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.executescript('''
            CREATE TABLE tasks(task_id PRIMARY KEY,state,owner_role,owner_run_id,heartbeat,claimed_at);
            CREATE TABLE leases(task_id,path);
            CREATE TABLE agent_slots(slot_id PRIMARY KEY,task_id,holder,role,state,claimed_at,heartbeat);
            CREATE TABLE events(event_type,task_id,run_id,agent,payload);
        ''')
        self.now = datetime.now(timezone.utc).isoformat()
        self.failed_runs, self.cleared, self.messages = [], [], []
        def event(conn, event_type, *, task_id='', run_id='', agent='', payload=None, **_kwargs):
            conn.execute('INSERT INTO events VALUES(?,?,?,?,?)',
                         (event_type, task_id, run_id, agent, json.dumps(payload or {})))
        def drop(conn, task_id):
            conn.execute('DELETE FROM leases WHERE task_id=?', (task_id,))
        def clear(conn, task_id, state, **_kwargs):
            self.cleared.append(task_id)
            conn.execute('UPDATE tasks SET state=?,owner_run_id=NULL,heartbeat=NULL WHERE task_id=?', (state, task_id))
        self.env = dict(Path=Path, sqlite3=sqlite3, age_seconds=age_seconds,
            get_stale_seconds=lambda _conn, _root: 60, emit_event=event, drop_leases_for_task=drop,
            fail_builds_for_run=lambda _conn, run: self.failed_runs.append(run), clear_runtime=clear,
            refresh_full_waiting=lambda _conn: None, emit=self.messages.append, emit_err=self.messages.append,
            require_main_actor=lambda _args, _command: True, CLAIM_FAIL=4,
            connect=lambda _db, _root: KeepOpen(self.conn), begin_immediate=lambda conn: conn.execute('BEGIN IMMEDIATE'),
            get_task=lambda conn, tid: conn.execute('SELECT * FROM tasks WHERE task_id=?', (tid,)).fetchone(),
            rollback=lambda conn: conn.execute('ROLLBACK'), now_iso=lambda: self.now,
            stage_policy=SimpleNamespace(preflight_error=Mock(return_value=None)),
            task_execution_role_error=lambda _row, _root: None,
            research_continuity=SimpleNamespace(governance_last=Mock(side_effect=AssertionError('RUNNING cannot open a new attempt'))))
        for name in ('heartbeat_iso', 'is_heartbeat_stale', 'drop_orphan_leases',
                     'release_held_slots', 'release_detached_held_slots'):
            extract('leases.py', name, self.env)
        self.sweep = extract('builds.py', 'sweep_stale', self.env)
        self.start = extract('tasks.py', 'cmd_start', self.env)

    def add(self, tid, role='MAIN_INLINE', state='RUNNING', heartbeat=OLD):
        self.conn.execute('INSERT INTO tasks VALUES(?,?,?,?,?,?)', (tid, state, role, 'RUN-' + tid, heartbeat, OLD))
        self.conn.execute('INSERT INTO leases VALUES(?,?)', (tid, 'work/' + tid))
        self.conn.execute('INSERT INTO agent_slots VALUES(?,?,?,?,?,?,?)',
                          ('SLOT-' + tid, tid, 'RUN-' + tid, 'worker', 'HELD', OLD, heartbeat))

    def row(self, tid):
        return self.conn.execute('SELECT * FROM tasks WHERE task_id=?', (tid,)).fetchone()

    def events(self):
        return [(row, json.loads(row['payload'])) for row in self.conn.execute('SELECT * FROM events')
                if json.loads(row['payload']).get('kind') == 'TASK_STALE_RECLAIM']

    def test_passive_sweep_preserves_old_main_task_leases_slots_and_original_run(self):
        self.add('MAIN')
        original = dict(self.row('MAIN'))
        self.assertEqual(self.sweep(self.conn, Path('.'), requeue_marked=True), (0, 0, []))
        self.assertEqual(dict(self.row('MAIN')), original)
        self.assertEqual(self.conn.execute('SELECT COUNT(*) FROM leases').fetchone()[0], 1)
        self.assertEqual(self.conn.execute('SELECT state FROM agent_slots').fetchone()[0], 'HELD')
        self.assertEqual((self.failed_runs, self.cleared, self.events()), ([], [], []))

    def test_expired_worker_recovery_is_retained_while_main_keeps_its_resources(self):
        self.add('MAIN')
        self.add('CHILD', 'CHILD_WORKER')
        self.assertEqual(self.sweep(self.conn, Path('.'), requeue_marked=True), (1, 1, ['CHILD']))
        self.assertEqual((self.row('MAIN')['state'], self.row('CHILD')['state']), ('RUNNING', 'READY'))
        self.assertEqual(self.failed_runs, ['RUN-CHILD'])
        self.assertEqual([r[0] for r in self.conn.execute('SELECT task_id FROM leases')], ['MAIN'])
        event, payload = self.events()[0]
        self.assertEqual((event['agent'], event['task_id'], event['run_id']), ('main', 'CHILD', 'RUN-CHILD'))
        self.assertEqual((payload['previous_state'], payload['previous_heartbeat'], payload['stale_seconds']),
                         ('RUNNING', OLD, 60))
        self.assertFalse(payload['explicit_main_recovery'])
        self.assertTrue(payload['requeue_requested'])

    def test_only_exact_main_inline_role_is_exempt_from_passive_heartbeat_recovery(self):
        for index, role in enumerate(('MAIN', 'main_inline', '', None, 'CHILD_WORKER')):
            self.add(str(index), role)
        marked, requeued, ids = self.sweep(self.conn, Path('.'))
        self.assertEqual((marked, requeued, set(ids)), (5, 0, {'0', '1', '2', '3', '4'}))

    def test_explicit_recovery_can_mark_old_main_with_an_auditable_original_identity(self):
        self.add('MAIN')
        self.assertEqual(self.sweep(self.conn, Path('.'), include_main_inline=True), (1, 0, ['MAIN']))
        self.assertEqual(self.row('MAIN')['state'], 'STALE')
        self.assertEqual(self.failed_runs, ['RUN-MAIN'])
        _event, payload = self.events()[0]
        self.assertEqual(payload['owner_role'], 'MAIN_INLINE')
        self.assertTrue(payload['explicit_main_recovery'])
        self.assertFalse(payload['requeue_requested'])

    def test_recent_worker_is_neither_reclaimed_nor_given_a_false_stale_event(self):
        self.add('RECENT', 'CHILD_WORKER', heartbeat=self.now)
        self.assertEqual(self.sweep(self.conn, Path('.'), include_main_inline=True), (0, 0, []))
        self.assertEqual(self.events(), [])

    def test_existing_same_run_start_renews_main_heartbeat_without_new_attempt(self):
        self.add('MAIN')
        rc = self.start(SimpleNamespace(db=':memory:', root='.', task_id='MAIN', run_id='RUN-MAIN'))
        self.assertEqual(rc, 0)
        self.assertEqual((self.row('MAIN')['state'], self.row('MAIN')['owner_run_id'], self.row('MAIN')['heartbeat']),
                         ('RUNNING', 'RUN-MAIN', self.now))
        self.env['research_continuity'].governance_last.assert_not_called()
        self.assertEqual(self.events(), [])

    def test_different_run_cannot_use_the_heartbeat_path_to_take_over_main_task(self):
        self.add('MAIN')
        rc = self.start(SimpleNamespace(db=':memory:', root='.', task_id='MAIN', run_id='OTHER-RUN'))
        self.assertEqual(rc, 1)
        self.assertEqual((self.row('MAIN')['owner_run_id'], self.row('MAIN')['heartbeat']), ('RUN-MAIN', OLD))
        self.assertEqual(self.events(), [])

    def test_only_explicit_status_and_recover_call_sites_include_main_recovery(self):
        found = []
        for filename in ('builds.py', 'tasks.py'):
            tree = ast.parse((HERE / filename).read_bytes())
            for fn in (node for node in tree.body if isinstance(node, ast.FunctionDef)):
                for call in ast.walk(fn):
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'sweep_stale':
                        keywords = {kw.arg: kw.value for kw in call.keywords}
                        if 'include_main_inline' in keywords:
                            self.assertIsInstance(keywords['include_main_inline'], ast.Constant)
                            self.assertIs(keywords['include_main_inline'].value, True)
                            found.append(fn.name)
                        else:
                            self.assertIn(fn.name, {'cmd_init', 'cmd_sync', 'cmd_claim', 'cmd_start'})
        self.assertEqual(sorted(found), ['cmd_recover', 'cmd_status'])


if __name__ == '__main__':
    unittest.main()
