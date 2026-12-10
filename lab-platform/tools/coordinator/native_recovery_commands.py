"""Main-only publication and receipt operations over independently read native facts.

Read-only original evidence and current leaf qualification have separate owners.
These entry points retain their original Main, idle, transaction and authority gates.
"""

import build_terminal
from pathlib import Path
import json
import os
import sqlite3

import builds
import late_native_execution_r12 as execution_rules
import late_native_publication_r12 as late
import failed_native_artifact_receipt_r12 as received
import native_grant_evidence as grant_evidence
import scoped_leaf_producer_r12 as native
import lean_resource_lock
from core import emit, emit_err, now_iso, require_main_actor
from store import connect, connect_read_only, begin_immediate, emit_event, rollback


def _late_original(root, conn, row, *, full_map):
    terminal = build_terminal.terminal_observation(root, row, 0)
    execution_rules.require(terminal.get('inputs_current') is True, 'UNCHANGED_ORIGINAL_EXECUTOR')
    execution = grant_evidence.seal_original_execution(root, conn, row, terminal)
    before = native.leaf.strict_json(native.leaf.bound(root, execution['before'], retain=True))
    if full_map:
        inputs = before['inputs']
        pinned = Path(inputs['toolchain']['tools']['lean']['path']).parent.parent
        execution_rules.require(native._current_map(root, row['validated_target'], inputs, before['setup_snapshot'], pinned) == execution['map'], 'CURRENT_FULL_BYTE_MAP')
    return (execution, terminal)


def _received_original(root, db, row, *, before_cutover, full_map=False):
    original, recorded, receipt, _interval = received.original(root, db, row)
    if before_cutover:
        actual, terminal = _late_original(root, db, row, full_map=full_map)
    else:
        terminal = build_terminal.terminal_observation(root, row, 0)
        actual = grant_evidence.seal_original_execution(root, db, row, terminal)
    execution_rules.require(actual == original
        and terminal["module_artifact_observation"] == recorded["module_artifact_observation"]
        and terminal["original_wait"] == recorded["original_wait"]
        and terminal["resource_observation"] == recorded["resource_observation"],
        "CURRENT_RECEIPT_BOUND_TO_ORIGINAL")
    return actual, terminal, receipt


def cmd_adopt_completed_native(args):
    if not require_main_actor(args, 'completed_native_adoption'):
        return 1
    root = Path(args.root).resolve()
    bid = args.build
    execution_rules.require(Path(__file__).resolve() == root / 'tools/coordinator/native_recovery_commands.py', 'INSTALLED_COMMAND_ORIGIN')
    execution_rules.require(type(bid) is str and late.BID.fullmatch(bid), 'BUILD_ID')
    conn = None
    try:
        storage = late.canonical_database(root, args.db)
        conn = connect(Path(args.db), root)
        execution_rules.require(late.canonical_database(root, args.db, conn) == storage, 'CHANGED_MAIN_DATABASE')
        row = conn.execute('SELECT * FROM builds WHERE build_id=?', (bid,)).fetchone()
        execution_rules.require(row is not None and row['build_kind'] == native.KIND, 'SCOPED_NATIVE_BUILD')
        if row['state'] == 'DONE':
            op = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'", (bid,)).fetchall()
            execution_rules.require(len(op) == 1, 'ALREADY_SETTLED_DIFFERENTLY')
            packet = native.leaf.strict_json(op[0]['payload'].encode())
            execution_rules.require(packet.get('late_native_authorization_event') == args.authorization_event and packet.get('scoped_native_publication') is not None, 'ALREADY_SETTLED_DIFFERENTLY')
            binding = packet['scoped_native_publication']
            execution_rules.require(binding['path'] == late.stored_publication(root, row).relative_to(root).as_posix(), 'PUBLICATION_PATH')
            archived = native.leaf.strict_json(native.leaf.bound(root, binding, retain=True))
            late.verify_reader(root, conn, row, op[0], archived, build_terminal.terminal_observation(root, row, 0))
            emit('ALREADY_SETTLED=' + bid)
            return 0
        late.check_original_row(conn, row)
        execution, terminal = _late_original(root, conn, row, full_map=False)
        if args.phase == 'inspect':
            emit('ORIGINAL_ROW_SHA256=' + execution_rules.digest(dict(row)))
            emit('ORIGINAL_COMPLETION_SHA256=' + execution_rules.digest(execution))
            emit('IMPLEMENTATION_SHA256=' + late.implementation_hash())
            emit('DESTINATION=' + late.json_dump(execution['destination']))
            return 0
        execution_rules.require(args.authorization_event is not None, 'EXPLICIT_MAIN_AUTHORIZATION')
        authority, auth = late.authorization(conn, row, args.authorization_event, execution, now_iso(), True)
        execution_rules.require(auth['original_row_sha256'] == execution_rules.digest(dict(row)), 'AUTHORIZED_ORIGINAL_ROW')
        receipt = builds._original_build_lock_receipt(conn, row)
        late.check_pending_lock(root, conn, row, receipt, execution, args.authorization_event)
        if args.phase == 'settle':
            pre = late.unique_preparation(conn, bid)
            execution_rules.require(pre is not None, 'COMMITTED_PREPARATION_REQUIRED')
            late.preparation_chain(conn, row, execution, receipt, authority, auth, pre)
            _late_original(root, conn, row, full_map=True)
        begin_immediate(conn)
        execution_rules.require(late.canonical_database(root, args.db, conn) == storage, 'CHANGED_MAIN_DATABASE')
        latest = conn.execute('SELECT * FROM builds WHERE build_id=?', (bid,)).fetchone()
        execution_rules.require(dict(latest) == dict(row), 'CHANGED_ROW')
        late.check_original_row(conn, row)
        again, terminal = _late_original(root, conn, row, full_map=False)
        execution_rules.require(again == execution, 'CHANGED_COMPLETION')
        authority, auth = late.authorization(conn, row, args.authorization_event, execution, now_iso(), True)
        late.check_pending_lock(root, conn, row, receipt, execution, args.authorization_event)
        previous = late.unique_preparation(conn, bid)
        prepared = {'kind': late.PREP, 'seal_sha256': execution_rules.digest(execution), 'original_row_sha256': auth['original_row_sha256'], 'authorization_event': args.authorization_event, 'destination': execution['destination'], 'original_lock': receipt, 'expected_map': execution['map']}
        transfer = late.preparation_chain(conn, row, execution, receipt, authority, auth, previous, allow_transfer=args.phase == 'prepare')
        if args.phase == 'prepare':
            if not previous:
                late.checked_destination(root, row, execution, False)
                execution_rules.require(not os.path.lexists(late.stored_publication(root, row)), 'UNEXPECTED_PUBLICATION')
                emit_event(conn, 'PROGRESS', task_id=authority['task_id'], run_id=authority['run_id'], agent='main', build_id=bid, payload=prepared, root=root)
            elif isinstance(transfer, dict):
                _, exists = late.check_record(root, row, execution, receipt, terminal, previous[1]['authorization_event'], previous)
                late.checked_destination(root, row, execution, exists)
                emit_event(conn, 'PROGRESS', task_id=authority['task_id'], run_id=authority['run_id'], agent='main', build_id=bid, payload=transfer, root=root)
            conn.execute('COMMIT')
            emit('MAIN_PREPARED=' + bid)
            return 0
        execution_rules.require(args.phase == 'settle' and previous is not None, 'COMMITTED_PREPARATION_REQUIRED')
        publish_path = late.stored_publication(root, row)
        record, exists = late.check_record(root, row, execution, receipt, terminal, args.authorization_event, previous)
        stage, dst = late.checked_destination(root, row, execution, exists)
        if not exists:
            late.publish_intent(root, conn, authority, publish_path, native.leaf.canonical(record))
        if not os.path.lexists(dst):
            os.link(stage, dst)
        execution_rules.require(os.path.samefile(stage, dst) and native.leaf.file_bytes(root, dst)[1] == execution['destination'], 'EXACT_LINK')
        publication = native.leaf.file_bytes(root, publish_path)[1]
        paid_at = now_iso()
        late.authorization(conn, row, args.authorization_event, execution, paid_at, True)
        changed = conn.execute("UPDATE builds SET state='DONE', tokens=0, finished_at=?, exit_code=0 WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL", (paid_at, bid)).rowcount
        execution_rules.require(changed == 1, 'ROW_CAS')
        result = late.build_result(row, terminal, publication, args.authorization_event)
        result['late_native_started_authorization_event'] = record['authorization_event']
        result['late_native_transfer_event'] = transfer
        result['late_native_implementation_sha256'] = auth['implementation_sha256']
        emit_event(conn, 'BUILD_PASS', task_id=row['task_id'], run_id=row['run_id'], build_id=bid, payload=result, root=root)
        with lean_resource_lock._native_slot_transition(root / 'tools/coordinator/.lean_resource.lock'):
            lean_resource_lock.retire_build_for_main_adoption(root, bid, receipt)
            conn.execute('COMMIT')
        emit('AUTHENTIC_COMPLETED_NATIVE_PUBLISHED=' + bid)
        return 0
    except (OSError, TypeError, KeyError, ValueError, IndexError, sqlite3.Error) as error:
        if conn is not None and conn.in_transaction:
            rollback(conn)
        emit_err(str(error))
        return 1
    finally:
        if conn is not None:
            conn.close()


def cmd_receive(args):
    if not require_main_actor(args, 'failed_native_artifact_receipt'):
        return 1
    root = Path(args.root).resolve()
    db = None
    try:
        execution_rules.require(Path(__file__).resolve() == root / 'tools/coordinator/native_recovery_commands.py', 'INSTALLED_COMMAND')
        execution_rules.require(args.build == received.BID and args.phase in {'inspect', 'prepare', 'publish'}, 'INCIDENT_AND_PHASE')
        storage = received.previous.canonical_database(root, args.db)
        db = connect_read_only(Path(args.db)) if args.phase == 'inspect' else connect(Path(args.db), root)
        execution_rules.require(received.previous.canonical_database(root, args.db, db) == storage, 'ORIGINAL_DB')
        row = db.execute('SELECT * FROM builds WHERE build_id=?', (received.BID,)).fetchone()
        execution_rules.require(row is not None, 'ORIGINAL_FAILED_BUILD')
        if received.applicable(db, row) is not None:
            _, out = native.leaf.file_bytes(root, native.leaf.paths(root, received.BID, received.MODULE)[0]['output'])
            received.read(root, db, row, received.MODULE, {'build_id': received.BID, 'output': out})
            emit('ALREADY_RECEIVED_ORIGINAL_FAILED_ARTIFACT=' + received.BID)
            return 0
        ex, t, receipt = _received_original(root, db, row, before_cutover=True)
        if args.phase == 'inspect':
            emit('EXACT_SCOPE=' + json.dumps(received.scope(ex, receipt), ensure_ascii=False, sort_keys=True))
            emit('IMPLEMENTATION_SHA256=' + received.implementation(root))
            return 0
        if args.phase == 'prepare':
            begin_immediate(db)
        with lean_resource_lock._native_slot_transition(root / 'tools/coordinator/.lean_resource.lock'):
            if args.phase == 'publish':
                received.ensure_idle(root, db)
                pe, _, prior = received.exact_preparation(root, db, row, ex, receipt)
                current_auth, _ = received.authorize(root, db, row, args.authorization_event, ex, receipt, now_iso(), True)
                execution_rules.require(received.may_complete(db, pe, prior, current_auth), 'LIVE_PREPARER_CONFLICT')
                checked, _, locked = _received_original(root, db, row, before_cutover=True, full_map=True)
                execution_rules.require(checked == ex and locked == receipt, 'UNCHANGED_MAP_AND_EXECUTION')
                db.execute('PRAGMA busy_timeout=0')
                begin_immediate(db)
            execution_rules.require(received.previous.canonical_database(root, args.db, db) == storage, 'UNCHANGED_DB')
            execution_rules.require(received.applicable(db, row) is None, 'RETRY_COMPLETED_ARTIFACT_READ')
            current = db.execute('SELECT * FROM builds WHERE build_id=?', (received.BID,)).fetchone()
            execution_rules.require(current is not None and execution_rules.digest(dict(current)) == received.ROW_HASH, 'CHANGED_TERMINAL_ROW')
            received.ensure_idle(root, db)
            ae, _ = received.authorize(root, db, current, args.authorization_event, ex, receipt, now_iso(), True)
            old = received.event_body(db, received.PREP)
            if args.phase == 'prepare':
                if old is not None:
                    received.exact_preparation(root, db, current, ex, receipt)
                else:
                    stage, _ = received.previous.checked_destination(root, current, ex, False)
                    payload = {'kind': received.PREP, 'authorization': ae['event_id'], 'scope': received.scope(ex, receipt), 'canonical_pieces_absent': 22, 'stage_inode': received.file_identity(stage)}
                    emit_event(db, 'PROGRESS', task_id=ae['task_id'], run_id=ae['run_id'], agent='main', build_id=received.BID, payload=payload, root=root)
            else:
                pe, pd, prior = received.exact_preparation(root, db, current, ex, receipt)
                execution_rules.require(received.may_complete(db, pe, prior, ae), 'LIVE_PREPARER_CONFLICT')
                checked, _, lock = _received_original(root, db, current, before_cutover=True)
                execution_rules.require(checked == ex and lock == receipt, 'UNCHANGED_EXECUTION_AT_PUBLICATION')
                stage, dst = received.previous.checked_destination(root, current, ex, True)
                received.authorize(root, db, current, args.authorization_event, ex, receipt, now_iso(), True)
                received.write_link(stage, dst, True, pd['stage_inode'])
                execution_rules.require(native.leaf.file_bytes(root, dst)[1] == ex['destination'], 'EXACT_CANONICAL_BYTES')
                ae, _ = received.authorize(root, db, current, args.authorization_event, ex, receipt, now_iso(), True)
                eid = emit_event(db, 'PROGRESS', task_id=ae['task_id'], run_id=ae['run_id'], agent='main', build_id=received.BID, payload=received.event_packet(pe, pd, ae['event_id'], ex, receipt), root=root)
                event = db.execute('SELECT ts FROM events WHERE event_id=?', (eid,)).fetchone()
                received.authorize(root, db, current, args.authorization_event, ex, receipt, event['ts'], True)
            db.execute('COMMIT')
        emit('FAILED_ARTIFACT_' + args.phase.upper() + '=' + received.BID)
        return 0
    except (OSError, KeyError, TypeError, IndexError, ValueError, sqlite3.Error) as error:
        if db is not None and db.in_transaction:
            rollback(db)
        emit_err(str(error))
        return 1
    finally:
        if db is not None:
            db.close()
