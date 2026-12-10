"""Exact archived plan bytes for an original publication-origin read only.

Current registration/admission readers remain unchanged. This narrow scope is
entered only by module_production_origin and still requires the actual original
registered subject, committed card, writer identity, owner window and paid parents.
"""
from __future__ import annotations
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path
import sys
import science_registration_inputs as api
import scoped_native_runtime as runtime_sources
import strict_evidence_io as io
import theorem_tree_leaf as leaf

VERSION = "ORIGINAL_REGISTERED_CARD_ARCHIVES_R131_V1"
ALIASES = {
    "docs/exec-plans/active/2026-11-23-r128-architecture-reduction-p02-first.md": {
        "path": "docs/history/exec-plans/2026-11-23-r128-architecture-reduction-p02-first.md",
        "bytes": 20492, "sha256": "e704cf61cff5ad0de83b609e9492acdfa0177db6c811435fb68337f20657588f"},
    "docs/exec-plans/active/2026-11-23-r1212-p02-proof-first-document-governance.md": {
        "path": "docs/history/exec-plans/2026-11-23-r1212-p02-proof-first-document-governance.md",
        "bytes": 24657, "sha256": "da0df8c656dc2f28d6f7dfde6aa8dd3ac68762de1eefe0f7892763207face009"},
}
_READ = ContextVar("original_registered_card_archive_read", default=None)


def _require_implementation():
    path = Path(__file__).resolve()
    raw, _ref = leaf.file_bytes(path.parent, path, retain=True, limit=131072)
    runtime_sources.require_reader_implementation(sys.modules[__name__], path, raw,
        runtime_sources.CURRENT_PINS["historical_registration_archive_r131.py"])


def eligible_build(row):
    """Select only a normal completed B2; existing exceptional readers pass through."""
    return (type(row) is dict and row.get("class") == row.get("resource_class") == "B2"
        and row.get("build_kind") == "LEAN_FRESH_ARTIFACT" and row.get("state") == "DONE"
        and type(row.get("exit_code")) is int and row["exit_code"] == 0
        and type(row.get("tokens")) is int and row["tokens"] == 0
        and row.get("command_origin") == "MAIN_CANONICAL_BUILDER")


@contextmanager
def origin_read(root, row):
    """Select an actual finished original publication; this grants no success."""
    _require_implementation()
    root = Path(root).resolve()
    with closing(io._open_db(root)) as conn:
        actual = conn.execute("SELECT * FROM builds WHERE build_id=?", (row["build_id"],)).fetchone()
        api.need(actual is not None and dict(actual) == row
             and row["class"] == row["resource_class"] == "B2"
             and row["build_kind"] == "LEAN_FRESH_ARTIFACT"
             and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
             and type(row["tokens"]) is int and row["tokens"] == 0
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER",
             "ORIGINAL_ARCHIVE_SCOPE_BUILD")
    value = {"schema": VERSION, "root": root, "build": row,
             "archives": [], "registrations": []}
    token = _READ.set(value)
    try:
        yield value
        for item in value["archives"]:
            api.need(api.file_ref(root, item["physical"]["path"]) == item["physical"],
                     "ORIGINAL_ARCHIVE_CHANGED_BEFORE_RETURN")
    finally:
        _READ.reset(token)


def selected(root, payload):
    """Only the real origin-read window and original V1 subject select this path."""
    value = _READ.get()
    if value is None:
        return False
    root = Path(root).resolve()
    return (value["schema"] == VERSION and value["root"] == root
        and type(payload) is dict and type(payload.get("authority")) is dict
        and payload["authority"].get("schema") == api.SCHEMA
        and payload.get("module", "").replace(".", "/") + ".lean" == value["build"]["validated_target"]
        and payload.get("source_sha256") == value["build"]["source_fingerprint"])


def _original_pin(root, pin):
    """Retain the actual physical ref; never invent a current logical file ref."""
    value = _READ.get()
    root = Path(root).resolve()
    api.need(value is not None and value["schema"] == VERSION and value["root"] == root,
             "ORIGINAL_ARCHIVE_READ_SCOPE_REQUIRED")
    logical = pin["path"]
    api.need(type(logical) is str and logical and "\\" not in logical
             and not Path(logical).is_absolute() and ".." not in logical.split("/")
             and Path(logical).as_posix() == logical, "ORIGINAL_ARCHIVE_CANONICAL_PATH")
    path = root / logical
    api.need(path.resolve() == path and path.is_relative_to(root)
             and not any(p.is_symlink() for p in (path, *path.parents)),
             "ORIGINAL_ARCHIVE_PLAIN_LOGICAL_PATH")
    try:
        path.lstat()
    except FileNotFoundError:
        archive = ALIASES.get(logical)
        api.need(archive is not None and pin["sha256"] == archive["sha256"],
                 "ORIGINAL_ARCHIVE_ONLY_FIXED_MISSING_PLAN")
        actual = api.file_ref(root, archive["path"])
        api.need(actual == archive, "ORIGINAL_ARCHIVE_EXACT_BYTES")
        item = {"logical_pin": dict(pin), "physical": actual}
        if item not in value["archives"]:
            value["archives"].append(item)
        return actual
    # Existing bytes, permission errors and broken/reparse paths are never
    # converted into "missing"; the original reader must accept or refuse them.
    observed = api.file_ref(root, logical)
    api.need(observed["sha256"] == pin["sha256"], "SIGNED_INPUT_CHANGED")
    return observed


def _historical_card_inputs(root, db, task_id, b1, parent_builds):
    """Qualify an actual committed R128 card; never use an invented legacy id."""
    db = api.named_connection(db)
    api.need(isinstance(task_id, str) and api.TASK_RE.fullmatch(task_id), 'R128_LEAF_TASK')
    row = db.execute('SELECT * FROM tasks WHERE task_id=?', (task_id,)).fetchone()
    api.need(row is not None, 'TASK_MISSING')
    card = api.strict_json(row['jsonl_raw'])
    target = card.get('target')
    api.need(isinstance(target, str) and target.endswith('.lean') and api.MODULE_RE.fullmatch(target[:-5].replace('/', '.')) and (target == target[:-5].replace('/', '.').replace('.', '/') + '.lean'), 'EXACT_PROJECT_LEAF')
    api.need(target != api.intent.NATIVE_PILOT and target not in api.intent.NATIVE_DERIVED, 'RESERVED_NATIVE_SUBJECT')
    txid = 'TX-' + task_id.split('-', 3)[3] + '-01'
    tx, txref = api._read_json(root, 'work/transactions/' + txid + '.json')
    receipt, receiptref = api._read_json(root, 'work/receipts/' + txid + '.receipt.json')
    operations = tx.get('operations')
    api.need(type(operations) is list and len(operations) == 1, 'ADMISSION_OPERATIONS')
    operation = api.object_value(operations[0], 'ADMISSION_OPERATION_OBJECT')
    api.object_value(operation.get('record'), 'ADMISSION_CARD_OBJECT')
    signed = api.admission_identity.committed_admission_card(task_id, tx, receipt)
    api.need(card.get('task_id') == task_id and card.get('owner_role') == 'CHILD_WORKER' and (card.get('requires_proof_route') is True) and api.task_scope.science_build_scope(row, target, 'LEAN_FRESH_ARTIFACT') and (signed is not None) and (api.admission_identity.task_contract(card) == api.admission_identity.task_contract(signed)) and (card.get('owner_role') == signed.get('owner_role')), 'COMMITTED_SCIENCE_B2_CARD')
    admission = {'transaction': txref, 'receipt': receiptref, 'contract_sha256': api.digest(api.admission_identity.task_contract(card))}
    api.need(type(card.get('read_set')) is list and all((type(v) is str for v in card['read_set'])), 'CARD_READ_SET')
    refs = card.get('source_bindings')
    api.need(type(refs) is list and refs, 'SIGNED_INPUTS')
    pins = {}
    for r in refs:
        api.need(type(r) is dict and set(r) == {'path', 'sha256'} and (type(r['path']) is str) and (type(r['sha256']) is str) and api.re.fullmatch('[0-9a-f]{64}', r['sha256']) and (r['path'] not in pins), 'INPUT_PIN')
        observed = _original_pin(root, r)
        api.need(observed['sha256'] == r['sha256'] and r['path'] in card['read_set'], 'SIGNED_INPUT_CHANGED')
        pins[r['path']] = r['sha256']
    raw, source = api.file_ref(root, target, retain=True)
    api.need(pins.get(target) == source['sha256'], 'SIGNED_TARGET_SOURCE')
    original, b1ref = api.paid_build(root, db, b1, 'LEAN_FILE', target)
    api.need(type(parent_builds) in (list, tuple) and len(parent_builds) in (2, 3) and all((type(v) is str and api.BUILD_RE.fullmatch(v) for v in parent_builds)) and (len(set(parent_builds)) == len(parent_builds)) and (b1 not in parent_builds), 'TWO_OR_THREE_PAID_PARENTS')
    parents = []
    for bid in parent_builds:
        parent = db.execute('SELECT * FROM builds WHERE build_id=?', (bid,)).fetchone()
        api.need(parent is not None and parent['build_kind'] in ('LAKE_MODULE', 'LEAN_FRESH_ARTIFACT'), 'PARENT_KIND')
        parent, record = api.paid_build(root, db, bid, parent['build_kind'], parent['validated_target'])
        api.need(api.MODULE_RE.fullmatch(record['module']) and record['module'] != target[:-5].replace('/', '.') and all((p['module'] != record['module'] for p in parents)), 'PARENT_MODULE')
        api.need(api.instant(parent['finished_at']) <= api.instant(original['started_at']), 'PARENT_PRECEDES_B1')
        api.need(pins.get(record['source']['path']) == record['source']['sha256'] and pins.get(record['olean']['path']) == record['olean']['sha256'], 'SIGNED_PAID_PARENT')
        parents.append(record)
    text = raw.decode('utf-8-sig')
    expected_imports = [p['module'] for p in parents]
    imports = api.inventory.native_local_imports(text)
    api.need(imports == expected_imports and text.splitlines()[:len(expected_imports)] == ['import ' + name for name in expected_imports], 'EXACT_ORDERED_DIRECT_IMPORTS')
    for name in ('lean-toolchain', 'lake-manifest.json', 'lakefile.toml'):
        api.need(pins.get(name) == api.file_ref(root, name)['sha256'], 'SIGNED_TOOLCHAIN')
    subject = {'kind': api.KIND, 'module': target[:-5].replace('/', '.'), 'source_sha256': source['sha256'], 'b1': b1, 'parent_builds': list(parent_builds)}
    return (row, subject, {'admission': admission, 'source': source, 'b1': b1ref, 'parents': parents})


def read_registration(root, db, event, payload, reader):
    """Rebuild the complete original registered-card obligations with two aliases."""
    _require_implementation()
    api.need(reader is api and selected(root, payload), "ORIGINAL_ARCHIVE_REGISTERED_SCOPE")
    db = api.named_connection(db)
    api.need(type(event) is dict and type(event.get("event_id")) is int and event["event_id"] > 0
         and all(type(event.get(k)) is str for k in
                 ("ts", "task_id", "run_id", "build_id", "event_type", "agent")), "REGISTRATION_EVENT_OBJECT")
    api.need(type(payload) is dict and set(payload) == api.SUBJECT_FIELDS | {"authority"}
         and payload["kind"] == api.KIND and not event.get("build_id")
         and event.get("agent") == "main" and event.get("event_type") == "PROGRESS", "REGISTRATION_SHAPE")
    recorded = db.execute("SELECT * FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
    api.need(recorded is not None and all(recorded[key] == val for key, val in event.items())
         and api.strict_json(recorded["payload"]) == payload, "ORIGINAL_ARCHIVE_ACTUAL_REGISTRATION")
    auth = payload["authority"]
    api.need(auth.get("schema") == api.SCHEMA, "ORIGINAL_ARCHIVE_V1_AUTHORITY_ONLY")
    api.validate_implementation(auth)
    row, expected, material = _historical_card_inputs(root, db, event["task_id"],
        payload["b1"], payload["parent_builds"])
    api.need({k: payload[k] for k in api.SUBJECT_FIELDS} == expected, "REGISTERED_SUBJECT_CHANGED")
    api.need(auth["inputs"] == material, "SEALED_AUTHORITY_INPUTS")
    api.historical_owner(db, event, auth["owner"],
        sorted(p.replace("\\", "/").rstrip("/") for p in api.parse_path_list(row["write_set"])))
    api.need(api.instant(material["b1"]["finished_at"]) <= api.instant(event["ts"]), "REGISTRATION_AFTER_B1")
    reference = {"event_id": event["event_id"], "row_sha256": io.digest(dict(recorded))}
    value = _READ.get()
    if reference not in value["registrations"]:
        value["registrations"].append(reference)
    return expected
