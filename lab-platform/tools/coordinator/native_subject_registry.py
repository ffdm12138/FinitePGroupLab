"""Exact Main-registered scoped-native subjects; read-only, no dispatch.

The original fixed registrations, task IDs and schema checks are preserved.
No Boolean registration table or caller-provided successful disposition is used.
"""
from pathlib import Path
from dataclasses import dataclass
import theorem_tree_leaf as leaf
import science_registration_inputs as science_inputs
import scoped_native_runtime as runtime_sources
from late_native_execution_r12 import require as _receipt_need, digest as _receipt_digest, instant as _receipt_instant
import re
from build_intent_policy import native_candidate, _NATIVE_MODULE_RE, NATIVE_PILOT, NATIVE_DERIVED

ORIGINAL_MARKED_TARGETS = {
    "FinitePGroups/FrontierR4/PGroupOriginalMultiplierPowerSection.lean",
    "FinitePGroups/FrontierR4/PGroupSelectedLowerQuotientBalance.lean",
}






NATIVE_TAG = "SCOPED_NATIVE_LEAF_V1"


NATIVE_REGISTRATION_KIND = "MAIN_REGISTER_PARENT_SETUP_SUBJECT_V1"


NATIVE_MULTIPLE_REGISTRATION_KIND = "MAIN_REGISTER_PAID_PARENT_SET_V2"


NATIVE_FOUR_REGISTRATION_KIND = "MAIN_REGISTER_FOUR_PAID_PARENTS_V3"


NATIVE_LOCKED_LIBRARY_KIND = "MAIN_REGISTER_FIXED_FIBER_LOCKED_MATHLIB_V1"


FIXED_LIBRARY_REGISTRATION = {
    "kind": NATIVE_LOCKED_LIBRARY_KIND,
    "module": "FinitePGroups.FrontierR4.PGroupOriginalFixedCosetObstruction",
    "source_sha256": "918ea9182fb48ee39205c377ecb9fbbf8a18b028dad9f38e1feb1955bb063439",
    "b1": "B-20261120T235335Z-5d53478b",
    "library_imports": ["Mathlib.RepresentationTheory.Homological.GroupCohomology.LowDegree", "Mathlib.Tactic.Abel"],
}


NATIVE_SCIENCE_REGISTRATION_KIND = "MAIN_REGISTER_SCIENCE_PAID_PARENTS_R131_V1"


NATIVE_PARENT_SET_KINDS = (NATIVE_MULTIPLE_REGISTRATION_KIND, NATIVE_FOUR_REGISTRATION_KIND,
                           NATIVE_SCIENCE_REGISTRATION_KIND)


_SCIENCE_REGISTRATION_READER = {'bytes': 27305, 'sha256': 'bf79cbb2eb92ab0151b60ddfbec5d5ed9336d0e31380e05d0f75351ffac0e5c5'}


_NATIVE_BUILD_RE = re.compile(r"B-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")


def science_registration_api():
    """Use the real static read-only owner; bind current code and original identity."""
    path = Path(__file__).resolve().with_name("science_registration_inputs.py")
    raw, _ref = leaf.file_bytes(path.parent, path, retain=True, limit=131072)
    runtime_sources.require_reader_implementation(
        science_inputs, path, raw, runtime_sources.CURRENT_PINS[path.name])
    original = science_inputs.historical_implementation()
    if {key: original[key] for key in ("bytes", "sha256")} != _SCIENCE_REGISTRATION_READER:
        raise ValueError("SCIENCE_NATIVE_REGISTRATION_READER_CHANGED")
    return science_inputs


def _native_registrations(conn,targets=None,root=None):
    """Only Main may register original build IDs. No command or path is accepted here."""
    import json
    rows=conn.execute("SELECT event_id,ts,task_id,run_id,build_id,payload FROM events "
                      "WHERE event_type='PROGRESS' AND agent='main' AND (instr(payload,?)>0 OR instr(payload,?)>0 OR instr(payload,?)>0 OR instr(payload,?)>0 OR instr(payload,?)>0) ORDER BY event_id",
                      (NATIVE_REGISTRATION_KIND, *NATIVE_PARENT_SET_KINDS, NATIVE_LOCKED_LIBRARY_KIND))
    result={}
    def unique(pairs):
        obj=dict(pairs)
        if len(obj)!=len(pairs):
            raise ValueError("DUPLICATE_SUBJECT_FIELD")
        return obj
    for event_id,ts,task,run,bid,raw in rows:
        try:
            hint=json.loads(raw)
        except (ValueError,TypeError):
            continue
        if not isinstance(hint,dict) or hint.get("kind") not in (NATIVE_REGISTRATION_KIND, *NATIVE_PARENT_SET_KINDS, NATIVE_LOCKED_LIBRARY_KIND) or not isinstance(hint.get("module"),str):
            continue
        named=hint["module"].replace(".","/")+".lean"
        if targets is not None and named not in targets:
            continue
        data=json.loads(raw,object_pairs_hook=unique)
        if data["kind"] == NATIVE_SCIENCE_REGISTRATION_KIND:
            reader = science_registration_api()
            event = {"event_id": event_id, "ts": ts, "task_id": task, "run_id": run,
                     "build_id": bid, "event_type": "PROGRESS", "agent": "main"}
            read_root = Path(__file__).resolve().parents[2] if root is None else root
            import historical_registration_archive_r131 as original_archives
            if original_archives.selected(read_root, data):
                data = original_archives.read_registration(read_root, conn, event, data, reader)
            else:
                data = reader.read_registration(read_root, conn, event, data)
            target = data["module"].replace(".", "/") + ".lean"
            group = result.setdefault(target, [])
            if any(v["data"] != data or (v["task_id"], v["run_id"]) == (task, run) for v in group):
                raise ValueError("AMBIGUOUS_MAIN_NATIVE_SUBJECT")
            group.append({"event_id": event_id, "ts": ts, "task_id": task, "run_id": run, "data": data})
            continue
        multi = data["kind"] in NATIVE_PARENT_SET_KINDS
        parent_key = "parent_builds" if multi else "parent_build"
        ids = data.get(parent_key) if multi else [data.get(parent_key)]
        if data["kind"] == NATIVE_LOCKED_LIBRARY_KIND:
            if data != FIXED_LIBRARY_REGISTRATION:
                raise ValueError("INVALID_LOCKED_LIBRARY_SUBJECT")
            parent_key, ids = "library_imports", []
        elif data["module"] == FIXED_LIBRARY_REGISTRATION["module"]:
            raise ValueError("LOCKED_LIBRARY_SUBJECT_HAS_NO_PROJECT_PARENT")
        if (set(data)!={"kind","module","source_sha256","b1",parent_key} or
                not isinstance(ids,list) or
                (data["kind"] == NATIVE_MULTIPLE_REGISTRATION_KIND and len(ids) not in (2, 3)) or
                (data["kind"] == NATIVE_FOUR_REGISTRATION_KIND and len(ids) != 4) or
                any(not isinstance(v,str) or not _NATIVE_BUILD_RE.fullmatch(v) for v in ids) or
                len(set(ids)) != len(ids) or data.get("b1") in ids or
                not isinstance(data["module"],str) or not _NATIVE_MODULE_RE.fullmatch(data["module"]) or
                not isinstance(data["b1"],str) or not _NATIVE_BUILD_RE.fullmatch(data["b1"]) or
                not isinstance(data["source_sha256"],str) or not re.fullmatch("[0-9a-f]{64}",data["source_sha256"]) or
                not isinstance(task,str) or not re.fullmatch(r"TASK-FRONTIER-20261119-R12-P02-[A-Z0-9-]+",task) or
                not isinstance(run,str) or not re.fullmatch(r"RUN-R12-P02-[A-Z0-9-]+-[0-9]+",run) or bid):
            raise ValueError("INVALID_MAIN_NATIVE_SUBJECT")
        target=data["module"].replace(".","/")+".lean"
        if not native_candidate(target) or target==NATIVE_PILOT or target in NATIVE_DERIVED:
            raise ValueError("RESERVED_NATIVE_SUBJECT")
        group=result.setdefault(target,[])
        if any(v["data"]!=data or (v["task_id"],v["run_id"])==(task,run) for v in group):
            raise ValueError("AMBIGUOUS_MAIN_NATIVE_SUBJECT")
        group.append({"event_id":event_id,"ts":ts,"task_id":task,"run_id":run,"data":data})
    return result


def native_registrations(root,conn=None,targets=None):
    import sqlite3
    from contextlib import closing
    if conn is not None:
        return _native_registrations(conn,targets,root)
    path=Path(root).resolve()/".coord/state.sqlite"
    if not path.exists() and not path.parent.is_dir():
        return {}  # No coordinator and no registration for this isolated source fixture.
    try:
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
            return _native_registrations(db,targets,root)
    except sqlite3.Error as exc:
        raise ValueError("NATIVE_SUBJECT_LEDGER:"+type(exc).__name__) from exc


def native_source(target,root=None):
    if not native_candidate(target):
        return False
    if target==NATIVE_PILOT or target in NATIVE_DERIVED:
        return True
    return target in native_registrations(Path.cwd() if root is None else root,targets={target})


def native_command(argv,root=None):
    return type(argv) is list and len(argv)==2 and argv[0]==NATIVE_TAG and native_source(argv[1],root)


REFUSED_BID = 'B-20261120T024035Z-e17bfb2b'
REFUSED_TARGET = 'FinitePGroups/FrontierR4/PGroupRealizerJoinRestriction.lean'
REFUSED_MODULE = REFUSED_TARGET[:-5].replace('/', '.')
REFUSED_FAIL, REFUSED_GRANT = (59814, 59806)
REFUSED_ROW_HASH = '3c65994fee04c7e65bbf823b4f9330c75ef2c9b979043c3dbadcddc907de573c'
REFUSED_FAIL_HASH = 'c176816025ccce6a2807b99b9af61896be7901589ec7e481a6635906adc251e7'
REFUSED_GRANT_HASH = '8138ee192a048ec7e5aa16950d2ad9c7a8888be2e832bec09c8293ccc368c6f7'
REFUSED_WITNESS = {'path': 'work/session/R12-20261119/main/windows-realizer-join-restriction-native-after-r0.json', 'bytes': 626, 'sha256': 'aca21bf11307a2ad63b4156f9a37dc6401ec25f21632391f5db67bf5bb559e13'}
REFUSED_STAGE_SHA = '7b02d8f69466d6324ac0114dafecda8509ad95893a8dfa2e3780fed90038f2c3'
REFUSED_SIDECARS_HASH = 'f9c3ff9d2b9e5f541a70da23eec32f1a041b6dbc3cc1b0c9294ca251e8c12595'
REFUSED_AUTH = 'MAIN_AUTHORIZE_REFUSED_ORIGINAL_ARTIFACT_V1'
REFUSED_PREP = 'MAIN_PREPARE_REFUSED_ORIGINAL_ARTIFACT_V1'
REFUSED_RECEIVED = 'MAIN_RECEIVE_REFUSED_ORIGINAL_ARTIFACT_V1'


@dataclass(frozen=True)
class Subject:
    name: str
    digest: str
    b1: str
    parent: str
    parent_build: str
    registration: int | None = None

    @property
    def module(self):
        return "FinitePGroups.FrontierR4." + self.name

    @property
    def target(self):
        return self.module.replace(".", "/") + ".lean"

    @property
    def parent_module(self):
        return "FinitePGroups.FrontierR4." + self.parent


@dataclass(frozen=True)
class ParentSubject:
    parent_module: str
    parent_build: str
    kind: str


@dataclass(frozen=True)
class MultipleSubject:
    module: str
    digest: str
    b1: str
    parents: tuple[ParentSubject, ...]
    registration: int

    @property
    def target(self):
        return self.module.replace(".", "/") + ".lean"


@dataclass(frozen=True)
class LockedLibrarySubject:
    module: str
    digest: str
    b1: str
    library_imports: tuple[str, ...]
    registration: int

    @property
    def target(self):
        return self.module.replace(".", "/") + ".lean"


class FourParentSubject(MultipleSubject):
    """An exact four-parent registration governed by its own input schema."""


SUBJECTS = (
    Subject("PGroupSelfPositiveRealizer", "eedf66a1c1806960c271a9fe8245581ecbda57fd0246ea611d0c14934b268249",
            "B-20261119T092339Z-68234fc8", "PGroupSelfLowerStrictRank", "B-20261119T083801Z-e5c4923a"),
    Subject("PGroupSelfUpperRestrictionConsumer", "95c8e1d6f59eb21952af2d5ad629ace6b70d403fba15a6c3e5a9826168eaf4b0",
            "B-20261119T100056Z-d8dce75d", "PGroupSelfUpperRestrictionWitness", "B-20261119T094522Z-56699e70"),
    Subject("PGroupCenterOutsideFrattini", "00187c08d23da6efe0d005bd3e9dfbef6887b796817a7d2544da8f8d680f40b2",
            "B-20261119T100535Z-5f491f5d", "FrattiniCriticalEntrance", "B-20261118T083735Z-7de87373"),
)


def _subjects_by_target():
    return {subject.target: subject for subject in SUBJECTS}


BY_TARGET = _subjects_by_target()


def checked_native_event(conn, event_id, kind, bid):
    row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
    _receipt_need(row is not None and row["event_type"] == "PROGRESS" and row["agent"] == "main"
            and row["build_id"] == bid, "MAIN_EVENT")
    data = leaf.strict_json(row["payload"].encode())
    _receipt_need(type(data) is dict and data.get("kind") == kind, "MAIN_EVENT_KIND")
    return row, data


def unique_native_event(conn, bid, kind):
    matches=[]
    for e in conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='PROGRESS' AND agent='main'", (bid,)):
        data=leaf.strict_json(e["payload"].encode())
        if type(data) is dict and data.get("kind") == kind:
            matches.append((e,data))
    _receipt_need(len(matches) <= 1, "DUPLICATE_PREPARE")
    return matches[0] if matches else None


def refused_receipt_event(db, kind):
    return unique_native_event(db, REFUSED_BID, kind)

def refused_receipt_applicable(db, row):
    """Cheap dispatch for registration. The public paid-parent path verifies the complete historical receipt."""
    if row is None or row['build_id'] != REFUSED_BID or row['state'] != 'FAILED':
        return None
    _receipt_need(_receipt_digest(dict(row)) == REFUSED_ROW_HASH, 'IMMUTABLE_FAILED_ROW')
    final = refused_receipt_event(db, REFUSED_RECEIVED)
    if final is not None:
        fe, fd = final
        _receipt_need(fe['event_id'] > REFUSED_FAIL and fd['original_failure'] == REFUSED_FAIL and (fd['scope']['original_failure'] == REFUSED_FAIL_HASH) and (fd['stage']['sha256'] == REFUSED_STAGE_SHA), 'FINAL_ADOPTED_ORIGINAL')
        return fe
    return None

def refused_receipt_precedes(db, row, source_b1):
    received = refused_receipt_applicable(db, row)
    _receipt_need(received is not None, 'UNPUBLISHED_FAILED_PARENT')
    grants = list(db.execute("SELECT event_id,ts FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'", (source_b1['build_id'],)))
    _receipt_need(len(grants) == 1 and received['event_id'] < grants[0]['event_id'] and (_receipt_instant(received['ts']) <= _receipt_instant(grants[0]['ts']) == _receipt_instant(source_b1['started_at'])), 'PARENT_RECEIPT_MUST_PRECEDE_CONSUMING_GRANT')


def _subject_need(ok, reason):
    if not ok:
        raise ValueError("PARENT_SETUP:" + reason)


def resolve_metadata(root, target, conn):
    from datetime import datetime
    if target in BY_TARGET:
        return (BY_TARGET[target], None, [], [])
    _subject_need(native_candidate(target), 'UNREGISTERED_TARGET')
    rows = native_registrations(root, conn, targets={target}).get(target, [])
    _subject_need(rows, 'UNREGISTERED_TARGET')
    registration = rows[0]
    d = registration['data']
    original = conn.execute('SELECT * FROM builds WHERE build_id=?', (d['b1'],)).fetchone()
    _subject_need(original is not None and original['build_kind'] == 'LEAN_FILE' and (original['class'] == 'B1') and (original['validated_target'] == target) and (original['source_fingerprint'] == d['source_sha256']) and (original['state'] == 'DONE') and (original['exit_code'] == 0) and (original['tokens'] == 0), 'REGISTERED_PAID_SUBJECTS')

    def instant(text):
        value = datetime.fromisoformat(text)
        _subject_need(value.utcoffset() is not None, 'REGISTRATION_AFTER_PAID_INPUTS')
        return value
    started = instant(original['started_at'])
    _subject_need(started <= instant(original['finished_at']) <= instant(registration['ts']), 'REGISTRATION_AFTER_PAID_INPUTS')
    parent_rows = []
    if d['kind'] == NATIVE_LOCKED_LIBRARY_KIND:
        return (LockedLibrarySubject(d['module'], d['source_sha256'], d['b1'], tuple(d['library_imports']), registration['event_id']), original, parent_rows, rows)
    multiple = d['kind'] in NATIVE_PARENT_SET_KINDS
    builds = d['parent_builds'] if multiple else [d['parent_build']]
    parents = []
    for bid in builds:
        producer = conn.execute('SELECT * FROM builds WHERE build_id=?', (bid,)).fetchone()
        if producer is not None and bid == 'B-20261120T024035Z-e17bfb2b' and (producer['state'] == 'FAILED'):
            refused_receipt_precedes(conn, producer, original)
        else:
            _subject_need(producer is not None and producer['class'] == 'B2' and (producer['state'] == 'DONE') and (producer['exit_code'] == 0) and (producer['tokens'] == 0), 'REGISTERED_PAID_SUBJECTS')
            _subject_need(instant(producer['finished_at']) <= started, 'REGISTRATION_AFTER_PAID_INPUTS')
        parent_rows.append(producer)
        kind, parent = (producer['build_kind'], producer['validated_target'])
        if kind != 'LAKE_MODULE':
            _subject_need(kind == 'LEAN_FRESH_ARTIFACT' and native_candidate(parent), 'REGISTERED_PARENT_KIND')
            parent = parent.removesuffix('.lean').replace('/', '.')
        _subject_need(_NATIVE_MODULE_RE.fullmatch(parent) and parent != d['module'] and all((p.parent_module != parent for p in parents)), 'REGISTERED_PARENT_MODULE')
        parents.append(ParentSubject(parent, bid, kind))
    if multiple:
        subject_type = FourParentSubject if d['kind'] == NATIVE_FOUR_REGISTRATION_KIND else MultipleSubject
        return (subject_type(d['module'], d['source_sha256'], d['b1'], tuple(parents), registration['event_id']), original, parent_rows, rows)
    parent, = parents
    return (Subject(d['module'].rsplit('.', 1)[1], d['source_sha256'], d['b1'], parent.parent_module.rsplit('.', 1)[1], parent.parent_build, registration['event_id']), original, parent_rows, rows)
