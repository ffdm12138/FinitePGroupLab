"""Derive the setup of a registered non-module leaf from authenticated direct parents."""
import sys
import native_grant_evidence as grants
import build_intent_policy as intent
import native_publication_state as publication_inputs
import scoped_legacy_m1_parent_r12 as legacy_m1
import scoped_legacy_regular_parent_r12 as regular_parent
import scoped_legacy_r6_parent_r12 as r6_parent
import scoped_degree_two_library_parent_r12 as degree_parent
import scoped_original_marked_inputs_r12 as original_marked_parent
import scoped_marked_factor_library_r12 as marked_parent
import scoped_parent_union_r12 as parent_union
import scoped_fixed_fiber_mathlib_r12 as fixed_library
import scoped_mathlib_import_r12 as mathlib_import
import scoped_four_parent_r12 as four_parent
import science_ordinary_history_r131 as ordinary_history
import failed_native_artifact_receipt_r12 as refused_records
import late_native_execution_r12 as late_execution
import late_native_publication_r12 as late_publication
import scoped_ordinary_record_inputs_r122 as ordinary_inputs
import native_subject_registry as guard
from native_subject_registry import Subject, ParentSubject, MultipleSubject, LockedLibrarySubject, FourParentSubject, SUBJECTS, BY_TARGET
from basis_inventory import native_local_imports
import native_module_contract as direct
import native_module_contract as native
from collections import OrderedDict
from contextlib import closing, contextmanager, ExitStack

from contextvars import ContextVar
import sqlite3
from pathlib import Path
import hashlib
import json
import re

import theorem_tree_leaf as leaf
import build_records as requests
import legacy_native_evidence as legacy_evidence


import scoped_native_runtime as runtime_sources
from native_publication_state import (
    PublicationRead,
    _RegistrationLimit,
    _assemble_guarded_inputs,
    _input_module,
    _publication,
    bound_publication,
    need,
    parent_bound,
    parent_file_bytes,
    parent_input_reader,
    setup_reader,
)



















_ORDINARY_READER_SHA = '69fae4571a5a662818764c93e7168c0bbac1eb9b8c8b3ca2a4a9c01baa68ea48'
_CURRENT_ORDINARY_READER_SHA = runtime_sources.pin("scoped_ordinary_record_inputs_r122.py")
_PARENT_INPUT_READER_SHA = "4e6c8ee040de343591e09670a110b72a05693fcef40f57dac64bb10a984eb303"
_CURRENT_PARENT_INPUT_READER_SHA = runtime_sources.pin("scoped_publication_parent_inputs_r122.py")
_SETUP_READER_SHA = "2c7620932e377b4449be8716ca5858a0b8980d7f43c1b73b84d358c8d2b138dd"
_CURRENT_SETUP_READER_SHA = runtime_sources.pin("scoped_publication_setup_read_r122.py")

_ORDINARY_HISTORY_READER_SHA = "c02b9d1f50898b6253255c0e36a33c58033596b04f1848c65bc2572eb5412e2b"









import performance_resource_scheduling_r122 as _static_performance_resource_scheduling_r122

def _ordinary_reader():
    return _input_module(ordinary_inputs, _CURRENT_ORDINARY_READER_SHA)














@contextmanager
def ordinary_publication_owner(view, check):
    # Only this input witness spans outer L4 calls. All registration reads,
    # constructed setup bytes, and file-map borrows have a per-call lifetime.
    with ExitStack() as scope:
        with bound_publication(view):
            ordinary = scope.enter_context(_ordinary_reader().held_ordinary_record_scope(view.root, check_budget=check))
        yield ordinary


@contextmanager
def publication_read(root, *, owner=None, ordinary=None, integrated_inputs=False):
    root = Path(root).resolve()
    active = _publication.get()
    if active is not None and active.root == root:
        yield active
        return
    view = owner if owner is not None else PublicationRead(root)
    need(view.root == root, "PUBLICATION_ROOT_CHANGED")
    view.reset_phase()
    view.integrated_inputs = integrated_inputs
    try:
        with bound_publication(view), ExitStack() as scopes:
            resources = _static_performance_resource_scheduling_r122
            slot = getattr(resources._ACTIVE_LOCAL, "current", None)
            check = slot[1] if slot is not None and slot[0][0] == root else None
            if not integrated_inputs:
                # A previously installed leaf caller still owns its V1 setup scope.
                # During an ordered deployment it observes the original publisher contract.
                setup_module = setup_reader()
                setups = scopes.enter_context(setup_module.held_setup_scope(root,check_budget=check))
                yield view
                view.current()
                setups.verify_for_commit()
                path=Path(setup_module.__file__).resolve()
                need(leaf.file_bytes(path.parent,path)[1]["sha256"]==_CURRENT_SETUP_READER_SHA,"PUBLICATION_SETUP_READER_SOURCE")
                return
            setups = scopes.enter_context(parent_input_reader().held_parent_input_scope(root, check_budget=check))
            if ordinary is None:
                ordinary = scopes.enter_context(_ordinary_reader().held_ordinary_record_scope(root,check_budget=check))
            yield view
            view.current()
            view.parent_input_counts = setups.verify_for_commit()
            view.ordinary_counts = ordinary.verify_for_commit()
            if view.borrow is not None:
                view.borrow.verify()
            for name,expected in (("scoped_publication_parent_inputs_r122",_CURRENT_PARENT_INPUT_READER_SHA),
                                  ("scoped_ordinary_record_inputs_r122",_CURRENT_ORDINARY_READER_SHA)):
                path=Path(leaf.__file__).resolve().with_name(name+".py")
                need(leaf.file_bytes(path.parent,path)[1]["sha256"]==expected,"PUBLICATION_INPUT_READER_SOURCE")
            view.proof_final = True
    finally:
        view.close()


@contextmanager
def _parent_database(root):
    root = Path(root).resolve()
    with closing(sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        view = _publication.get()
        if view is None or view.root != root:
            yield db
            return
        view.owned.add(db)
        try:
            yield db
        finally:
            view.owned.remove(db)


def registrations(root, conn, target):
    view = _publication.get()
    if view is not None and conn in view.owned and not conn.in_transaction and not view.declined:
        try:
            # Foreign connections and explicitly opened transactions must retain
            # their own SQLite snapshot, including any of their writer's changes.
            return guard.native_registrations(root, view, targets={target})
        except _RegistrationLimit:
            view.declined = True
    return guard.native_registrations(root, conn, targets={target})


def resolve(root,target,conn=None):
    if target in BY_TARGET:
        return BY_TARGET[target]
    need(guard.native_candidate(target),"UNREGISTERED_TARGET")
    if conn is None:
        path=Path(root).resolve()/".coord/state.sqlite"
        need(path.is_file(),"UNREGISTERED_TARGET")
        with _parent_database(root) as db:
            return resolve(root,target,db)
    subject, original, parents, _registrations = guard.resolve_metadata(root, target, conn)
    for producer in parents:
        if producer["build_id"] == guard.REFUSED_BID and producer["state"] == "FAILED":
            refused_reader(root).admissible_before(root, conn, producer, original)
    return subject


MATHLIB_IMPORT_READER = {"path": "tools/coordinator/scoped_mathlib_import_r12.py", "bytes": 16823, "sha256": "8d53edfad0ad344f29151f116c218f08d3b2d300ee9d7475c816207eb701b0d4"}


LEGACY_M1_READER = {'sha256': '96c5bc4326d5759a9e231535b77f7b142b02cea85bc729d6e156216e865eba0e', 'bytes': 12339}
_LEGACY_M1 = {
    ("PGroupCentralBocksteinValue", "1d644555908761051b79fee1df7f8c4e2a9918bbf7f10977da71150126a6abde",
     "B-20261119T231132Z-303276b5"),
    ("PGroupFirstCoefficientRetraction", "cf7b43aa11ed98604aee0a6a4679e94e3a3c7bf50a7e17f3cfc6e4ecb9d5cee0",
     "B-20261119T230640Z-52a9d6df")}


REGULAR_PARENT_READER = {"path": "tools/coordinator/scoped_legacy_regular_parent_r12.py",
                         "bytes": 12152, "sha256": "403437710d8b678d1096d3d63120f01b63a132a524917384a38b3a5fc8160ef6"}


R6_PARENT_READER = {"path": "tools/coordinator/scoped_legacy_r6_parent_r12.py",
                    "bytes": 16548, "sha256": "a99dccc3e304a09d471f37f2c211bc2062fc1b6cb10662a5df459f043d79e3ab"}
_R6_SUBJECTS = {"PGroupOriginalFactorAutomorphism", "PGroupOriginalCocycleCommonKernel",
                "PGroupOriginalCrossedDisplacementAutomorphism"}


DEGREE_SCHEMA = "SINGLE_PROJECT_PARENT_AND_PINNED_LONG_EXACT_SEQUENCE_V1"
DEGREE_READER = {"path": "tools/coordinator/scoped_degree_two_library_parent_r12.py", "bytes": 16158, "sha256": "e96287b9f2d811c68097444b238d00836e707943080c820bae86a971cbbbc640"}


FIXED_READER = {"path": "tools/coordinator/scoped_fixed_fiber_mathlib_r12.py", "bytes": 10970,
                "sha256": "28152a34c47eeaba8f51d4cabd8b97f23a00b0a96af6a937387164797df56a53"}


ORIGINAL_MARKED_READER = {'path': 'tools/coordinator/scoped_original_marked_inputs_r12.py', 'bytes': 14041, 'sha256': '382558aa4f8b5e5f256012e53e8b3eed78bae2da10e92f77bcc14562781eec93'}
from native_subject_registry import ORIGINAL_MARKED_TARGETS


def original_marked_reader():
    return _current_parent_reader('original_marked_reader', 'ORIGINAL_MARKED_READER_BYTES')


def fixed_reader():
    return _current_parent_reader("library_reader", "FIXED_LIBRARY_READER_BYTES")


MARKED_READER = {"path": "tools/coordinator/scoped_marked_factor_library_r12.py", "bytes": 12231,
                 "sha256": "d34b7edc0646b8b499d800ad77091942350c79ba49392704f6ae66e5f4638496"}


def marked_subject(spec):
    return isinstance(spec, Subject) and spec.name == "PGroupActualCyclicFactorRestriction"


def marked_reader():
    return _current_parent_reader('marked_reader', 'MARKED_FACTOR_READER_BYTES')


def degree_subject(spec):
    return isinstance(spec, Subject) and spec.name == "PGroupRegularDegreeTwoBound"


def degree_reader():
    return _current_parent_reader('degree_two_reader', 'DEGREE_TWO_READER_BYTES')


def _r6_parent_subject(spec):
    return (isinstance(spec, Subject) and spec.name in _R6_SUBJECTS and spec.parent == "DerivationInnerH1"
            and spec.parent_build == "B-20261113T060918Z-05e31eff")


def _r6_parent_reader():
    return _current_parent_reader('r6_reader', 'R6_PARENT_READER_BYTES')


def _qualified_regular(spec):
    return (isinstance(spec, Subject) and spec.name == "PGroupRegularRightCoordinates"
            and spec.digest == "0e632755689fba0ae25cb1f9d14129c96acec8222e0948ed0e7a571eaaed332a"
            and spec.b1 == "B-20261120T114411Z-a4e3ae01" and spec.parent == "PGroupRegularEmbedding"
            and spec.parent_build == "B-20261112T225028Z-e4807bcc")


def _regular_parent_reader():
    return _current_parent_reader('regular_reader', 'REGULAR_PARENT_READER_BYTES')


def _qualified_legacy_m1(spec):
    return (isinstance(spec, Subject) and spec.parent == "PGroupM1Subgroup"
            and spec.parent_build == "B-20261113T043840Z-2d787850"
            and (spec.name, spec.digest, spec.b1) in _LEGACY_M1)


# These subjects have independently authenticated B1s. Their direct parent
# is the original M1 module; the two modern jobs are witnesses, not imports.
_M1_SIBLING_SUBJECTS = {
    "PGroupCentralCyclicNormOrbits": (
        "c9d3c5420427153f637d03fc33de1d7251ae6eded214c504d9292e18046f81be",
        "B-20261120T005948Z-79e5aeb5",
        "c872a2681d2989e5dd7ff4adbec56de5408342742a412e95da22f1e9a1e8dc16",
        1600227, "e6fb9e952457763cf6bd08a4202906d00d4149802591d18929227de2927497f0"),
    "PGroupBalancedRegularSquare": (
        "cff8b408967fb37a5a90b9fc1636786cfeec0f81c49c8d65d6cdb6905a0f759e",
        "B-20261120T010142Z-7d34bf4a",
        "e11549ab6892451a757c0219287d1dd2010b5d0f668bb8bf2e82463de855d32f",
        1600225, "b2ffd17e814a9ed1c5291f72d96865589e646aba5667aeef1e08fcb39ab68e66"),
}
_M1_SIBLINGS = (
    ("FinitePGroups.FrontierR4.PGroupCentralBocksteinValue", "B-20261120T001121Z-9dc4ee3b"),
    ("FinitePGroups.FrontierR4.PGroupFirstCoefficientRetraction", "B-20261120T002044Z-d1bd21ee"),
)
_M1_SIBLINGS_HASH = "e7c4a18d9cad506fd7a4675432604143e69c8467dc4b27bc464e852fddd1281d"
_M1_SIBLING_SCHEMA = "SIGNED_HISTORICAL_M1_WITH_TWO_PAID_SIBLINGS_V1"


def _qualified_m1_sibling_subject(spec):
    record = _M1_SIBLING_SUBJECTS.get(spec.name) if isinstance(spec, Subject) else None
    return (record is not None and (spec.digest, spec.b1) == record[:2]
            and spec.parent == "PGroupM1Subgroup" and spec.parent_build == "B-20261113T043840Z-2d787850")


def _bound_m1_sibling_inputs(spec, inputs, implementation):
    _, _, b1_hash, size, digest = _M1_SIBLING_SUBJECTS[spec.name]
    siblings = inputs["siblings"]
    parent = dict(inputs["parent"])
    complete = parent.pop("sibling_complete_map")
    need(type(spec.registration) is int and _known_reader_reference('legacy_reader', inputs['legacy_reader'])
         and inputs["historical_external_bytes_qualified"] is False
         and hashlib.sha256(leaf.canonical(inputs["b1"])).hexdigest() == b1_hash, "M1_SIBLING_SUBJECT")
    need(hashlib.sha256(leaf.canonical(siblings)).hexdigest() == _M1_SIBLINGS_HASH
         and all(item["historical_complete_map"] == complete for item in siblings), "M1_SIBLING_OBSERVATIONS")
    need(inputs["derived_setup"] == {"derivation": "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1",
                                     "bytes": size, "sha256": digest}, "M1_SIBLING_DERIVED_SETUP")
    implementation.bound_parent(parent)
    implementation.bound_runtime(inputs)




def _legacy_m1_reader():
    return _current_parent_reader('legacy_reader', 'LEGACY_M1_READER_BYTES')


def _qualified_external(spec):
    # Existing ordinary/single/multiple subjects keep their original payload and input vector.
    return (not isinstance(spec, (MultipleSubject, LockedLibrarySubject)) and
            (spec.module, spec.digest, spec.b1, spec.parent_build) ==
            ("FinitePGroups.FrontierR4.PGroupCenterCharacterRank", "a52e24e8dc602f2c84c9b71a03dfdeec1d10bb3025bd90b599262ae2ec7d39c2", "B-20261119T165804Z-6289ed6f", "B-20261118T025437Z-4e7e8065"))


def _mathlib_import_reader():
    return _checked_static_reader(mathlib_import, "scoped_mathlib_import_r12.py",
                                  MATHLIB_IMPORT_READER, "MATHLIB_IMPORT_READER_BYTES")


def _read_external_evidence(reader, *args):
    # Only the new external-evidence path interprets the signed JSON and registry.
    # The broker target resolver returns a refusal for ValueError/OSError.
    import sqlite3
    try:
        return reader(*args)
    except (AttributeError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        raise ValueError("REGISTERED_MATHLIB_IMPORT:MALFORMED_EVIDENCE:" + type(exc).__name__) from exc






def _source_header(root, spec):
    raw, binding = leaf.file_bytes(root, root/spec.target, retain=True, limit=leaf.MAX_SOURCE_BYTES)
    need(binding["sha256"] == spec.digest, "ORIGINAL_SOURCE")
    text = raw.decode("utf-8-sig")
    imports = native_local_imports(text)
    if isinstance(spec, LockedLibrarySubject):
        expected = list(spec.library_imports)
        need(imports == expected and text.splitlines()[:len(expected)] == ["import " + n for n in expected],
             "LOCKED_LIBRARY_IMPORTS")
    elif isinstance(spec,MultipleSubject):
        expected=[p.parent_module for p in spec.parents]
        need(imports==expected and text.splitlines()[:len(expected)]==["import "+name for name in expected],
             "ORDERED_CANONICAL_IMPORTS")
    elif spec.target in ORIGINAL_MARKED_TARGETS:
        expected = [spec.parent_module, original_marked_reader().LIBRARY]
        need(imports == expected and text.splitlines()[:2] == ["import " + name for name in expected],
             "CANONICAL_ORIGINAL_PGROUP_IMPORTS")
    elif marked_subject(spec):
        expected = [spec.parent_module, marked_reader().LIBRARY]
        need(imports == expected and text.splitlines()[:2] == ["import " + name for name in expected],
             "CANONICAL_MARKED_FACTOR_IMPORTS")
    elif _qualified_external(spec) or degree_subject(spec):
        external = degree_reader().LIBRARY if degree_subject(spec) else "Mathlib.LinearAlgebra.Dual.Lemmas"
        required = [spec.parent_module, external]
        need(imports == required and text.splitlines()[:2] == ["import " + name for name in required],
             "CANONICAL_EXTERNAL_IMPORT")
    else:
        need(text.splitlines()[0] == "import " + spec.parent_module and imports == [spec.parent_module], "CANONICAL_IMPORT")
    return binding


def _ordinary_history_reader():
    """Return the actual guarded reader and its exact logical source identity."""
    path = Path(__file__).resolve().with_name("science_ordinary_history_r131.py")
    raw, ref = leaf.file_bytes(path.parent, path, retain=True, limit=65536)
    need(ref["sha256"] == runtime_sources.pin(path.name), "ORDINARY_HISTORY_READER_SOURCE")
    runtime_sources.require_current_reader(ordinary_history, path, raw)
    return ordinary_history, dict(ref, path="tools/coordinator/" + path.name)


def ordinary_history_reader():
    """Authenticate the actual statically loaded current ordinary-history reader."""
    return _ordinary_history_reader()[0]


def recorded_inputs_current(recorded, current):
    """Compare two authenticated trees, changing only exact engineering references.

    Historical records are never rewritten. Every current reader is checked
    against its actual current file, origin and code before a known transition.
    This comparison does not qualify an arbitrary caller-provided input tree.
    """
    if type(recorded) is not dict or type(current) is not dict:
        return False
    historical = _parent_reader_versions()
    old_keys, new_keys = set(recorded) & set(historical), set(current) & set(historical)
    if old_keys != new_keys or len(old_keys) > 1:
        return False
    normalized = dict(recorded)
    if current.get("schema") == FOUR_SCHEMA:
        if (old_keys != {"union_reader"} or recorded.get("schema") != FOUR_SCHEMA
                or not _known_four_reader_references(recorded)
                or not _exact_reader_reference(current.get("four_parent_reader"), CURRENT_FOUR_READER)):
            return False
        checked_union(four=True)
        normalized["four_parent_reader"] = dict(CURRENT_FOUR_READER)
    elif "four_parent_reader" in recorded or "four_parent_reader" in current:
        return False
    for key in old_keys:
        old, new = recorded[key], current[key]
        expected = CURRENT_PARENT_READERS[key]
        if (not (_exact_reader_reference(old, historical[key]) or _exact_reader_reference(old, expected))
                or not _exact_reader_reference(new, expected)):
            return False
        reader = _current_parent_reader(key)
        schemas = ((UNION_SCHEMA, FOUR_SCHEMA) if key == "union_reader" else
                   (reader.SCHEMA, _M1_SIBLING_SCHEMA) if key == "legacy_reader" else
                   tuple(reader.SCHEMAS.values()) if key == "original_marked_reader" else (reader.SCHEMA,))
        if current.get("schema") not in schemas or recorded.get("schema") != current.get("schema"):
            return False
        normalized[key] = dict(expected)
    try:
        old_b1, new_b1 = recorded["b1"], current["b1"]
        old_owner, new_owner = old_b1["source_owner"], new_b1["source_owner"]
        old, new = old_owner["ordinary_history"], new_owner["ordinary_history"]
    except (KeyError, TypeError):
        return normalized == current
    if any(type(value) is not dict for value in (old_b1, new_b1, old_owner, new_owner, old, new)):
        return False
    reader, implementation = _ordinary_history_reader()
    legacy = {"path": "tools/coordinator/science_ordinary_history_r131.py",
              "bytes": 21456, "sha256": _ORDINARY_HISTORY_READER_SHA}
    previous = old.get("implementation")
    if (type(previous) is not dict or type(previous.get("bytes")) is not int
            or previous not in (legacy, implementation) or old.get("schema") != reader.SCHEMA
            or type(new.get("implementation")) is not dict or new["implementation"] != implementation
            or type(new["implementation"].get("bytes")) is not int):
        return False
    normalized = {**normalized, "b1": {**old_b1, "source_owner": {
        **old_owner, "ordinary_history": {**old, "implementation": implementation}}}}
    return normalized == current




# The original 57981 worker task used a run name different from its admission
# transaction. This record locates the transaction; module_producer authenticates it.
_WHOLE_D_PARENT_BUILD = "B-20261118T050603Z-2ae406e2"
_WHOLE_D_PARENT_MODULE = "FinitePGroups.FrontierR4.PCentralPowerLowerAssembly"
_WHOLE_D_PARENT_TASK = "TASK-FRONTIER-20261117-R11-P02-WHOLE-D-CARRIERS"
_WHOLE_D_PARENT_RUN = "RUN-R11-P02-WHOLE-D-01"
_WHOLE_D_ADMISSION = "TX-R11-20261117-P02-WHOLE-D-CARRIERS-ADMISSION-01"
_WHOLE_D_ADMISSION_SHA256 = "50ca43168e7fd379a0c198932a4cf3325d7e5e4be4934521efd4485451e4470d"


def _ordinary_parent_descriptor(root, row, module, expected):
    if expected["build_id"] != _WHOLE_D_PARENT_BUILD:
        return expected
    need(row["build_id"] == _WHOLE_D_PARENT_BUILD and row["task_id"] == _WHOLE_D_PARENT_TASK
         and row["run_id"] == _WHOLE_D_PARENT_RUN and row["build_kind"] == "LAKE_MODULE"
         and module == row["validated_target"] == _WHOLE_D_PARENT_MODULE,
         "NAMED_ORDINARY_PARENT_IDENTITY")
    need(expected["output"] == {"path": ".coord/build_exit/" + _WHOLE_D_PARENT_BUILD + ".module.outputs.json",
                                "bytes": 7786,
                                "sha256": "1e4d1643082acce2076b9d115858e68bb3d4f0401957ee130d2f9fe7e65b546a"},
         "NAMED_ORDINARY_PARENT_OUTPUT")
    root = Path(root).resolve()
    directory = root / "work/transactions"
    path = directory / (_WHOLE_D_ADMISSION + ".json")
    _, binding = leaf.file_bytes(root, path, limit=4 << 20)
    need(binding["sha256"] == _WHOLE_D_ADMISSION_SHA256, "NAMED_ORDINARY_ADMISSION_BYTES")
    # Check only the exact conventional run family that the original reader
    # would have searched. Never resolve competing task-creation claims by priority.
    for other in directory.glob("TX-R11-P02-WHOLE-D-*.json"):
        raw, _ = leaf.file_bytes(root, other, retain=True, limit=4 << 20)
        document = leaf.strict_json(raw)
        need(isinstance(document, dict) and isinstance(document.get("operations"), list),
             "MALFORMED_ORDINARY_ADMISSION_CANDIDATE")
        for op in document["operations"]:
            need(isinstance(op, dict), "MALFORMED_ORDINARY_ADMISSION_CANDIDATE")
            if op.get("op") == "CREATE_FOLLOWUP_TASK":
                record = op.get("record")
                need(isinstance(record, dict) and isinstance(record.get("task_id"), str),
                     "MALFORMED_ORDINARY_ADMISSION_CANDIDATE")
                need(record["task_id"] != _WHOLE_D_PARENT_TASK, "AMBIGUOUS_ORDINARY_ADMISSION")
    return dict(expected, task_admission_transaction=_WHOLE_D_ADMISSION)




def derive(root, spec, parent):
    """Keep pinned Lake's exact serialization and cross-check the entire decoded map."""
    root=Path(root).resolve()
    raw=parent_bound(root,parent["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
    table=leaf.strict_json(raw)
    old=direct._setup_map(table,spec.parent_module)
    need(list(old)==sorted(old,reverse=True) and spec.parent_module not in old and spec.module not in old,"NONCANONICAL_PARENT_MAP")
    olean=direct._output(root,spec.parent_module)
    need(parent["module"]==spec.parent_module and parent_file_bytes(root,olean)[1]==parent["olean"],"PARENT_CURRENT_BYTES")
    quoted=lambda s:json.dumps(s,ensure_ascii=False).encode("utf-8")
    anchor=next((name for name in old if name < spec.parent_module),None)
    need(anchor is not None,"UNSUPPORTED_SETUP_ORDER")
    marker=b'\n  '+quoted(anchor)+b':\n'
    name=b'"name": '+quoted(spec.parent_module)
    need(raw.count(marker)==1 and raw.count(name)==1,"AMBIGUOUS_SERIALIZATION")
    item=b'\n  '+quoted(spec.parent_module)+b':\n  [['+quoted(str(olean))+b']],'
    output=raw.replace(marker,item+marker,1).replace(name,b'"name": '+quoted(spec.module),1)
    expected=dict(table,name=spec.module,importArts={**old,spec.parent_module:[[str(olean)]]})
    current=leaf.strict_json(output)
    need(current==expected and list(current["importArts"])==sorted(expected["importArts"],reverse=True),"SETUP_FULL_MAP")
    return output


def setup_ref(raw):
    return {"derivation":"AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1","bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


# This module is already in the sealed native runner vector. Only V2 needs the
# extra implementation. Compile the exact bytes checked here, not a path lookup.
UNION_READER = {"path": "tools/coordinator/scoped_parent_union_r12.py",
                "sha256": "608c436010819e887138919259e61d69e149a02d6245fa2d3ea59399516a6812", "bytes": 6378}
UNION_DERIVATION = "AUTHENTIC_MULTIPLE_PAID_IMPORTS_V2"
UNION_SCHEMA = "DERIVED_NATIVE_MULTIPLE_INPUTS_V2"


FOUR_READER = {"path": "tools/coordinator/scoped_four_parent_r12.py",
               "sha256": "fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80", "bytes": 2388}
FOUR_DERIVATION = "AUTHENTIC_FOUR_PAID_IMPORTS_V3"
FOUR_SCHEMA = "DERIVED_NATIVE_FOUR_INPUTS_V3"


def checked_union(*, four=False):
    module = _current_parent_reader("union_reader", "UNION_READER_BYTES")
    path = Path(__file__).resolve().with_name("native_publication_state.py")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=leaf.MAX_SOURCE_BYTES)
    runtime_sources.require_reader_implementation(publication_inputs, path, raw,
                                                  runtime_sources.pin("native_publication_state.py"))
    need(sys.modules.get("native_publication_state") is publication_inputs
         and publication_inputs.union is module and publication_inputs._publication is _publication
         and publication_inputs.leaf is leaf and publication_inputs.direct is direct
         and publication_inputs.runtime_sources is runtime_sources,
         "PUBLICATION_READER_OWNER")
    if not four:
        return module
    reader = _checked_static_reader(four_parent, "scoped_four_parent_r12.py",
                                    CURRENT_FOUR_READER, "UNION_READER_BYTES")
    need(reader.union is module and reader.publication_inputs is publication_inputs
         and reader.native is direct and reader.guard is intent, "CURRENT_PARENT_READER_OWNER")
    return reader


def union_setup_ref(raw, derivation=UNION_DERIVATION):
    return {"derivation": derivation, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def multiple_setup(root, spec, parents):
    if isinstance(spec, FourParentSubject):
        raw = checked_union(four=True).assemble(root, spec.module, parents)
        return raw, union_setup_ref(raw, FOUR_DERIVATION)
    checked_union()
    raw = publication_inputs.assemble(root, spec.module, parents)
    return raw, union_setup_ref(raw)






def _bound_parent(entry, name, bid):
    need(set(entry) == {"module", "build_id", "event", "original_wait", "output", "setup", "before", "source",
                        "olean", "historical_complete_map"}, "FINGERPRINT_PARENT")
    need(entry["module"] == name and entry["build_id"] == bid and type(entry["event"]["event_id"]) is int
         and entry["setup"]["path"] == ".coord/build_exit/" + bid + ".module.setup.json"
         and entry["olean"]["path"] == ".lake/build/lib/lean/" + name.replace(".", "/") + ".olean",
         "FINGERPRINT_PARENT_ORIGIN")


def _bound_union_parent(entry, parent):
    bid, name = parent.parent_build, parent.parent_module
    _bound_parent(entry, name, bid)
    for key, tail in (("before", ".module.before.json"), ("output", ".module.outputs.json"),
                      ("original_wait", ".ordinary.wait.json")):
        need(entry[key]["path"] == ".coord/build_exit/" + bid + tail, "FINGERPRINT_PARENT_RECEIPT")
    need(entry["source"]["path"] == name.replace(".", "/") + ".lean", "FINGERPRINT_PARENT_SOURCE")
    history = entry["historical_complete_map"]
    if parent.kind == "LAKE_MODULE":
        need(history is None, "FINGERPRINT_LAKE_HISTORY")
    else:
        counts = {"files", "bytes", "pinned_core_files", "pinned_runtime_libraries"}
        need(parent.kind == "LEAN_FRESH_ARTIFACT" and isinstance(history, dict) and set(history) == counts | {"sha256"}
             and all(type(history[k]) is int and history[k] > 0 for k in counts)
             and re.fullmatch("[0-9a-f]{64}", history["sha256"]), "FINGERPRINT_NATIVE_HISTORY")


def fingerprint_bound(payload, spec, root=None):
    try:
        inputs = payload["direct_inputs"]
        if spec.target in ORIGINAL_MARKED_TARGETS:
            reader = original_marked_reader()
            need(_known_reader_reference("original_marked_reader", inputs.get("original_marked_reader")), "ORIGINAL_MARKED_READER")
            reader.bound(Path.cwd() if root is None else Path(root), spec, inputs, inputs["original_marked_reader"])
            return (set(payload) == {"class", "target", "argv", "direct_inputs"} and payload["class"] == "B2"
                    and payload["target"] == spec.target and payload["argv"] == ["SCOPED_NATIVE_LEAF_V1", spec.target])
        if isinstance(spec, LockedLibrarySubject):
            need(reader_reference_bound("library_reader", inputs.get("library_reader")), "LOCKED_LIBRARY_READER")
            fixed_reader().bound(Path.cwd() if root is None else Path(root), spec, inputs)
            return (set(payload) == {"class", "target", "argv", "direct_inputs"} and payload["class"] == "B2"
                    and payload["target"] == spec.target and payload["argv"] == ["SCOPED_NATIVE_LEAF_V1", spec.target])
        common = {"schema", "source_sha256", "b1", "derived_setup", "toolchain", "configs", "package_revisions"}
        multiple = isinstance(spec, MultipleSubject)
        specific = {"parents", "union_reader"} if multiple else {"parent", "historical_external_bytes_qualified"}
        four = isinstance(spec, FourParentSubject)
        if four:
            specific.add("four_parent_reader")
        regular = _qualified_regular(spec)
        r6 = _r6_parent_subject(spec)
        if regular or r6:
            specific.add("r6_reader" if r6 else "regular_reader")
        legacy = _qualified_legacy_m1(spec)
        sibling = _qualified_m1_sibling_subject(spec)
        if sibling:
            specific.update(("legacy_reader", "siblings"))
        if legacy:
            specific.add("legacy_reader")
        if _qualified_external(spec):
            specific.add("mathlib_import")
            need(inputs.get("mathlib_import") == _mathlib_import_reader().proof(), "FINGERPRINT_MATHLIB_IMPORT")
        marked = marked_subject(spec)
        if marked:
            specific.update(("marked_library", "marked_reader"))
        degree = degree_subject(spec)
        if degree:
            specific.update(("degree_two_library", "degree_two_reader"))
        need(set(inputs) == common | specific, "FINGERPRINT_FIELDS")
        b1 = inputs["b1"]
        need(set(b1) == {"build_id", "event", "original_wait", "source_owner"} and b1["build_id"] == spec.b1
             and type(b1["event"]) is int and b1["original_wait"]["path"] == ".coord/build_exit/" + spec.b1 + ".ordinary.wait.json"
             and b1["source_owner"]["actor"] and b1["source_owner"]["outbox"], "FINGERPRINT_B1")
        need(set(inputs["configs"]) == {"lean-toolchain", "lake-manifest.json", "lakefile.toml"}
             and set(inputs["toolchain"]["tools"]) == {"lake", "lean", "leanchecker"}
             and type(inputs["package_revisions"]) is dict and inputs["package_revisions"], "FINGERPRINT_TOOLCHAIN")
        if multiple:
            parents = inputs["parents"]
            need(reader_reference_bound('union_reader', inputs['union_reader']) and isinstance(parents, list)
                 and len(parents) == len(spec.parents), "FINGERPRINT_PARENT_COUNT_OR_READER")
            if four:
                need(len(parents) == 4 and _known_four_reader_references(inputs), "FOUR_PARENT_COUNT_OR_READER")
                checked_union(four=True)
            else:
                need(len(parents) in (2, 3), "FINGERPRINT_PARENT_COUNT_OR_READER")
            for entry, parent in zip(parents, spec.parents):
                _bound_union_parent(entry, parent)
            schema, derivation = (FOUR_SCHEMA, FOUR_DERIVATION) if four else (UNION_SCHEMA, UNION_DERIVATION)
        elif marked:
            reader = marked_reader()
            need(_known_reader_reference('marked_reader', inputs['marked_reader']) and inputs["marked_library"] == reader.proof() and
                 inputs["historical_external_bytes_qualified"] is True, "MARKED_LIBRARY_ORIGIN")
            reader.bound(spec, b1, inputs["parent"], inputs["derived_setup"], inputs)
            schema, derivation = reader.SCHEMA, reader.DERIVATION
        elif degree:
            reader = degree_reader()
            need(_known_reader_reference('degree_two_reader', inputs['degree_two_reader']) and inputs["degree_two_library"] == reader.proof()
                 and inputs["historical_external_bytes_qualified"] is True, "DEGREE_TWO_LIBRARY_PROVENANCE")
            reader.bound(spec, b1, inputs["parent"], inputs["derived_setup"], inputs)
            schema, derivation = DEGREE_SCHEMA, reader.DERIVATION
        elif regular or r6:
            implementation = _r6_parent_reader() if r6 else _regular_parent_reader()
            key = "r6_reader" if r6 else "regular_reader"
            need(type(spec.registration) is int and _known_reader_reference(key, inputs[key]) and inputs["historical_external_bytes_qualified"] is False,
                 "R6_PARENT_ORIGIN" if r6 else "REGULAR_PARENT_ORIGIN")
            implementation.bound_result(spec, b1, inputs["parent"], inputs["derived_setup"], inputs)
            schema, derivation = implementation.SCHEMA, "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1"
        elif sibling:
            _bound_m1_sibling_inputs(spec, inputs, _legacy_m1_reader())
            schema, derivation = _M1_SIBLING_SCHEMA, "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1"
        elif legacy:
            implementation = _legacy_m1_reader()
            need(type(spec.registration) is int and _known_reader_reference('legacy_reader', inputs['legacy_reader'])
                 and inputs["historical_external_bytes_qualified"] is False, "LEGACY_M1_ORIGIN")
            implementation.bound_result(spec, b1, inputs["parent"], inputs["derived_setup"])
            implementation.bound_runtime(inputs)
            schema, derivation = implementation.SCHEMA, "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1"
        else:
            parent = inputs["parent"]
            _bound_parent(parent, spec.parent_module, spec.parent_build)
            need(inputs["historical_external_bytes_qualified"] is (parent["historical_complete_map"] is not None),
                 "FINGERPRINT_PARENT_ORIGIN")
            schema, derivation = "DERIVED_NATIVE_LEAF_INPUTS_V1", "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1"
        prepared = inputs["derived_setup"]
        return (set(payload) == {"class", "target", "argv", "direct_inputs"} and payload["class"] == "B2"
                and payload["target"] == spec.target and payload["argv"] == ["SCOPED_NATIVE_LEAF_V1", spec.target]
                and inputs["source_sha256"] == spec.digest and inputs["schema"] == schema
                and set(prepared) == {"derivation", "bytes", "sha256"} and prepared["derivation"] == derivation
                and type(prepared["bytes"]) is int and prepared["bytes"] > 0
                and re.fullmatch("[0-9a-f]{64}", prepared["sha256"]) is not None)
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


from native_module_contract import TARGET

def derived(target,root=None,conn=None):
    if target == TARGET:
        return None
    return resolve(Path.cwd() if root is None else Path(root).resolve(),target,conn)



def refused_reader(root):
    path = Path(root).resolve()/"tools/coordinator/failed_native_artifact_receipt_r12.py"
    need(path == Path(refused_records.__file__).resolve(), "FAILED_NATIVE_RECEIPT_READER_ORIGIN")
    return _input_module(refused_records, runtime_sources.pin(path.name))


def late_reader(root):
    directory = Path(root).resolve()/"tools/coordinator"
    for module in (late_execution, late_publication):
        path = directory/(module.__name__ + ".py")
        need(path == Path(module.__file__).resolve(), "LATE_NATIVE_READER_ORIGIN")
        _input_module(module, runtime_sources.pin(path.name))
    return late_publication


CURRENT_PARENT_READERS = {'legacy_reader': {'bytes': 12293, 'sha256': '4ee79d4c76f0a567d9b0a9a636aa57a9350b6e73f22d4521a236e4851bc697ea'}, 'regular_reader': {'path': 'tools/coordinator/scoped_legacy_regular_parent_r12.py', 'bytes': 9492, 'sha256': '587fd2986a70fa70c5d33a5ec719df2642d92dd0b4261dd134354fdb5d961b76'}, 'r6_reader': {'path': 'tools/coordinator/scoped_legacy_r6_parent_r12.py', 'bytes': 16304, 'sha256': 'e89f45e1a459987d53e7f7632de57e7de223d402243f046dc1ca54b77c097506'}, 'degree_two_reader': {'path': 'tools/coordinator/scoped_degree_two_library_parent_r12.py', 'bytes': 15909, 'sha256': '5f1884c7cf1c51e60f850c3dd59f9fa3fc80935584dde09715930cd8d424d46e'}, 'original_marked_reader': {'path': 'tools/coordinator/scoped_original_marked_inputs_r12.py', 'bytes': 12748, 'sha256': '8fd1986d50c83dc23ba32737591078150ceab7e38f4c338d76e57966df3bbff7'}, 'marked_reader': {'path': 'tools/coordinator/scoped_marked_factor_library_r12.py', 'bytes': 11350, 'sha256': 'cc2327d02e04a5a22eca6668cd43b886441150f6a19fabf95389112bc5d373f0'}, 'union_reader': {'path': 'tools/coordinator/scoped_parent_union_r12.py', 'bytes': 6278, 'sha256': '6dcf45b4cbe7ac172e9c9b430d631ada0b8dc66ece1b9d0eff410cdc63078c7f'}, 'library_reader': {'path': 'tools/coordinator/scoped_fixed_fiber_mathlib_r12.py', 'bytes': 10622, 'sha256': 'ddc96723ee3018ce7092dfe1087724932d781ed93cbdf97135a6db999b2bf0cb'}}


def _parent_reader_versions():
    """Exact original implementation references retained as historical data."""
    return {
        "legacy_reader": LEGACY_M1_READER,
        "regular_reader": REGULAR_PARENT_READER,
        "r6_reader": R6_PARENT_READER,
        "degree_two_reader": DEGREE_READER,
        "original_marked_reader": ORIGINAL_MARKED_READER,
        "marked_reader": MARKED_READER,
        "union_reader": UNION_READER,
        "library_reader": FIXED_READER,
    }


def _current_parent_reader(key, reason="CURRENT_PARENT_READER_BYTES"):
    """Check the real static owner against its current raw bytes and loaded code."""
    expected = CURRENT_PARENT_READERS[key]
    readers = {"legacy_reader": legacy_m1, "regular_reader": regular_parent,
               "r6_reader": r6_parent, "degree_two_reader": degree_parent,
               "original_marked_reader": original_marked_parent, "marked_reader": marked_parent,
               "union_reader": parent_union, "library_reader": fixed_library}
    relative = ("scoped_legacy_m1_parent_r12.py" if key == "legacy_reader" else Path(expected["path"]).name)
    reader = _checked_static_reader(readers[key], relative, expected, reason)
    if key == "union_reader":
        need(reader.direct is direct, "CURRENT_PARENT_READER_OWNER")
    elif key == "degree_two_reader":
        need(reader.native is direct and reader.union is parent_union, "CURRENT_PARENT_READER_OWNER")
    elif key == "marked_reader":
        need(reader.native is direct and reader.grants is grants and reader.old is degree_parent
             and reader.union is parent_union and reader.native_local_imports is native_local_imports,
             "CURRENT_PARENT_READER_OWNER")
    elif key == "original_marked_reader":
        need(reader.union is parent_union and reader.publication_inputs is publication_inputs
             and reader.native_local_imports is native_local_imports, "CURRENT_PARENT_READER_OWNER")
    elif key == "library_reader":
        need(reader.union is parent_union, "CURRENT_PARENT_READER_OWNER")
    return reader


def _exact_reader_reference(value, expected):
    return (type(value) is dict and type(value.get("bytes")) is int
            and type(value.get("sha256")) is str
            and ("path" not in expected or type(value.get("path")) is str)
            and value == expected)


def _known_reader_reference(key, value):
    """Recognize data only; callers separately authenticate the actual current reader."""
    return (_exact_reader_reference(value, _parent_reader_versions()[key])
            or _exact_reader_reference(value, CURRENT_PARENT_READERS[key]))


def reader_reference_bound(key, value):
    """Check a known historical/current data reference against the actual reader."""
    if not _known_reader_reference(key, value):
        return False
    _current_parent_reader(key)
    return True




def _checked_static_reader(reader, filename, expected, reason):
    path = Path(__file__).resolve().with_name(filename)
    try:
        raw, ref = leaf.file_bytes(path.parent, path, retain=True, limit=leaf.MAX_SOURCE_BYTES)
    except OSError as exc:
        raise ValueError("PARENT_SETUP:" + reason) from exc
    need((ref["bytes"], ref["sha256"]) == (expected["bytes"], expected["sha256"]), reason)
    need(reader.__name__ == path.stem and sys.modules.get(path.stem) is reader, "CURRENT_PARENT_READER_MODULE")
    runtime_sources.require_reader_implementation(reader, path, raw, expected["sha256"])
    need(reader.leaf is leaf, "CURRENT_PARENT_READER_OWNER")
    return reader

CURRENT_FOUR_READER = {'path': 'tools/coordinator/scoped_four_parent_r12.py', 'bytes': 2432, 'sha256': 'd640972f8b90ca99165ad2d5c66ca1dc39ba81fa34f2a6d1441fd6166384acca'}


def _known_four_reader_references(inputs):
    """The issued original pair and the current pair are exact indivisible identities."""
    return any(_exact_reader_reference(inputs.get("union_reader"), union_ref)
               and _exact_reader_reference(inputs.get("four_parent_reader"), four_ref)
               for union_ref, four_ref in ((UNION_READER, FOUR_READER),
                                           (CURRENT_PARENT_READERS["union_reader"], CURRENT_FOUR_READER)))
