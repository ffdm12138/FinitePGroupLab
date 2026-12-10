"""Artifact-map and phase state shared by the explicit R12 and R126 consumers."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import hashlib
import time

import fresh_artifact as fresh
import theorem_tree_leaf as leaf
import native_parent_catalog as parent_setup
import scoped_paid_windows_change_bindings_r12 as change_reader
import scoped_native_runtime as runtime_sources
from native_module_contract import MODULE, SETUP, TARGET, _setup_path, need
from native_parent_catalog import derived as _derived, parent_bound, parent_file_bytes


class MapScope:
    """Independent phase/channel state; no producer object or callable is stored."""
    def __init__(self):
        self.live_guards = ContextVar("live_native_artifact_guards", default=None)
        self.phase = ContextVar("paid_artifact_map_source", default=(None, None))
        self.budget = ContextVar("paid_independent_budget", default=None)
        self.l4 = ContextVar("paid_inputs_l4_transaction", default=None)
        self.reader = ContextVar("bounded_paid_input_reader", default=None)
        self.client = ContextVar("bounded_paid_input_client", default=None)


R12 = MapScope()
R126 = MapScope()


def require_scope(scope):
    need(type(scope) is MapScope and (scope is R12 or scope is R126), "MAP_CONTEXT_ORIGIN")


@contextmanager
def phase_guard_scope(scope, guards):
    require_scope(scope)
    token = scope.live_guards.set(guards)
    try:
        yield
    finally:
        scope.live_guards.reset(token)


def paid_change_reader():
    path = Path(__file__).resolve().with_name("scoped_paid_windows_change_bindings_r12.py")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=65536)
    need(hashlib.sha256(raw).hexdigest() == runtime_sources.pin(path.name), "PAID_CHANGE_READER_BYTES")
    runtime_sources.require_current_reader(change_reader, path, raw)
    need(change_reader.REL == f".coord/build_exit/{change_reader.BUILD}.paid-input-bindings-r12.json"
         and change_reader.PUBLICATION == {
             "path": f".coord/fresh_artifacts/{change_reader.BUILD}/publication.json",
             "bytes": 1866,
             "sha256": "f29b167d5e89dfe33e703d0f516eb8dcb6ab9fbf2417f5a4e1a5d5b6079fa0ea"}
         and change_reader.PROFILE_DIR == Path("work/session/R12-20261119/original-paid-artifact-change-journal-reuse"),
         "PAID_CHANGE_READER_CONSTANTS")
    return change_reader


def _protected(root, relative, digest):
    raw, binding = parent_file_bytes(root, root / relative, retain=True, limit=leaf.MAX_JSON_BYTES)
    need(binding["sha256"] == digest, "FROZEN_INPUT:" + str(relative))
    return leaf.strict_json(raw), binding



def artifact_map_digest(scope, root, setup_path, pinned_dir, *, reference=None, parent=None, parents=(),
                        library_stream=None):
    require_scope(scope)
    shared = scope.reader.get()
    if shared is not None:
        need(reference is not None and root == shared.root and pinned_dir == shared.guard.pinned
             and setup_path == root/reference["path"], "BATCH_MAP_SCOPE")
        shared.simple = parent is not None and not parents and library_stream is None
        return _artifact_map_digest(scope, root,setup_path,pinned_dir,reference=reference,parent=parent,
                                    parents=parents,library_stream=library_stream,content_reader=shared)
    paid = paid_change_reader()
    phase, target = scope.phase.get()
    profile_scope = paid.selected_profile(root, target, phase, reference)
    clock, cpu = time.perf_counter_ns(), time.process_time_ns()
    reader = complete = None
    try:
        guards = scope.live_guards.get()
        matches = (guards is not None and not guards.closed and reference == guards.reference
                   and guards.root == root and guards.pinned == pinned_dir
                   and setup_path == root / reference["path"])
        # A single plain historical parent has no library callback or ParentMap
        # constructor to replay. Keep all other callers on the full stream path.
        key = None
        if matches and parent is not None and not parents and library_stream is None:
            key = (target, reference["sha256"], fresh.canonical_hash(parent))
        if matches and phase == "finish" and guards.handles:
            guards.check_clean()
            reader = guards
            complete = guards.unchanged_map(key)
            if complete is not None:
                return complete
        else:
            reader = paid.trusted_reader(root)
            check_budget = scope.budget.get()
            if check_budget is not None:
                reader = reader or paid.Reader(root)
                original_read = reader.read
                def checked_read(path):
                    if reader.open_count % 128 == 0:
                        check_budget()
                    return original_read(path)
                reader.read=checked_read
            if matches and phase == "prepare" and reader is not None:
                reader.phase_guards = guards
        complete = _artifact_map_digest(scope, root, setup_path, pinned_dir, reference=reference, parent=parent,
                                        parents=parents, library_stream=library_stream, content_reader=reader)
        if matches and guards.handles:
            guards.check_clean()
            if phase == "prepare":
                guards.remember_map(key,complete)
        return complete
    finally:
        paid.record_profile(root, profile_scope, clock, cpu, reader, complete)
        l4 = scope.l4.get()
        if l4 is not None and l4.legacy_profiles is not None:
            l4.legacy_profiles.append(reader.metrics() if reader is not None else None)


def _artifact_map_digest(scope, root, setup_path, pinned_dir, *, reference=None, parent=None, parents=(),
                         library_stream=None, content_reader=None):
    """Bind every available selected binary, including the otherwise implicit pinned core."""
    require_scope(scope)
    if reference is None:
        setup, _ = _protected(root, setup_path.relative_to(root), SETUP)
    else:
        need(reference["path"]==setup_path.relative_to(root).as_posix(),"SETUP_DIGEST_PATH")
        setup=leaf.strict_json(parent_bound(root,reference,retain=True,limit=leaf.MAX_JSON_BYTES))
    replay = []
    bindings = None
    if parents:
        implementation = parent_setup.checked_union()
        bindings = implementation.InputBindings(root)
        replay = [implementation.ParentMap(root, item, setup["importArts"])
                  for item in parents if item["historical_complete_map"] is not None]
    if library_stream is not None:
        replay.append(library_stream)
    parent_rows = hashlib.sha256()
    parent_count = parent_total = 0
    inherited = parent.get("historical_complete_map") if parent else None
    rows = hashlib.sha256()
    count = total = 0
    shared = scope.reader.get()
    def bind(module, path):
        nonlocal count, total, parent_count, parent_total
        if not (content_reader is not None and content_reader in (scope.live_guards.get(),shared)):
            fresh._plain_path(path)
        if content_reader is None:
            r = bindings.read(path) if bindings is not None else leaf.file_bytes(root, path)[1]
        else:
            r = content_reader.read(path)
        need(r["bytes"] > 0, "EMPTY_ARTIFACT")
        record = leaf.canonical([module,r])
        rows.update(record)
        for selected in replay:
            selected.update(module, record, r["bytes"])
        if inherited is not None and module != parent["module"]:
            parent_rows.update(record)
            parent_count += 1
            parent_total += r["bytes"]
        count += 1
        total += r["bytes"]
    for module, groups in sorted(setup["importArts"].items()):
        for group in groups:
            for name in group:
                path = Path(name)
                need(path.is_absolute() and path.is_relative_to(root / ".lake"), "IMPORT_ORIGIN")
                bind(module, path)
    core = pinned_dir / "lib/lean"
    fresh._plain_path(core)
    need(core.is_dir(), "MISSING_PINNED_CORE")
    matched = 0
    live = content_reader is not None and content_reader is scope.live_guards.get()
    capture = getattr(content_reader, "phase_guards", None)
    if shared is not None and content_reader is shared:
        core_files = shared.core_members(core)
    elif live or (capture is not None and not capture.closed and capture.window is not None):
        enumeration = content_reader if live else capture
        core_files = enumeration.regular_files(core,True)
    else:
        core_files = (p for p in core.rglob("*") if p.is_file())
    for path in sorted(core_files, key=lambda x: x.as_posix()):
        if path.name.endswith((".olean", ".olean.server", ".olean.private", ".ir", ".ir.sig", ".dll", ".so", ".dylib")):
            bind("PINNED_SYSROOT", path)
            matched += 1
    runtime = pinned_dir / "bin"
    fresh._plain_path(runtime)
    # The canonical old map considers every runtime entry with a library suffix,
    # including suspicious directories. Keep that check unchanged at finish.
    runtime_files = shared.runtime_members(runtime) if shared is not None and content_reader is shared else runtime.iterdir()
    libraries = sorted(p for p in runtime_files if p.suffix.lower() in {".dll",".so",".dylib"})
    need(bool(libraries), "MISSING_PINNED_RUNTIME_LIBRARIES")
    for path in libraries:
        bind("PINNED_LEAN_RUNTIME_LIBRARY", path)
    need(matched > 0, "EMPTY_PINNED_CORE")
    for selected in replay:
        selected.verify(matched, len(libraries))
    if inherited is not None:
        need(inherited=={"sha256":parent_rows.hexdigest(),"files":parent_count,"bytes":parent_total,
                         "pinned_core_files":matched,"pinned_runtime_libraries":len(libraries)},"NATIVE_PARENT_INPUTS_CHANGED")
    complete = {"sha256": rows.hexdigest(), "files": count, "bytes": total,
                "pinned_core_files": matched, "pinned_runtime_libraries": len(libraries)}
    if parent is not None and "sibling_complete_map" in parent:
        need(complete == parent["sibling_complete_map"], "SIGNED_M1_SIBLING_COMPONENTS_CHANGED")
    return complete


def _current_map_in_scope(scope, root,target,inputs,snapshot,pinned,*,initial=False):
    require_scope(scope)
    if target in parent_setup.ORIGINAL_MARKED_TARGETS:
        reader = parent_setup.original_marked_reader()
        need(parent_setup._known_reader_reference("original_marked_reader", inputs.get("original_marked_reader")),
             "ORIGINAL_MARKED_MAP_INPUTS")
        parents, stream = reader.map_inputs(root, _derived(target, root), inputs,
                                            inputs["original_marked_reader"])
        return artifact_map_digest(scope, root, root/snapshot["path"], pinned, reference=snapshot,
                                           parents=parents, library_stream=stream)
    if target == "FinitePGroups/FrontierR4/PGroupOriginalFixedCosetObstruction.lean":
        need(parent_setup._known_reader_reference("library_reader", inputs.get("library_reader")), "LOCKED_LIBRARY_READER")
        reader = parent_setup.fixed_reader()
        sealed, graph = reader.map_inputs(root, _derived(target, root), inputs, snapshot, pinned)
        if initial:
            view = reader.Projection(graph["modules"])
            history = sealed["history"]
            setup = history["setup"]
            whole = artifact_map_digest(scope, root, root/setup["path"], pinned, reference=setup, library_stream=view)
            reader.need(whole == history["map"] and view.result is not None, "HISTORICAL_FULL_MAP")
            return view.result
        return artifact_map_digest(scope, root, root/snapshot["path"], pinned, reference=snapshot)
    if target == TARGET:
        return artifact_map_digest(scope, root,_setup_path(root,MODULE),pinned)
    if target == "FinitePGroups/FrontierR4/PGroupActualCyclicFactorRestriction.lean":
        reader = parent_setup.marked_reader()
        need(inputs.get("schema") == reader.SCHEMA and parent_setup._known_reader_reference("marked_reader", inputs.get("marked_reader"))
             and inputs.get("marked_library") == reader.proof(), "MARKED_FACTOR_MAP_INPUTS")
        reader.bound(_derived(target,root), inputs["b1"], inputs["parent"], inputs["derived_setup"], inputs)
        return artifact_map_digest(scope, root, root/snapshot["path"], pinned, reference=snapshot,
                                   parents=[inputs["parent"]], library_stream=reader.FacetStream(root))
    if target == "FinitePGroups/FrontierR4/PGroupRegularDegreeTwoBound.lean":
        need(inputs.get("schema") == parent_setup.DEGREE_SCHEMA and parent_setup._known_reader_reference("degree_two_reader", inputs.get("degree_two_reader")),
             "DEGREE_TWO_INPUT_SCOPE")
        reader = parent_setup.degree_reader()
        reader.bound(_derived(target,root), inputs["b1"], inputs["parent"], inputs["derived_setup"], inputs)
        need(inputs.get("degree_two_library") == reader.proof(), "DEGREE_TWO_LIBRARY_EVIDENCE")
        return artifact_map_digest(scope, root, root/snapshot["path"], pinned, reference=snapshot,
                                   parents=[inputs["parent"]], library_stream=reader.FacetStream(root))
    if inputs.get("schema") in ("DERIVED_NATIVE_MULTIPLE_INPUTS_V2", "DERIVED_NATIVE_FOUR_INPUTS_V3"):
        return artifact_map_digest(scope, root,root/snapshot["path"],pinned,reference=snapshot,parents=inputs["parents"])
    return artifact_map_digest(scope, root,root/snapshot["path"],pinned,reference=snapshot,parent=inputs["parent"])


def current_map(scope, root, target, inputs, snapshot, pinned, *, initial=False, phase="consumer"):
    require_scope(scope)
    token = scope.phase.set((phase, target))
    try:
        return _current_map_in_scope(scope, root, target, inputs, snapshot, pinned, initial=initial)
    finally:
        scope.phase.reset(token)
