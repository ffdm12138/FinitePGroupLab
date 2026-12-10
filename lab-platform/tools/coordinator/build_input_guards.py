"""Shared native input selection and retained Windows object guards.

Main and runner consume the same signed task inputs and filesystem objects.
This module neither imports their command entrypoints nor mutates SQLite.
Original-handle duplication, source hashing, and no-share-delete checks remain
the authority; no path/mtime cache or serialized token grants input reuse.
"""
from __future__ import annotations

from contextlib import ExitStack
import json
import os
import threading
from pathlib import Path

from core import PolicyError
from store import connect_read_only
import build_evidence_io as evidence_io
import owned_job_production_protocol as owned_protocol
import build_input_manifest as input_manifest
import leaf_command_profile as leaf_commands
import native_data_contracts as data_contracts
import metadata_observer_inputs as observer_inputs
from owned_native_inputs import (_owned_lean_recorded_header,
    _owned_lean_recorded_input_profile, _owned_lean_recorded_profile)
import windows_file_identity as native_files
import lean_resource_lock as lean_lock



def _owned_lean_data_api(value):
    """Validate the low-level binding, then use its single actual dispatcher."""
    return observer_inputs.data_api(data_contracts.binding(value))


def _guard_protocol(root):
    """Bind the installed shared helpers; no executable runner import is needed."""
    folder = Path(root).resolve() / "tools/coordinator"
    if (Path(__file__).resolve() != folder / "build_input_guards.py"
            or Path(evidence_io.__file__).resolve() != folder / "build_evidence_io.py"
            or Path(native_files.__file__).resolve() != folder / "windows_file_identity.py"
            or Path(owned_protocol.__file__).resolve() != folder / "owned_job_production_protocol.py"
            or owned_protocol.SCHEMA != "OWNED_JOB_PRODUCTION_PROTOCOL_V1"):
        raise PolicyError("ORDINARY_LEAN_V3:VERSIONED_INPUT_GUARDS_REQUIRED")
    return evidence_io, owned_protocol


def _owned_lean_manifest_binding(root, job, conn=None, *, task=None):
    """Read the original signed task's optional input contract, never create one."""
    from contextlib import closing
    if conn is None:
        with closing(connect_read_only(Path(root) / ".coord/state.sqlite")) as current:
            return _owned_lean_manifest_binding(root, job, current, task=task)
    if task is None:
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (job["task_id"],)).fetchone()
    if task is None:
        raise PolicyError("ORDINARY_LEAN_V3:MANIFEST_TASK_MISSING")
    card = json.loads(task["jsonl_raw"])
    if "certification_inputs" not in card:
        return None
    binding = input_manifest.task_binding(card["certification_inputs"])
    pins = card.get("source_bindings")
    reads = card.get("read_set")
    if not (type(pins) is list and type(reads) is list):
        raise PolicyError("ORDINARY_LEAN_V3:MANIFEST_SIGNED_INPUTS_REQUIRED")
    for reference in (binding["manifest"], binding["basis"], binding["setup"],
                      *input_manifest.publication_references(binding)):
        if (reference["path"] not in reads or
                {"path": reference["path"], "sha256": reference["sha256"]} not in pins):
            raise PolicyError("ORDINARY_LEAN_V3:MANIFEST_NOT_PINNED_IN_TASK")
    return binding

def _owned_lean_command_profile(root, job, certification):
    binding = input_manifest.task_binding(certification)
    value = input_manifest.strict_json(input_manifest.read_bound(root, binding["manifest"]))
    source = {key: value["source"][key] for key in ("path", "bytes", "sha256")}
    raw = input_manifest.read_bound(root, source, limit=input_manifest.MAX_SOURCE_BYTES)
    is_module = input_manifest._header(raw.decode("utf-8-sig"))[0]
    return leaf_commands.canonical_leaf_command(root, build_id=job["build_id"],
        build_kind=job["build_kind"], target=job["validated_target"], source=source,
        setup=binding["setup"], is_module=is_module, publication=binding.get("publication_policy"))

def _owned_lean_header_binding(root, job, conn=None, *, task=None):
    """Only a real signed task selects a fixed, separately typed observer."""
    from contextlib import closing
    if conn is None:
        with closing(connect_read_only(Path(root) / ".coord/state.sqlite")) as current:
            return _owned_lean_header_binding(root, job, current, task=task)
    if task is None:
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (job["task_id"],)).fetchone()
    if task is None:
        raise PolicyError("ORDINARY_LEAN_V3:HEADER_TASK_MISSING")
    card = json.loads(task["jsonl_raw"])
    keys = [key for key in ("artifact_header_inputs", "artifact_metadata_inputs", "artifact_negative_inputs", "artifact_ancestor_inputs") if key in card]
    if not keys:
        return None
    if len(keys) != 1:
        raise PolicyError("ORDINARY_LEAN_V3:MIXED_TYPED_DATA_CONTRACT")
    value = card[keys[0]]
    api = _owned_lean_data_api(value)
    binding = api.task_binding(card, build_kind=job["build_kind"], target=job["validated_target"],
                               source_fingerprint=job["source_fingerprint"])
    if value["schema"] in {data_contracts.METADATA_TASK_SCHEMA, *data_contracts.ANCESTOR_TASK_SCHEMAS}:
        producer = api.producer_value(root, binding["producer"])
        api.validate_producer_ledger(conn, root, producer)
        if card.get("certification_subject") != producer["subject"]:
            raise PolicyError("ORDINARY_LEAN_V3:METADATA_SUBJECT_CHANGED")
    if value["schema"] in data_contracts.ANCESTOR_TASK_SCHEMAS:
        api.validate_ancestor_phase_ledger(conn, root, binding)
    return binding



def _owned_lean_header_workspace(root, job, binding, recipe, *, create=False):
    """Main reserves an isolated workspace; both peers retain its ordinary paths."""
    from contextlib import contextmanager, ExitStack
    import ctypes

    @contextmanager
    def guarded():
        root_path = input_manifest.plain(root)
        data_contracts.recorded_recipe(root_path, job, binding, recipe)
        folder = root_path / recipe["workspace"]
        native = native_files.WindowsFile()
        with ExitStack() as held:
            for parent in (*reversed(folder.parents), folder):
                if parent == folder and create:
                    parent.mkdir()  # Exclusive BuildID directory; Main alone creates it.
                elif not os.path.lexists(parent):
                    if not create or not parent.is_relative_to(root_path):
                        raise PolicyError("ORDINARY_LEAN_V3:HEADER_WORKSPACE_PARENT")
                    parent.mkdir()
                handle = native.open(str(parent), 0x81, 3, None, 3, 0x02200000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                held.callback(native.api.CloseHandle, handle)
                native.verify_path(handle, parent, directory=True)
            marker = folder / ".owner.json"
            expected = input_manifest.canonical(data_contracts.workspace_marker(binding, recipe))
            if create:
                if list(folder.iterdir()):
                    raise PolicyError("ORDINARY_LEAN_V3:HEADER_WORKSPACE_NOT_EMPTY")
                with marker.open("xb") as stream:
                    stream.write(expected)
                    stream.flush()
                    os.fsync(stream.fileno())
            ref = input_manifest.root_reference(root_path, marker)
            with _owned_lean_input_guard(root_path, [ref]):
                if (input_manifest.read_bound(root_path, ref, limit=4096) != expected
                        or set(folder.iterdir()) != {marker}):
                    raise PolicyError("ORDINARY_LEAN_V3:HEADER_WORKSPACE_CONFIGURATION_PRESENT")
                yield ref
                if set(folder.iterdir()) != {marker}:
                    raise PolicyError("ORDINARY_LEAN_V3:HEADER_WORKSPACE_CONFIGURATION_CHANGED")
    return guarded()

def _owned_lean_basis_authority(root, job, certification, conn=None):
    """Read-only join to a real Main-qualified native artifact import graph."""
    from contextlib import closing
    binding = input_manifest.task_binding(certification)
    if conn is None:
        with closing(connect_read_only(Path(root) / ".coord/state.sqlite")) as current:
            return _owned_lean_basis_authority(root, job, binding, current)
    event = conn.execute("SELECT * FROM events WHERE event_id=?",
                         (binding["basis_authority"]["event_id"],)).fetchone()
    if event is None:
        raise PolicyError("ORDINARY_LEAN_V3:BASIS_AUTHORITY_EVENT_MISSING")
    authority = input_manifest.authority_event(dict(event), binding["basis_authority"])
    payload = authority["payload"]
    if (payload.get("kind") != "MAIN_CERTIFICATION_INPUT_BASIS_V1"
            or payload.get("schema") != input_manifest.AUTHORITY_SCHEMA
            or payload.get("build_kind") != job["build_kind"]
            or payload.get("target") != job["validated_target"] or payload.get("basis") != binding["basis"]):
        raise PolicyError("ORDINARY_LEAN_V3:BASIS_AUTHORITY_SCOPE")
    return authority


def _owned_lean_duplicate_handle(native, handle):
    """Use the one actual Windows object-duplication implementation."""
    return native_files.duplicate_handle(native, handle)


def _owned_lean_handle_stream(native, handle):
    """Use the retained-file stream, never a path reopen."""
    return native_files.handle_stream(native, handle)


_RETENTION_ORIGIN = object()


def _retained_selection_identity(selection):
    """Exact private value identity, without filesystem work or path rebuilding."""
    if selection is None:
        return None
    if (type(selection) is not dict or type(selection.get("paths")) is not list
            or any(type(path) is not type(Path()) for path in selection["paths"])):
        raise PolicyError("ORDINARY_LEAN_V3:RETAINED_SELECTION_SHAPE")
    return (input_manifest.canonical({key: value for key, value in selection.items() if key != "paths"}),
            tuple(selection["paths"]))


def _owned_lean_guarded_reader_values(root, job, selection, seen_files, data_api):
    """Construct once from this guard's actually held and fully hashed objects.

    The complete derivation and every selected SHA have already run. This only
    replaces repeated path resolution of that same selection. The public recipe
    function remains strict and independently resolves untrusted selections.
    """
    need = evidence_io._ordinary_lean_need
    need(type(selection) is dict and len(selection["files"]) == len(selection["paths"]),
         "V3_GUARDED_READER_SELECTION")
    selected = {}
    for path, ref in zip(selection["paths"], selection["files"], strict=True):
        key = (ref["location"], ref["path"])
        need(key not in selected and seen_files.get(path) == {k: ref[k] for k in ("bytes", "sha256")},
             "V3_GUARDED_READER_FILE")
        selected[key] = (path, ref)
    reader_paths = {}
    for ref in selection["reader_files"]:
        value = selected.get((ref["location"], ref["path"]))
        need(value is not None and value[1] == ref and value[0] not in reader_paths,
             "V3_GUARDED_READER_SUBSET")
        reader_paths[value[0]] = ref
    toolchain = leaf_commands._current_toolchain(root)
    need(toolchain["pinned"] == selection["toolchain"]
         and seen_files.get(root / "lean-toolchain") ==
             {key: toolchain["pin"][key] for key in ("bytes", "sha256")},
         "V3_GUARDED_READER_TOOLCHAIN")
    for ref in toolchain["tools"].values():
        expected = reader_paths.get(Path(ref["path"]))
        need(expected is not None and all(ref[key] == expected[key] for key in ("bytes", "sha256")),
             "V3_GUARDED_READER_EXECUTABLE")
    binding = data_api.binding(selection["binding"])
    if binding["schema"] == data_contracts.NEGATIVE_TASK_SCHEMA:
        need(selection["purpose"] == "COLLECT", "V3_HASH_FIXTURE_HAS_NO_NATIVE_EXECUTION")
    recipe = data_api._recipe(root, selection["source"], binding, job["build_id"], toolchain)
    data_contracts.recorded_recipe(root, job, binding, recipe)
    return {"recipe": recipe, "observation": data_api._observation_fields(selection, recipe=recipe)}


class _OwnedLeanRetainedInputs:
    """Unserializable same-process/thread custody of actual verified input objects.

    Only the native guard mints one after hashing every selected file. A
    continuation duplicates those actual handles before the original closes.
    Reader recipes and unpaid summaries belong to this same live interval;
    neither caller flags, serialized dictionaries nor prior runs authorize reuse.
    """
    def __init__(self, root, job, references, certification, selection, native, handles, *, held=None,
                 header_data=None, reader_values=None, handle_identities=None, _origin=None):
        if _origin is not _RETENTION_ORIGIN:
            raise PolicyError("ORDINARY_LEAN_V3:ORIGINAL_INPUT_GUARD_REQUIRED")
        self.root = Path(root).resolve()
        self.job, self.references, self.certification, self.header_data = json.loads(json.dumps(
            [job, references, certification, header_data]))
        self.selection, self.native, self.handles = selection, native, tuple(handles)
        self.active, self.claimed, self.held = True, False, held
        self._released = False
        self._owner = (os.getpid(), threading.get_ident())
        self._scope = input_manifest.canonical([str(self.root), self.job, self.references,
                                                self.certification, self.header_data])
        self._selection = selection
        self._selection_identity = _retained_selection_identity(selection)
        self._native, self._handles = native, self.handles
        known = {} if handle_identities is None else handle_identities
        self._handle_identities = tuple(known.get(handle) or native.info(handle, 18, 24)
                                        for handle, _path, _directory in self.handles)
        self._reader_values = input_manifest.canonical(reader_values) if reader_values is not None else None
        self._reader_original = self._reader_values

    def __getstate__(self):
        raise TypeError("RETAINED_INPUTS_HAVE_NO_SERIALIZED_AUTHORITY")

    def require_current(self, root, job, references, certification, header_data=None):
        if (not self.active or self._released or self._owner != (os.getpid(), threading.get_ident())
                or self.root != Path(root).resolve() or self.job != job
                or self.references != references or self.certification != certification
                or self.header_data != header_data or self.selection is not self._selection
                or self.native is not self._native or self.handles is not self._handles
                or self._reader_values is not self._reader_original
                or input_manifest.canonical([str(self.root), self.job, self.references,
                    self.certification, self.header_data]) != self._scope
                or (certification is None) == (header_data is None) or self.selection is None
                or _retained_selection_identity(self.selection) != self._selection_identity):
            raise PolicyError("ORDINARY_LEAN_V3:LIVE_INPUT_RETENTION_SCOPE")
        # FileId queries establish that each actual handle still refers to
        # the original object. They do not reopen/reparse its ancestor paths.
        # All no-write/no-delete handles and the original final path checks stay
        # live; directory reparse/type checks also remain mandatory.
        for (handle, _path, directory), identity in zip(self.handles, self._handle_identities, strict=True):
            if self.native.info(handle, 18, 24) != identity:
                raise PolicyError("ORDINARY_LEAN_V3:LIVE_INPUT_OBJECT_CHANGED")
            flags = int.from_bytes(self.native.info(handle, 9, 8)[:4], "little")
            if flags & 0x400 or bool(flags & 0x10) != directory:
                raise PolicyError("ORDINARY_LEAN_V3:LIVE_INPUT_OBJECT_TYPE_CHANGED")
        return self.selection

    def reader_recipe(self, root, job, references, header_data, selection):
        current = self.require_current(root, job, references, None, header_data)
        if selection is not current:
            raise PolicyError("ORDINARY_LEAN_V3:ORIGINAL_READER_SELECTION_REQUIRED")
        if self._reader_values is None:
            raise PolicyError("ORDINARY_LEAN_V3:LIVE_READER_RECIPE_REQUIRED")
        return input_manifest.strict_json(self._reader_values)["recipe"]

    def reader_observation(self, root, job, references, header_data, selection, recipe):
        current = self.reader_recipe(root, job, references, header_data, selection)
        if recipe != current:
            raise PolicyError("ORDINARY_LEAN_V3:LIVE_READER_RECIPE_CHANGED")
        return input_manifest.strict_json(self._reader_values)["observation"]

    def duplicate(self):
        self.require_current(self.root, self.job, self.references, self.certification, self.header_data)
        if self.held is not None:
            raise PolicyError("ORDINARY_LEAN_V3:ORIGINAL_LIVE_INPUT_RETENTION_REQUIRED")
        held, handles = ExitStack(), []
        try:
            for handle, path, directory in self.handles:
                copied = _owned_lean_duplicate_handle(self.native, handle)
                held.callback(self.native.api.CloseHandle, copied)
                held.callback(self.native.verify_path, copied, path, directory=directory)
                handles.append((copied, path, directory))
            values = (input_manifest.strict_json(self._reader_values)
                      if self._reader_values is not None else None)
            return _OwnedLeanRetainedInputs(self.root, self.job, self.references,
                self.certification, self.selection, self.native, handles, held=held,
                header_data=self.header_data, reader_values=values, _origin=_RETENTION_ORIGIN)
        except BaseException:
            held.close()
            raise

    def claim(self, root, job, references, certification, header_data=None):
        selected = self.require_current(root, job, references, certification, header_data)
        if self.held is None or self.claimed:
            raise PolicyError("ORDINARY_LEAN_V3:TERMINAL_INPUT_RETENTION_ALREADY_CLAIMED")
        self.claimed = True
        return selected

    def close(self):
        if self._owner != (os.getpid(), threading.get_ident()):
            raise PolicyError("ORDINARY_LEAN_V3:LIVE_INPUT_RETENTION_OWNER")
        if not self._released:
            self._released = True
            self.active = False
            if self.held is not None:
                self.held.close()

def _owned_lean_input_guard(root: Path, references: list[dict], lock_receipt=None, *,
                          certification=None, header_data=None, environment=None, job=None,
                          retained=None):
    """Hold actual source/directory handles; no path-only before/after promise.

    A context that includes lock_receipt closes before original-lock release.
    Terminal preparation omits that lock and retains the other handles through
    ledger COMMIT. This helper performs no mutation and is shared by Main and runner.
    """
    from contextlib import contextmanager, ExitStack
    import ctypes

    @contextmanager
    def guarded():
        root_path = Path(root).resolve()
        api, protocol = _guard_protocol(root_path)
        protocol.reference_vector(references)
        api._ordinary_lean_need(os.name == "nt", "V3_WINDOWS_GUARDS_REQUIRED")
        api._ordinary_lean_need(not (certification is not None and header_data is not None),
                               "V3_EXCLUSIVE_INPUT_PURPOSE")
        native = native_files.WindowsFile()
        with ExitStack() as held:
            retained_handles = []
            handle_identities = {}
            parents = set()
            entries = [(root_path / item["path"], item) for item in references]
            selection = None
            planning_scope = None
            if certification is not None:
                binding = input_manifest.task_binding(certification)
                api._ordinary_lean_need(binding["manifest"] in references and type(job) is dict
                    and all(ref in references for ref in input_manifest.publication_references(binding)),
                                       "V3_MANIFEST_REFERENCE_REQUIRED")
                authority = _owned_lean_basis_authority(root_path, job, binding)
                selection, planning_scope = held.enter_context(input_manifest._native_plan(
                    root_path, build_kind=job["build_kind"], target=job["validated_target"],
                    manifest_reference=binding["manifest"], basis_reference=binding["basis"],
                    setup_reference=binding["setup"], authority=authority))
                native = planning_scope.native
                original_objects = planning_scope._native_objects()
                parents.update(path for _handle, path, directory in original_objects if directory)
                retained_handles.extend(item for item in original_objects
                                        if item[1] != lean_resource_lock_path(root_path))
                input_manifest.verify_environment(os.environ if environment is None else environment, selection["toolchain"])
                entries.extend(zip(selection["paths"], selection["files"], strict=True))
            if header_data is not None:
                data_api = _owned_lean_data_api(header_data)
                binding = data_api.binding(header_data)
                api._ordinary_lean_need(type(job) is dict and all(binding[key] in references
                    for key in data_api.REFERENCE_FIELDS), "V3_HEADER_REFERENCE_REQUIRED")
                if binding["schema"] in {data_contracts.METADATA_TASK_SCHEMA, *data_contracts.ANCESTOR_TASK_SCHEMAS}:
                    # Keep the real planner's original file and directory objects.
                    # They were opened without write/delete sharing; their one owner
                    # closes them after this guard, never before native full hashing.
                    selection, planning_scope = held.enter_context(data_api._native_plan(
                        root_path, binding_value=binding, build_kind=job["build_kind"],
                        target=job["validated_target"], source_fingerprint=job["source_fingerprint"],
                        environment=environment))
                    native = planning_scope.native
                    original_objects = planning_scope._native_objects()
                    parents.update(path for _handle, path, directory in original_objects if directory)
                    retained_handles.extend(item for item in original_objects
                                            if item[1] != lean_resource_lock_path(root_path))
                    header_entries = zip(selection["paths"], selection["files"], strict=True)
                else:
                    selection, header_entries = data_api.guard_selection(root_path, binding_value=binding,
                        build_kind=job["build_kind"], target=job["validated_target"],
                        source_fingerprint=job["source_fingerprint"], environment=environment)
                entries.extend(header_entries)
            if lock_receipt is not None:
                entries.append((lean_resource_lock_path(root_path), None))
            approved_files = set(selection["paths"]) if selection is not None else set()
            seen_files = {}
            for path, expected in entries:
                digest = ({k: expected[k] for k in ("bytes", "sha256")}
                          if expected is not None else None)
                if path in seen_files:
                    api._ordinary_lean_need(seen_files[path] == digest, "V3_CONFLICTING_INPUT_BINDING")
                    continue
                seen_files[path] = digest
                approved_external = path in approved_files
                borrowed = planning_scope._native_file(path) if planning_scope is not None else None
                api._ordinary_lean_need((borrowed is not None or path.resolve() == path) and
                                       (path.is_relative_to(root_path) or approved_external), "V3_GUARD_PATH")
                if borrowed is None:
                    for parent in reversed(path.parents):
                        if parent in parents:
                            continue
                        # LIST_DIRECTORY makes no-share-delete effective; attributes alone do not.
                        handle = native.open(str(parent), 0x81, 3, None, 3, 0x02200000, None)
                        if handle == ctypes.c_void_p(-1).value:
                            raise ctypes.WinError(ctypes.get_last_error())
                        held.callback(native.api.CloseHandle, handle)
                        native.verify_path(handle, parent, directory=True)
                        retained_handles.append((handle, parent, True))
                        parents.add(parent)
                    api._ordinary_lean_need(path.is_absolute() and len(path.drive) == 2
                        and ":" not in str(path)[2:] and native.api.GetDriveTypeW(path.anchor) == 3,
                        "V3_LOCAL_FIXED_VOLUME_REQUIRED")
                    handle = native.open(str(path), 0x80000000, 1, None, 3, 0x08200000, None)
                    if handle == ctypes.c_void_p(-1).value:
                        raise ctypes.WinError(ctypes.get_last_error())
                    held.callback(native.api.CloseHandle, handle)
                    held.callback(native.verify_path, handle, path)
                    if path != lean_resource_lock_path(root_path):
                        retained_handles.append((handle, path, False))
                else:
                    # No CloseHandle callback here: the planner scope is the sole
                    # owner. Main's later retention duplicates the actual objects
                    # before that scope closes, using the existing transfer path.
                    handle = borrowed
                native.verify_path(handle, path)
                status = native.status(handle)
                handle_identities[handle] = bytes.fromhex(status[0][0] + status[0][1])
                with _owned_lean_handle_stream(native, handle) as stream:
                    if path == lean_resource_lock_path(root_path):
                        api._ordinary_lean_need(lean_lock._identity(stream.fileno()) == lock_receipt["identity"]
                            and stream.read(4097) == lock_receipt["holder"].encode("utf-8"),
                            "V3_ORIGINAL_LOCK_GUARD_CHANGED")
                    else:
                        api._ordinary_lean_need(os.fstat(stream.fileno()).st_size == expected["bytes"]
                            and native_files.full_hash(stream, expected["bytes"]) == expected["sha256"],
                            "V3_GUARDED_INPUT_CHANGED")
            token = None
            if retained is not None:
                api._ordinary_lean_need(type(retained) is list and not retained,
                                       "V3_EMPTY_RETENTION_SINK_REQUIRED")
                reader_values = (_owned_lean_guarded_reader_values(root_path, job, selection, seen_files, data_api)
                                 if header_data is not None else None)
                token = _OwnedLeanRetainedInputs(root_path, job, references,
                    certification, selection, native, retained_handles, header_data=header_data,
                    reader_values=reader_values, handle_identities=handle_identities, _origin=_RETENTION_ORIGIN)
                retained.append(token)
            try:
                if planning_scope is None:
                    yield selection
                else:
                    # No planning cache is exposed to control-plane work after
                    # this immutable native selection has been fully hashed.
                    with planning_scope._native_interval():
                        yield selection
            finally:
                if token is not None:
                    token.close()  # Originals are closed by this guard's ExitStack.
    return guarded()

def _owned_lean_publication_scope(root, profile, selection):
    """Initial recipe publishes only into existing parents kept nonempty by inputs."""
    if type(selection) is not dict:
        raise PolicyError("ORDINARY_LEAN_V3:PUBLICATION_INPUT_GUARDS_REQUIRED")
    held_files = set(selection["paths"])
    for relative in profile["published_paths"].values():
        parent = Path(root) / relative
        parent = parent.parent
        if not parent.is_dir() or not any(path.parent == parent for path in held_files):
            raise PolicyError("ORDINARY_LEAN_V3:PUBLICATION_PARENT_NOT_PROTECTED_BY_IMPORT")

def _owned_lean_artifact_directories(root, profile, *, stage=False, selection=None):
    """Retain exact staging/publication ancestors before any child-path writes."""
    from contextlib import contextmanager, ExitStack
    import ctypes

    @contextmanager
    def guarded():
        root_path = input_manifest.plain(root)
        leaf_commands.validate_leaf_command_profile(root_path, profile, current=False)
        if not stage:
            _owned_lean_publication_scope(root_path, profile, selection)
        output_field = "output_paths" if stage else "published_paths"
        parents = {parent for relative in profile[output_field].values()
                   for parent in (root_path / relative).parents}
        evidence_directory = root_path / ".coord/build_exit"
        parents.update((evidence_directory, *evidence_directory.parents))
        stage_root = root_path / ".coord/leaf_artifacts" / profile["build_id"]
        native = native_files.WindowsFile()
        with ExitStack() as held:
            for parent in sorted(parents, key=lambda p: (len(p.parts), str(p))):
                if stage and parent == stage_root:
                    parent.mkdir()  # Exclusive BuildID reservation under a held parent.
                elif not os.path.lexists(parent):
                    if not stage or not parent.is_relative_to(root_path):
                        raise PolicyError("ORDINARY_LEAN_V3:PUBLICATION_PARENT_SCOPE")
                    parent.mkdir()  # Its already-held parent cannot be redirected.
                # Retain a real directory read access, not an attribute-only handle.
                handle = native.open(str(parent), 0x81, 3, None, 3, 0x02200000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                held.callback(native.api.CloseHandle, handle)
                native.verify_path(handle, parent, directory=True)
            yield
    return guarded()

lean_resource_lock_path = lean_lock.build_lock_path
