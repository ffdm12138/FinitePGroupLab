"""Main-derived, versioned commands for one explicit-setup Lean leaf.

This module reads and binds inputs but never writes files, starts processes,
opens coordinator state, or grants task/build authority. The caller supplies
Main-validated source/setup references and the independently parsed header bit.
The manifest owns complete import-artifact coverage and aggregate-alias checks.
Historical structural validation does not certify current input bytes or grant
permission to execute a recorded command.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat


SCHEMA = "LEAN_EXPLICIT_SETUP_COMMAND_V1"
RECOMPILE_SCHEMA = "LEAN_EXPLICIT_SETUP_COMMAND_V2"
PUBLICATION_SCHEMA = "LEAN_FRESH_RECOMPILE_PUBLICATION_INPUT_V1"
RECOMPILE_MODE = "FRESH_RECOMPILE_MATCH_EXISTING_BYTES"
MAX_SETUP_BYTES = 32 << 20
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_BUILD = re.compile(r"B-[A-Za-z0-9_-]{1,96}\Z")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
_PIN = re.compile(r"leanprover/lean4:v[0-9A-Za-z_.-]+\Z")
_AGGREGATES = frozenset({"finitepgroups", "finitepgroups.audit.fullcertification",
                         "audit.fullcertification"})
_PROFILE_FIELDS = frozenset({
    "schema", "build_id", "build_kind", "target", "source", "setup",
    "is_module", "toolchain", "actual_command", "output_paths", "published_paths",
})


class LeafCommandError(ValueError):
    pass


def _need(condition, reason):
    if not condition:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:" + reason)


def _canonical(value):
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:JSON_VALUE") from exc


def _relative_path(value):
    _need(type(value) is str and value and "\\" not in value and ":" not in value
          and not value.startswith("/") and value.isprintable(),
          "RELATIVE_PATH")
    parts = value.split("/")
    _need(all(part and part not in {".", ".."} and not part.endswith((".", " "))
              for part in parts), "RELATIVE_PATH_COMPONENT")
    _need(PurePosixPath(value).as_posix() == value, "RELATIVE_PATH_CANONICAL")
    return value


def _absolute_literal(value):
    """Validate recorded native path syntax without consulting current files."""
    _need(type(value) is str and value and value.isprintable(),
          "ABSOLUTE_PATH")
    windows = re.match(r"^[A-Za-z]:\\", value) is not None
    _need(windows or "\\" not in value, "ABSOLUTE_PATH_SEPARATOR")
    path = PureWindowsPath(value) if windows else PurePosixPath(value)
    _need(path.is_absolute() and str(path) == value, "ABSOLUTE_PATH_CANONICAL")
    _need(not value.startswith(("//", "\\\\")), "REMOTE_PATH_FORBIDDEN")
    parts = path.parts[1:]
    _need(all(part not in {".", ".."} and not part.endswith((".", " "))
              and ":" not in part for part in parts), "ABSOLUTE_PATH_COMPONENT")
    return path


def _reference(value, *, relative=True):
    _need(type(value) is dict and set(value) == {"path", "bytes", "sha256"},
          "REFERENCE_FIELDS")
    _need(type(value["bytes"]) is int and value["bytes"] > 0, "REFERENCE_SIZE")
    _need(type(value["sha256"]) is str and _SHA.fullmatch(value["sha256"]) is not None,
          "REFERENCE_SHA256")
    (_relative_path if relative else _absolute_literal)(value["path"])
    return dict(value)


def publication_policy(value, *, target=None, parts=None):
    """Shape of a signed, exact existing-output expectation; no execution credit."""
    _need(type(value) is dict and set(value) == {"schema", "mode", "outputs"}
          and value["schema"] == PUBLICATION_SCHEMA and value["mode"] == RECOMPILE_MODE,
          "RECOMPILE_PUBLICATION_POLICY")
    outputs = value["outputs"]
    allowed = {"olean", "olean.server", "olean.private", "ir.sig", "ir"}
    _need(type(outputs) is dict and set(outputs) in ({"olean"}, allowed),
          "RECOMPILE_COMPLETE_OUTPUT_PARTS")
    if parts is not None:
        _need(set(outputs) == set(parts), "RECOMPILE_SOURCE_MODULE_PARTS")
    checked = {part: _reference(outputs[part]) for part in sorted(outputs)}
    _need(len({ref["path"] for ref in checked.values()}) == len(checked),
          "RECOMPILE_OUTPUT_ALIAS")
    if target is not None:
        _need(_module_name(target).startswith("FinitePGroups."), "RECOMPILE_PROJECT_LEAF")
        base = ".lake/build/lib/lean/" + target.replace(".", "/")
        _need(all(ref["path"] == base + "." + part for part, ref in checked.items()),
              "RECOMPILE_CANONICAL_OUTPUT_PATHS")
    return {"schema": PUBLICATION_SCHEMA, "mode": RECOMPILE_MODE, "outputs": checked}


def _plain_path(path):
    try:
        _need(path.is_absolute() and path.resolve() == path, "PATH_ALIAS")
        for parent in (path, *path.parents):
            try:
                details = parent.lstat()
            except FileNotFoundError:
                continue
            _need(not stat.S_ISLNK(details.st_mode)
                  and not getattr(details, "st_file_attributes", 0) & 0x400,
                  "PATH_REPARSE")
    except (OSError, RuntimeError) as exc:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:PATH_UNAVAILABLE") from exc


def _read_file(path, *, expected=None, limit=None, retain=False):
    """SHA is authoritative; metadata only detects mutation during this read."""
    try:
        _plain_path(path)
        before = path.lstat()
        _need(stat.S_ISREG(before.st_mode) and before.st_size > 0, "INPUT_REGULAR_NONEMPTY")
        _need(limit is None or before.st_size <= limit, "INPUT_SIZE_LIMIT")
        digest = hashlib.sha256()
        chunks = []
        count = 0
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            for raw in iter(lambda: stream.read(1 << 20), b""):
                count += len(raw)
                _need(limit is None or count <= limit, "INPUT_SIZE_LIMIT")
                digest.update(raw)
                if retain:
                    chunks.append(raw)
            finished = os.fstat(stream.fileno())
        after = path.lstat()
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        _need(identity(before) == identity(opened) == identity(finished) == identity(after)
              and count == after.st_size, "INPUT_CHANGED_DURING_READ")
        _plain_path(path)
        observed = {"bytes": count, "sha256": digest.hexdigest()}
        if expected is not None:
            _need(observed == {key: expected[key] for key in observed}, "INPUT_HASH_MISMATCH")
        return observed, b"".join(chunks) if retain else None
    except OSError as exc:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:INPUT_UNAVAILABLE") from exc


def _strict_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            _need(key not in value, "DUPLICATE_SETUP_KEY")
            value[key] = item
        return value
    def constant(_value):
        raise LeafCommandError("LEAF_COMMAND_PROFILE:NONFINITE_SETUP_VALUE")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:SETUP_JSON") from exc
    _need(type(value) is dict, "SETUP_OBJECT")
    return value


def _module_name(value):
    _need(type(value) is str and _MODULE.fullmatch(value) is not None, "MODULE_NAME")
    _need(value.casefold() not in _AGGREGATES, "AGGREGATE_FORBIDDEN")
    return value


def _check_import_artifacts(value):
    _need(type(value) is dict, "IMPORT_ARTIFACT_MAP")
    for name, groups in value.items():
        _module_name(name)
        _need(type(groups) is list and len(groups) == 2
              and all(type(group) is list for group in groups), "IMPORT_ARTIFACT_GROUPS")
        oleans, ir = groups
        _need((len(oleans), len(ir)) in {(1, 0), (3, 2)}, "IMPORT_ARTIFACT_PARTS")
        for path in (*oleans, *ir):
            _absolute_literal(path)
        _need(oleans[0].endswith(".olean"), "IMPORT_OLEAN_SUFFIX")
        if len(oleans) == 3:
            _need(oleans[1:] == [oleans[0] + ".server", oleans[0] + ".private"],
                  "IMPORT_OLEAN_PART_ORDER")
            _need(ir[1].endswith(".ir") and ir[0] == ir[1] + ".sig", "IMPORT_IR_PART_ORDER")


def _check_setup(value, *, build_kind, target, is_module):
    _need(set(value) == {"name", "package", "isModule", "importArts", "dynlibs", "plugins", "options"},
          "SETUP_FIELDS")
    _need(type(value["isModule"]) is bool and value["isModule"] is is_module, "SETUP_MODULE_MODE")
    name, package = (target, "FinitePGroups") if build_kind == "LAKE_MODULE" else ("Main", None)
    _need(value["name"] == name and value["package"] == package, "SETUP_SOURCE_IDENTITY")
    for key in ("dynlibs", "plugins"):
        _need(type(value[key]) is list and not value[key], "SETUP_EXECUTABLE_EXTENSION")
    _need(type(value["options"]) is dict and not value["options"], "SETUP_OPTIONS")
    _check_import_artifacts(value["importArts"])


def _toolchain_shape(value):
    _need(type(value) is dict and set(value) == {"pinned", "pin", "elan_home", "exe_suffix", "tools"},
          "TOOLCHAIN_FIELDS")
    _need(type(value["pinned"]) is str and _PIN.fullmatch(value["pinned"]) is not None,
          "PINNED_TOOLCHAIN")
    pin = _reference(value["pin"])
    _need(pin["path"] == "lean-toolchain", "TOOLCHAIN_PIN_PATH")
    home = _absolute_literal(value["elan_home"])
    suffix = ".exe" if isinstance(home, PureWindowsPath) else ""
    _need(value["exe_suffix"] == suffix, "TOOLCHAIN_EXECUTABLE_SUFFIX")
    _need(type(value["tools"]) is dict and set(value["tools"]) == {"lake", "lean"}, "TOOLCHAIN_TOOLS")
    directory = home / "toolchains" / value["pinned"].replace("/", "--").replace(":", "---") / "bin"
    tools = {}
    for name in ("lake", "lean"):
        tools[name] = _reference(value["tools"][name], relative=False)
        _need(tools[name]["path"] == str(directory / (name + suffix)), "PINNED_EXECUTABLE_PATH")
    return {"pinned": value["pinned"], "pin": pin, "elan_home": str(home),
            "exe_suffix": suffix, "tools": tools}


def _current_toolchain(root):
    pin, raw = _read_file(root / "lean-toolchain", limit=4096, retain=True)
    try:
        pinned = raw.decode("utf-8-sig").strip()
    except UnicodeError as exc:
        raise LeafCommandError("LEAF_COMMAND_PROFILE:PINNED_TOOLCHAIN") from exc
    _need(_PIN.fullmatch(pinned) is not None, "PINNED_TOOLCHAIN")
    home = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan"))
    _plain_path(home)
    suffix = ".exe" if os.name == "nt" else ""
    directory = home / "toolchains" / pinned.replace("/", "--").replace(":", "---") / "bin"
    tools = {}
    for name in ("lake", "lean"):
        path = directory / (name + suffix)
        binding, _raw = _read_file(path)
        tools[name] = {"path": str(path), **binding}
    return _toolchain_shape({"pinned": pinned, "pin": {"path": "lean-toolchain", **pin},
                             "elan_home": str(home), "exe_suffix": suffix, "tools": tools})


def _recipe(*, build_id, build_kind, target, source, setup, is_module, toolchain,
            publication=None):
    _need(type(build_id) is str and _BUILD.fullmatch(build_id) is not None, "BUILD_ID")
    _need(type(build_kind) is str and build_kind in {"LEAN_FILE", "LAKE_MODULE"}, "BUILD_KIND")
    _need(type(is_module) is bool, "MODULE_MODE_TYPE")
    source, setup = _reference(source), _reference(setup)
    _need(setup["path"].endswith(".json"), "SETUP_PATH")
    if build_kind == "LEAN_FILE":
        _relative_path(target)
        parts = target.split("/")
        _need(len(parts) >= 4 and parts[:2] == ["work", "session"]
              and parts[-1] == "bounded_inspector.lean", "BOUNDED_OBSERVER_TARGET")
        _need(is_module is False, "BOUNDED_OBSERVER_MODULE_MODE")
        expected_source = target
        output_paths, published_paths = {}, {}
    else:
        module = _module_name(target)
        _need(module.startswith("FinitePGroups."), "PROJECT_LEAF_MODULE")
        relative = module.replace(".", "/")
        expected_source = relative + ".lean"
        suffixes = ("olean", "olean.server", "olean.private", "ir.sig", "ir") if is_module else ("olean",)
        output_paths = {s: ".coord/leaf_artifacts/" + build_id + "/" + relative + "." + s for s in suffixes}
        published_paths = {s: ".lake/build/lib/lean/" + relative + "." + s for s in suffixes}
    _need(source["path"] == expected_source, "EXACT_SOURCE_TARGET")
    toolchain = _toolchain_shape(toolchain)
    command = [toolchain["tools"]["lake"]["path"], "env", toolchain["tools"]["lean"]["path"],
               source["path"], "--setup", setup["path"]]
    if build_kind == "LAKE_MODULE":
        command.extend(["-o", output_paths["olean"]])
    result = {"schema": SCHEMA, "build_id": build_id, "build_kind": build_kind,
            "target": target, "source": source, "setup": setup, "is_module": is_module,
            "toolchain": toolchain, "actual_command": command,
            "output_paths": output_paths, "published_paths": published_paths}
    if publication is not None:
        _need(build_kind == "LAKE_MODULE", "RECOMPILE_MODULE_ONLY")
        result.update(schema=RECOMPILE_SCHEMA,
            publication_policy=publication_policy(publication, target=target, parts=published_paths))
    return result


def canonical_leaf_command(root, *, build_id, build_kind, target, source, setup, is_module,
                           publication=None):
    """Derive a current profile from Main's exact, independently verified inputs."""
    root = Path(root)
    _plain_path(root)
    result = _recipe(build_id=build_id, build_kind=build_kind, target=target,
                     source=source, setup=setup, is_module=is_module, toolchain=_current_toolchain(root),
                     publication=publication)
    _read_file(root / result["source"]["path"], expected=result["source"])
    _binding, raw = _read_file(root / result["setup"]["path"], expected=result["setup"],
                               limit=MAX_SETUP_BYTES, retain=True)
    _check_setup(_strict_json(raw), build_kind=build_kind, target=target, is_module=is_module)
    for path in (*result["output_paths"].values(), *result["published_paths"].values()):
        _plain_path(root / path)
    if publication is not None:
        for ref in result["publication_policy"]["outputs"].values():
            _read_file(root / ref["path"], expected=ref)
    return result


def validate_leaf_command_profile(root, profile, *, current=True):
    """Validate exact recipe; current=False checks only recorded structure.

    Historical mode deliberately does not read source, setup, imports, binaries,
    or policy. Durable Main evidence must bind that recorded profile separately;
    mathematical acceptance must independently establish current inputs.
    """
    _need(type(current) is bool, "CURRENT_MODE_TYPE")
    _need(type(profile) is dict and profile.get("schema") in {SCHEMA, RECOMPILE_SCHEMA}, "PROFILE_SCHEMA")
    repeat = profile["schema"] == RECOMPILE_SCHEMA
    _need(set(profile) == _PROFILE_FIELDS | ({"publication_policy"} if repeat else set()), "PROFILE_FIELDS")
    _need(type(profile["actual_command"]) is list
          and all(type(item) is str for item in profile["actual_command"]), "PROFILE_COMMAND_TYPE")
    for key in ("output_paths", "published_paths"):
        _need(type(profile[key]) is dict and all(type(k) is str and type(v) is str
              for k, v in profile[key].items()), "PROFILE_OUTPUT_MAP_TYPE")
    fields = {key: profile[key] for key in ("build_id", "build_kind", "target", "source", "setup", "is_module")}
    if repeat:
        fields["publication"] = profile["publication_policy"]
    expected = canonical_leaf_command(root, **fields) if current else _recipe(
        **fields, toolchain=profile["toolchain"])
    _need(_canonical(profile) == _canonical(expected), "PROFILE_RECIPE_MISMATCH")
    return expected


def require_fresh_leaf_outputs(root, profile):
    """Read-only prelaunch absence check; Main must publish atomically no-overwrite."""
    profile = validate_leaf_command_profile(root, profile, current=True)
    root = Path(root)
    expected_absent = tuple(profile["output_paths"].values())
    if profile["schema"] == SCHEMA:
        expected_absent += tuple(profile["published_paths"].values())
    for relative in expected_absent:
        path = root / relative
        _plain_path(path)
        _need(not os.path.lexists(path), "PREEXISTING_LEAF_OUTPUT:" + relative)
