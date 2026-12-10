"""Compatibility build-admission API; execution composition is explicit."""
from __future__ import annotations
from build_scope_validation import (
    ERROR,
    EXTERNAL_REPLAY,
    FIXED_LIBRARY_REGISTRATION,
    FULL_INTENTS,
    FULL_REPLAY,
    MODULE,
    NATIVE_DERIVED,
    NATIVE_FOUR_REGISTRATION_KIND,
    NATIVE_LOCKED_LIBRARY_KIND,
    NATIVE_MULTIPLE_REGISTRATION_KIND,
    NATIVE_PARENT_SET_KINDS,
    NATIVE_PILOT,
    NATIVE_REGISTRATION_KIND,
    NATIVE_SCIENCE_REGISTRATION_KIND,
    NATIVE_TAG,
    Path,
    PurePosixPath,
    RETIRED_SELF_SHA,
    REUSE,
    ROOTS,
    ROOT_KEYS,
    UNKNOWN,
    _NATIVE_BUILD_RE,
    _NATIVE_LEGACY_FRESH,
    _NATIVE_MODULE_RE,
    _QUERY_PREFIX,
    _SCIENCE_REGISTRATION_READER,
    _STDIN_NAME,
    _TRUNCATED_WITNESS_TERM,
    _direct_native_scheduler_reason,
    _inspect_sources,
    _native_registrations,
    _witness_goal,
    certified_disposition,
    hashlib,
    inspect_sources,
    intent_reason,
    lean_code,
    local_imports,
    module_path,
    native_candidate,
    native_command,
    native_registrations,
    native_source,
    re,
    refused,
    science_registration_api,
    static_intent_reason,
    stdin_command,
    stdin_scope_reason,
    verified_disposition,
)

import scoped_native_execution as _static_scoped_native_execution

def command_reason(root, command):
    if type(command) is not list or not command or not all(type(item) is str for item in command):
        return refused("UNSCOPED_COMMAND")
    # No shell, Python relay, options, package facets, globs, or multiple targets
    # ever enter the production launcher. Each admitted command has one known shape.
    if command[:1] == ["SCOPED_NATIVE_LEAF_V1"]:
        from sqlite3 import Error as DatabaseError
        try:
            if not native_command(command,root):
                return refused("UNREGISTERED_NATIVE_LEAF")
            direct = _static_scoped_native_execution
            direct.admission(Path(root).resolve(),command[1])
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, ImportError, DatabaseError) as exc:
            return refused(str(exc))
        return ""
    if len(command) == 3 and command[:2] == ["lake", "build"]:
        return intent_reason(root, "LAKE_MODULE", command[2])
    if len(command) == 4 and command[:3] == ["lake", "env", "lean"]:
        return intent_reason(root, "LEAN_FILE", command[3])
    if len(command) == 2 and command[0] in {"LEAN_FRESH_ARTIFACT_V1", "BASIS_REPLAY_V1"}:
        return intent_reason(root, command[0].removesuffix("_V1"), command[1])
    return refused("UNSCOPED_COMMAND")
