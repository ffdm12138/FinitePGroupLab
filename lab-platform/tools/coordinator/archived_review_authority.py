"""Verify the original actors and kernel inputs of a registered signed acceptance."""
from pathlib import Path
import verified_read_window_context as scoped

from archived_review_identity import (
    _registered, registered_closed_review, check, _only_performance_event_change,
    _slot_sources, _fill_summary, _replayed_filler_release, _count_release_preserves_slot,
    _SLOT_SCAN_LIMIT, _SLOT_FILE_REVISION, _SLOT_PREVIOUS_REVISION, _SLOT_PERF_EVENT_REVISION,
)
import asset_semantics_v2 as s
import ancestor_kernel as k
import ancestor_kernel
from fresh_artifact import _plain_path
from scoped_leaf_producer_r12 import _paid_l4_context


def registered_environment(root, contract, environment_ref):
    a = _registered(root, contract["asset_id"])
    if (a is None or a["environment_evidence"] != environment_ref
            or a["schema"] != "MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1"):
        return False
    s.need(a["contract_sha256"] == s.canonical_hash(contract), "ARCHIVED_KERNEL_REGISTERED_CONTRACT")
    from contextlib import closing
    import sqlite3
    path = s.inside_file(root, ".coord/state.sqlite")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        event = s._event(conn, a["main_event_id"])
    main = s.bound_json(root, a["main_review"])
    anchor = {"kind":"MATH_ASSET_MAIN_REVIEW_V2", "asset_id":contract["asset_id"], "profile":s.PROFILE,
              "contract_sha256":a["contract_sha256"], "snapshot_sha256":a["snapshot_sha256"],
              "semantic_dossier":a["semantic_dossier"], "environment_evidence":environment_ref,
              "main_review":a["main_review"], "decision":"ACCEPT_EXACT_SCOPE"}
    s.need(event["event_type"] == "PROGRESS" and event["agent"] == "MAIN" and event["payload"] == anchor
           and event["task_id"] == main["main_task_id"] and event["run_id"] == main["main_run_id"],
           "ARCHIVED_KERNEL_OFFICIAL_MAIN_ANCHOR")
    return True


# These source pairs are approved implementation revisions, not an asset list.
# The old Python reader only lacked the later public-declaration π syntax.
_OLD_READER = "5d98b1d22c5183eb12757db85fb4e59aad0989e63735984a1fbfdd4522544350"
_CURRENT_READER = "df303d1e7efbfc7263f60b9469f476b6b01b9dde2ffd82a9f432fbc62807d0bf"
_OLD_TEMPLATE = "cd676fb0863dd2bc1737722aeb30d2c47868e75cd327680af3b8a351a4526129"
_CURRENT_TEMPLATE = "69b52f775efae9b18d8a8b6ebb7beef87b215b1b70ace07fc4ab215c0476e293"
_PLAIN_TEMPLATE = "2684c2eb6113af4b6fcf1fbfb862d2278dd80e87266b33ef295bcebb766ee878"
_ARCHIVE = "work/session/R11-20261117/main/"
_PLAIN_READER = "5e1e893e1afd62b19a3384a4561f0594c37dcabf7da614f5470cf555beadb0b0"
_ARCHIVED_SOURCES = {
    _PLAIN_READER: _ARCHIVE + "p02_input_integration/encoding_install01/ancestor_kernel.py.preimage",
    _OLD_READER: _ARCHIVE + "p02_replay_compat_support01/unicode_install01/before01/ancestor_kernel.py",
    _OLD_TEMPLATE: _ARCHIVE + "p02_replay_lifetime_repair/installation01/bounded_ancestor_kernel_compact.lean.before",
}


def _implementation(root, before, after, query):
    original = before["implementation"]
    if len(original) == 2:
        k.need(original == after["implementation"]
               and [r["path"] for r in original] == list(k.IMPLEMENTATION_PATHS[:2])
               and [r["sha256"] for r in original] == [_PLAIN_READER,_PLAIN_TEMPLATE]
               and query["schema"] == k.QUERY_SCHEMA and "encoding" not in query and "wire_encoding" not in query
               and all(k._MODULE.fullmatch(n) for n in query["requested_roots"]), "ARCHIVED_KERNEL_ORIGINAL_PLAIN_VECTOR")
        k.need(Path(k.__file__).resolve() == root / k.IMPLEMENTATION_PATHS[0]
               and k.file_ref(root,root/k.IMPLEMENTATION_PATHS[0])["sha256"] == _CURRENT_READER,
               "ARCHIVED_KERNEL_READER_NOT_REVIEWED")
        for r in original:
            k.ref_checked(r)
        k.read_ref(root,dict(original[0],path=_ARCHIVED_SOURCES[_PLAIN_READER]),cap=1<<20)
        return k.read_ref(root,original[1],cap=1<<20).decode("utf8").replace("\r\n","\n").replace("\r","\n")
    k.need(original == after["implementation"] and [r["path"] for r in original] == list(k.IMPLEMENTATION_PATHS),
           "ARCHIVED_KERNEL_IMPLEMENTATION_VECTOR")
    reader, plain, compact = original
    profiles = {(_OLD_READER, _OLD_TEMPLATE), (_OLD_READER, _CURRENT_TEMPLATE),
                (_CURRENT_READER, _CURRENT_TEMPLATE)}
    k.need((reader["sha256"], compact["sha256"]) in profiles and plain["sha256"] == _PLAIN_TEMPLATE,
           "ARCHIVED_KERNEL_IMPLEMENTATION_REVISION")
    k.need(Path(k.__file__).resolve() == root / k.IMPLEMENTATION_PATHS[0]
           and k.file_ref(root, root / k.IMPLEMENTATION_PATHS[0])["sha256"] == _CURRENT_READER,
           "ARCHIVED_KERNEL_READER_NOT_REVIEWED")
    if reader["sha256"] == _OLD_READER:
        k.need(all(k._MODULE.fullmatch(name) for name in query["requested_roots"]),
               "ARCHIVED_KERNEL_EARLY_DECLARATION_GRAMMAR")
    files = {}
    for item in original:
        k.ref_checked(item)
        actual_path = _ARCHIVED_SOURCES.get(item["sha256"], item["path"])
        files[item["path"]] = k.read_ref(root, dict(item, path=actual_path), cap=1 << 20)
    return files[k.template_path(query)].decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def _plain_snapshot_checked(k, value, observation):
    """Replay the original two-input snapshot contract without adding a later compact template."""
    k.exact(value, {"schema","captured_at","closure_sha256","artifacts_by_module","module_sources",
                    "root_inputs","toolchain_artifacts","implementation","packages","relevant_sha256"},
            "SNAPSHOT_FIELDS")
    k.need(value["schema"]==k.SNAPSHOT_SCHEMA and value["closure_sha256"]==observation["closure_sha256"],
           "SNAPSHOT_CLOSURE")
    k.need(set(value["artifacts_by_module"])==set(value["module_sources"])==set(observation["modules"]),
           "SNAPSHOT_MODULES")
    k.need(value["relevant_sha256"]==k.digest(k.snapshot_relevant_payload(value)), "SNAPSHOT_DIGEST")
    k.need([r["path"] for r in value["root_inputs"]]==list(k.ROOT_INPUTS)
           and [r["path"] for r in value["implementation"]]==list(k.IMPLEMENTATION_PATHS[:2])
           and [r["sha256"] for r in value["implementation"]]==[_PLAIN_READER,_PLAIN_TEMPLATE],
           "SNAPSHOT_REQUIRED_INPUTS")
    for refs in value["artifacts_by_module"].values():
        k.need(type(refs) is list and 1<=len(refs)<=3,"SNAPSHOT_ARTIFACTS")
        for ref in refs:
            k.ref_checked(ref)
    for ref in [*value["module_sources"].values(),*value["root_inputs"],
                *value["toolchain_artifacts"],*value["implementation"]]:
        k.ref_checked(ref)


def _archive_current_capture(kernel, root, observation):
    """Capture current inputs against the reviewed Windows reader's file-selection rules."""
    from datetime import datetime, timezone
    import shutil
    window = scoped.current(root)
    if (window is None or window.api is None or kernel is not ancestor_kernel
            or Path(kernel.__file__).resolve() != root / kernel.IMPLEMENTATION_PATHS[0]):
        return kernel.capture_inputs(root, observation)
    window.poll_budget()
    kernel.need(kernel.file_ref(root, root / kernel.IMPLEMENTATION_PATHS[0])["sha256"] == _CURRENT_READER,
                "ARCHIVED_KERNEL_READER_NOT_REVIEWED")

    def file_ref(path, *, external=False):
        # Sources, implementation and noneligible files keep the original
        # reader. Only verified canonical Windows inputs may use a held digest.
        window.poll_budget()
        if scoped._is_artifact(root, path):
            kernel.need(path == path.resolve() and path.is_file() and not path.is_symlink(), "FILE_PATH")
            kernel.need(external or path.is_relative_to(root), "FILE_OUTSIDE_ROOT")
            _plain_path(path)
            before = path.stat()
            digest = window.digest(path, before)
            if digest is not None:
                name = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
                return {"path": name, "sha256": digest, "bytes": before.st_size}
        return kernel.file_ref(root, path, external=external)

    # This is the capture_inputs selection of _CURRENT_READER. Each call
    # resolves its sources and tools anew and asks the native reader for Git
    # applicability. All resulting relevant fields are compared by the caller.
    toolchain = kernel._toolchain_dir(root)
    artifacts, sources = {}, {}
    for module, row in sorted(observation["modules"].items()):
        paths = [Path(p["path"]).resolve() for p in row["artifacts"]]
        source = kernel._module_source(root, toolchain, module, str(paths[0]))
        artifacts[module] = [file_ref(p, external=True) for p in paths]
        sources[module] = file_ref(source, external=True)
    binaries = sorted(p for p in (toolchain / "bin").iterdir()
                      if p.is_file() and p.suffix.lower() in {".exe", ".dll"})
    kernel.need(binaries and any(p.stem == "lean" for p in binaries)
         and any(p.stem == "lake" for p in binaries), "TOOLCHAIN_BINARIES")
    for command in ("lake", "lean", "leanchecker"):
        resolved = shutil.which(command)
        kernel.need(type(resolved) is str and bool(resolved), "CURRENT_TOOL_RESOLVER:" + command)
        path = Path(resolved).resolve()
        if path not in binaries:
            binaries.append(path)
    support = [toolchain / "src/lean" / p for p in
               ("Lean/Replay.lean", "Lean/Setup.lean", "Lean/Util/FoldConsts.lean")]
    value = {"schema": kernel.SNAPSHOT_SCHEMA, "captured_at": datetime.now(timezone.utc).isoformat(),
             "closure_sha256": observation["closure_sha256"],
             "artifacts_by_module": artifacts, "module_sources": sources,
             "root_inputs": [file_ref(root / p) for p in kernel.ROOT_INPUTS],
             "toolchain_artifacts": [file_ref(p, external=True) for p in binaries + support],
             "implementation": [file_ref(root / p) for p in kernel.IMPLEMENTATION_PATHS],
             "packages": kernel.observe_dependencies(root, sources)}
    value["relevant_sha256"] = kernel.digest(kernel.snapshot_relevant_payload(value))
    return value


def _mathematical_inputs(kernel, root, parsed, before, after, metadata, *, current_implementation=False):
    from datetime import datetime
    for snapshot in (before, after):
        if not current_implementation and len(snapshot["implementation"]) == 2:
            _plain_snapshot_checked(kernel,snapshot,parsed)
        else:
            kernel._snapshot_checked(snapshot, parsed)
    prior = kernel.snapshot_relevant_payload(before)
    kernel.need(prior == kernel.snapshot_relevant_payload(after) and before["packages"] == after["packages"],
                "ARCHIVED_KERNEL_CAPTURE_CHANGED_DURING_REPLAY")
    times = [datetime.fromisoformat(x) for x in (before["captured_at"], metadata["child_start_observed_before_utc"],
             metadata["child_exit_observed_after_utc"], after["captured_at"])]
    kernel.need(all(t.utcoffset() is not None for t in times) and times == sorted(times),
                "ARCHIVED_KERNEL_CAPTURE_TIME")
    actual_lake = Path(metadata["subject"]["actual_command"][0]).resolve()
    kernel.need(any((root / ref["path"]).resolve() == actual_lake for ref in before["toolchain_artifacts"]),
                "ACTUAL_LAKE_BINARY_NOT_BOUND")
    current = _archive_current_capture(kernel, root, parsed)
    now = kernel.snapshot_relevant_payload(current)
    if current_implementation:
        kernel.need(now == prior, "CURRENT_RELEVANT_INPUT_CHANGED")
    else:
        # The historical branch authenticated both source revisions independently.
        kernel.need({k:v for k,v in now.items() if k != "implementation"} ==
                    {k:v for k,v in prior.items() if k != "implementation"},
                    "ARCHIVED_KERNEL_CURRENT_MATHEMATICAL_INPUT_CHANGED")
    window = scoped.current(root)
    if window is not None:
        window.keep_archive_capture(parsed, current)
    return current


def _parse_paid_replay(root, binding):
    query = binding["query"]
    stdout = k.read_ref(root, binding["original_kernel_stdout"], cap=query["limits"]["max_batch_bytes"])
    return k.parse_output(stdout, query=query, require_replay=True)


def _current_replay_graph(root, window, native, query):
    ref = k.ref_checked(native["stdout"])
    binding = {"build_id":native["row"]["build_id"], "original_kernel_stdout":ref, "query":query}
    k.need(ref["bytes"] <= query["limits"]["max_batch_bytes"], "REFERENCE_SIZE")
    if ref["bytes"] > 32 << 20 or ref["path"] != ".coord/build_exit/" + binding["build_id"] + ".stdout":
        return _parse_paid_replay(root, binding)
    k.need((root / ref["path"]).stat().st_size == ref["bytes"], "REFERENCE_CURRENT_BYTES")
    # decoded_archive authenticates the current held stdout. Its other key parts
    # identify this exact reader and the full query. Returned graphs are independent.
    return window.decoded_archive(k.digest(query), binding, _parse_paid_replay, typed=False)


def kernel_result(root, contract, specification, environment_ref):
    """Read an original paid replay attached to this exact registered environment."""
    root = Path(root).resolve()
    if not registered_environment(root, contract, environment_ref):
        return None
    environment = s.bound_json(root, environment_ref)
    k.need(environment["asset_id"] == contract["asset_id"]
           and environment["contract_sha256"] == s.canonical_hash(contract)
           and environment["specification"] == specification, "ARCHIVED_KERNEL_SPECIFICATION")
    reference = specification["ancestor_kernel"]
    evidence = k.strict_json(k.read_ref(root, reference, main=True))
    k.exact(evidence, {"schema", "query", "target", "before", "after", "build_id"}, "EVIDENCE_FIELDS")
    k.need(evidence["schema"] == k.EVIDENCE_SCHEMA, "EVIDENCE_SCHEMA")
    before = k.strict_json(k.read_ref(root, evidence["before"], main=True))
    after = k.strict_json(k.read_ref(root, evidence["after"], main=True))
    # INPUTS_V2 binds two Lean templates, unlike the historical reader/template pair.
    if k.SNAPSHOT_SCHEMA_V2 in (before.get("schema"), after.get("schema")):
        query = k.query_checked(k.strict_json(k.read_ref(root, evidence["query"], main=True)))
        k.need(before.get("schema") == after.get("schema") == k.SNAPSHOT_SCHEMA_V2
               and query["schema"] == k.QUERY_SCHEMA_V3
               and before["implementation"] == after["implementation"]
               == [k.file_ref(root, root / p) for p in k.IMPLEMENTATION_PATHS[1:]],
               "ARCHIVED_KERNEL_CURRENT_TEMPLATE_VECTOR")
        return k.validate_result(root, reference)
    current_tools = [k.file_ref(root, root / p) for p in k.IMPLEMENTATION_PATHS]
    current_implementation = before["implementation"] == after["implementation"] == current_tools
    if current_implementation:
        window = scoped.current(root)
        paid = _paid_l4_context.get()
        if (window is None or window.api is None or not isinstance(window.transaction_binding, str)
                or not k._SHA.fullmatch(window.transaction_binding) or window.check_budget is None
                or paid is None or paid.closed or paid.root != root or paid.resource_check is not window.check_budget
                or not paid.check_slot()
                or Path(k.__file__).resolve() != root / k.IMPLEMENTATION_PATHS[0]
                or current_tools[0]["sha256"] != _CURRENT_READER):
            return k.validate_result(root, reference)
    query = k.query_checked(k.strict_json(k.read_ref(root, evidence["query"], main=True)))
    if current_implementation:
        k.need(query["mode"] == "REPLAY", "DISCOVERY_CANNOT_PAY_ANCESTORS")
        native = k.validate_native_build(root, evidence["build_id"], target=evidence["target"])
        template = (root / k.template_path(query)).read_text(encoding="utf-8")
    else:
        k.need(query["mode"] == "REPLAY" and evidence["before"]["sha256"] == query["before_snapshot_sha256"],
               "ARCHIVED_KERNEL_PAID_QUERY")
        template = _implementation(root, before, after, query)
    target = k.read_ref(root, evidence["target"])
    k.need(k.render_target(template, query).encode("utf-8") == target, "EXACT_NATIVE_RENDERER_BINDING")
    if not current_implementation:
        native = k.validate_native_build(root, evidence["build_id"], target=evidence["target"])
    if current_implementation:
        parsed = _current_replay_graph(root, window, native, query)
        k.need(evidence["before"]["sha256"] == query["before_snapshot_sha256"], "QUERY_BEFORE_BINDING")
        # The current verifier reopens both protected snapshots after the native replay check.
        before = k.strict_json(k.read_ref(root, evidence["before"], main=True))
        after = k.strict_json(k.read_ref(root, evidence["after"], main=True))
    else:
        parsed = k.parse_output(k.read_ref(root, native["stdout"], cap=query["limits"]["max_batch_bytes"]),
                                query=query, require_replay=True)
    current = _mathematical_inputs(k, root, parsed, before, after, native["metadata"],
                                   current_implementation=current_implementation)
    row, terminal = native["row"], native["terminal"]
    result = {"schema": k.VALIDATED_SCHEMA, "requested_roots": parsed["requested_roots"],
            "declarations": parsed["declarations"], "artifacts_by_module": current["artifacts_by_module"],
            "closure_sha256": parsed["closure_sha256"],
            "current_inputs": {"root_inputs": current["root_inputs"], "module_sources": current["module_sources"],
                "toolchain_artifacts": current["toolchain_artifacts"], "dependency_observation": evidence["after"],
                "relevant_sha256": current["relevant_sha256"] if current_implementation else after["relevant_sha256"],
                "packages": current["packages"]},
            "actual_build": {"build_id": row["build_id"], "task_id": row["task_id"], "run_id": row["run_id"],
                "original_wait": terminal["original_wait"], "resource_observation": terminal["resource_observation"],
                "build_pass_event": native["build_pass_event"], "controller": terminal["controller"],
                "controller_drift_since_execution": native["controller_drift"]},
            "fresh_kernel_replay": True, "complete_required_ancestor_acceptance": True,
            "scope": k.SCOPE, "imported_extras_paid": False, "evidence": reference,
            "module_imports": {m:v["imports"] for m,v in parsed["modules"].items()},
            "historical_source_artifact_lineage_validated": False, "mathematical_semantics_reviewed": False}
    if not current_implementation:
        result["archived_implementation"] = {"original": after["implementation"], "current": current_tools,
            "original_relevant_sha256": after["relevant_sha256"], "current_relevant_sha256": current["relevant_sha256"]}
    return result
