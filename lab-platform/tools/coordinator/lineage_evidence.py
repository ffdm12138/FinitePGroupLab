"""Original native observations and exact current mathematical evidence.

Historical observation issuance and current input qualification remain separate
entry points. This owner neither accepts an asset nor dispatches a build, and
contains no callback to the higher asset/certificate composer.
"""
from __future__ import annotations
import parent_delta_evidence as parent_delta
import basis_inventory as inventory
from contextlib import closing
from pathlib import Path
import hashlib
import json
import os
import re
import sqlite3
import subprocess
from types import FunctionType
from _frozen_importlib import ModuleSpec
from _frozen_importlib_external import SourceFileLoader

import bounded_inspection_contract as inspection_contract
import bounded_inspection_source as inspection_source
import scoped_native_runtime as runtime_identity

from protected_math_records import (lineage_need as need, stream_ref, check_ref,
                                    protected_json, CERTIFICATE_SCHEMA)
from basis_inventory import CURRENT_LEAF_HISTORICAL_MAIN as MAIN, BasisError, canonical_hash
import strict_evidence_io as io
import bounded_metadata as metadata
import build_input_manifest as inputs
import certification_task_contract as contracts
import metadata_observer_inputs as capsule
import artifact_header_inputs as headers
import owned_native_evidence as native_evidence
import legacy_native_evidence as legacy_evidence
import verified_read_window_context as read_windows

PARTS = ("olean", "olean.server", "olean.private")
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")
COMPANION_INSPECTION_SCHEMA = "CURRENT_BOUND_METADATA_COMPANION_INSPECTION_V1"
CROSS_MODULE_COMPANION_INSPECTION_SCHEMA = "CURRENT_BOUND_METADATA_CROSS_MODULE_COMPANION_INSPECTION_V2"
COMPANION_INSPECTION_SCHEMAS = frozenset({
    COMPANION_INSPECTION_SCHEMA, CROSS_MODULE_COMPANION_INSPECTION_SCHEMA})

_RECOVERY_PROJECTION_READERS = {
    "generation_recovery.py": "651af799227f6cf0c8d437118f91f5c667ab4fe1ccc9642c745f7cec7eef333e",
    "fresh_artifact.py": "4f0eae69925127eeee246210fc40c6eda9792504dd10cd493585e1dde5c4bc46",
    "generation_recovery_policy.py": "8435679d89bc29915ff9a6ffbbf3ade940bb50472d09b6f8f6971b314b4e42d1",
    "fresh_full_tree.py": "e65107de5f89b252c715e18b15fe8e48beac04f7cb201de22a1483be0aa96b61"
}


import ancestor_kernel as _static_ancestor_kernel
import basis_generation as _static_basis_generation
import build_resource_native as _static_build_resource_native
import fresh_artifact as _static_fresh_artifact
import fresh_full_tree as _static_fresh_full_tree
import generation_recovery as _static_generation_recovery
import generation_recovery_policy as _static_generation_recovery_policy
import theorem_tree as _static_theorem_tree


import archived_review_authority as _static_archived_review_authority
import scoped_publication_setup_read_r122 as _static_scoped_publication_setup_read_r122


def _recovery_projection_readers_current():
    fresh_artifact = _static_fresh_artifact
    generation_recovery = _static_generation_recovery
    directory = Path(__file__).resolve().parent
    try:
        for module in (generation_recovery, fresh_artifact,
                       _static_generation_recovery_policy, _static_fresh_full_tree):
            path = Path(module.__file__).resolve()
            if (path.parent != directory or
                    hashlib.sha256(fresh_artifact._read_regular(path)).hexdigest() !=
                    _RECOVERY_PROJECTION_READERS.get(path.name)):
                return False
    except (OSError, ValueError):
        return False
    return True


def _recovery_field_heap(value):
    # These are strict JSON values and the outer two-element projection.
    # Count shared strings at every occurrence. Include per-item decoder
    # bookkeeping and allocator slack on top of each actual Python object.
    import sys
    size = sys.getsizeof(value) + 32
    if isinstance(value, dict):
        for key, item in value.items():
            size += _recovery_field_heap(key) + _recovery_field_heap(item)
    elif isinstance(value, (tuple, list)):
        for item in value:
            size += _recovery_field_heap(item)
    return size


def verify_recovery_projection(window):
    projection = getattr(window, "_r11_recovery_projection", None)
    if projection:
        need(not projection["failed"], "RECOVERY_PROJECTION_WITNESS_LOST")
    if projection and projection["hits"]:
        need(_recovery_projection_readers_current(), "RECOVERY_PROJECTION_READER_CHANGED")


def _historical_output_fields(root, recipe, result_ref):
    import marshal
    import zlib

    window = read_windows.current(Path(root).resolve())
    prove = getattr(window, "recovery_receipt_digest", None)
    eligible = (prove is not None and getattr(window, "transaction_assets", None) is not None and
                window.transaction_binding is not None and
                recipe._ref_shape(result_ref) and
                re.fullmatch(r"work/r7fr/[0-9a-f]{16}/result[.]json", result_ref["path"]) is not None)
    if eligible:
        _headroom = _static_scoped_publication_setup_read_r122._headroom
    entry = getattr(window, "_r11_recovery_projection", None) if eligible else None
    if entry is not None and result_ref == entry["result"]:
        need(not entry["failed"], "RECOVERY_PROJECTION_WITNESS_LOST")
        try:
            if not _recovery_projection_readers_current():
                need(not entry["hits"], "RECOVERY_PROJECTION_READER_CHANGED")
                eligible = False
            else:
                for ref in (result_ref, entry["phase"]):
                    path = recipe._relative(root, ref["path"])
                    digest = prove(path, path.lstat(), ref)
                    if digest is None:
                        need(not entry["hits"], "RECOVERY_PROJECTION_WITNESS_LOST")
                        break
                    need(digest == ref["sha256"], "RECOVERY_PROJECTION_RECEIPT_CHANGED")
                else:
                    if window.check_budget is not None:
                        window.check_budget()
                    need(hashlib.sha256(entry["fields"]).digest() == entry["fields_sha256"],
                         "RECOVERY_PROJECTION_CONTENT_CHANGED")
                    if _headroom(entry["warm_working"]):
                        try:
                            decoder = zlib.decompressobj()
                            decoded = decoder.decompress(entry["fields"], entry["bytes"] + 1)
                            need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail and
                                 len(decoded) == entry["bytes"], "RECOVERY_PROJECTION_CONTENT_CHANGED")
                            fields = marshal.loads(decoded)
                        except MemoryError:
                            pass
                        else:
                            if window.check_budget is not None:
                                window.check_budget()
                            entry["hits"] += 1
                            return fields
        except BaseException:
            entry["failed"] = True
            raise

    # Always use the original strict readers for the first observation and any
    # ineligible request. The public historical validator has independently
    # rechecked the SQL, terminal record, raw streams and native phases already.
    result = recipe._bound_json(root, result_ref)
    phase_ref = result["phases"][1]["result"]
    phase = recipe._bound_json(root, phase_ref)
    fields = phase["output_observation"], result["prepared"]["original_prepared_locator"]
    if (eligible and entry is None and recipe._ref_shape(phase_ref) and
            phase_ref["path"] == result_ref["path"].removesuffix("result.json") + "p2.result.json" and
            max(result_ref["bytes"], phase_ref["bytes"]) <= 20 << 20 and
            _headroom(result_ref["bytes"] + phase_ref["bytes"] + (4 << 20)) and
            _recovery_projection_readers_current()):
        # Only values derived from the original JSON are serialized. The scope
        # owns at most one pair. Warm callers get independent dictionaries.
        try:
            raw = marshal.dumps(fields, 4)
            if len(raw) > 12 << 20:
                return fields
            encoded = zlib.compress(raw, 1)
        except (MemoryError, zlib.error):
            return fields
        if len(encoded) <= 4 << 20:
            try:
                working = 2*len(raw) + (2 << 20) + 2*_recovery_field_heap(fields)
            except (MemoryError, RecursionError):
                return fields
            window._r11_recovery_projection = {"result": dict(result_ref), "phase": dict(phase_ref),
                                                "fields": encoded, "bytes": len(raw),
                                                "warm_working": working,
                                                "fields_sha256": hashlib.sha256(encoded).digest(),
                                                "hits": 0, "failed": False}
            window.stack.callback(delattr, window, "_r11_recovery_projection")
    return fields


def historical_producer(root, contract):
    """Real original raw acceptance, never the current legacy replay path."""
    generation = _static_basis_generation
    recipe = _static_generation_recovery
    desc = generation._descriptor_structure(contract)
    need(desc["schema"] == generation.RECOVERY_DESCRIPTOR_SCHEMA,
         "EXPLICIT_RECOVERY_PRODUCER_REQUIRED")
    row, event, payload, fingerprint = generation._recovery_job_event(root, desc, recipe)
    historical = recipe.validate_historical_recovery_result(root, row)
    need(historical["schema"] == "R11_HISTORICAL_RECOVERY_VALIDATED_V1"
         and historical["current_artifact_reuse_qualified"] is False
         and historical["fresh_kernel_replay"] is False
         and payload["generation_recovery_evidence"] == historical["historical_evidence"],
         "ORIGINAL_ACCEPTANCE_SCOPE")
    output, locator = _historical_output_fields(root, recipe, historical["historical_evidence"]["result"])
    return {"descriptor": desc, "row": row, "historical": historical,
        "inputs": fingerprint["recovery_inputs"], "output": output, "locator": locator,
        "event": {"event_id": event["event_id"],
                  "payload_sha256": hashlib.sha256(event["payload"].encode()).hexdigest()}}


def current_local_reuse(root, contract, history):
    """Only the actual local import closure; unrelated old modules are not read."""
    tree = _static_fresh_full_tree
    source_index = {x["module"]: x for x in history["inputs"]["sources"]}
    modules, pending = {}, list(contract["modules"])
    while pending:
        module = pending.pop()
        if module in modules:
            continue
        need(module in source_index, "LOCAL_ANCESTOR_OUTSIDE_ORIGINAL_PRODUCER:" + module)
        old = source_index[module]
        actual, size = inventory._named_module_record(root, old["path"])
        need({"module": module, "path": old["path"], "bytes": size, "sha256": actual["sha256"]} == old,
             "CURRENT_LOCAL_SOURCE_CHANGED:" + module)
        need(not actual["lexical_risks"], "LOCAL_LEXICAL_TRUST_FLAGS:" + module)
        modules[module] = actual
        pending += [m for m in actual["imports"] if m.startswith("FinitePGroups.")]
    scope = sorted(modules)
    need(set(history["descriptor"]["declaration_origins"].values()) <= set(scope), "DECLARATION_ORIGIN_SCOPE")
    original = tree.observe_tree_outputs(root, history["locator"], scope)
    groups = {m: history["output"]["modules"][m] for m in scope}
    need(not original["errors"] and original["modules"] == groups
         and canonical_hash(groups) == history["descriptor"]["local_output_groups_sha256"],
         "HISTORICAL_SELECTED_OUTPUT_CHANGED")
    all_local = set(source_index)
    selected_external = [s for s in original["selected_import_artifacts_deduplicated"] if s["module"] not in all_local]
    need(selected_external == [x["selection"] for x in history["descriptor"]["selected_external_artifacts"]],
         "HISTORICAL_SETUP_SELECTION_CHANGED")
    need(original["selected_libraries_deduplicated"] ==
         [x["selection"] for x in history["descriptor"]["selected_libraries"]], "HISTORICAL_LIBRARY_SELECTION")
    artifacts, reuse = {}, []
    for module in scope:
        refs = []
        for part in PARTS:
            expected = groups[module]["outputs"][part]
            current = root / ".lake/build/lib/lean" / (module.replace(".", "/") + "." + part)
            if expected["status"] == "ABSENT":
                need(expected["binding"] is None and not os.path.lexists(current),
                     "LOCAL_ARTIFACT_PRESENCE_CHANGED:" + module + ":" + part)
                reuse.append({"module": module, "part": part, "historical": None, "current": None})
                continue
            need(expected["status"] == "OBSERVED", "HISTORICAL_ARTIFACT_STATUS")
            check_ref(root, expected["binding"])
            now = stream_ref(root, current)
            need(all(now[k] == expected["binding"][k] for k in ("bytes", "sha256")),
                 "LOCAL_ARTIFACT_BYTES_CHANGED:" + module + ":" + part)
            refs.append(now)
            reuse.append({"module": module, "part": part, "historical": expected["binding"], "current": now})
        need(any(x["path"].endswith(".olean") for x in refs), "CURRENT_LOCAL_OLEAN_REQUIRED")
        artifacts[module] = refs
    files = {ref["path"]: ref for ref in history["inputs"]["files"]}
    roots = []
    for name in ROOT_INPUTS:
        need(name in files, "HISTORICAL_ROOT_INPUT_MISSING:" + name)
        roots.append(check_ref(root, files[name]))
    return {"scope": scope, "modules": modules, "artifacts": artifacts,
        "artifact_reuse": reuse, "root_inputs": roots}


def _registered_inspection(root, contract, specification, registered_environment):
    """Bind a signed selection; never provide its cached observation as evidence."""
    archived_review_authority = _static_archived_review_authority
    need(archived_review_authority.registered_environment(root, contract, registered_environment),
         "SIGNED_INSPECTION_REQUIRED")
    envelope = protected_json(root, registered_environment)
    need(envelope["specification"]["inspection"] == specification, "SIGNED_INSPECTION_SUBSTITUTION")


_INSPECTION_CURRENT_SOURCES = {
    "theorem_tree.py": {
        "path": "tools/coordinator/theorem_tree.py",
        "bytes": 25249,
        "sha256": "92924223018f707d2e44801547f2b302a51b3a3c4f9c2125977d3a52bc2033ae"
    },
    "bounded_inspection_contract.py": {
        "path": "tools/coordinator/bounded_inspection_contract.py",
        "bytes": 1356,
        "sha256": "7d1420a21f29752b52b21ca0578133721570e3b13631bf21e46639d3a548e1e2"
    },
    "bounded_inspection_source.py": {
        "path": "tools/coordinator/bounded_inspection_source.py",
        "bytes": 2755,
        "sha256": "19a2dccc07ebea26269ce276a1b4a1220ec557c889ca3e545f5402d3b6b1befc"
    }
}


def _checked_inspection_implementations(source_root):
    for module in (_static_theorem_tree, inspection_contract, inspection_source):
        ref = _INSPECTION_CURRENT_SOURCES[module.__name__ + ".py"]
        path = source_root / ref["path"]
        raw = io.read_ref(source_root, ref)
        runtime_identity.require_reader_implementation(module, path, raw, ref["sha256"])
        spec = module.__spec__
        need(type(spec) is ModuleSpec and spec.name == module.__name__
             and type(spec.loader) is SourceFileLoader and module.__loader__ is spec.loader
             and Path(spec.loader.get_filename(spec.name)).resolve() == path.resolve(),
             "INSPECTION_STATIC_IMPORT_IDENTITY")
        need(all(Path(value.__code__.co_filename).resolve() == path.resolve()
                 for value in vars(module).values() if isinstance(value, FunctionType)
                 and value.__module__ == module.__name__), "INSPECTION_STATIC_CODE_ORIGIN")
    for name in ("InspectionError", "LIMIT_KEYS", "canonical", "digest", "limits_checked", "need"):
        need(getattr(_static_theorem_tree, name) is getattr(inspection_contract, name),
             "INSPECTION_PARSER_CONTRACT_BINDING")
    for name in ("InspectionError", "limits_checked", "need"):
        need(getattr(inspection_source, name) is getattr(inspection_contract, name),
             "INSPECTION_RENDER_CONTRACT_BINDING")


def _render_inspection_source(root, contract, specification, registered_environment,
                              template, exports, scope):
    ref = specification["renderer"]
    historical = False
    if registered_environment is not None:
        _registered_inspection(root, contract, specification, registered_environment)
        previous = "41fc01006862ab51a35ee7ffd3ab271be1b07679b52c69accfbb3b6bea794edb"
        if ref == {"path": "tools/coordinator/theorem_tree.py", "bytes": 27645, "sha256": previous}:
            archive = MAIN + "p02_replay_compat_support01/unicode_install01/before01/theorem_tree.py"
            io.read_ref(root, {"path": archive, "bytes": 27645, "sha256": previous})
            historical = True
    if not historical:
        io.read_ref(root, ref)
    # Historical evidence/data roots do not choose the currently loaded code.
    _checked_inspection_implementations(Path(__file__).resolve().parents[2])
    order = specification["rendering_limit_order"]
    need(type(order) is list and len(order) == len(set(order))
         and set(order) == set(specification["limits"]), "INSPECTOR_RENDERING_LIMIT_ORDER")
    ordered_limits = {key: specification["limits"][key] for key in order}
    if historical:
        return inspection_source.render_signed_inspector_41fc(
            template, exports=exports, scope=scope, limits=ordered_limits)
    return inspection_source.render_inspector(
        template, exports=exports, scope=scope, limits=ordered_limits)


def _observe_context_from_native(root, conn, *, package_path, native):
    """Interpret one internally authenticated native tuple; never a certificate.

    Only the native receipt writer and the historical reader below call this
    helper. Public asset consumers cannot supply the tuple or any paid flag.
    """
    root = inputs.plain(root)
    inputs.relative(package_path)
    package_ref = inputs.root_reference(root, root / package_path)
    package = inputs.strict_json(inputs.read_bound(root, package_ref))
    need(type(package) is dict and set(package) == {"schema", "task_id", "binding", "source", "subject",
         "producer_build_id", "admission", "mathematical_acceptance"}
         and package["schema"] in {"LEAN_METADATA_OBSERVER_PREPARATION_V1", metadata.SEMANTIC_OBSERVER_PACKAGE_SCHEMA, "LEAN_COMPACT_SEMANTIC_OBSERVER_PREPARATION_LOSSLESS_V2"}
         and package["mathematical_acceptance"] is False, "PACKAGE_SCHEMA")
    capsule.binding(package["binding"])
    row, observed, passed, raw_metadata = native
    need(row["task_id"] == package["task_id"] and row["validated_target"] == package["source"]["path"]
         and row["source_fingerprint"] == package["source"]["sha256"], "OBSERVER_BUILD_BINDING")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(task is not None, "REAL_OBSERVER_TASK")
    parsed = contracts.parse_task(inputs.strict_json(task["jsonl_raw"].encode()))
    need(parsed["kind"] == "OBSERVE" and parsed["input_binding"] == package["binding"]
         and parsed["subject"] == package["subject"]
         and parsed["source"] == {k: package["source"][k] for k in ("path", "sha256")},
         "SIGNED_OBSERVER_PACKAGE")
    directory = parsed["directory"]
    need(package_path == directory + "preparation.json"
         and package["source"]["path"] == directory + "bounded_inspector.lean", "PACKAGE_PATH")
    data = observed.get("metadata_data_observation")
    need(type(data) is dict and data.get("schema") == capsule.OBSERVATION_SCHEMA and data.get("current") is True
         and data.get("native_input_interval_qualified") is True and data.get("parent_l2_qualified") is False
         and data.get("compilation_closure_qualified") is False and data.get("mathematical_acceptance") is False
         and data.get("binding") == package["binding"], "ACTUAL_METADATA_INTERVAL")
    reader = data.get("reader_tcb_observation")
    need(type(reader) is dict and reader.get("current") is True
         and reader.get("native_input_interval_qualified") is True and reader.get("mathematical_acceptance") is False,
         "ACTUAL_READER_TCB_INTERVAL")
    need(inputs.strict_json(passed["payload"].encode()).get("metadata_data_observation") == data,
         "MAIN_METADATA_DATA_JOIN")
    producer = capsule.producer_value(root, package["binding"]["producer"])
    capsule.validate_producer_ledger(conn, root, producer)
    need(producer["build"]["build_id"] == package["producer_build_id"] and producer["subject"] == package["subject"],
         "SUBJECT_AND_PRODUCER_CHANGED")
    unpaid = capsule.producer_engineering_unpaid(root, producer)
    q = metadata.checked_query(inputs.strict_json(inputs.read_bound(root, package["binding"]["query"])))
    lossless = package["task_id"].endswith("-SEMANTIC-COMPACT-LOSSLESS-V2")
    expected_package_schema = (capsule._lossless_v2_owner(root).PACKAGE if lossless else metadata.SEMANTIC_OBSERVER_PACKAGE_SCHEMA
        if q["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA else "LEAN_METADATA_OBSERVER_PREPARATION_V1")
    if lossless:
        capsule._lossless_v2_owner(root).check_location(package["source"]["path"],package["binding"],q)
    need(package["schema"] == expected_package_schema, "OBSERVER_EXPLICIT_QUERY_PACKAGE_VERSION")
    if q["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA:
        need(q["target_module"] == producer["build"]["validated_target"]
             and q["fqns"] == sorted(producer["subject"]["fqns"]), "SEMANTIC_ORIGINAL_PRODUCER_SUBJECT")
    basis_raw = inputs.read_bound(root, package["binding"]["basis"])
    basis = inputs.strict_json(basis_raw)
    raw = inputs.read_bound(root, observed["verified_stdout"], limit=q["limits"]["max_batch_bytes"]).decode("utf-8")
    if lossless:
        impl=capsule._lossless_v2_owner(root)
        parsed_metadata=impl.read(raw,q,{name: record["imports"] for name, record in basis["modules"].items()},package["binding"],observed["verified_stdout"])
    else:
        parsed_metadata = metadata.parse_output(raw, query_value=q,
            expected_imports={name: record["imports"] for name, record in basis["modules"].items()})
    joined = metadata.bind_data_fingerprints(parsed_metadata, basis_raw=basis_raw, data_observation=data)
    return {"package_ref": package_ref, "package": package, "directory": directory,
        "row": row, "observed": observed, "passed": passed, "native_metadata": raw_metadata,
        "producer": producer, "query": q, "basis": basis,
        "metadata": parsed_metadata, "input_binding": joined, "engineering_unpaid": unpaid}


def recorded_observe_context(root, conn, *, package_path, build_id):
    """Consume the exact original native observation, without current-tree credit.

    The actual Main/Job/ACK/two waits and original complete input interval bind
    the frozen basis, reader manifest, fixed query and original Lean program.
    Issuing a data receipt need not reopen every dependency in today's tree.
    This entry cannot grant current build reuse, current mathematical inputs,
    parent L2, semantic L3 or asset L4. Those consumers keep their explicit
    current-input entry below until their own frozen-object protocol is paid.
    """
    root = inputs.plain(root)
    row, evidence, passed, raw_metadata = native_evidence.read_main_interval(
        root, conn, build_id, "B1", "LEAN_FILE")
    need(evidence.get("historical_native_interval_verified") is True
         and evidence.get("evidence_scope") == "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
         and evidence.get("inputs_current") is False
         and evidence.get("mathematical_acceptance") is False,
         "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED")
    value = capsule.binding(evidence["header_data"])
    original, controller = evidence["metadata"], evidence["controller"]
    subject = original["subject"]
    before = subject["inputs_before"]
    by_path = {ref["path"]: ref for ref in before}
    math_paths = {"lean-toolchain", "lake-manifest.json", "lakefile.toml", row["validated_target"]}
    need(len(by_path) == len(before) and math_paths <= set(by_path)
         and by_path[row["validated_target"]]["sha256"] == row["source_fingerprint"],
         "ORIGINAL_OBSERVER_MATHEMATICAL_BINDINGS")
    bindings = [by_path[path] for path in sorted(math_paths)]
    for field in capsule.REFERENCE_FIELDS:
        ref = value[field]
        need(by_path.get(ref["path"]) == ref, "ORIGINAL_OBSERVER_SIGNED_REFERENCE")
        bindings.append(ref)
    # These are the original small manifests and source objects, not a new
    # dependency selection or a current-directory scan. Their complete bytes
    # remain tied to the actual held and SHA-checked native interval.
    for ref in bindings:
        inputs.read_bound(root, ref)
    key = capsule.record_keys(value)["observation"]
    data = original[key]
    need(data == controller[key] and data.get("schema") == capsule.OBSERVATION_SCHEMA
         and data.get("scope") == capsule.SCOPE and data.get("binding") == value
         and data.get("source") == by_path[row["validated_target"]]
         and data.get("current") is True and data.get("native_input_interval_qualified") is False
         and data.get("parent_l2_qualified") is False
         and data.get("compilation_closure_qualified") is False
         and data.get("mathematical_acceptance") is False,
         "ORIGINAL_RECORDED_METADATA_OBSERVATION")
    reader = data["reader_tcb_observation"]
    recipe = capsule.field(subject, value, "recipe")
    need(reader.get("schema") == "LEAN_BOUNDED_METADATA_READER_TCB_OBSERVATION_V1"
         and reader.get("scope") == capsule.headers.READER_SCOPE
         and reader.get("current") is True and reader.get("native_input_interval_qualified") is False
         and reader.get("mathematical_acceptance") is False
         and reader.get("recipe") == recipe and reader.get("source") == data["source"]
         and reader.get("reader_toolchain") == value["reader_toolchain"]
         and reader.get("reader_setup") == value["reader_setup"],
         "ORIGINAL_RECORDED_READER_OBSERVATION")
    marker = capsule.field(subject, value, "workspace")
    need(inputs.read_bound(root, marker, limit=4096)
         == inputs.canonical(capsule.workspace_marker(value, recipe)),
         "ORIGINAL_RECORDED_OBSERVER_WORKSPACE")
    data = {**data, "native_input_interval_qualified": True,
        "reader_tcb_observation": {**reader, "native_input_interval_qualified": True}}
    observed = {key: evidence[key] for key in ("terminal", "child_returncode", "verified_metadata", "verified_stdout",
        "original_wait", "main_ack", "main_job_closure", "resource_observation", "resource_quiescence_qualified",
        "historical_native_interval_verified", "evidence_scope", "inputs_current", "mathematical_acceptance")}
    observed.update(controller=evidence["controller_ref"], metadata_path=evidence["verified_metadata"]["path"],
        mathematical_sources_current=False, metadata_data_observation=data)
    context = _observe_context_from_native(root, conn, package_path=package_path,
        native=(row, observed, passed, raw_metadata))
    # Reuse the existing real producer ledger/publication validator. No producer
    # snapshot dictionary or old paid flag alone authorizes this observation.
    producer, producer_ref = capsule.read_producer_snapshot(root, conn,
        value["producer"]["path"], context["package"]["producer_build_id"])
    need(producer_ref == value["producer"] and producer == context["producer"],
         "ORIGINAL_OBSERVER_PRODUCER_SNAPSHOT_CHANGED")
    frozen = context["package"]["subject"]["frozen_statement"]
    inputs.read_bound(root, frozen)
    # Finish the same call by rereading every original evidence object. In V4
    # checked includes the exact subject/wait-bound inputs-after sidecar.
    for ref in [*bindings, marker, frozen, context["package_ref"], *evidence["checked"]]:
        limit = (context["query"]["limits"]["max_batch_bytes"]
                 if ref == observed["verified_stdout"] else inputs.MAX_MANIFEST_BYTES)
        inputs.read_bound(root, ref, limit=limit)
    return context


def qualified_observe_context(root, conn, *, package_path, build_id):
    """Read original Main/native authority and recheck the current math inputs.

    Current controller or JSON consumer bytes are never substituted into the
    historical before/GO/after interval. This read grants neither current build
    reuse nor parent L2, semantic L3 or Main mathematical acceptance.
    """
    row, evidence, passed, raw_metadata = native_evidence.read_main_interval(
        root, conn, build_id, "B1", "LEAN_FILE")
    need(evidence.get("historical_native_interval_verified") is True
         and evidence.get("evidence_scope") == "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL"
         and evidence.get("inputs_current") is False
         and evidence.get("mathematical_acceptance") is False,
         "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED")
    data = capsule.verify_recorded_metadata_inputs(root, row, evidence)
    # Original raw controller/metadata record false before Main qualification.
    # Promote exactly those two interval fields only after the independent
    # native reader has checked the original chain and current SHA checks pass.
    data = {**data, "native_input_interval_qualified": True,
        "reader_tcb_observation": {**data["reader_tcb_observation"], "native_input_interval_qualified": True}}
    observed = {k: evidence[k] for k in ("terminal", "child_returncode", "verified_metadata", "verified_stdout",
        "original_wait", "main_ack", "main_job_closure", "resource_observation", "resource_quiescence_qualified",
        "historical_native_interval_verified", "evidence_scope", "inputs_current", "mathematical_acceptance")}
    observed.update(controller=evidence["controller_ref"], metadata_path=evidence["verified_metadata"]["path"],
        mathematical_sources_current=True, metadata_data_observation=data)
    return _observe_context_from_native(root, conn, package_path=package_path,
        native=(row, observed, passed, raw_metadata))


def _companion_inspection(root, contract, specification, local):
    """Consume the actual same-run old extractor, through the existing native gate."""
    io.exact_keys(specification, {"schema", "build_id", "exports", "scope", "limits",
        "template", "renderer", "parser", "preparation"}, "COMPANION_INSPECTOR_FIELDS")
    need(specification["schema"] == COMPANION_INSPECTION_SCHEMA, "COMPANION_INSPECTOR_SCHEMA")
    exports = sorted(set(contract["declarations"]) | set(contract.get("critical_declarations", [])))
    need(specification["exports"] == exports and specification["scope"] == local["scope"],
         "INSPECTOR_EXACT_EXPORT_AND_ANCESTOR_SCOPE")
    implementations = {"template": "tools/coordinator/bounded_inspector.lean",
        "renderer": "tools/coordinator/bounded_metadata.py", "parser": "tools/coordinator/theorem_tree.py"}
    for key, path in implementations.items():
        need(specification[key]["path"] == path, "INSTALLED_COMPANION_IMPLEMENTATIONS")
        io.read_ref(root, specification[key])
    with closing(io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        context = recorded_observe_context(root, conn,
            package_path=specification["preparation"]["path"], build_id=specification["build_id"])
        need(context["package_ref"] == specification["preparation"], "COMPANION_PREPARATION_CHANGED")
        q, package, observed = context["query"], context["package"], context["observed"]
        need((q["schema"] == metadata.COMPANION_QUERY_SCHEMA
              or q["schema"] == metadata.REGION_COMPANION_QUERY_SCHEMA)
             and q["fqns"] == sorted(contract["declarations"])
             and package["subject"]["asset_id"] == contract["asset_id"], "COMPANION_EXACT_ASSET_QUERY")
        frozen = package["subject"].get("frozen_statement")
        need(type(frozen) is dict and frozen.get("path") in contract["source_files"],
             "COMPANION_FROZEN_STATEMENT_SCOPE")
        io.read_ref(root, frozen)
        item = q["semantic_inspection"]
        need(item["exports"] == exports and item["scope_modules"] == local["scope"]
             and item["limits"] == specification["limits"], "COMPANION_EXACT_QUERY_SCOPE")
        retained = context["native_metadata"]["subject"]["inputs_before"]
        by_path = {ref["path"]: ref for ref in retained}
        # The existing native reader authenticates the complete ordered owner
        # vector for its original input profile. Current reader facades need not
        # occur in that old vector; their current pins were checked above.
        # The Lean template and generated source remain original-byte obligations.
        need(len(by_path) == len(retained)
             and by_path.get(implementations["template"]) == specification["template"],
             "COMPANION_ORIGINAL_IMPLEMENTATION_BINDING")
        expected = metadata.render_source(query_value=q,
            scope_modules=sorted(context["basis"]["modules"])).encode("utf-8")
        need(io.read_ref(root, package["source"]) == expected, "EXACT_EXECUTED_COMPANION_SOURCE")
        desc = contract["artifact_generation"]
        producer = desc["producer_modules"].get(q["target_module"], {})
        need(producer.get("build_id") == package["producer_build_id"]
             and producer.get("producer_snapshot") == package["binding"]["producer"],
             "COMPANION_EXACT_LEAF_PRODUCER")
        observation = context["metadata"].get("semantic_inspection")
        need(type(observation) is dict, "ACTUAL_COMPANION_INSPECTION_REQUIRED")
        for module, value in observation["modules"].items():
            expected_path = Path(root) / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")
            need(Path(value["olean_path"]).resolve() == expected_path.resolve(), "INSPECTOR_RESOLVED_MODULE_PATH")
        event = context["passed"]
    return {"observation": observation, "stdout": observed["verified_stdout"], "source": package["source"],
        "terminal": observed, "build_id": specification["build_id"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "wire_segments": {"metadata_sha256": context["metadata"]["metadata_segment_sha256"],
            "semantic_sha256": observation["raw_sha256"],
            "semantic_bytes": context["metadata"]["semantic_segment_bytes"]},
        "inspection_only_not_fresh_replay": True}


def _cross_companion_roles(contract, query):
    """Structural roles only; this grants no producer, semantic or native credit."""
    desc = contract["artifact_generation"]
    need(desc["schema"] == "CURRENT_LOCAL_MODULE_PRODUCER_SET_V3",
         "CROSS_COMPANION_EXPLICIT_FULL_SCOPE_VERSION")
    declarations = contract["declarations"]
    assets = set(contract["asset_declarations"])
    uses = contract["consumer_uses"]
    need(type(declarations) is list and declarations == sorted(set(declarations))
         and bool(assets) and type(uses) is list and bool(uses),
         "CROSS_COMPANION_DECLARATION_ROLES")
    consumers = {use["declaration"] for use in uses}
    need(bool(consumers) and not assets & consumers
         and set(declarations) == assets | consumers
         and set(contract.get("critical_declarations", [])) <= set(declarations)
         and all(bool(use["uses"]) and set(use["uses"]) <= assets for use in uses),
         "CROSS_COMPANION_DECLARATION_ROLES")
    origins = desc["declaration_origins"]
    need(set(origins) == set(declarations), "CROSS_COMPANION_EXACT_ORIGINS")
    asset_modules = {origins[name] for name in assets}
    scope_modules = {origins[name] for name in consumers}
    need(len(asset_modules) == len(scope_modules) == 1
         and not asset_modules & scope_modules, "CROSS_COMPANION_TWO_DISTINCT_MODULES")
    asset_module, scope_module = next(iter(asset_modules)), next(iter(scope_modules))
    need(query["schema"] == metadata.FULL_SCOPE_COMPANION_QUERY_SCHEMA
         and query["target_module"] == scope_module
         and query["fqns"] == sorted(consumers)
         and query["semantic_inspection"]["exports"] == declarations,
         "CROSS_COMPANION_EXACT_QUERY_ROLES")
    for module in (asset_module, scope_module):
        item = desc["producer_modules"].get(module)
        need(type(item) is dict and "producer_snapshot" in item
             and type(item.get("build_id")) is str and item["build_id"].startswith("B-"),
             "CROSS_COMPANION_REAL_PRODUCER_REQUIRED:" + module)
    return {"asset_module": asset_module, "scope_module": scope_module,
            "asset_fqns": sorted(assets), "scope_fqns": sorted(consumers)}


def _cross_companion_producers(root, conn, contract, package, query, local, roles):
    """Reauthenticate both original identities; never relabel the consumer."""
    desc = contract["artifact_generation"]
    observed = {}
    for role in ("asset", "scope"):
        module = roles[role + "_module"]
        item = desc["producer_modules"][module]
        snapshot = item["producer_snapshot"]
        producer, reference = capsule.read_producer_snapshot(
            root, conn, snapshot["path"], item["build_id"])
        need(reference == snapshot and producer["build"]["validated_target"] == module
             and producer["build"]["build_id"] == item["build_id"]
             and producer["build"]["source_fingerprint"] == local["modules"][module]["sha256"],
             "CROSS_COMPANION_ORIGINAL_PRODUCER_BINDING:" + role)
        subject = producer["subject"]
        need(sorted(subject["fqns"]) == roles[role + "_fqns"],
             "CROSS_COMPANION_ORIGINAL_SUBJECT_ROOTS:" + role)
        frozen = subject["frozen_statement"]
        need(type(frozen) is dict and frozen.get("path") in contract["source_files"],
             "CROSS_COMPANION_FROZEN_STATEMENT_SCOPE:" + role)
        io.read_ref(root, frozen)
        observed[role] = (producer, reference)
    asset, _asset_ref = observed["asset"]
    scope, scope_ref = observed["scope"]
    need(asset["subject"]["asset_id"] == contract["asset_id"]
         and scope["subject"]["asset_id"] != contract["asset_id"],
         "CROSS_COMPANION_DISTINCT_ORIGINAL_ASSET_IDENTITIES")
    need(scope["subject"] == package["subject"]
         and scope_ref == package["binding"]["producer"]
         and scope["build"]["build_id"] == package["producer_build_id"]
         and query["fqns"] == sorted(scope["subject"]["fqns"]),
         "CROSS_COMPANION_SCOPE_PRODUCER_QUERY_BINDING")


def _cross_module_companion_inspection(root, contract, specification, local):
    """Observe a distinct asset and its real consumer without changing either producer."""
    io.exact_keys(specification, {"schema", "build_id", "exports", "scope", "limits",
        "template", "renderer", "parser", "preparation"}, "COMPANION_INSPECTOR_FIELDS")
    need(specification["schema"] == CROSS_MODULE_COMPANION_INSPECTION_SCHEMA, "COMPANION_INSPECTOR_SCHEMA")
    exports = sorted(set(contract["declarations"]) | set(contract.get("critical_declarations", [])))
    need(specification["exports"] == exports and specification["scope"] == local["scope"],
         "INSPECTOR_EXACT_EXPORT_AND_ANCESTOR_SCOPE")
    implementations = {"template": "tools/coordinator/bounded_inspector.lean",
        "renderer": "tools/coordinator/bounded_metadata.py", "parser": "tools/coordinator/theorem_tree.py"}
    for key, path in implementations.items():
        need(specification[key]["path"] == path, "INSTALLED_COMPANION_IMPLEMENTATIONS")
        io.read_ref(root, specification[key])
    with closing(io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        context = recorded_observe_context(root, conn,
            package_path=specification["preparation"]["path"], build_id=specification["build_id"])
        need(context["package_ref"] == specification["preparation"], "COMPANION_PREPARATION_CHANGED")
        q, package, observed = context["query"], context["package"], context["observed"]
        roles = _cross_companion_roles(contract, q)
        _cross_companion_producers(root, conn, contract, package, q, local, roles)
        frozen = package["subject"].get("frozen_statement")
        need(type(frozen) is dict and frozen.get("path") in contract["source_files"],
             "COMPANION_FROZEN_STATEMENT_SCOPE")
        io.read_ref(root, frozen)
        item = q["semantic_inspection"]
        need(item["exports"] == exports and item["scope_modules"] == local["scope"]
             and item["limits"] == specification["limits"], "COMPANION_EXACT_QUERY_SCOPE")
        retained = context["native_metadata"]["subject"]["inputs_before"]
        by_path = {ref["path"]: ref for ref in retained}
        # The existing native reader authenticates the complete ordered owner
        # vector for its original input profile. Current reader facades need not
        # occur in that old vector; their current pins were checked above.
        # The Lean template and generated source remain original-byte obligations.
        need(len(by_path) == len(retained)
             and by_path.get(implementations["template"]) == specification["template"],
             "COMPANION_ORIGINAL_IMPLEMENTATION_BINDING")
        expected = metadata.render_source(query_value=q,
            scope_modules=sorted(context["basis"]["modules"])).encode("utf-8")
        need(io.read_ref(root, package["source"]) == expected, "EXACT_EXECUTED_COMPANION_SOURCE")
        desc = contract["artifact_generation"]
        producer = desc["producer_modules"].get(q["target_module"], {})
        need(producer.get("build_id") == package["producer_build_id"]
             and producer.get("producer_snapshot") == package["binding"]["producer"],
             "COMPANION_EXACT_LEAF_PRODUCER")
        observation = context["metadata"].get("semantic_inspection")
        need(type(observation) is dict, "ACTUAL_COMPANION_INSPECTION_REQUIRED")
        need(observation["header"]["exports"] == contract["declarations"]
             and observation["header"]["scope_modules"] == local["scope"],
             "CROSS_COMPANION_ACTUAL_EXPORTED_SCOPE")
        for name, module in desc["declaration_origins"].items():
            need(observation["declarations"][name]["declaring_module"] == module,
                 "CROSS_COMPANION_ACTUAL_ORIGIN:" + name)
        for module, value in observation["modules"].items():
            expected_path = Path(root) / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")
            need(Path(value["olean_path"]).resolve() == expected_path.resolve(), "INSPECTOR_RESOLVED_MODULE_PATH")
        event = context["passed"]
    return {"observation": observation, "stdout": observed["verified_stdout"], "source": package["source"],
        "terminal": observed, "build_id": specification["build_id"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "wire_segments": {"metadata_sha256": context["metadata"]["metadata_segment_sha256"],
            "semantic_sha256": observation["raw_sha256"],
            "semantic_bytes": context["metadata"]["semantic_segment_bytes"]},
        "inspection_only_not_fresh_replay": True}



def actual_inspection(root, contract, specification, local, *, registered_environment=None):
    if type(specification) is dict and specification.get("schema") == COMPACT_SEMANTIC_INSPECTION_SCHEMA:
        if registered_environment is not None:
            _registered_inspection(root, contract, specification, registered_environment)
        return _compact_semantic_inspection(root, contract, specification, local)
    if type(specification) is dict and specification.get("schema") == COMPANION_INSPECTION_SCHEMA:
        # Registration binds the exact selected inspection, never its result.
        # Both new and registered companions recheck the original native chain
        # and current mathematical inputs through the same existing reader.
        if registered_environment is not None:
            _registered_inspection(root, contract, specification, registered_environment)
        return _companion_inspection(root, contract, specification, local)
    if type(specification) is dict and specification.get("schema") == CROSS_MODULE_COMPANION_INSPECTION_SCHEMA:
        if registered_environment is not None:
            _registered_inspection(root, contract, specification, registered_environment)
        return _cross_module_companion_inspection(root, contract, specification, local)

    exports = sorted(set(contract["declarations"]) | set(contract.get("critical_declarations", [])))
    io.exact_keys(specification, {"build_id", "exports", "scope", "limits", "rendering_limit_order", "template", "renderer"},
                  "INCREMENTAL_INSPECTOR_FIELDS")
    need(specification["exports"] == exports and specification["scope"] == local["scope"],
         "INSPECTOR_EXACT_EXPORT_AND_ANCESTOR_SCOPE")
    need(specification["template"]["path"] == "tools/coordinator/bounded_inspector.lean"
         and specification["renderer"]["path"] == "tools/coordinator/theorem_tree.py",
         "INSTALLED_INSPECTOR_IMPLEMENTATIONS")
    # Match the public source builder's text-mode universal newline read.
    template = io.read_ref(root, specification["template"]).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    expected = _render_inspection_source(
        root, contract, specification, registered_environment,
        template, exports, local["scope"]).encode("utf-8")
    with closing(io._open_db(root)) as conn:
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (specification["build_id"],)).fetchone()
        need(found is not None, "ACTUAL_INSPECTION_BUILD_MISSING")
        row = dict(found)
        need(row["build_kind"] == "LEAN_FILE" and row["state"] == "DONE"
             and type(row["exit_code"]) is int and row["exit_code"] == 0 and row["tokens"] == 0
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER", "ACTUAL_MONITORED_LEAN_ZERO_REQUIRED")
        source = root / row["validated_target"]
        need(io.read_bytes(root, row["validated_target"]) == expected
             and row["source_fingerprint"] == hashlib.sha256(expected).hexdigest(),
             "EXACT_EXECUTED_INSPECTOR_SOURCE")
        events = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                              (row["build_id"],)).fetchall()
        need(len(events) == 1
             and events[0]["task_id"] == row["task_id"] and events[0]["run_id"] == row["run_id"],
             "UNIQUE_OFFICIAL_INSPECTOR_PASS")
        event = dict(events[0])
        owned_stdout = None
        if event["agent"] == "main":
            need(row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED",
                 "OWNED_INSPECTOR_WORKER_PROVENANCE")
            # Reuse the existing strict original-interval reader. This is only
            # an inspection adapter; it grants no replay or mathematical pass.
            # A refusal propagates directly, without a legacy fallback.
            owned = _static_ancestor_kernel._recorded_owned_native_build(
                root, conn, row, stream_ref(root, source))
            need(owned["build_pass_event"]["event_id"] == event["event_id"],
                 "OWNED_INSPECTOR_PASS_IDENTITY")
            terminal, owned_stdout = owned["terminal"], owned["stdout"]
        else:
            need(event["agent"] == "", "UNIQUE_OFFICIAL_INSPECTOR_PASS")
            need(row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED",
                 "LEGACY_INSPECTOR_MAIN_PROVENANCE")
            terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
            payload = io.exact_json(event["payload"])
            need(payload.get("kind") == "BUILD_RESULT" and payload.get("actual_process_exit_code") == 0
                 and payload.get("content_key") == row["content_key"]
                 and payload.get("resource_lock_released") is True
                 and payload.get("resource_quiescence_qualified") is True
                 and payload.get("ordinary_lean_original_wait") == terminal["original_wait"]
                 and payload.get("resource_observation") == terminal["resource_observation"],
                 "INSPECTOR_OFFICIAL_PASS_BINDING")
        need(terminal["terminal"] is True and terminal["child_returncode"] == 0
             and terminal["resource_quiescence_qualified"] is True, "INSPECTOR_ORIGINAL_WAIT_AND_RESOURCES")
    stdout_path = ".coord/build_exit/" + row["build_id"] + ".stdout"
    stdout_ref = stream_ref(root, root / stdout_path)
    need(owned_stdout is None or stdout_ref == owned_stdout, "INSPECTOR_OWNED_STDOUT_BINDING")
    raw = io.read_ref(root, stdout_ref)
    observation = _static_theorem_tree.parse_output(raw.decode("utf-8"), expected_exports=exports,
        expected_scope=local["scope"], limits=specification["limits"])
    for module, item in observation["modules"].items():
        expected_path = root / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")
        need(Path(item["olean_path"]).resolve() == expected_path.resolve(), "INSPECTOR_RESOLVED_MODULE_PATH")
    return {"observation": observation, "stdout": stdout_ref, "source": stream_ref(root, source),
        "terminal": terminal, "build_id": row["build_id"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "inspection_only_not_fresh_replay": True}


def _required_local_names(observation, exports):
    rows = observation["declarations"]
    required, pending = set(), list(exports)
    while pending:
        name = pending.pop()
        if name in required:
            continue
        need(name in rows, "EXPORTED_LOCAL_DECLARATION_MISSING:" + name)
        required.add(name)
        pending += [p for p in rows[name]["dependencies"] if p in rows]
    return sorted(required)


def current_external_reuse(root, history, required_modules, kernel_artifacts, *, module_sources=None):
    """Keep package production, compiler IR and fresh pinned-core evidence distinct."""
    window = read_windows.current(root)
    if window is not None:
        with window.held_parent_rows(kernel_artifacts) as held:
            return _external_reuse(root,history,required_modules,kernel_artifacts,module_sources,held)
    return _external_reuse(root,history,required_modules,kernel_artifacts,module_sources,None)


def _external_reuse(root, history, required_modules, kernel_artifacts, module_sources, held):
    generation = _static_basis_generation
    selected = {}
    for row in history["descriptor"]["selected_external_artifacts"]:
        module = row["selection"]["module"]
        if module in required_modules:
            selected.setdefault(module, []).append(row)
    output = {}
    for module in sorted(required_modules):
        mapped = kernel_artifacts[module]
        need(bool(mapped), "REQUIRED_MODULE_ARTIFACTS_EMPTY:" + module)
        if module in selected:
            historical_parts, other = [], []
            for row in selected[module]:
                raw_path = row["selection"]["path"]
                actual = None
                if held is not None and isinstance(raw_path,str) and raw_path.endswith((".olean",".olean.server",".olean.private")):
                    requested = root / raw_path
                    for ref in mapped:
                        if str(root / ref["path"]) == str(requested):
                            actual = held(requested,ref)
                            break
                # Retained capture names were canonical/reparse-checked on first
                # read; their file and ancestor IDs stay inside the proved interval.
                path = requested if actual is not None else generation.selection_path(root,raw_path)
                if str(path).endswith((".olean", ".olean.server", ".olean.private")):
                    if actual is None:
                        actual = stream_ref(root, path)
                    need(actual == row["binding"], "REQUIRED_EXTERNAL_ARTIFACT_CHANGED:" + module)
                    historical_parts.append(actual)
                else:
                    # Retained original observations: these are neither current
                    # mapped kernel inputs nor a new IR/library qualification.
                    other.append(row)
            need(bool(historical_parts)
                 and sorted(historical_parts, key=lambda x:x["path"]) ==
                     sorted(mapped, key=lambda x:x["path"]), "KERNEL_IMPORTED_ARTIFACT_SELECTION_CHANGED")
            output[module] = {"provenance":"HISTORICAL_SELECTED_PACKAGE_OLEAN_IDENTICAL_CURRENT",
                "mapped_artifacts":historical_parts, "historical_package_production":True,
                "historical_non_kernel_observations":other,
                "current_ir_or_library_qualification":False}
            continue
        # The old package setup never covered Init/Lean/Std. A current checked
        # pinned core source and module snapshot plus real fresh replay pays this
        # branch; it is not retroactively attributed to the old package producer.
        need(module.split(".")[0] in {"Init","Lean","Std"} and module_sources is not None
             and module in module_sources, "REQUIRED_EXTERNAL_ARTIFACT_NOT_IN_ORIGINAL_SETUP:" + module)
        tools = history["inputs"]["toolchain"]["tools"]
        need("lean" in tools, "PINNED_CORE_TOOLCHAIN_IDENTITY_REQUIRED")
        directory = Path(tools["lean"]["path"]).resolve().parent.parent
        source = module_sources[module]
        source_path = Path(source["path"])
        if not source_path.is_absolute():
            source_path = root / source_path
        expected_source = directory / "src/lean" / (module.replace(".","/") + ".lean")
        need(source_path.resolve() == expected_source.resolve(), "PINNED_CORE_SOURCE_ORIGIN:" + module)
        check_ref(root, source)
        expected_parts = {str((directory/"lib/lean"/(module.replace(".","/")+"."+part)).resolve())
                          for part in PARTS}
        actual_paths = []
        for ref in mapped:
            path = Path(ref["path"])
            if not path.is_absolute():
                path = root / path
            need(str(path.resolve()) in expected_parts, "PINNED_CORE_ARTIFACT_ORIGIN:" + module)
            if held is None or held(path,ref) is None:
                check_ref(root,ref)
            actual_paths.append(str(path.resolve()))
        need(len(actual_paths) == len(set(actual_paths))
             and any(path.endswith(".olean") for path in actual_paths), "PINNED_CORE_ARTIFACT_SET")
        output[module] = {"provenance":"NEW_CURRENT_PINNED_CORE_REPLAY",
            "mapped_artifacts":mapped,"current_source":source,
            "historical_package_production":False,"historical_non_kernel_observations":[],
            "current_ir_or_library_qualification":False,
            "scope":"Only the actual required declarations checked by the new empty-kernel replay."}
    return output


def dependency_applicability(root, reference, required_source_paths):
    """A current dependency observation is applicability evidence, not L2."""
    hidden_process_options = _static_build_resource_native.hidden_process_options
    git_options = hidden_process_options()
    value = protected_json(root, reference)
    need(value["schema"] == "R11_DEPENDENCY_APPLICABILITY_OBSERVATION_V1",
         "DEPENDENCY_APPLICABILITY_SCHEMA")
    lock = json.loads((root / "lake-manifest.json").read_text(encoding="utf-8"))
    locks = {x["name"]:x for x in lock["packages"]}
    need({ref["path"] for ref in value["root_inputs"]} == set(ROOT_INPUTS)
         and len(value["root_inputs"]) == len(ROOT_INPUTS), "DEPENDENCY_ROOT_INPUT_VECTOR")
    for ref in value["root_inputs"]:
        check_ref(root, ref)
    observed = {}
    for name, package in value["packages"].items():
        need(name in locks and package["lock"] == locks[name], "DEPENDENCY_LOCK_CHANGED:" + name)
        directory = root / ".lake/packages" / name
        command = ["git", "--no-optional-locks", "-C", str(directory)]
        head = subprocess.run(command+["rev-parse","HEAD"], capture_output=True, text=True, timeout=10, **git_options)
        status = subprocess.run(command+["status","--porcelain=v1","--untracked-files=all"],
                                capture_output=True, text=True, timeout=10, **git_options)
        need(head.returncode == status.returncode == 0
             and head.stdout.strip() == package["head"] == package["lock"]["rev"]
             and status.stdout == package["status_porcelain"], "DEPENDENCY_CURRENT_GIT_STATE")
        dirty = package["dirty_files"]
        expected_dirty = {".lake/packages/"+name+"/"+p for p in package["tracked_dirty"]}
        need(not package["untracked"] and {x["path"] for x in dirty} == expected_dirty,
             "DEPENDENCY_DIRTY_VECTOR")
        for ref in dirty:
            check_ref(root, ref)
            need(ref["path"] not in required_source_paths
                 and Path(ref["path"]).name not in {"lakefile.lean","lakefile.toml","lake-manifest.json"},
                 "RELEVANT_DEPENDENCY_SOURCE_OR_CONTROL_CHANGED")
        observed[name] = {"head": package["head"], "lock": package["lock"],
                          "irrelevant_dirty_files": dirty}
    relevant_packages = {path.split("/")[2] for path in required_source_paths
                         if path.startswith(".lake/packages/")}
    for name in sorted(relevant_packages - set(observed)):
        need(name in locks, "REQUIRED_DEPENDENCY_NOT_LOCKED:" + name)
        directory = root / ".lake/packages" / name
        command = ["git", "--no-optional-locks", "-C", str(directory)]
        head = subprocess.run(command+["rev-parse","HEAD"], capture_output=True, text=True, timeout=10, **git_options)
        status = subprocess.run(command+["status","--porcelain=v1","--untracked-files=all"],
                                capture_output=True, text=True, timeout=10, **git_options)
        need(head.returncode == status.returncode == 0 and head.stdout.strip() == locks[name]["rev"]
             and status.stdout == "", "REQUIRED_DEPENDENCY_NOT_CLEAN_LOCKED:" + name)
        observed[name] = {"head":head.stdout.strip(), "lock":locks[name], "irrelevant_dirty_files":[]}
    return {"observation": reference, "packages": observed,
            "qualification": "EXACT_CURRENT_APPLICABILITY_NOT_A_KERNEL_CERTIFICATE"}


def _same_edge_set(left, right):
    """The two strict native codecs use different deterministic name orders."""
    return (len(left) == len(set(left)) and len(right) == len(set(right))
            and set(left) == set(right))


def _current_kernel(root, contract, specification, history, local, inspection, *, registered_environment=None,
                    parent_context=None):
    """Consume the real producer validator; never accept caller success objects."""
    if specification["inspection"].get("schema") == COMPACT_SEMANTIC_INSPECTION_SCHEMA:
        need(parent_context is None, "COMPACT_JOINT_FRESH_REPLAY_REQUIRED")
    ancestor_kernel = _static_ancestor_kernel
    roots = sorted(set(contract["declarations"]) | set(contract["critical_declarations"]))
    result = None
    if parent_context is not None:
        result = (parent_delta.validate_current_closure(root, specification["ancestor_kernel"], parent_context)
                  if specification["inspection"].get("schema") in COMPANION_INSPECTION_SCHEMAS
                  else parent_delta.validate_result(root, specification["ancestor_kernel"], parent_context))
    if registered_environment is not None and parent_context is None:
        archived_review_authority = _static_archived_review_authority
        result = archived_review_authority.kernel_result(root, contract, specification, registered_environment)
    if result is None:
        result = ancestor_kernel.validate_result(root, specification["ancestor_kernel"])
    need(result["schema"] == (parent_delta.VALIDATED_SCHEMA if parent_context is not None
                              else "BOUNDED_ANCESTOR_KERNEL_VALIDATED_V1")
         and result["requested_roots"] == roots
         and result["fresh_kernel_replay"] is (parent_context is None)
         and result["complete_required_ancestor_acceptance"] is True
         and result["scope"] == "EXACT_REQUIRED_TYPE_BODY_STRUCTURAL_CLOSURE"
         and result["imported_extras_paid"] is False, "REAL_EXACT_ANCESTOR_KERNEL_RESULT")
    rows = result["declarations"]
    needed, pending = set(), list(roots)
    while pending:
        name = pending.pop()
        if name in needed:
            continue
        need(name in rows, "KERNEL_ANCESTOR_MISSING:" + name)
        needed.add(name)
        row = rows[name]
        need(row["type_checked"] is True and row["structural_checked"] is True
             and (row["body_status"] != "PRESENT" or row["body_checked"] is True),
             "KERNEL_ORIGINAL_DECLARATION_NOT_CHECKED:" + name)
        pending.extend(row["type_dependencies"] + row["body_dependencies"] + row["structural_dependencies"])
    need(needed == set(rows), "KERNEL_UNREQUESTED_OR_MISSING_CLOSURE")
    observed = inspection["observation"]["declarations"]
    required_local = _required_local_names(inspection["observation"], roots)
    for name in required_local:
        a, b = observed[name], rows[name]
        components = b["name_components"]
        need(type(components) is list and all(type(p) in (str, int) for p in components),
             "KERNEL_TYPED_NAME_COMPONENTS")
        tagged = [["n" if type(p) is int else "s", p] for p in components]
        need(a["declaring_module"] == b["declaring_module"]
             and a["name_components"] == tagged
             and a["declaration_kind"] == b["kind"]
             and a["body_status"] == b["body_status"]
             and _same_edge_set(a["type_dependencies"], b["type_dependencies"])
             and _same_edge_set(a["body_dependencies"], b["body_dependencies"]),
             "INSPECTION_KERNEL_FQN_OR_DEPENDENCY_MISMATCH:" + name)
    modules = {row["declaring_module"] for row in rows.values()}
    need(None not in modules and "" not in modules, "KERNEL_UNKNOWN_ORIGIN")
    artifacts = result["artifacts_by_module"]
    need(set(artifacts) == modules, "KERNEL_MODULE_ARTIFACT_SCOPE")
    for module in sorted(modules & set(local["scope"])):
        need(artifacts[module] == local["artifacts"][module], "KERNEL_CURRENT_LOCAL_ARTIFACT_MISMATCH")
    inputs = result["current_inputs"]
    need(sorted(inputs["root_inputs"], key=lambda r:r["path"]) ==
         sorted(local["root_inputs"], key=lambda r:r["path"]), "KERNEL_ROOT_INPUT_MISMATCH")
    for ref in inputs["root_inputs"] + inputs["toolchain_artifacts"]:
        check_ref(root, ref)
    for name, old in history["inputs"]["toolchain"]["tools"].items():
        need(old in inputs["toolchain_artifacts"], "KERNEL_HISTORICAL_TOOLCHAIN_MISMATCH:" + name)
    sources = inputs["module_sources"]
    need(set(sources) == modules, "KERNEL_REQUIRED_SOURCE_SCOPE")
    for module, ref in sources.items():
        check_ref(root, ref)
        if module in local["modules"]:
            need(ref["path"] == local["modules"][module]["path"]
                 and ref["sha256"] == local["modules"][module]["sha256"], "KERNEL_CURRENT_SOURCE_MISMATCH")
    if (specification["inspection"].get("schema") in COMPANION_INSPECTION_SCHEMAS
            or specification["inspection"].get("schema") == COMPACT_SEMANTIC_INSPECTION_SCHEMA):
        _companion_required_inputs(root, specification["inspection"], inspection, local, result)
    external = current_external_reuse(root, history, modules - set(local["scope"]), artifacts,
                                      module_sources=sources)
    # The replay after-snapshot and Main dirty-file applicability observation
    # have distinct schemas and purposes. Their current mathematical vectors
    # are checked above; neither reference is relabelled as the other.
    check_ref(root, inputs["dependency_observation"])
    application = dependency_applicability(root, specification["dependency_applicability"],
                                           {r["path"] for r in sources.values()})
    return result, required_local, external, application



def _companion_required_inputs(root, specification, inspection, local, kernel):
    """Join the original native companion to this independently checked closure.

    Frozen manifests describe E_old. Only actual required source/olean objects,
    current resolution and the kernel's own toolchain capture provide Q_now.
    No observation or historical "current" field is a present qualification.
    """
    package = inputs.strict_json(inputs.read_bound(root, specification["preparation"]))
    need(package["source"] == inspection["source"]
         and inspection["build_id"] == specification["build_id"], "COMPANION_SOURCE_JOIN")
    binding = capsule.binding(package["binding"])
    basis = headers._basis(root, binding)
    reader = headers._reader_value(root, binding["reader_toolchain"])
    pin, pinned = inputs.toolchain_root(root)
    headers.verify_reader_environment(os.environ, pin)
    need(basis["toolchain"] == reader["toolchain"] == pin
         and reader["pin"] == inputs.root_reference(root, root / "lean-toolchain"),
         "COMPANION_CURRENT_TOOLCHAIN")
    required = set(kernel["artifacts_by_module"]) | set(local["scope"])
    current = headers._required_module_data(root, pinned, basis, required)
    for module in required:
        item = current[module]
        if module in kernel["artifacts_by_module"]:
            need(item["artifacts"] == kernel["artifacts_by_module"][module]
                 and item["source"] == kernel["current_inputs"]["module_sources"][module],
                 "COMPANION_KERNEL_SOURCE_OR_OLEAN:" + module)
        if module in local["scope"]:
            need(item["artifacts"] == local["artifacts"][module]
                 and item["source"]["path"] == local["modules"][module]["path"]
                 and item["source"]["sha256"] == local["modules"][module]["sha256"],
                 "COMPANION_LOCAL_SOURCE_OR_OLEAN:" + module)
    roots = {ref["path"]: ref for ref in basis["root_inputs"]}
    need(len(roots) == len(basis["root_inputs"]), "COMPANION_ROOT_ALIAS")
    for ref in kernel["current_inputs"]["root_inputs"]:
        need(roots.get(ref["path"]) == {"location": "repository", **ref},
             "COMPANION_ROOT_BINDING")
    files = {(ref["location"], ref["path"]): inputs.reference(ref, located=True)
             for ref in reader["files"]}
    need(len(files) == len(reader["files"]), "COMPANION_READER_ALIAS")
    for ref in kernel["current_inputs"]["toolchain_artifacts"]:
        path = root / ref["path"]
        # Resolver shims outside the pinned installation retain the kernel's
        # original before/after/current proof. They were not reader inputs.
        if path.is_relative_to(pinned):
            original = files.get(("toolchain", path.relative_to(pinned).as_posix()))
            need(original is not None and all(original[k] == ref[k] for k in ("bytes", "sha256")),
                 "COMPANION_KERNEL_TOOLCHAIN_BINDING")


COMPACT_SEMANTIC_INSPECTION_SCHEMA = "CURRENT_BOUND_COMPACT_SEMANTIC_INSPECTION_V1"


def _compact_semantic_roles(contract, query):
    """Structural roles only; this grants no producer, semantic or native credit."""
    desc = contract["artifact_generation"]
    need(desc["schema"] == "CURRENT_LOCAL_MODULE_PRODUCER_SET_V3",
         "CROSS_COMPANION_EXPLICIT_FULL_SCOPE_VERSION")
    declarations = contract["declarations"]
    assets = set(contract["asset_declarations"])
    uses = contract["consumer_uses"]
    need(type(declarations) is list and declarations == sorted(set(declarations))
         and bool(assets) and type(uses) is list and bool(uses),
         "CROSS_COMPANION_DECLARATION_ROLES")
    consumers = {use["declaration"] for use in uses}
    need(bool(consumers) and not assets & consumers
         and set(declarations) == assets | consumers
         and set(contract.get("critical_declarations", [])) <= set(declarations)
         and all(bool(use["uses"]) and set(use["uses"]) <= assets for use in uses),
         "CROSS_COMPANION_DECLARATION_ROLES")
    origins = desc["declaration_origins"]
    need(set(origins) == set(declarations), "CROSS_COMPANION_EXACT_ORIGINS")
    asset_modules = {origins[name] for name in assets}
    scope_modules = {origins[name] for name in consumers}
    need(len(asset_modules) == len(scope_modules) == 1
         and not asset_modules & scope_modules, "CROSS_COMPANION_TWO_DISTINCT_MODULES")
    asset_module, scope_module = next(iter(asset_modules)), next(iter(scope_modules))
    need(query["schema"] == metadata.SEMANTIC_OBSERVER_QUERY_SCHEMA
         and query["target_module"] == scope_module
         and query["fqns"] == sorted(consumers)
         and query["exports"] == declarations,
         "CROSS_COMPANION_EXACT_QUERY_ROLES")
    for module in (asset_module, scope_module):
        item = desc["producer_modules"].get(module)
        need(type(item) is dict and "producer_snapshot" in item
             and type(item.get("build_id")) is str and item["build_id"].startswith("B-"),
             "CROSS_COMPANION_REAL_PRODUCER_REQUIRED:" + module)
    return {"asset_module": asset_module, "scope_module": scope_module,
            "asset_fqns": sorted(assets), "scope_fqns": sorted(consumers)}


def _require_compact_executed_source(root, package, query, scope_modules):
    """Rebuild the version selected by the authenticated native package; never try both."""
    source = metadata.render_source(query_value=query, scope_modules=scope_modules)
    if package["task_id"].endswith("-SEMANTIC-COMPACT-LOSSLESS-V2"):
        owner = capsule._lossless_v2_owner(root)
        need(package["schema"] == owner.PACKAGE, "OBSERVER_EXPLICIT_QUERY_PACKAGE_VERSION")
        owner.check_location(package["source"]["path"], package["binding"], query)
        source = owner.render(source, package["binding"])
    else:
        need(package["schema"] == metadata.SEMANTIC_OBSERVER_PACKAGE_SCHEMA,
             "OBSERVER_EXPLICIT_QUERY_PACKAGE_VERSION")
    need(io.read_ref(root, package["source"]) == source.encode("utf-8"),
         "EXACT_EXECUTED_COMPANION_SOURCE")


def _compact_semantic_inspection(root, contract, specification, local):
    """Observe a distinct asset and its real consumer without changing either producer."""
    io.exact_keys(specification, {"schema", "build_id", "exports", "scope", "limits",
        "template", "renderer", "parser", "preparation"}, "COMPANION_INSPECTOR_FIELDS")
    need(specification["schema"] == COMPACT_SEMANTIC_INSPECTION_SCHEMA, "COMPANION_INSPECTOR_SCHEMA")
    exports = sorted(set(contract["declarations"]) | set(contract.get("critical_declarations", [])))
    need(specification["exports"] == exports and specification["scope"] == local["scope"],
         "INSPECTOR_EXACT_EXPORT_AND_ANCESTOR_SCOPE")
    implementations = {"template": "tools/coordinator/bounded_inspector.lean",
        "renderer": "tools/coordinator/bounded_metadata.py", "parser": "tools/coordinator/bounded_semantic_compact.py"}
    for key, path in implementations.items():
        need(specification[key]["path"] == path, "INSTALLED_COMPANION_IMPLEMENTATIONS")
        raw = io.read_ref(root, specification[key])
        if key in {"renderer", "parser"}:
            module = metadata if key == "renderer" else metadata.compact_semantic
            runtime_identity.require_reader_implementation(module, Path(root) / path, raw, specification[key]["sha256"])
    _checked_inspection_implementations(Path(root))
    with closing(io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        context = qualified_observe_context(root, conn,
            package_path=specification["preparation"]["path"], build_id=specification["build_id"])
        need(context["package_ref"] == specification["preparation"], "COMPANION_PREPARATION_CHANGED")
        q, package, observed = context["query"], context["package"], context["observed"]
        roles = _compact_semantic_roles(contract, q)
        _cross_companion_producers(root, conn, contract, package, q, local, roles)
        frozen = package["subject"].get("frozen_statement")
        need(type(frozen) is dict and frozen.get("path") in contract["source_files"],
             "COMPANION_FROZEN_STATEMENT_SCOPE")
        io.read_ref(root, frozen)
        item = q
        need(not context["engineering_unpaid"], "COMPACT_PRODUCER_ENGINEERING_UNPAID")
        need(item["exports"] == exports and item["scope_modules"] == local["scope"]
             and item["limits"] == specification["limits"], "COMPANION_EXACT_QUERY_SCOPE")
        retained = context["native_metadata"]["subject"]["inputs_before"]
        by_path = {ref["path"]: ref for ref in retained}
        # The existing native reader authenticates the complete ordered owner
        # vector for its original input profile. Current reader facades need not
        # occur in that old vector; their current pins were checked above.
        # The Lean template and generated source remain original-byte obligations.
        need(len(by_path) == len(retained)
             and by_path.get(implementations["template"]) == specification["template"],
             "COMPANION_ORIGINAL_IMPLEMENTATION_BINDING")
        _require_compact_executed_source(root, package, q, sorted(context["basis"]["modules"]))
        desc = contract["artifact_generation"]
        producer = desc["producer_modules"].get(q["target_module"], {})
        need(producer.get("build_id") == package["producer_build_id"]
             and producer.get("producer_snapshot") == package["binding"]["producer"],
             "COMPANION_EXACT_LEAF_PRODUCER")
        observation = context["metadata"].get("semantic_inspection")
        need(type(observation) is dict and observation.get("schema") == metadata.compact_semantic.SCHEMA
             and context["metadata"].get("schema") == metadata.SEMANTIC_OBSERVER_OBSERVATION_SCHEMA
             and context["metadata"].get("complete_dependency_graph_observed") is False
             and context["metadata"].get("fresh_kernel_replay") is False,
             "ACTUAL_COMPACT_SEMANTIC_INSPECTION_REQUIRED")
        need(observation["header"]["exports"] == contract["declarations"]
             and observation["header"]["scope_modules"] == local["scope"],
             "CROSS_COMPANION_ACTUAL_EXPORTED_SCOPE")
        for name, module in desc["declaration_origins"].items():
            need(observation["declarations"][name]["declaring_module"] == module,
                 "CROSS_COMPANION_ACTUAL_ORIGIN:" + name)
        for module, value in observation["modules"].items():
            expected_path = Path(root) / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")
            need(Path(value["olean_path"]).resolve() == expected_path.resolve(), "INSPECTOR_RESOLVED_MODULE_PATH")
        event = context["passed"]
    return {"observation": observation, "stdout": observed["verified_stdout"], "source": package["source"],
        "terminal": observed, "build_id": specification["build_id"],
        "event": {"event_id": event["event_id"], "row_sha256": io.digest(event)},
        "wire_segments": {"schema": "COMPACT_SEMANTIC_WIRE_SEGMENT_V1",
            "semantic_sha256": observation["raw_sha256"],
            "semantic_bytes": context["metadata"]["raw_bytes"],
            "complete_dependency_graph_observed": False},
        "inspection_only_not_fresh_replay": True}
