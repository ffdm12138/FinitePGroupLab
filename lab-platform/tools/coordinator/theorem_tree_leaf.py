"""Actual single-module output observations, never mathematical acceptance.

Only the Main-owned ordinary runner calls prepare/finish.  Raw before/after
observations are bound to its original native subject and wait. The explicit
observation origin distinguishes Popen from CreateProcess. Cached output
is explicitly distinguished from newly observed output; no caller flag grants
source provenance, fresh kernel replay, or CURRENT_MATH_ASSET_V2.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from datetime import datetime, timezone

import build_resources as resources
import fresh_full_tree as tree
from build_request_queue import MAX_RECORD_BYTES, QueueError, read_request_bytes

BEFORE_SCHEMA = "ORDINARY_MODULE_BEFORE_V1"
OUTPUT_SCHEMA = "ORDINARY_MODULE_OUTPUT_V1"
MAX_JSON_BYTES = 16 << 20
MAX_SOURCE_BYTES = 16 << 20
MODULE_INPUTS = ("tools/coordinator/theorem_tree_leaf.py",
                "tools/coordinator/fresh_full_tree.py",
                "tools/coordinator/fresh_artifact.py",
                "lean-toolchain", "lake-manifest.json", "lakefile.toml")


def need(ok, reason):
    if not ok:
        raise ValueError("ORDINARY_MODULE_V1:" + reason)


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs)


def _identity(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def file_bytes(root, path, *, retain=False, limit=None):
    root, path = Path(root).resolve(), Path(path)
    need(path.is_absolute() and path.resolve() == path
         and not any(p.is_symlink() for p in (path, *path.parents)), "PLAIN_PATH")
    if (path.parent == root / "work/build_requests/inbox"
            and path.name.startswith("BR-") and path.suffix == ".json"):
        # Signed historical references keep their original logical inbox path.
        # Only the archive reader may resolve its physical storage; it binds the
        # exact original bytes to the durable ingestion receipt and archive index.
        try:
            raw = read_request_bytes(root, path, max_bytes=(
                MAX_RECORD_BYTES if limit is None else min(limit, MAX_RECORD_BYTES)))
        except QueueError as exc:
            need(False, "REQUEST_ARCHIVE:" + str(exc))
        need(limit is None or len(raw) <= limit, "FILE_SIZE")
        return (raw if retain else None,
                {"path": path.relative_to(root).as_posix(), "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()})
    before = path.stat()
    need(stat.S_ISREG(before.st_mode) and (limit is None or before.st_size <= limit), "FILE_SIZE")
    h, chunks, count = hashlib.sha256(), [], 0
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        while True:
            chunk = stream.read(1 << 18)
            if not chunk:
                break
            count += len(chunk)
            need(limit is None or count <= limit, "FILE_SIZE")
            h.update(chunk)
            if retain:
                chunks.append(chunk)
        ended = os.fstat(stream.fileno())
    after = path.stat()
    need(_identity(before) == _identity(opened) == _identity(ended) == _identity(after)
         and count == after.st_size, "FILE_CHANGED")
    name = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    return (b"".join(chunks) if retain else None,
            {"path": name, "bytes": count, "sha256": h.hexdigest()})


def bound(root, reference, *, retain=False, limit=None):
    need(type(reference) is dict and set(reference) == {"path", "bytes", "sha256"}
         and type(reference["path"]) is str and type(reference["bytes"]) is int
         and reference["bytes"] >= 0 and type(reference["sha256"]) is str
         and re.fullmatch(r"[0-9a-f]{64}", reference["sha256"]) is not None, "REFERENCE")
    path = Path(root).resolve() / reference["path"]
    raw, current = file_bytes(root, path, retain=retain, limit=limit)
    need(current == reference, "REFERENCE_CHANGED")
    return raw


def persist(root, path, raw):
    need(path.resolve() == path and path.is_relative_to(Path(root).resolve()), "OUTPUT_PATH")
    with path.open("xb") as stream:
        need(stream.write(raw) == len(raw), "SHORT_WRITE")
        stream.flush()
        os.fsync(stream.fileno())
    saved, reference = file_bytes(root, path, retain=True, limit=max(len(raw), 1))
    need(saved == raw, "WRITE_READBACK")
    return reference


def paths(root, build_id, module):
    need(type(build_id) is str and re.fullmatch(r"[A-Za-z0-9._-]+", build_id), "BUILD_ID")
    resources.module_source_relative(module)
    root = Path(root).resolve()
    base = root / ".coord/build_exit" / build_id
    rel = module.replace(".", "/")
    outputs = {**{ext: root / ".lake/build/lib/lean" / (rel + "." + ext) for ext in tree.LIB_SUFFIXES},
               **{ext: root / ".lake/build/ir" / (rel + "." + ext) for ext in tree.IR_SUFFIXES}}
    outputs.update({ext + ".hash": Path(str(outputs[ext]) + ".hash") for ext in tree.HASHED_SUFFIXES})
    return {"before": Path(str(base) + ".module.before.json"),
            "source": Path(str(base) + ".module.source.lean"),
            "setup": Path(str(base) + ".module.setup.json"),
            "output": Path(str(base) + ".module.outputs.json")}, outputs


def observe_outputs(root, output_paths):
    rows = {}
    for key, path in output_paths.items():
        if os.path.lexists(path):
            _, binding = file_bytes(root, path)
            rows[key] = {"state": "PRESENT", "binding": binding}
        else:
            need(path.resolve() == path and not any(p.is_symlink() for p in path.parents), "ABSENT_PATH")
            rows[key] = {"state": "ABSENT", "path": path.relative_to(Path(root).resolve()).as_posix()}
    return rows


def toolchain(root):
    root = Path(root).resolve()
    raw, pin = file_bytes(root, root / "lean-toolchain", retain=True, limit=4096)
    value = raw.decode("utf-8-sig").strip()
    need(re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", value), "PINNED_TOOLCHAIN")
    directory = (Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan")) /
                 "toolchains" / value.replace("/", "--").replace(":", "---") / "bin").resolve()
    tools = {}
    for name in ("lake", "lean", "leanchecker"):
        path = directory / (name + (".exe" if os.name == "nt" else ""))
        tools[name] = dict(file_bytes(root, path)[1], path=str(path))
    return {"pinned": value, "pin": pin, "tools": tools}


def actual_command(root, command):
    need(type(command) is list and len(command) == 3 and command[:2] == ["lake", "build"], "COMMAND")
    resources.module_source_relative(command[2])
    return [toolchain(root)["tools"]["lake"]["path"], *command[1:]]


def prepare(root, job, command, env, *, observation_origin="RUNNER_BEFORE_ORIGINAL_POPEN"):
    need(type(observation_origin) is str and observation_origin in {"RUNNER_BEFORE_ORIGINAL_POPEN",
                                "RUNNER_BEFORE_ORIGINAL_CREATEPROCESS"},
         "MODULE_OBSERVATION_ORIGIN")
    root = Path(root).resolve()
    module = job["validated_target"]
    evidence, outputs = paths(root, job["build_id"], module)
    for path in evidence.values():
        need(not os.path.lexists(path), "PREEXISTING_MODULE_EVIDENCE")
    source_path = root / resources.module_source_relative(module)
    raw, source = file_bytes(root, source_path, retain=True, limit=MAX_SOURCE_BYTES)
    need(source["sha256"] == job["source_fingerprint"], "SOURCE_FINGERPRINT")
    tools = toolchain(root)
    need(command == [tools["tools"]["lake"]["path"], "build", module], "PINNED_ACTUAL_COMMAND")
    # A native pinned Lake is used; alternative explicit compiler selection is refused.
    need(not env.get("LEAN_SYSROOT") and (not env.get("ELAN_TOOLCHAIN")
         or env["ELAN_TOOLCHAIN"] == tools["pinned"]), "TOOLCHAIN_ENVIRONMENT_OVERRIDE")
    configs = {name: file_bytes(root, root / name)[1]
               for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml")}
    snapshot = persist(root, evidence["source"], raw)
    value = {"schema": BEFORE_SCHEMA, "job": job, "actual_command": command,
             "source": source, "source_snapshot": snapshot, "configs": configs,
             "toolchain": tools, "outputs": observe_outputs(root, outputs),
             "observed_at_utc": datetime.now(timezone.utc).isoformat(),
             "observation_origin": observation_origin,
             "caller_absence_claim_accepted": False}
    reference = persist(root, evidence["before"], canonical(value))
    return {"reference": reference, "value": value}


def finish(root, job, prepared, subject_sha256, original_wait, actual):
    need(type(actual) is int and actual == 0, "SUCCESSFUL_ORIGINAL_WAIT_REQUIRED")
    root = Path(root).resolve()
    evidence, outputs = paths(root, job["build_id"], job["validated_target"])
    before = strict_json(bound(root, prepared["reference"], retain=True, limit=MAX_JSON_BYTES))
    need(before == prepared["value"] and before["job"] == job, "BEFORE_BINDING")
    source = file_bytes(root, root / resources.module_source_relative(job["validated_target"]))[1]
    need(source == before["source"], "SOURCE_CHANGED_DURING_BUILD")
    configs = {name: file_bytes(root, root / name)[1] for name in before["configs"]}
    need(configs == before["configs"] and toolchain(root) == before["toolchain"], "CONFIG_OR_TOOLCHAIN_CHANGED")
    observed = observe_outputs(root, outputs)
    setup_raw, setup_ref = file_bytes(root, outputs["setup.json"], retain=True, limit=MAX_JSON_BYTES)
    selection = tree.setup_selection(root, outputs["setup.json"], job["validated_target"])
    required = list(tree.REQUIRED + (tree.MODULE_REQUIRED if selection["isModule"] else ()))
    need(all(observed[key]["state"] == "PRESENT" and observed[key]["binding"]["bytes"] > 0
             for key in required), "REQUIRED_OUTPUT_MISSING")
    snapshot = persist(root, evidence["setup"], setup_raw)
    # Bind the same setup bytes used by the existing selection parser, not a caller map.
    need(file_bytes(root, outputs["setup.json"])[1] == setup_ref, "SETUP_CHANGED")
    prior = before["outputs"]["olean"]
    origin = ("NEW_TARGET_OUTPUT" if prior["state"] == "ABSENT" else
              "PREEXISTING_OUTPUT_UNCHANGED" if prior == observed["olean"] else "PREEXISTING_OUTPUT_CHANGED")
    value = {"schema": OUTPUT_SCHEMA, "build_id": job["build_id"], "module": job["validated_target"],
             "before": prepared["reference"], "source": source, "source_snapshot": before["source_snapshot"],
             "subject_sha256": subject_sha256, "original_wait": original_wait, "actual_child_exit_code": actual,
             "configs_after": configs, "toolchain_after": before["toolchain"], "outputs": observed,
             "setup_snapshot": snapshot,
             "setup_selection": {"module": job["validated_target"], "selection_sha256": tree.canonical_hash(selection),
                                 "isModule": selection["isModule"], "required_outputs": required,
                                 "selected_import_artifact_count": len(selection["selected_import_artifacts"]),
                                 "external_selected_bytes_qualified": False},
             "origin_observation": origin, "fresh_kernel_replay": False,
             "source_artifact_assurance": ("NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD" if origin == "NEW_TARGET_OUTPUT"
                                          else "PREEXISTING_OUTPUT_REQUIRES_PRIOR_PRODUCER_BRIDGE"),
             "observed_at_utc": datetime.now(timezone.utc).isoformat(),
             "mathematical_acceptance": False}
    return persist(root, evidence["output"], canonical(value))


def validate_recorded(root, job, before_ref, output_ref, subject_sha256, original_wait, actual, *, require_output=True,
                      observation_origin="RUNNER_BEFORE_ORIGINAL_POPEN"):
    """Validate immutable records; current artifact drift removes reuse, never a real wait."""
    need(type(observation_origin) is str and observation_origin in {"RUNNER_BEFORE_ORIGINAL_POPEN",
                                "RUNNER_BEFORE_ORIGINAL_CREATEPROCESS"},
         "MODULE_OBSERVATION_ORIGIN")
    root = Path(root).resolve()
    evidence, outputs = paths(root, job["build_id"], job["validated_target"])
    need(before_ref["path"] == evidence["before"].relative_to(root).as_posix(), "BEFORE_PATH")
    before = strict_json(bound(root, before_ref, retain=True, limit=MAX_JSON_BYTES))
    need(before.get("schema") == BEFORE_SCHEMA and before.get("job") == job
         and before.get("observation_origin") == observation_origin
         and before.get("caller_absence_claim_accepted") is False
         and before["source"]["path"] == resources.module_source_relative(job["validated_target"])
         and before["source"]["sha256"] == job["source_fingerprint"], "BEFORE_FIELDS")
    source_raw = bound(root, before["source_snapshot"], retain=True, limit=MAX_SOURCE_BYTES)
    need(hashlib.sha256(source_raw).hexdigest() == before["source"]["sha256"]
         and len(source_raw) == before["source"]["bytes"]
         and before["source_snapshot"]["path"] == evidence["source"].relative_to(root).as_posix(), "SOURCE_SNAPSHOT")
    if actual != 0 or not require_output:
        need(output_ref is None, "FAILED_BUILD_CANNOT_QUALIFY_OUTPUT")
        return {"binding": None, "before": before_ref, "current": False,
                "origin_observation": "ACTUAL_BUILD_FAILED", "fresh_kernel_replay": False}
    need(type(output_ref) is dict and output_ref["path"] == evidence["output"].relative_to(root).as_posix(), "OUTPUT_PATH")
    output = strict_json(bound(root, output_ref, retain=True, limit=MAX_JSON_BYTES))
    need(output.get("schema") == OUTPUT_SCHEMA and output.get("build_id") == job["build_id"]
         and output.get("module") == job["validated_target"] and output.get("before") == before_ref
         and output.get("source") == before["source"] and output.get("source_snapshot") == before["source_snapshot"]
         and output.get("configs_after") == before["configs"] and output.get("toolchain_after") == before["toolchain"]
         and output.get("subject_sha256") == subject_sha256 and output.get("original_wait") == original_wait
         and type(output.get("actual_child_exit_code")) is int and output["actual_child_exit_code"] == 0
         and output.get("fresh_kernel_replay") is False and output.get("mathematical_acceptance") is False,
         "OUTPUT_FIELDS")
    need(output["setup_snapshot"]["path"] == evidence["setup"].relative_to(root).as_posix(), "SETUP_SNAPSHOT_PATH")
    setup_raw = bound(root, output["setup_snapshot"], retain=True, limit=MAX_JSON_BYTES)
    setup = strict_json(setup_raw)
    selection = tree.setup_selection(root, evidence["setup"], job["validated_target"])
    need(setup.get("name") == job["validated_target"] and type(setup.get("isModule")) is bool
         and type(setup.get("importArts")) is dict, "SETUP_CONTENT")
    expected_required = list(tree.REQUIRED + (tree.MODULE_REQUIRED if setup["isModule"] else ()))
    need(output["setup_selection"] == {
         "module": job["validated_target"], "selection_sha256": tree.canonical_hash(selection),
         "isModule": selection["isModule"], "required_outputs": expected_required,
         "selected_import_artifact_count": len(selection["selected_import_artifacts"]),
         "external_selected_bytes_qualified": False}, "EXACT_SETUP_SELECTION")
    need(set(before["outputs"]) == set(output["outputs"]) == set(outputs)
         and output["setup_selection"]["required_outputs"] == expected_required
         and output["setup_selection"]["isModule"] == setup["isModule"], "OUTPUT_SELECTION")
    for group in (before["outputs"], output["outputs"]):
        for name, path in outputs.items():
            row = group[name]
            rel = path.relative_to(root).as_posix()
            if row.get("state") == "PRESENT":
                b = row.get("binding")
                need(type(b) is dict and set(b) == {"path", "bytes", "sha256"}
                     and b["path"] == rel and type(b["bytes"]) is int and b["bytes"] >= 0
                     and type(b["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", b["sha256"]), "OUTPUT_BINDING")
            else:
                need(row == {"state": "ABSENT", "path": rel}, "ABSENCE_BINDING")
    need(all(output["outputs"][k]["state"] == "PRESENT" and output["outputs"][k]["binding"]["bytes"] > 0
             for k in expected_required), "REQUIRED_OUTPUT_BINDING")
    need(output["outputs"]["setup.json"]["binding"]["sha256"] == hashlib.sha256(setup_raw).hexdigest()
         and output["outputs"]["setup.json"]["binding"]["bytes"] == len(setup_raw), "SETUP_BYTES")
    prior = before["outputs"]["olean"]
    origin = ("NEW_TARGET_OUTPUT" if prior["state"] == "ABSENT" else
              "PREEXISTING_OUTPUT_UNCHANGED" if prior == output["outputs"]["olean"] else "PREEXISTING_OUTPUT_CHANGED")
    need(output["origin_observation"] == origin and output["source_artifact_assurance"] == (
         "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD" if origin == "NEW_TARGET_OUTPUT"
         else "PREEXISTING_OUTPUT_REQUIRES_PRIOR_PRODUCER_BRIDGE"), "DERIVED_ORIGIN")
    current = True
    for binding in [before["source"], *before["configs"].values(),
                    output["outputs"]["setup.json"]["binding"]]:
        try:
            bound(root, binding)
        except (OSError, ValueError, KeyError, TypeError):
            current = False
    # Lean may load optional server/private parts even for a non-module setup.
    # Match both observed presence and bytes; unrelated IR/trace stay observations.
    try:
        parts = ("olean", "olean.server", "olean.private")
        current = current and observe_outputs(root, {k: outputs[k] for k in parts}) == {
            k: output["outputs"][k] for k in parts}
    except (OSError, ValueError, KeyError, TypeError):
        current = False
    try:
        current = current and toolchain(root) == before["toolchain"]
    except (OSError, ValueError, KeyError, TypeError):
        current = False
    return {"binding": output_ref, "before": before_ref, "current": current,
            "origin_observation": origin, "source_artifact_assurance": output["source_artifact_assurance"],
            "source": output["source"], "setup_snapshot": output["setup_snapshot"],
            "outputs": output["outputs"], "fresh_kernel_replay": False,
            "mathematical_acceptance": False}
