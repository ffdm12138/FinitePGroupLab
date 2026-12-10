"""Main's shared preparation and native header qualification service.

These operations produce immutable data, never one-off Python programs. Header
qualification establishes a content-bound artifact import graph, not parent
mathematical L2, semantic L3, or asset L4. Native dispatch remains the Broker's
existing single-lane lease/grant/Job path.
"""
from __future__ import annotations

import build_terminal

from contextlib import closing
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile

import artifact_header_inputs as headers
import artifact_import_graph as graph
import build_input_manifest as inputs
import build_reuse
import builds
import certification_task_contract as contracts
import certification_parent_inputs as parent_inputs
import full_build_guard_r12 as scope_guard
from literature import load_proof_route_registry
from core import emit, emit_err, require_main_actor
from store import connect, connect_read_only, emit_event


HEADER_PACKAGE_SCHEMA = "LEAN_HEADER_PREPARATION_V1"
HEADER_QUALIFICATION_SCHEMA = "LEAN_HEADER_NATIVE_QUALIFICATION_V1"
LEAF_PACKAGE_SCHEMA = "LEAN_LEAF_PREPARATION_V1"
SOURCE_REBINDING_SCHEMA = "LEAN_LEAF_SOURCE_REBINDING_V1"
PREPARED_REBINDING_SCHEMA = "LEAN_LEAF_SOURCE_REBINDING_V2"
MAX_REBINDING_HEADER_BYTES = 65536
MAX_RECEIPT_BYTES = 30000

# The exact historical emitter pair omitted BUILD_PASS.agent. This is an
# issuance identity, not a waiver for other empty-agent events or profiles.
_LEGACY_HEADER_EMITTERS = (
    {"path": "tools/coordinator/builds.py", "bytes": 374254,
     "sha256": "9ecb979c37d79a4a2e5758fa677b7fff1f2ef2b550d3385c7898778c8c004c74"},
    {"path": "tools/coordinator/store.py", "bytes": 34025,
     "sha256": "7120cbc3c75c0697c1ecdd1dd79cffb95c27152bb239a2984b1e51111e5ddf0d"},
)


class CertificationError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise CertificationError("CERTIFY_LEAF:" + reason)


def _directory(task_id, kind):
    match = contracts.TASK.fullmatch(task_id) if type(task_id) is str else None
    need(match is not None and match["kind"] == kind and len(match["slug"]) <= 120, "TASK_KIND")
    stamp = match["date"]
    date(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:]))
    return "work/session/R14-" + stamp + "/" + kind.lower() + "-" + match["slug"].lower() + "/"


def _write(root, relative, value, *, raw=False):
    """Exclusive, byte-idempotent publication; a collision never overwrites evidence."""
    inputs.relative(relative)
    root = inputs.plain(root)
    path = root / relative
    data = value if raw else inputs.canonical(value)
    need(type(data) is bytes and 0 < len(data) <= inputs.MAX_MANIFEST_BYTES, "OUTPUT_SIZE")
    inputs.plain(path.parent)
    if os.path.lexists(path):
        need(inputs.read_file(path, limit=inputs.MAX_MANIFEST_BYTES, retain=True)[0] == data,
             "EXISTING_OUTPUT_CONFLICT:" + relative)
    else:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent,
                    prefix="." + path.name + ".", suffix=".part", delete=False) as stream:
                temporary = Path(stream.name)
                need(stream.write(data) == len(data), "OUTPUT_SHORT_WRITE")
                stream.flush()
                os.fsync(stream.fileno())
            inputs.plain(path.parent)
            try:
                os.link(temporary, path)
            except FileExistsError:
                need(inputs.read_file(path, limit=inputs.MAX_MANIFEST_BYTES, retain=True)[0] == data,
                     "EXISTING_OUTPUT_CONFLICT:" + relative)
        finally:
            if temporary is not None:
                temporary.unlink()
    return inputs.root_reference(root, path)


def _folder(root, directory):
    inputs.relative(directory.rstrip("/"))
    path = inputs.plain(root)
    # Validate each existing ancestor before creating the next ordinary directory.
    for part in directory.rstrip("/").split("/"):
        path = path / part
        if not os.path.lexists(path):
            path.mkdir()
        need(inputs.plain(path).is_dir(), "OUTPUT_PARENT_NOT_DIRECTORY")


def _pin(ref):
    inputs.reference(ref)
    return {key: ref[key] for key in ("path", "sha256")}


def _write_receipt(root, relative, value):
    """Bound governance before the first file is created; data keeps its own cap."""
    raw = inputs.canonical(value)
    need(len(raw) < MAX_RECEIPT_BYTES, "ENGINEERING_ERROR:RECEIPT_SIZE_LIMIT:" + relative)
    return _write(root, relative, raw, raw=True)


def _current_ref(root, relative):
    inputs.relative(relative)
    ref = inputs.root_reference(root, root / relative)
    need(0 < ref["bytes"] <= inputs.MAX_MANIFEST_BYTES, "INPUT_SIZE")
    return ref


def _card(task_id, kind, target, directory, refs):
    match = contracts.TASK.fullmatch(task_id)
    shared = [contracts.ENTRY, contracts.CURRENT_PLAN, contracts.REQUIREMENTS, contracts.MINIMAL_CONTRACT]
    card = {"task_id": task_id, "parent_id": "", "state": "READY", "priority": 2,
            "lane": "verification" if kind == "HEADER" else "proof",
            "task_class": "INTEGRATION" if kind == "HEADER" else "PROOF_RECONSTRUCTION",
            "target": target, "build_class": "B1" if kind == "HEADER" else "B2",
            "owner_role": "CHILD_WORKER", "owner_run_id": "", "claimed_at": "", "heartbeat": "",
            "blocker": "", "depends_on": [], "build_depends_on": [], "promotion_candidate": "NO",
            "authorization_ref": contracts.CURRENT_PLAN, "value_ref": contracts.CURRENT_PLAN,
            "requirement_ids": ["REQ-FPG-063", "REQ-FPG-064", "REQ-FPG-067"], "dispatch_value": "HIGH",
            "route_key": "R140_CERTIFICATION:REQ-FPG-064:" + kind + ":" + match["slug"],
            "read_set": sorted(set(shared + [ref["path"] for ref in refs])),
            "source_bindings": sorted([_pin(ref) for ref in refs], key=lambda item: item["path"]),
            "write_set": [directory, "work/resume/" + task_id + ".md"],
            "expected_artifact": directory + "result.json", "required_topics": [],
            "literature_route_ids": [], "requires_proof_route": kind != "HEADER",
            "independent_verification": kind != "HEADER", "session_label": "R14-" + match["date"],
            "value_basis": "REQ-FPG-063 shared single-leaf certification with independent mathematical gates.",
            "downstream_bearing": "Exact P02 leaf; original domain and all unpaid obligations remain explicit.",
            "next_on_failure": "Preserve exact evidence and fail closed; no policy or mathematical weakening."}
    card["novelty_key"] = card["route_key"]
    return card


def _proposal(root, directory, card):
    contracts.parse_task(card)
    return _write_receipt(root, directory + "admission.json", [{"op": "CREATE_FOLLOWUP_TASK", "record": card}])


def prepare_header(root, *, task_id, module, setup_paths, basis_snapshot="", reader_toolchain_snapshot=""):
    """Freeze data and fixed reader inputs; this neither admits a task nor executes Lean."""
    root = inputs.plain(root)
    directory = _directory(task_id, "HEADER")
    need(not scope_guard.static_intent_reason("LAKE_MODULE", module), "ROOT_OR_AGGREGATE")
    source = inputs.source_path(root, "LAKE_MODULE", module)
    source_ref = inputs.root_reference(root, source)
    need(type(setup_paths) is list and 0 < len(setup_paths) <= 32
         and len(setup_paths) == len(set(setup_paths)), "SETUP_REFERENCES")
    setups = [_current_ref(root, relative) for relative in setup_paths]
    _folder(root, directory)
    if basis_snapshot:
        basis_ref = _current_ref(root, basis_snapshot)
        basis = inputs.strict_json(inputs.read_bound(root, basis_ref))
        need(type(basis) is dict and basis.get("setup_snapshots") == setups, "REUSED_BASIS_SETUP_BINDING")
        # Re-derive current source/path closure. Stored artifact digests still
        # require the full retained-handle SHA checks at actual native launch.
        inputs._expected_inputs(root, build_kind="LAKE_MODULE", target=module, basis_reference=basis_ref)
    else:
        basis = inputs.capture_basis(root, build_kind="LAKE_MODULE", target=module, setup_references=setups)
        basis_ref = _write(root, directory + "basis.json", basis)
    compact = task_id.endswith("-COMPACT-WIRE-V2")
    query = graph.render_query(root, basis_reference=basis_ref, roots=sorted(basis["modules"]), compact=compact)
    query_ref = _write(root, directory + "query.json", query)
    toolchain_ref = (_current_ref(root, reader_toolchain_snapshot) if reader_toolchain_snapshot else
        _write(root, directory + "reader_toolchain.json", headers.capture_reader_toolchain(root)))
    setup = headers.reader_setup(root, reader_toolchain_reference=toolchain_ref)
    setup_ref = _write(root, directory + "reader_setup.json", setup)
    query_file = str(root / query_ref["path"]) if compact else None
    reader_ref = _write(root, directory + "bounded_inspector.lean",
                        graph.render_source(query, query_file=query_file).encode("utf-8"), raw=True)
    binding = {"schema": headers.TASK_SCHEMA, "basis": basis_ref, "query": query_ref,
               "reader_toolchain": toolchain_ref, "reader_setup": setup_ref}
    card = _card(task_id, "HEADER", reader_ref["path"], directory,
                 [reader_ref, basis_ref, query_ref, toolchain_ref, setup_ref])
    card.update(artifact_header_inputs=binding,
                deliverable="Read fixed artifact headers under the original owned native Job and frozen toolchain.",
                acceptance_condition="Original wait/Main PASS plus exact bounded header records; data-only, no L2/L3/L4.",
                next_on_success="Main qualifies the actual artifact graph, then prepares the one-leaf compilation.")
    proposal = _proposal(root, directory, card)
    package = {"schema": HEADER_PACKAGE_SCHEMA, "header_task_id": task_id,
               "subject": {"build_kind": "LAKE_MODULE", "target": module, "source": source_ref},
               "binding": binding, "reader_source": reader_ref, "admission": proposal,
               "native_qualification": False, "mathematical_acceptance": False}
    return {"package": _write_receipt(root, directory + "preparation.json", package), "admission": proposal,
            "task_id": task_id, "transaction_id": "TX-" + task_id.split("-", 3)[3] + "-01",
            "native_execution": False, "mathematical_acceptance": False}


def _read_package_data(root, relative):
    ref = _current_ref(root, relative)
    value = inputs.strict_json(inputs.read_bound(root, ref))
    need(type(value) is dict and set(value) == {"schema", "header_task_id", "subject", "binding",
         "reader_source", "admission", "native_qualification", "mathematical_acceptance"}
         and value["schema"] == HEADER_PACKAGE_SCHEMA and value["native_qualification"] is False
         and value["mathematical_acceptance"] is False, "HEADER_PACKAGE")
    directory = _directory(value["header_task_id"], "HEADER")
    need(relative == directory + "preparation.json", "HEADER_PACKAGE_PATH")
    headers.binding(value["binding"])
    need(value["reader_source"]["path"] == directory + "bounded_inspector.lean", "HEADER_SOURCE_PATH")
    subject = value["subject"]
    need(type(subject) is dict and set(subject) == {"build_kind", "target", "source"}
         and subject["build_kind"] == "LAKE_MODULE", "SUBJECT_FIELDS")
    inputs.reference(subject["source"])
    source = inputs.source_path(root, "LAKE_MODULE", subject["target"])
    need(source.relative_to(root).as_posix() == subject["source"]["path"], "SUBJECT_SOURCE_PATH")
    return ref, value, directory


def _read_package(root, relative):
    ref, value, directory = _read_package_data(root, relative)
    subject = value["subject"]
    need(inputs.root_reference(root, inputs.source_path(root, "LAKE_MODULE", subject["target"]))
         == subject["source"], "SUBJECT_SOURCE_CHANGED")
    return ref, value, directory


def _ordinary_header_prefix(raw):
    """Conservative byte witness: ordinary imports only, ending at a body command.

    Module/prelude/import modifiers and escaped or non-ASCII names are refused.
    Whitespace, BOM and nested/line comments are included in the exact prefix;
    they are never normalized or reduced to a set of imported module names.
    """
    need(type(raw) is bytes and 0 < len(raw) <= inputs.MAX_SOURCE_BYTES, "REBINDING_SOURCE_SIZE")
    raw.decode("utf-8-sig")
    cursor = 3 if raw.startswith(b"\xef\xbb\xbf") else 0

    def token():
        nonlocal cursor
        while cursor < len(raw):
            need(cursor < MAX_REBINDING_HEADER_BYTES, "REBINDING_HEADER_SIZE")
            if raw[cursor:cursor + 1] in (b" ", b"\t", b"\r", b"\n"):
                cursor += 1
            elif raw.startswith(b"--", cursor):
                while cursor < len(raw) and raw[cursor:cursor + 1] not in (b"\r", b"\n"):
                    need(cursor < MAX_REBINDING_HEADER_BYTES, "REBINDING_HEADER_SIZE")
                    cursor += 1
            elif raw.startswith(b"/-", cursor):
                cursor, depth = cursor + 2, 1
                while cursor < len(raw) and depth:
                    need(cursor < MAX_REBINDING_HEADER_BYTES, "REBINDING_HEADER_SIZE")
                    if raw.startswith(b"/-", cursor):
                        cursor, depth = cursor + 2, depth + 1
                    elif raw.startswith(b"-/", cursor):
                        cursor, depth = cursor + 2, depth - 1
                    else:
                        cursor += 1
                need(depth == 0, "REBINDING_UNTERMINATED_COMMENT")
            else:
                break
        start = cursor
        while (cursor < len(raw) and raw[cursor:cursor + 1] not in (b" ", b"\t", b"\r", b"\n")
               and not raw.startswith((b"/-", b"--"), cursor)):
            need(cursor < MAX_REBINDING_HEADER_BYTES, "REBINDING_HEADER_SIZE")
            cursor += 1
        return start, raw[start:cursor]

    unsupported = {b"module", b"prelude", b"public", b"meta", b"all"}
    body = {b"set_option", b"namespace", b"section", b"noncomputable", b"open", b"variable",
            b"def", b"theorem", b"lemma", b"abbrev", b"instance", b"example", b"structure",
            b"class", b"inductive", b"private", b"protected", b"attribute", b"end"}
    while True:
        start, word = token()
        need(word not in unsupported, "REBINDING_UNSUPPORTED_HEADER_SYNTAX")
        if word != b"import":
            need(word in body, "REBINDING_BODY_BOUNDARY_UNSUPPORTED")
            return raw[:start]
        _start, name = token()
        need(name not in unsupported and name != b"import", "REBINDING_UNSUPPORTED_HEADER_SYNTAX")
        need(name.isascii() and inputs.MODULE.fullmatch(name.decode("ascii")) is not None,
             "REBINDING_IMPORT_NAME")


def _rebound_source(root, package_ref, package, snapshot_path, authority):
    """Bind a new target only to an exact old-source snapshot and old Main event."""
    need(package_ref in authority["payload"]["qualified_evidence_refs"], "REBINDING_PACKAGE_NOT_QUALIFIED")
    need(type(snapshot_path) is str and snapshot_path.startswith("work/session/")
         and snapshot_path.endswith(".txt"), "REBINDING_SNAPSHOT_PATH")
    snapshot = _current_ref(root, snapshot_path)
    previous = package["subject"]["source"]
    need(snapshot["path"] != previous["path"]
         and all(snapshot[key] == previous[key] for key in ("bytes", "sha256")),
         "REBINDING_OLD_SOURCE_SHA")
    old_raw = inputs.read_bound(root, snapshot, limit=inputs.MAX_SOURCE_BYTES)
    current = inputs.root_reference(root, inputs.source_path(root, "LAKE_MODULE", package["subject"]["target"]))
    new_raw = inputs.read_bound(root, current, limit=inputs.MAX_SOURCE_BYTES)
    header = _ordinary_header_prefix(old_raw)
    need(_ordinary_header_prefix(new_raw) == header, "REBINDING_HEADER_BYTES_CHANGED")
    witness = {"schema": SOURCE_REBINDING_SCHEMA, "header_package": package_ref,
        "basis": package["binding"]["basis"], "basis_authority": authority["binding"],
        "target": package["subject"]["target"], "previous_source": previous,
        "previous_source_snapshot": snapshot, "current_source": current,
        "header": {"syntax": "ORDINARY_ASCII_IMPORTS_RAW_PREFIX_V1", "bytes": len(header),
                   "sha256": hashlib.sha256(header).hexdigest()},
        "native_execution": False, "mathematical_acceptance": False}
    return current, witness


def _legacy_header_main_attribution(root, conn, row, event, passed, metadata, observed):
    """Additional historical attribution, only after the real native/PASS gates.

    The existing native reader checks original custody, wait, all input bytes
    and Main ACK. Reuse its ACK ledger validator instead of inventing a second
    authorizer. The original empty-tag PASS remains unchanged and is CAS-bound
    when current Main later issues the separate import-graph basis event.
    """
    subject = metadata.get("subject", {})
    need(event["agent"] == "" and event["event_type"] == "BUILD_PASS"
         and all(event[key] == row[key] for key in ("build_id", "task_id", "run_id"))
         and metadata.get("schema") == "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3"
         and subject.get("schema") == "ORDINARY_LEAN_COMMAND_SUBJECT_V3"
         and subject.get("mode") == "BUILD_RUNNER_ORDINARY_LEAN_V3"
         and subject.get("input_profile") == "OWNED_LEAN_HEADER_DATA_INPUTS_V1",
         "LEGACY_HEADER_ISSUANCE_PROFILE")
    refs = subject.get("inputs_before")
    need(type(refs) is list and all(type(ref) is dict for ref in refs), "LEGACY_HEADER_ISSUER_INPUTS")
    for ref in refs:
        inputs.reference(ref)
    need(len({ref["path"] for ref in refs}) == len(refs)
         and all(expected in refs for expected in _LEGACY_HEADER_EMITTERS), "LEGACY_HEADER_ISSUER_INPUTS")
    job = subject.get("job")
    need(type(job) is dict and all(job.get(key) == row[key] for key in
         ("build_id", "task_id", "run_id", "class", "build_kind", "validated_target", "content_key")),
         "LEGACY_HEADER_JOB_BINDING")
    pairs = (("original_wait", "ordinary_lean_original_wait", ".ordinary.wait.json"),
             ("controller", "ordinary_lean_controller", ".ordinary.controller.json"),
             ("main_ack", "owned_job_main_ack", ".owned.main.ack.json"),
             ("main_job_closure", "owned_job_main_closure", ".owned.main.closure.json"))
    values = {}
    for key, payload_key, suffix in pairs:
        ref = observed.get(key)
        inputs.reference(ref)
        need(ref["path"] == ".coord/build_exit/" + row["build_id"] + suffix
             and passed.get(payload_key) == ref, "LEGACY_HEADER_NATIVE_REFERENCE_JOIN")
        values[key] = inputs.strict_json(inputs.read_bound(root, ref, limit=262144))
    chain = metadata.get("owned_job", {})
    main_chain = values["controller"].get("owned_job", {})
    need(chain.get("main_ack") == main_chain.get("main_ack") == observed["main_ack"]
         and metadata.get("original_wait") == observed["original_wait"]
         and main_chain.get("main_closure") == observed["main_job_closure"],
         "LEGACY_HEADER_NATIVE_CHAIN_JOIN")
    offer = inputs.strict_json(inputs.read_bound(root, chain["launch_offer"], limit=262144))
    custody = inputs.strict_json(inputs.read_bound(root, main_chain["main_custody"], limit=262144))
    ack = values["main_ack"]
    need(ack.get("job") == offer.get("job") == job, "LEGACY_HEADER_ACK_JOB_BINDING")
    ack_event = builds._owned_lean_ack_event(conn, job,
        {"ack": ack, "reference": observed["main_ack"]}, offer, custody)
    need(ack_event["event_id"] < event["event_id"], "LEGACY_HEADER_ACK_EVENT_ORDER")
    return {"schema": "LEAN_HEADER_MAIN_PASS_ATTRIBUTION_V1",
        "status": "LEGACY_EMPTY_AGENT_REVERIFIED", "original_agent": "",
        "original_pass_event_id": event["event_id"],
        "original_pass_event_sha256": inputs.authority_event_digest(dict(event)),
        "main_ack_event_id": ack_event["event_id"],
        "main_ack_event_sha256": inputs.authority_event_digest(dict(ack_event)),
        "issuer_inputs": list(_LEGACY_HEADER_EMITTERS), "original_event_modified": False,
        "current_native_main_revalidation": True, "mathematical_acceptance": False}


def _native_header(root, conn, package, build_id):
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
    need(row is not None and row["task_id"] == package["header_task_id"]
         and row["build_kind"] == "LEAN_FILE" and row["class"] == "B1"
         and row["validated_target"] == package["reader_source"]["path"], "HEADER_BUILD_BINDING")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    need(task is not None, "HEADER_TASK_MISSING")
    card = json.loads(task["jsonl_raw"])
    parsed = contracts.parse_task(card)
    need(parsed["input_binding"] == package["binding"] and parsed["source"] == _pin(package["reader_source"]),
         "HEADER_TASK_PACKAGE_CHANGED")
    observed = build_terminal.terminal_observation(root, row, 0)

    def same_observation(observed_root, observed_row, rc):
        need(observed_root == root and dict(observed_row) == dict(row) and rc == 0, "OBSERVER_IDENTITY")
        return observed

    need(build_reuse.qualified_build_pass(conn, root, row, row["content_key"], row["content_fingerprint"],
         terminal_observer=same_observation), "REAL_NATIVE_MAIN_PASS_REQUIRED")
    data = observed.get("header_data_observation")
    need(type(data) is dict and data.get("native_input_interval_qualified") is True
         and data.get("current") is True and data.get("mathematical_acceptance") is False
         and data.get("compilation_closure_qualified") is False, "HEADER_DATA_INTERVAL_NOT_QUALIFIED")
    reader = data.get("reader_tcb_observation")
    need(type(reader) is dict and reader.get("native_input_interval_qualified") is True
         and reader.get("current") is True and reader.get("mathematical_acceptance") is False,
         "READER_TCB_INTERVAL_NOT_QUALIFIED")
    event = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS' "
                         "ORDER BY event_id DESC LIMIT 1", (build_id,)).fetchone()
    passed = inputs.strict_json(event["payload"].encode()) if event is not None else {}
    need(event is not None
         and passed.get("header_data_observation") == data
         and passed.get("verified_metadata") == observed["verified_metadata"]
         and passed.get("verified_stdout") == observed["verified_stdout"],
         "MAIN_HEADER_OBSERVATION_JOIN")
    need(observed["metadata_path"] == observed["verified_metadata"]["path"], "VERIFIED_METADATA_PATH")
    metadata = inputs.strict_json(inputs.read_bound(root, observed["verified_metadata"]))
    need(metadata["stdout"] == observed["verified_stdout"], "VERIFIED_STDOUT_BINDING")
    if event["agent"] != "main":
        need(event["agent"] == "", "MAIN_HEADER_OBSERVATION_JOIN")
        attribution = _legacy_header_main_attribution(root, conn, row, event, passed, metadata, observed)
        observed = {**observed, "main_pass_attribution": attribution}
    raw = inputs.read_bound(root, observed["verified_stdout"], limit=graph.MAX_OUTPUT_BYTES)
    return dict(row), observed, dict(event), raw, observed["verified_stdout"]


def _basis_event(conn, payload, row, root, pass_event, *, composition=None):
    """Exact idempotency in Main's existing ledger, with a final immutable Build CAS."""
    need(not conn.in_transaction, "MAIN_TRANSACTION_ALREADY_OPEN")
    conn.execute("BEGIN IMMEDIATE")
    try:
        parent_inputs.check_authority_inputs(conn, root, row, pass_event, composition)
        matches = []
        for event in conn.execute("SELECT * FROM events WHERE event_type='PROGRESS' AND agent='main' "
                                  "AND task_id=? AND instr(payload,?)>0", (row["task_id"], payload["kind"])):
            if inputs.strict_json(event["payload"].encode()) == payload:
                matches.append(dict(event))
        need(len(matches) <= 1, "DUPLICATE_BASIS_AUTHORITY")
        if matches:
            event = matches[0]
        else:
            eid = emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"],
                             agent="main", payload=payload, root=root)
            event = dict(conn.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone())
        conn.commit()
        return {"event_id": event["event_id"], "event_sha256": inputs.authority_event_digest(event)}
    except Exception:
        conn.rollback()
        raise


def qualify_header(root, conn, *, package_path, build_id):
    root = inputs.plain(root)
    package_ref, package, directory = _read_package(root, package_path)
    row, observed, pass_event, raw, stdout_ref = _native_header(root, conn, package, build_id)
    query = inputs.strict_json(inputs.read_bound(root, package["binding"]["query"]))
    parsed = graph.parse_headers(root, raw, query)
    actual = parsed["graph"]
    graph_ref = _write(root, directory + "actual_import_graph.json", actual)
    pass_ref = _write_receipt(root, directory + "header_main_pass.json", pass_event)
    observation_ref = _write_receipt(root, directory + "header_native_observation.json", {
        "schema": HEADER_QUALIFICATION_SCHEMA, "build_id": build_id,
        "main_pass_event": pass_ref, "observation": observed, "mathematical_acceptance": False})
    refs = [package_ref, package["reader_source"], package["binding"]["query"],
            package["binding"]["reader_toolchain"], package["binding"]["reader_setup"],
            stdout_ref, pass_ref, observation_ref, observed["verified_metadata"],
            *(observed[key] for key in ("original_wait", "controller", "main_ack", "main_job_closure"))]
    need(len({ref["path"] for ref in refs}) == len(refs), "QUALIFIED_REFERENCE_ALIAS")
    payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "schema": inputs.AUTHORITY_SCHEMA,
        "build_kind": package["subject"]["build_kind"], "target": package["subject"]["target"],
        "basis": package["binding"]["basis"], "toolchain": actual["toolchain"],
        "actual_import_graph_ref": graph_ref, "actual_import_graph_sha256": hashlib.sha256(inputs.canonical(actual)).hexdigest(),
        "qualified_evidence_refs": refs}
    # Payload validation grants nothing: only the real Main ledger append below
    # creates the event reference consumed by a later signed leaf task.
    inputs.validate_basis_payload(root, payload,
        build_kind=payload["build_kind"], target=payload["target"], basis_reference=payload["basis"])
    authority = _basis_event(conn, payload, row, root, pass_event)
    return {"basis_authority": authority, "actual_import_graph": graph_ref,
            "native_build_id": build_id, "mathematical_acceptance": False}


def _authority(conn, reference):
    inputs.authority_reference(reference)
    row = conn.execute("SELECT * FROM events WHERE event_id=?", (reference["event_id"],)).fetchone()
    need(row is not None, "BASIS_EVENT_MISSING")
    return inputs.authority_event(dict(row), reference)


def _route_refs(root, route_ids, task_class):
    registry, errors = load_proof_route_registry(root)
    need(not errors and type(route_ids) is list and route_ids and len(route_ids) == len(set(route_ids)),
         "PROOF_ROUTE_REGISTRY")
    refs = {}
    for rid in route_ids:
        route = registry.get(rid)
        need(type(route) is dict and task_class in route["applicable_task_classes"]
             and "FINITE_P_GROUPS" in route["supported_domains"], "PROOF_ROUTE_DOMAIN")
        for pin in route["source_artifacts"]:
            actual = _current_ref(root, pin["path"])
            need(actual["sha256"] == pin["sha256"], "PROOF_ROUTE_SOURCE_CHANGED")
            refs[pin["path"]] = actual
    return registry, list(refs.values())


def prepare_leaf(root, conn, *, task_id, package_path, basis_authority, asset_id, fqns,
                 statement_path, source_grade, route_ids, prior_source_snapshot="", publication_mode=""):
    root = inputs.plain(root)
    if prior_source_snapshot:
        package_ref, package, _header_directory = _read_package_data(root, package_path)
    else:
        package_ref, package, _header_directory = _read_package(root, package_path)
    subject, basis_ref = package["subject"], package["binding"]["basis"]
    authority = _authority(conn, basis_authority)
    qualified_refs = inputs.validate_authority(root, authority, build_kind="LAKE_MODULE",
        target=subject["target"], basis_reference=basis_ref)
    source_ref, rebinding = subject["source"], None
    if prior_source_snapshot:
        source_ref, rebinding = _rebound_source(root, package_ref, package, prior_source_snapshot, authority)
    return _prepare_leaf(root, task_id=task_id, subject=subject, basis_ref=basis_ref,
        authority=authority, qualified_refs=qualified_refs, source_ref=source_ref,
        asset_id=asset_id, fqns=fqns, statement_path=statement_path,
        source_grade=source_grade, route_ids=route_ids, publication_mode=publication_mode,
        rebinding=rebinding, package_ref=package_ref)


def _prepare_leaf(root, *, task_id, subject, basis_ref, authority, qualified_refs,
                  source_ref, asset_id, fqns, statement_path, source_grade, route_ids,
                  publication_mode="", rebinding=None, package_ref=None,
                  derived_inputs=None, extra_refs=()):
    """The shared normal leaf preparer; private data never grants native authority."""
    repeat = publication_mode == inputs.leaf_commands.RECOMPILE_MODE
    need(not publication_mode or repeat, "PUBLICATION_MODE")
    directory = _directory(task_id, "LEAF")
    statement = _current_ref(root, statement_path)
    registry, route_refs = _route_refs(root, route_ids, "PROOF_RECONSTRUCTION")
    _folder(root, directory)
    with inputs.planning_paths._planning_scope():
        if derived_inputs is None:
            derived, setup = inputs._expected_inputs(root, build_kind="LAKE_MODULE",
                target=subject["target"], basis_reference=basis_ref)
        else:
            derived, setup = derived_inputs
        setup_ref = _write(root, directory + "setup.json", setup)
        manifest = inputs._manifest_from_derived(derived, setup_ref, qualified_refs,
                                                authority["binding"])
    need(manifest["source"] == {"location": "repository", **source_ref}, "PREPARATION_SOURCE_CHANGED")
    manifest_ref = _write(root, directory + "input_manifest.json", manifest)
    rebound_refs = []
    if rebinding is not None:
        if repeat:
            selected = inputs._ordered([*manifest["files"], {"location": "repository", **manifest_ref}])
            rebinding["schema"] = PREPARED_REBINDING_SCHEMA
            rebinding["prepared_input_selection"] = {
                "manifest": manifest_ref, "basis": basis_ref, "setup": setup_ref,
                "basis_authority": authority["binding"], "toolchain": manifest["toolchain"],
                "closure_sha256": hashlib.sha256(inputs.canonical(manifest)).hexdigest(),
                "selected_file_count": len(selected), "selected_bytes": sum(ref["bytes"] for ref in selected)}
            rebinding["native_input_verification"] = {
                "schema": "LEAN_NATIVE_INPUT_VERIFICATION_OBLIGATION_V1", "status": "UNPAID",
                "required_independent_guards": ["MAIN", "RUNNER"],
                "all_content_sha256_checked": False, "native_interval_handles_retained": False}
        else:
            selection = inputs.plan(root, build_kind="LAKE_MODULE", target=subject["target"],
                manifest_reference=manifest_ref, basis_reference=basis_ref,
                setup_reference=setup_ref, authority=authority)
            rebinding["current_input_verification"] = inputs.verify_files(selection)
        rebound_ref = _write_receipt(root, directory + "source_rebinding.json", rebinding)
        rebound_refs = [package_ref, rebinding["previous_source_snapshot"], rebound_ref]
    binding = {"schema": inputs.TASK_SCHEMA, "manifest": manifest_ref, "basis": basis_ref,
               "setup": setup_ref, "basis_authority": authority["binding"]}
    comparison_refs = ()
    if publication_mode:
        need(publication_mode == inputs.leaf_commands.RECOMPILE_MODE, "PUBLICATION_MODE")
        raw_source = inputs.read_bound(root, source_ref, limit=inputs.MAX_SOURCE_BYTES)
        parts = inputs.PARTS if inputs._header(raw_source.decode("utf-8-sig"))[0] else ("olean",)
        prefix = ".lake/build/lib/lean/" + subject["target"].replace(".", "/")
        existing = {part: inputs.root_reference(root, root / (prefix + "." + part)) for part in parts}
        policy = inputs.leaf_commands.publication_policy({
            "schema": inputs.leaf_commands.PUBLICATION_SCHEMA, "mode": publication_mode,
            "outputs": existing}, target=subject["target"], parts=parts)
        binding.update(schema=inputs.RECOMPILE_TASK_SCHEMA, publication_policy=policy)
        comparison_refs = inputs.publication_references(binding)
    refs = {ref["path"]: ref for ref in [source_ref, manifest_ref, basis_ref, setup_ref, statement,
                                        *route_refs, *rebound_refs, *comparison_refs, *extra_refs]}
    card = _card(task_id, "LEAF", source_ref["path"], directory, list(refs.values()))
    card.update(certification_inputs=binding, literature_route_ids=route_ids,
        certification_subject={"schema": contracts.SUBJECT_SCHEMA, "asset_id": asset_id,
            "fqns": fqns, "frozen_statement": statement, "source_grade": source_grade},
        independent_verification=source_grade != "TECHNICAL_HELPER",
        deliverable="One exact original P02 leaf with a compact actual type/axioms/dependency receipt.",
        acceptance_condition="Actual kernel, approved axioms/complete parent provenance, required independent S-L and one Main asset settlement; no task-state substitution.",
        next_on_success="Collect the bounded elaborated receipt and pay the independent semantic boundary and Main asset L4.")
    card["read_set"] = sorted(set(card["read_set"] + [contracts.REGISTRY]))
    card["write_set"] += [card["target"], card["target"][:-5] + ".proof.md"]
    contracts.proof_route_sources(card, registry)
    proposal = _proposal(root, directory, card)
    result = {"schema": LEAF_PACKAGE_SCHEMA, "task_id": task_id, "subject": card["certification_subject"],
              "inputs": binding, "admission": proposal, "mathematical_acceptance": False}
    output = {"package": _write_receipt(root, directory + "preparation.json", result), "admission": proposal,
            "task_id": task_id, "transaction_id": "TX-" + task_id.split("-", 3)[3] + "-01",
            "native_execution": False, "mathematical_acceptance": False}
    if rebinding is not None:
        output["source_rebinding"] = rebound_ref
    return output


def prepare_parent_leaf(root, conn, *, task_id, module, parent_asset_id, parent_module,
                        parent_transaction_id, asset_id, fqns, statement_path,
                        source_grade, route_ids):
    """Prepare a normal new module from genuine accepted-parent input evidence."""
    root = inputs.plain(root)
    directory = _directory(task_id, "LEAF")
    need(not scope_guard.static_intent_reason("LAKE_MODULE", module), "ROOT_OR_AGGREGATE")
    source_ref = inputs.root_reference(root, inputs.source_path(root, "LAKE_MODULE", module))
    subject = {"build_kind": "LAKE_MODULE", "target": module, "source": source_ref}
    composed = parent_inputs.compose_parent(root, conn, parent_asset_id=parent_asset_id,
        parent_module=parent_module, parent_transaction_id=parent_transaction_id, target=module)
    _folder(root, directory)
    with inputs.planning_paths._planning_scope():
        basis_ref = _write(root, directory + "basis.json", composed["basis"])
        actual = {"schema": inputs.GRAPH_SCHEMA, "toolchain": composed["basis"]["toolchain"],
                  "basis": basis_ref, "modules": composed["modules"]}
        graph_ref = _write(root, directory + "actual_import_graph.json", actual)
        derived = inputs._expected_inputs(root, build_kind="LAKE_MODULE",
                                         target=module, basis_reference=basis_ref)
        need(derived[0]["source"] == {"location": "repository", **source_ref},
             "PREPARATION_SOURCE_CHANGED")
        composition_ref = _write_receipt(root, directory + "parent_composition.json", {
            **composed["summary"], "source": source_ref, "basis": basis_ref,
            "actual_import_graph": graph_ref})
        evidence = parent_inputs._evidence_refs(root, [*composed["evidence_refs"], composition_ref])
        payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "schema": inputs.AUTHORITY_SCHEMA,
            "build_kind": "LAKE_MODULE", "target": module, "basis": basis_ref,
            "toolchain": actual["toolchain"], "actual_import_graph_ref": graph_ref,
            "actual_import_graph_sha256": hashlib.sha256(inputs.canonical(actual)).hexdigest(),
            "qualified_evidence_refs": evidence}
        qualified_refs = inputs.validate_basis_payload(root, payload, build_kind="LAKE_MODULE",
                                                       target=module, basis_reference=basis_ref)
        binding = _basis_event(conn, payload, composed["row"], root, composed["pass_event"],
                               composition=composed)
        authority = _authority(conn, binding)
        need(authority["payload"] == payload, "NEW_TARGET_AUTHORITY_CHANGED")
        output = _prepare_leaf(root, task_id=task_id, subject=subject, basis_ref=basis_ref,
            authority=authority, qualified_refs=qualified_refs, source_ref=source_ref,
            asset_id=asset_id, fqns=fqns, statement_path=statement_path,
            source_grade=source_grade, route_ids=route_ids, derived_inputs=derived,
            extra_refs=[composition_ref])
    output.update(parent_composition=composition_ref, input_module_count=len(actual["modules"]))
    return output


def cmd_certify_leaf(args):
    """The only production entry is the registered Main coord.py command."""
    if not require_main_actor(args, "CERTIFY_LEAF"):
        return 1
    try:
        root = inputs.plain(Path(args.root))
        need(Path(args.db).resolve() == root / ".coord/state.sqlite", "CANONICAL_MAIN_DATABASE")
        need(not getattr(args, "prior_source_snapshot", "") or args.phase == "prepare-leaf",
             "PRIOR_SOURCE_SNAPSHOT_PHASE")
        need(not getattr(args, "publication_mode", "") or args.phase == "prepare-leaf", "PUBLICATION_MODE_PHASE")
        if args.phase == "prepare-header":
            result = prepare_header(root, task_id=args.task_id, module=args.module, setup_paths=args.setup_paths,
                basis_snapshot=getattr(args, "basis_snapshot", ""),
                reader_toolchain_snapshot=getattr(args, "reader_toolchain_snapshot", ""))
        elif args.phase == "qualify-header":
            with closing(connect(Path(args.db), root)) as conn:
                result = qualify_header(root, conn, package_path=args.package_path, build_id=args.build_id)
        elif args.phase == "prepare-parent-leaf":
            with closing(connect(Path(args.db), root)) as conn:
                result = prepare_parent_leaf(root, conn, task_id=args.task_id, module=args.module,
                    parent_asset_id=args.parent_asset_id, parent_module=args.parent_module,
                    parent_transaction_id=args.parent_transaction_id,
                    asset_id=args.asset_id, fqns=args.fqns, statement_path=args.statement_path,
                    source_grade=args.source_grade, route_ids=args.route_ids)
        elif args.phase == "prepare-leaf":
            with closing(connect_read_only(Path(args.db))) as conn:
                result = prepare_leaf(root, conn, task_id=args.task_id, package_path=args.package_path,
                    basis_authority={"event_id": args.basis_event, "event_sha256": args.basis_event_sha256},
                    asset_id=args.asset_id, fqns=args.fqns, statement_path=args.statement_path,
                    source_grade=args.source_grade, route_ids=args.route_ids,
                    prior_source_snapshot=getattr(args, "prior_source_snapshot", ""),
                    publication_mode=getattr(args, "publication_mode", ""))
        else:
            raise CertificationError("CERTIFY_LEAF:UNKNOWN_PHASE")
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        emit_err("CERTIFY_LEAF_REFUSED=" + str(exc))
        return 1
