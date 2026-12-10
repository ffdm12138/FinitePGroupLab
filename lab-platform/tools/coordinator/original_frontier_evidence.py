"""Reconstruct a bounded original-value frontier on independently registered empty-kernel graphs."""
from protected_math_records import original_need as need
from contextlib import closing
import hashlib
import json
from pathlib import Path
from typing import NamedTuple

import asset_cumulative_context_r12 as protected
import extension_graph_evidence as archive
import asset_math_io as producer
import asset_semantics_v2 as semantics
from basis_inventory import BasisError, canonical_hash, read_json, read_rows
import basis_inventory as generation

import cumulative_kernel_r12 as wire
import theorem_tree as bounded
import lineage_evidence as lineage_reads

import legacy_native_evidence as legacy_evidence
import build_records

SPEC_SCHEMA = "CURRENT_ORIGINAL_FRONTIER_SPECIFICATION_V1"
ENV_SCHEMA = "BASIS_ORIGINAL_FRONTIER_ENVIRONMENT_V1"
SNAP_SCHEMA = "BASIS_ORIGINAL_FRONTIER_SNAPSHOT_V1"
PROTECTED_PREFIX = protected.PROTECTED_MAIN + "verified_original_frontiers/"
# Only a reviewed native program may interpret original values or certify negative controls.
DIR = "work/session/R12-20261119/"
PROBE = {"path": DIR + "section8-original-kernel-delta/section8_original_delta01.lean", "bytes": 26349,
         "sha256": "45ef840d5d11ca321b4cc617ab2cbc51415ba33e874ad6f28087feda3809ea66"}
REFERENCE = {"path": DIR + "main/section8_differential_kernel_candidate01/eleven_original_wire.json", "bytes": 162212,
             "sha256": "a35206b9919d27f5cb01767a0a952f6d2323692248a8418be099cac58db2f710"}
INDEX = {"path": DIR + "self-lower-kernel-center/run02/mathlib_delta_candidate_cutoffs02.tsv", "bytes": 2464816,
         "sha256": "47ec7956116a369b3989ee7ab951ca3be9ca63fb4af9537519a2985963b719c1"}
PROBE_BUILD = "B-20261119T115617Z-ba9d6f72"
OBSERVER_BUILD = "B-20261119T070442Z-a2e18827"
NATIVE_STDOUT = {"path": ".coord/build_exit/" + PROBE_BUILD + ".stdout", "bytes": 56642,
                 "sha256": "28a408615ec83320ab03aa327f05716d900a64c5434c4c5bfdb288a8ed6ea0e4"}
OBSERVER_STDOUT = {"path": ".coord/build_exit/" + OBSERVER_BUILD + ".stdout", "bytes": 202654,
                   "sha256": "55e5d14c5f11df9afe6e773cde2280947886d09c29f230302cec76043b5bc09b"}
DEF_DAG = "5dfbc33088a6c634f160a1bfbe5b5481d3adcccd2ec81f07c14c3a325e079a55"



class OriginalProgram(NamedTuple):
    probe: dict
    build: str
    reference: dict
    index: dict
    observer: str
    observer_stdout: dict
    stdout: dict
    prefix: bytes
    root_count: int
    node_limit: int
    definition_digest: str | None
    external_definitions: frozenset[tuple[str, str]]


SECTION8 = OriginalProgram(PROBE, PROBE_BUILD, REFERENCE, INDEX, OBSERVER_BUILD, OBSERVER_STDOUT,
    NATIVE_STDOUT, b"FPG_SECTION8_ORIGINAL_DELTA_V1 ", 11, 96, DEF_DAG, frozenset())
R0_INDEX = dict(INDEX, path=DIR + "section9-original-kernel-delta/signed_archive_candidates01.tsv")
R0 = OriginalProgram(
    {"path": DIR + "r0-center-original-kernel/r0_center_original_kernel02.lean", "bytes": 13983,
     "sha256": "df8c07ec22b0780eeb315b834420c9676dc5380a390e4ac45ad54050d1fa1a25"},
    "B-20261119T135958Z-83443160", {"path": DIR + "main/r0_original_center_delta_candidate01/original_wire01.json",
    "bytes": 21372, "sha256": "e726dc9ca4ef86dbbac2fa59d0a5a01b20610520f98b83cb56cffb7335428d15"},
    R0_INDEX, "B-20261119T121608Z-cc534d36",
    {"path": ".coord/build_exit/B-20261119T121608Z-cc534d36.stdout", "bytes": 28634,
     "sha256": "a77d2afafdb63e0386f8bca9f60c5b7e9c43b23f92e3b675c1857e45e79ac627"},
    {"path": ".coord/build_exit/B-20261119T135958Z-83443160.stdout", "bytes": 37546,
     "sha256": "a95f0707fa9d3253d52d00734d0e55397189fc3cf4ae0b0647cd20b8e89d1c81"},
    b"FPG_R0_CENTER_ORIGINAL_DELTA_V1 ", 2, 24, None,
    frozenset({
        ("Group.conjugatesOfSet", "Mathlib.Algebra.Group.Subgroup.Basic"),
        ("Subgroup.normalClosure", "Mathlib.Algebra.Group.Subgroup.Basic"),
        ("_private.Mathlib.Algebra.Group.Conj.0.IsConj.trans.match_1_1", "Mathlib.Algebra.Group.Conj"),
        ("conjugatesOf", "Mathlib.Algebra.Group.Conj"),
    }),
)
PROGRAMS = {"R12-P02-SELF-QUOTIENT-COMPLEMENT": SECTION8, "R12-P02-R0-CENTER-OUTSIDE-FRATTINI": R0}


def actual_values(root, specification, program=SECTION8):
    lineage_reads.io.exact_keys(specification, {"source", "build_id"}, "ORIGINAL_FRONTIER_VALUE_SPEC")
    need(specification == {"source": program.probe, "build_id": program.build}, "UNREVIEWED_NATIVE_PROGRAM")
    lineage_reads.check_ref(root, program.probe)
    with closing(lineage_reads.io._open_db(root)) as db:
        found = db.execute("SELECT * FROM builds WHERE build_id=?", (program.build,)).fetchone()
        need(found is not None, "NATIVE_BUILD_MISSING")
        row = dict(found)
        need(row["validated_target"] == program.probe["path"] and row["source_fingerprint"] == program.probe["sha256"]
             and row["build_kind"] == "LEAN_FILE" and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED" and row["admission_status"] == "ACCEPTED"
             and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == row["tokens"] == 0,
             "NATIVE_BUILD_ORIGIN")
        if program is R0 or program.prefix.startswith(b"FPG_SECTION9_"):
            need(not build_records._execution_guard_request_provenance(db, root, row), "NATIVE_REQUEST_OR_GRANT")
        terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
        events = db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'", (program.build,)).fetchall()
        need(len(events) == 1 and terminal["terminal"] is True and terminal["child_returncode"] == 0
             and terminal["resource_quiescence_qualified"] is True, "NATIVE_TERMINAL")
        event = dict(events[0])
        payload = lineage_reads.io.exact_json(event["payload"])
        need(event["agent"] == "" and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
             and payload["kind"] == "BUILD_RESULT" and payload["actual_process_exit_code"] == 0
             and payload["content_key"] == row["content_key"] and payload["resource_lock_released"] is True
             and payload["resource_quiescence_qualified"] is True and payload["ordinary_lean_original_wait"] == terminal["original_wait"]
             and payload["resource_observation"] == terminal["resource_observation"], "NATIVE_GRANT_OR_WAIT")
    prefix = root / ".coord/build_exit" / program.build
    stdout = lineage_reads.stream_ref(root, prefix.with_suffix(".stdout"))
    meta = lineage_reads.io.exact_json(prefix.with_suffix(".metadata.json").read_bytes())
    need(meta["stdout"] == stdout == program.stdout and meta["original_wait"] == terminal["original_wait"], "NATIVE_OUTPUT_BINDING")
    records = list(wire.record_list(root / stdout["path"], program.prefix,
                                    524288, 524288, stdout["sha256"]))
    need(len(records) == 1, "NATIVE_RECORD_COUNT")
    receipt = {"build_id": program.build, "source": program.probe, "stdout": stdout, "original_wait": terminal["original_wait"],
                        "resource_observation": terminal["resource_observation"], "event": {"event_id": event["event_id"],
                        "row_sha256": lineage_reads.io.digest(event)}, "loaded_kernel_trust_level": 1025,
                        "wire_reference": program.reference, "candidate_cutoffs": program.index}
    if program.definition_digest is not None:
        receipt["complete_definition_dag_sha256"] = program.definition_digest
    return records[0], receipt


def original_rows(root, observed, program=SECTION8):
    """Preserve the original observer's array order before its public decoder sorts fields."""
    need(observed["build_id"] == program.observer and observed["stdout"] == program.observer_stdout, "WRONG_ORIGINAL_OBSERVER")
    data = lineage_reads.io.read_ref(root, observed["stdout"])
    original = [wire.parse(line.partition(b" ")[2]) for line in data.splitlines() if line.startswith(b"FPG_BOUNDED_DECL_V2 ")]
    reference = wire.parse(lineage_reads.io.read_ref(root, program.reference))
    # The R0 program includes a null definition expression for each theorem;
    # the earlier Section 8 reference binds its single definition separately.
    fields = [*archive.FIELDS, "definition_expr"] if program is R0 else archive.FIELDS
    need(reference == [{k: row[k] for k in fields} for row in original], "ORIGINAL_ORDERED_REFERENCE")
    definitions = [row for row in original if row["declaration_kind"] == "definition"]
    need(all(row["definition_expr"] is None for row in original if row not in definitions), "EXPORTED_THEOREM_DEFINITION_DAG")
    if program.definition_digest is None:
        need(not definitions and all(row["declaration_kind"] == "theorem" for row in original), "UNEXPECTED_ROOT_DEFINITION")
    else:
        need(len(definitions) == 1, "EXPORTED_DEFINITION_SET")
        encoded = json.dumps(definitions[0]["definition_expr"], ensure_ascii=False, separators=(",", ":")).encode()
        need(hashlib.sha256(encoded).hexdigest() == program.definition_digest, "OBSERVED_COMPLETE_DEFINITION_DAG")
    index = set(lineage_reads.io.read_ref(root, program.index).decode("utf8").splitlines())
    need(len(index) == 37084, "CANDIDATE_LOCATOR_CARDINALITY")
    return original, index


def native_graph(raw, original, candidates, program=SECTION8):
    """Check original edge occurrence, ownership and reachability independently of any worker summary."""
    dag_field = "original_safe_definition_dag_matched" if program.definition_digest is not None else "original_safe_definition_dags_matched"
    additional = set()
    if program is R0:
        additional.add("deferred_external_frontier")
        need(raw.get("deferred_external_frontier") == [], "UNPAID_DEFERRED_FRONTIER")
    lineage_reads.io.exact_keys(raw, additional | {"roots", "checked_or_open", "all_roots_seen", "unresolved", "empty_kernel_replay",
                                "loaded_kernel_trust_level", "historical_cutoffs_require_separate_authentication",
                                dag_field, "reference_sha256", "candidate_cutoffs_sha256"},
                          "ORIGINAL_FRONTIER_NATIVE_RECORD")
    names = [r["name"] for r in original]
    roots = set(names)
    need(len(names) == len(roots) == program.root_count and raw["roots"] == names and raw["all_roots_seen"] is True
         and raw["unresolved"] == [] and raw["empty_kernel_replay"] is False and raw["loaded_kernel_trust_level"] == 1025
         and raw["historical_cutoffs_require_separate_authentication"] is True and raw[dag_field] is True
         and raw["reference_sha256"] == program.reference["sha256"] and raw["candidate_cutoffs_sha256"] == program.index["sha256"], "NATIVE_ASSURANCE")
    rows = {r["name"]: r for r in raw["checked_or_open"]}
    need(roots <= rows.keys() and len(rows) == len(raw["checked_or_open"]) <= program.node_limit, "NATIVE_NODE_SET")
    refs = {r["name"]: r for r in original}
    direct, owners, dag = set(), {}, {}
    for name, row in rows.items():
        lineage_reads.io.exact_keys(row, {"name", "module", "kind", "status", "wrong_value_decl_type_mismatch", "type_nodes", "body_nodes", "edges"}, "ORIGINAL_FRONTIER_VALUE_ROW")
        origin = row["module"]
        expected_kind = "definition" if (name, origin) in program.external_definitions else "theorem"
        need(isinstance(name, str) and name and isinstance(origin, str) and origin
             and row["status"] == "ORIGINAL_VALUE_KERNEL_CHECKED" and row["kind"] in {"theorem", "definition"}
             and row["wrong_value_decl_type_mismatch"] is True and all(type(row[k]) is int and 0 < row[k] <= 65536 for k in ("type_nodes", "body_nodes"))
             and (name in roots or (row["kind"] == expected_kind
                                     and name + "\t" + origin not in candidates)), "UNCHECKED_VALUE:" + name)
        edges = row["edges"]
        need(isinstance(edges, list) and len(edges) <= 512, "EDGE_BUDGET")
        typed, body, deps = set(), set(), set()
        for edge in edges:
            need(isinstance(edge, list) and len(edge) == 4, "EDGE_LAYOUT")
            child, module, in_type, in_body = edge
            need(isinstance(child, str) and child and isinstance(module, str) and module and child != name
                 and child not in deps and owners.setdefault(child, module) == module and type(in_type) is bool
                 and type(in_body) is bool and (in_type or in_body), "WRONG_EDGE_ORIGIN_OR_OCCURRENCE")
            deps.add(child)
            if in_type:
                typed.add(child)
            if in_body:
                body.add(child)
            if child in rows:
                need(rows[child]["module"] == module, "INCORRECT_INTERNAL_OWNER")
            else:
                need(child + "\t" + module in candidates, "OPEN_UNTRACED_EDGE:" + child)
                direct.add((child, module))
        dag[name] = {n for n in deps if n in rows}
        if name in roots:
            r = refs[name]
            need((r["declaring_module"], r["declaration_kind"], r["type_scan_nodes"], r["body_scan_nodes"]) ==
                 (origin, row["kind"], row["type_nodes"], row["body_nodes"]) and set(r["type_dependencies"]) == typed
                 and set(r["body_dependencies"]) == body and {(n, owners[n]) for n in deps} == {tuple(x) for x in r["dependency_origins"]}, "NATIVE_ROOT_WIRE:" + name)
    from graphlib import CycleError, TopologicalSorter
    try:
        list(TopologicalSorter(dag).static_order())
    except CycleError as exc:
        raise BasisError("ORIGINAL_FRONTIER:CYCLIC_ORIGINAL_VALUES") from exc
    todo, reached = list(roots), set()
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo.extend(dag[name])
    need(reached == rows.keys(), "UNREACHABLE_OR_EXTRA_NATIVE_VALUES")
    return rows, direct




def reconstruct_cutoffs(direct, graphs, new_nodes):
    """Select a concrete signed replay row per cutoff and compare edges on overlapping signed subgraphs."""
    choices, selected_rows = [], {a: [] for a in graphs}
    exclusive = set()
    for key in sorted(direct):
        eligible = sorted((len(index), asset, index[key]) for asset, (_, index) in graphs.items() if key in index)
        need(eligible, "UNPAID_SIGNED_CUTOFF:" + str(key))
        _, asset, row_id = eligible[0]
        if len(eligible) == 1:
            exclusive.add(asset)
        selected_rows[asset].append(row_id)
        choices.append({"name": key[0], "module": key[1], "asset": asset, "row": row_id})
    need(exclusive == set(graphs), "UNNECESSARY_SIGNED_PREDECESSOR")
    selected_pairs = {asset: archive.closure(graphs[asset][0], rows) for asset, rows in selected_rows.items()}
    paid = set().union(*selected_pairs.values())
    need(not paid.intersection(new_nodes), "HISTORICAL_AND_NEW_COLLISION")
    name_map = {}
    for name, module in paid | new_nodes:
        need(name_map.setdefault(name, module) == module, "CONFLICTING_GLOBAL_DECLARATION_ORIGIN:" + name)
    for key in paid:
        children = None
        for nodes, index in graphs.values():
            if key in index:
                edges = {nodes[ix][0] for ix in nodes[index[key]][1]}
                need((children is None or edges == children) and edges <= paid, "ARCHIVE_EDGE_CONFLICT:" + key[0])
                children = edges
    return paid, choices, selected_pairs


def current_replay_files(root, expected):
    """Compare every reconstructed replay signature with its current file."""
    files = []
    for path, signature in sorted(expected.items(), key=lambda item: str(item[0])):
        actual = lineage_reads.stream_ref(root, path)
        need([actual["sha256"], actual["bytes"]] == signature, "CURRENT_REPLAY_INPUT_CHANGED:" + str(path))
        files.append(actual)
    return files


def live_inputs(root, envelopes, bindings, by_asset):
    expected, sources, heads = {}, set(), {}
    for asset, pairs in by_asset.items():
        binding = bindings[asset]
        before = lineage_reads.protected_json(root, binding["before"])
        after = lineage_reads.protected_json(root, binding["after"])
        need(before["packages"] == after["packages"], "HISTORICAL_PACKAGE_CHANGED")
        for pkg, info in after["packages"].items():
            need(not info["applicable_dirty"] and info["head"] == info["locked_revision"]
                 and heads.setdefault(pkg, info["head"]) == info["head"], "HISTORICAL_PIN_MISMATCH:" + pkg)
        needed = []
        for field in ("root_inputs", "toolchain_artifacts"):
            need(after[field] == before[field] and after[field], "MISSING_REPLAY_CONTROL_VECTOR")
            needed.extend(after[field])
        for module in sorted({module for _, module in pairs}):
            src = after["module_sources"].get(module)
            parts = after["artifacts_by_module"].get(module)
            need(src and src == before["module_sources"].get(module) and parts and parts == before["artifacts_by_module"].get(module)
                 and any(r["path"].endswith(".olean") for r in parts), "UNSTABLE_REPLAY_DEFINING_INPUT:" + module)
            needed.extend([src, *parts])
            if not Path(src["path"]).is_absolute():
                sources.add(src["path"])
        for ref in needed:
            path = (root / ref["path"]).resolve()
            signature = [ref["sha256"], ref["bytes"]]
            need(expected.setdefault(path, signature) == signature, "DIVERGENT_REPLAY_INPUT:" + str(path))
    files = current_replay_files(root, expected)
    selected = envelopes[sorted(envelopes)[0]]["environment"]["lineage"]["dependency_applicability"]["observation"]
    applicable = lineage_reads.dependency_applicability(root, selected, sources)
    packages = {path.split("/")[2] for path in sources if path.startswith(".lake/packages/")}
    for pkg in packages:
        need(pkg in heads and pkg in applicable["packages"] and applicable["packages"][pkg]["head"] == heads[pkg]
             and applicable["packages"][pkg]["lock"]["rev"] == heads[pkg], "CURRENT_HISTORICAL_PIN_MISMATCH:" + pkg)
    return files, applicable


def local_rows(root, contract, spec, envelopes, local, observation, paid, native_nodes):
    roots = spec["inspection"]["exports"]
    native = observation["observation"]
    observed, old = set(native["modules"]), set(local["scope"]) - set(native["modules"])
    archive.exact_scopes(local["scope"], old, spec["inspection"]["scope"], contract["modules"])
    need(observed == set(spec["inspection"]["scope"]), "OBSERVED_MODULE_SCOPE")
    sources = {m: dict(module=m, **lineage_reads.stream_ref(root, root / v["path"])) for m, v in local["modules"].items()}
    modules, rows = {}, {}
    for envelope in envelopes.values():
        env = envelope["environment"]
        for module in old.intersection(env["modules"]):
            need(env["current_local_sources"][module] == sources[module]
                 and modules.setdefault(module, env["modules"][module]) == env["modules"][module], "INHERITED_MODULE_CONFLICT:" + module)
            old_producer = env["lineage"].get("current_local_producers", {}).get(module)
            if old_producer is not None:
                need(local["current_producers"].get(module) == old_producer, "INHERITED_PRODUCER_CHANGED:" + module)
        for n, row in env["declarations"].items():
            if row["declaring_module"] in old:
                need(rows.setdefault(n, row) == row, "INHERITED_DECLARATION_CONFLICT:" + n)
    need(set(modules) == old and not set(rows).intersection(native["declarations"]), "INCOMPLETE_OR_OVERLAPPING_MODULE_TABLE")
    modules.update(native["modules"])
    for n, row in native["declarations"].items():
        need(row["body_status"] == "PRESENT" and row["declaring_module"] in observed, "MISSING_CURRENT_LOCAL_BODY")
        rows[n] = dict(row, body_artifact_identity=bounded.bind_body_identity(row, local["artifacts"][row["declaring_module"]]))
    declared_origins = producer.descriptor(contract)["declaration_origins"]
    need(set(roots) == set(declared_origins) and all(rows[n]["declaring_module"] == declared_origins[n] for n in roots), "EXPORT_ORIGIN")
    required = lineage_reads._required_local_names({"declarations": rows}, roots)
    local_pairs = {(n, rows[n]["declaring_module"]) for n in required}
    need(local_pairs == {(n, m) for n, m in paid | native_nodes if m in modules}
         and set(native["declarations"]) <= set(required), "LOCAL_TYPED_AND_PAID_CLOSURES_DIFFER")
    for n in required:
        row = rows[n]
        need(set(row["axioms"]) <= semantics.STANDARD_AXIOMS, "UNSUPPORTED_LOCAL_AXIOM:" + n)
        for parent, module in row["dependency_origins"]:
            need(module not in modules or (parent, module) in local_pairs, "MISSING_LOCAL_PARENT_ORIGIN:" + n)
        if row["body_status"] == "PRESENT":
            need(row["body_artifact_identity"] == bounded.bind_body_identity(row, local["artifacts"][row["declaring_module"]]),
                 "CURRENT_BODY_IDENTITY_CHANGED:" + n)
    return sources, modules, {n: rows[n] for n in required}, sorted(set(rows) - set(required))
