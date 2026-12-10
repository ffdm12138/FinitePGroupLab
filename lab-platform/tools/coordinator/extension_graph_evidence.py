"""Extend a registered cumulative kernel proof by a bounded, newly checked pair."""
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path

import asset_cumulative_context_r12 as prior
import asset_math_io as producer
import asset_semantics_v2 as semantics
import basis_inventory as generation

import cumulative_kernel_r12 as kernel
import theorem_tree as bounded
import lineage_evidence as lineage_reads
from basis_inventory import BasisError, canonical_hash, read_json, read_rows


import legacy_native_evidence as legacy_evidence

SPEC_SCHEMA = "CURRENT_REGISTERED_PARENT_EXTENSION_SPECIFICATION_V1"
ENV_SCHEMA = "BASIS_REGISTERED_PARENT_EXTENSION_ENVIRONMENT_V1"
SNAP_SCHEMA = "BASIS_REGISTERED_PARENT_EXTENSION_SNAPSHOT_V1"
PROTECTED_PREFIX = prior.PROTECTED_MAIN + "verified_extensions/"
VALUE_PROGRAM = "8ac6dc46a07902739e608f4827fc1738f6f6a1c8a83e8e780588e4ade734954f"
WIRE_SHA = "d9a79eb944791ece6c3df446524f97893bb0e32bc8ca6ec75661d05b76b4a493"
VALUE_DIR = Path("work/session/R12-20261119/lower-strict-comparison/kernel_delta01")
NORMALIZED_SHA = "3b8a54b28b747c661fd7d6873079d65bdff4c750fe766cb61a46375d93209d75"
FIELDS = ["name", "declaring_module", "declaration_kind", "level_parameters", "type_expr",
          "type_dependencies", "body_dependencies", "dependency_origins", "type_scan_nodes", "body_scan_nodes"]
ORDER_FIELDS = ["type_dependencies", "body_dependencies", "dependency_origins"]


def need(ok, reason):
    if not ok:
        raise BasisError("REGISTERED_PARENT_EXTENSION:" + reason)


def selected(spec):
    return isinstance(spec, dict) and spec.get("schema") == SPEC_SCHEMA






def exact_scopes(all_modules, inherited, observed, root_modules):
    old, new, full = set(inherited), set(observed), set(all_modules)
    need(len(new) == len(observed) == 2 and new == set(root_modules) and bool(old)
         and not old & new and old | new == full and len(full) <= 64, "DISJOINT_COMPLETE_MODULE_PARTITION")


def kernel_values(root, spec, inspector):
    """Verify the reviewed verifier's original successful native execution and both frozen inputs."""
    lineage_reads.io.exact_keys(spec, {"build_id", "source", "wire_reference", "normalized_reference"}, "EXTENSION_VALUE_SPEC")
    with closing(lineage_reads.io._open_db(root)) as db:
        row = db.execute("SELECT * FROM builds WHERE build_id=?", (spec["build_id"],)).fetchone()
        need(row is not None, "VALUE_BUILD_MISSING")
        row = dict(row)
        source = spec["source"]
        need(source["sha256"] == VALUE_PROGRAM and source["path"] == row["validated_target"]
             and lineage_reads.check_ref(root, source) == source and row["source_fingerprint"] == VALUE_PROGRAM
             and row["build_kind"] == "LEAN_FILE" and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED" and row["admission_status"] == "ACCEPTED"
             and row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0, "VALUE_PROGRAM_PRODUCER")
        terminal = legacy_evidence.observe_standard_terminal(root, row, 0)
        events = db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'", (row["build_id"],)).fetchall()
        need(terminal["terminal"] is True and terminal["child_returncode"] == 0 and terminal["resource_quiescence_qualified"]
             and len(events) == 1, "VALUE_NATIVE_TERMINAL")
        event = dict(events[0])
        payload = lineage_reads.io.exact_json(event["payload"])
        need(event["agent"] == "" and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"]
             and payload["kind"] == "BUILD_RESULT" and payload["actual_process_exit_code"] == 0
             and payload["content_key"] == row["content_key"] and payload["resource_lock_released"] is True
             and payload["ordinary_lean_original_wait"] == terminal["original_wait"]
             and payload["resource_observation"] == terminal["resource_observation"], "VALUE_EVENT")
    stdout = lineage_reads.stream_ref(root, root / (".coord/build_exit/" + row["build_id"] + ".stdout"))
    need(stdout["bytes"] <= 4096, "VALUE_OUTPUT_BUDGET")
    meta_path = root / (".coord/build_exit/" + row["build_id"] + ".metadata.json")
    meta = lineage_reads.io.exact_json(meta_path.read_bytes())
    need(meta["stdout"] == stdout and meta["original_wait"] == terminal["original_wait"], "VALUE_STDOUT_BINDING")
    records = list(kernel.record_list(root / stdout["path"], b"FPG_FINAL_LOCAL_DELTA_V1 ", 4096, 4096, stdout["sha256"]))
    need(len(records) == 1, "VALUE_RECORD_COUNT")
    result = records[0]
    need(result["complete"] is True and result["root_count"] == 2 and result["ancestors_rechecked"] == 0
         and result["matches_native_inspector"] == inspector["build_id"] and result["loaded_kernel_trust_level"] == 1025
         and result["frozen_reference_sha256"] == WIRE_SHA and result["original_wrong_reference_sha256"] == NORMALIZED_SHA,
         "VALUE_SCOPE")
    need(source["path"] == (VALUE_DIR / "original_two_values02.lean").as_posix(), "EXECUTED_VALUE_RECIPE_PATH")
    references = []
    for key, name, sha in [("wire_reference", "actual_reference02.json", WIRE_SHA),
                           ("normalized_reference", "actual_reference01.json", NORMALIZED_SHA)]:
        ref = spec[key]
        need(ref["path"] == (VALUE_DIR / name).as_posix() and ref["bytes"] == 40136 and ref["sha256"] == sha,
             "VALUE_REFERENCE_PATH_HASH")
        references.append(kernel.parse(lineage_reads.io.read_ref(root, ref)))
    wire, normalized = references
    raw = lineage_reads.io.read_ref(root, inspector["stdout"])
    observed = [kernel.parse(line.partition(b" ")[2]) for line in raw.splitlines() if line]
    extracted = [{k: row[k] for k in FIELDS} for row in sorted((item for item in observed if "name" in item), key=lambda item: item["name"])]
    need(wire == extracted and len(wire) == len(normalized) == len(result["roots"]) == 2, "VALUE_WIRE_REFERENCE")
    for i, (actual, norm, checked) in enumerate(zip(wire, normalized, result["roots"])):
        need([field for field in FIELDS if actual[field] != norm[field]] == ORDER_FIELDS
             and all(sorted(actual[k]) == sorted(norm[k]) for k in ORDER_FIELDS), "VALUE_REFERENCE_DIFFERENCE")
        expected = {"name": actual["name"], "declaring_module": actual["declaring_module"], "kind": actual["declaration_kind"],
                    "level_parameters": actual["level_parameters"], "type_nodes": actual["type_scan_nodes"],
                    "body_nodes": actual["body_scan_nodes"], "type_edge_count": len(actual["type_dependencies"]),
                    "body_edge_count": len(actual["body_dependencies"]), "distinct_immediate_edges": len(actual["dependency_origins"]),
                    "original_value_kernel_check": True, "wrong_value_decl_type_mismatch": True}
        need(checked == expected and actual["declaration_kind"] == "theorem", "ORIGINAL_AND_WRONG_VALUE:" + actual["name"])
    need(result["actual_reference_field_differences"] == [{"root_index": i, "old_different_fields": ORDER_FIELDS,
          "corrected_different_fields": []} for i in range(2)], "VALUE_FIELD_CONTROLS")
    return {"source": source, "stdout": stdout, "build_id": row["build_id"], "original_wait": terminal["original_wait"],
            "resource_observation": terminal["resource_observation"], "event": {"event_id": event["event_id"],
            "row_sha256": lineage_reads.io.digest(event)}, "roots": result["roots"], "trust_level": 1025,
            "wire_reference": spec["wire_reference"], "normalized_reference": spec["normalized_reference"]}


def archive_graph(root, binding):
    """Re-read the real archive after the signed predecessor has authenticated this exact raw build."""
    refs = binding["original_kernel_stdout"]
    stream = kernel.record_list(root / refs["path"], b"FPG_ANCESTOR_COMPACT_V1 ", 32 << 20, 2 << 20, refs["sha256"])
    modules, nodes, names = {}, {}, {}
    header = footer = None
    for row in stream:
        kind = row["record"]
        need(footer is None, "TRAILING_ARCHIVE_DATA")
        if kind == "header":
            need(header is None and not modules and not nodes, "ARCHIVE_HEADER")
            header = row
        elif kind == "module":
            need(header and row["id"] not in modules, "ARCHIVE_MODULE")
            modules[row["id"]] = row["module"]
        elif kind == "declaration":
            v = row["values"]
            need(len(v) == 17 and len(nodes) < 100000 and v[0] not in nodes and v[3] in modules and v[14] is True
                 and v[16] is True and (v[12] is True and v[15] is True or v[12] is False and v[15] is None), "UNCHECKED_ARCHIVE_ROW")
            pair = (v[1], modules[v[3]])
            need(pair not in names, "DUPLICATE_ARCHIVE_PAIR")
            nodes[v[0]] = (pair, v[5] + v[6] + v[7])
            names[pair] = v[0]
        elif kind == "footer":
            footer = row
        else:
            need(kind == "phase", "UNRECOGNIZED_ARCHIVE_RECORD")
    need(header and header["mode"] == "REPLAY" and header["trust_level"] == 0 and footer and footer["complete"] is True
         and footer["fresh_kernel_replay"] is True and footer["declaration_count"] == len(nodes)
         and footer["module_count"] == len(modules), "ARCHIVE_REPLAY")
    return nodes, names


def closure(nodes, indices):
    seen = set()
    todo = list(indices)
    while todo:
        ix = todo.pop()
        if ix in seen:
            continue
        need(ix in nodes, "MISSING_ARCHIVE_ANCESTOR")
        seen.add(ix)
        todo.extend(nodes[ix][1])
    return {nodes[ix][0] for ix in seen}


def ancestor_join(root, base, direct, roots, parents, old_values, new_rows):
    """Keep archive row identity until every historical edge is followed; collapse only qualified pairs."""
    environment = base["environment"]
    graph = environment["lineage"]["graph_subject"]
    tree = environment["dependency_tree"]
    plan = prior._read_project_record(root, graph["historical_inputs"], 16 << 20)
    base_delta = {(n, value["module"]) for n, value in graph["delta"].items()}
    base_roots = {(n, environment["declarations"][n]["declaring_module"]) for n in tree["requested_roots"]}
    need(base_roots <= direct, "INHERITED_CLOSURE_NOT_REACHED_BY_NEW_ROOTS")
    old, archives, cuts = set(), {}, {}
    for asset, binding in sorted(graph["historical_archives"].items()):
        nodes, index = archive_graph(root, binding)
        targets = []
        for name, (owner, build, row, mod) in plan["anchors"].items():
            if owner == asset:
                need(build == binding["build_id"] and index.get((name, mod)) == row, "WRONG_INHERITED_CUTOFF")
                targets.append(row)
        inherited = closure(nodes, targets)
        need(len(inherited) == plan["selected"][asset]["transitive_declarations"], "INHERITED_ARCHIVE_COUNT")
        old.update(inherited)
        if asset in old_values:
            archive = old_values[asset]
            archive_tree = archive["environment"]["dependency_tree"]
            need(parents[asset]["acceptance"] == binding["acceptance"] and parents[asset]["environment"] == binding["environment"]
                 and archive_tree["required_declarations_sha256"] == binding["registered_graph_sha256"], "UNSIGNED_DIRECT_ARCHIVE")
            archive_roots = {(n, archive["environment"]["declarations"][n]["declaring_module"]) for n in archive_tree["requested_roots"]}
            need(closure(nodes, [index[k] for k in archive_roots]) == set(index)
                 and len(index) == archive_tree["required_declaration_count"], "INCOMPLETE_REGISTERED_GRAPH")
            archives[asset] = (nodes, index)
    need(len(old) == tree["historical_empty_kernel_ancestors"] == plan["distinct_declarations"]
         and len(base_delta) == tree["loaded_kernel_checked_delta"] and not old & base_delta
         and len(old | base_delta) == tree["required_declaration_count"], "INHERITED_ASSURANCE_PARTITION")
    base_pairs = old | base_delta
    extra, rows_by_archive = set(), {}
    for key in sorted(direct - base_pairs):
        options = [(a, ix[key]) for a, (_, ix) in archives.items() if key in ix]
        need(bool(options), "UNPAID_OR_WRONG_ORIGIN:" + str(key))
        # A repeated historical cut must have identical transitive qualified nodes.
        selected = None
        for asset, ix in options:
            nodes = archives[asset][0]
            part = closure(nodes, [ix])
            need(selected is None or selected == part, "INCONSISTENT_ARCHIVAL_ANCESTRY:" + str(key))
            selected = part
            rows_by_archive.setdefault(asset, set()).update(part - base_pairs)
        extra.update(selected - base_pairs)
        cuts[key] = [{"asset": a, "row": i} for a, i in options]
    # Every claimed *direct* archive is necessary: at least one cut exclusively selects it.
    need({v[0]["asset"] for v in cuts.values() if len(v) == 1} == set(old_values), "SUPRANUMERARY_DIRECT_PARENT")
    new = {(n, row["declaring_module"]) for n, row in new_rows.items()}
    need(not new & (extra | base_pairs) and {n for n, _ in new} == roots, "NEW_DECLARATION_COLLISION")
    subject = {"prior_empty": len(old), "prior_loaded": len(base_delta), "additional_historical_empty": len(extra),
               "new_loaded": len(new), "total": len(base_pairs | extra | new)}
    cut_rows = [{"name": n, "module": m, "witnesses": cuts[n, m]} for n, m in sorted(cuts)]
    return subject, sorted(base_pairs | extra | new), sorted(extra), cut_rows, rows_by_archive, plan


def historical_inputs(root, old_values, rows_by_archive, plan):
    previous = plan["files"]
    extra_files, input_refs, sources = {}, {}, set()
    seen = {}
    for asset, pairs in sorted(rows_by_archive.items()):
        ancestor = old_values[asset]["environment"]["lineage"]
        ref = ancestor["kernel_input_observation"]
        original = lineage_reads.protected_json(root, ref)
        input_refs[asset] = ref
        for module in sorted({m for _, m in pairs}):
            src = original["module_sources"].get(module)
            facets = original["artifacts_by_module"].get(module)
            need(src is not None and facets and any(r["path"].endswith(".olean") for r in facets), "MISSING_DEFINING_INPUTS:" + module)
            for recorded in [src, *facets]:
                path = Path(recorded["path"])
                absolute = path if path.is_absolute() else root / path
                key = str(absolute.resolve())
                signature = [recorded["sha256"], recorded["bytes"]]
                need(seen.setdefault(key, signature) == signature, "CONFLICTING_ARCHIVE_INPUT:" + module)
                if key in previous:
                    need(previous[key] == signature, "MISMATCH_WITH_REGISTERED_PARENT_INPUT:" + module)
                elif key not in extra_files:
                    actual = lineage_reads.stream_ref(root, absolute)
                    need([actual["sha256"], actual["bytes"]] == signature, "CHANGED_ADDITIONAL_INPUT:" + module)
                    extra_files[key] = actual
            if not Path(src["path"]).is_absolute():
                sources.add(src["path"])
    return input_refs, [extra_files[k] for k in sorted(extra_files)], sources


def verify_new_dag(rows):
    visiting, finished = set(), set()
    def visit(name):
        need(name not in visiting, "CYCLIC_CURRENT_DECLARATIONS")
        if name in finished:
            return
        visiting.add(name)
        for nxt, origin in rows[name]["dependency_origins"]:
            if nxt in rows:
                need(rows[nxt]["declaring_module"] == origin, "WRONG_CURRENT_DEPENDENCY_MODULE")
                visit(nxt)
        visiting.remove(name)
        finished.add(name)
    for name in rows:
        visit(name)


def qualified_pair_rows(pairs):
    """Represent qualified identities in the persisted JSON array type at construction."""
    return [[name, module] for name, module in sorted(pairs)]


def current_graph(root, contract, spec, parents, base, old_values):
    descriptor = producer.descriptor(contract)
    need(canonical_hash(descriptor) == spec["producer_descriptor_sha256"], "WRONG_PRODUCER_DESCRIPTOR")
    history = lineage_reads.historical_producer(root, lineage_reads.protected_json(root, descriptor["historical_anchor"]))
    local = producer.current_local(root, contract, history)
    oldenv = base["environment"]
    delta_spec = spec["inspection"]
    exact_scopes(local["scope"], oldenv["modules"], delta_spec["scope"], contract["modules"])
    need(delta_spec["limits"] == generation.bounded_policy(contract)["limits"], "WRONG_DELTA_LIMITS")
    observation = lineage_reads.actual_inspection(root, contract, delta_spec, {"scope": delta_spec["scope"]})
    native = observation["observation"]
    roots = set(contract["declarations"]) | set(contract["critical_declarations"])
    need(set(native["declarations"]) == roots and len(roots) == 2 and all(
         native["declarations"][n]["declaring_module"] == descriptor["declaration_origins"][n] for n in roots),
         "UNEXPECTED_LOCAL_DECLARATION_OR_ORIGIN")
    values = kernel_values(root, spec["values"], observation)
    sources = {m: dict(module=m, **lineage_reads.stream_ref(root, root / item["path"])) for m, item in local["modules"].items()}
    for m in oldenv["modules"]:
        need(oldenv["current_local_sources"][m] == sources[m], "INHERITED_CURRENT_SOURCE:" + m)
    prior_producers = oldenv["lineage"]["current_local_producers"]
    need({m: p for m, p in local["current_producers"].items() if m in oldenv["modules"]} == prior_producers,
         "INHERITED_REAL_PRODUCERS_CHANGED")
    need(local["artifact_reuse"] == oldenv["lineage"]["local_artifact_reuse"], "INHERITED_ARTIFACT_REUSE_CHANGED")
    declarations = dict(oldenv["declarations"])
    new_rows = {}
    direct = set()
    for n, row in native["declarations"].items():
        need(n not in declarations and row["body_status"] == "PRESENT" and set(row["axioms"]) <= semantics.STANDARD_AXIOMS,
             "UNCHECKED_OR_DUPLICATE_NEW_ROW")
        new_rows[n] = dict(row, body_artifact_identity=bounded.bind_body_identity(row, local["artifacts"][row["declaring_module"]]))
        for parent, module in row["dependency_origins"]:
            if parent in roots:
                need(native["declarations"][parent]["declaring_module"] == module and parent != n, "WRONG_NEW_EDGE_ORIGIN")
            else:
                direct.add((parent, module))
    verify_new_dag(new_rows)
    declarations.update(new_rows)
    modules = dict(oldenv["modules"], **native["modules"])
    for n, row in declarations.items():
        if n not in new_rows and row["body_status"] == "PRESENT":
            need(bounded.bind_body_identity(row, local["artifacts"][row["declaring_module"]]) == row["body_artifact_identity"],
                 "INHERITED_BODY_ARTIFACT_CHANGED:" + n)
    required = lineage_reads._required_local_names({"declarations": declarations}, sorted(roots))
    need(set(required) == set(declarations), "PROJECT_ROWS_OUTSIDE_ACTUAL_CLOSURE")
    subject, pairs, extra, cuts, by_archive, plan = ancestor_join(root, base, direct, roots, parents, old_values, new_rows)
    refs, additional_files, more_sources = historical_inputs(root, old_values, by_archive, plan)
    earlier = oldenv["lineage"]["dependency_applicability"]["observation"]
    earlier_sources = {Path(p).relative_to(root).as_posix() for p in plan["files"]
                       if p.endswith(".lean") and Path(p).is_relative_to(root)}
    eligibility = lineage_reads.dependency_applicability(root, earlier, earlier_sources | more_sources)
    graph = {"parents": parents, "prior_graph_sha256": oldenv["dependency_tree"]["required_declarations_sha256"],
             "prior_observation": oldenv["inspection"], "new_observation": {k: observation[k] for k in ("build_id","source","stdout","event")},
             "checked_original_values": values, "new_cutoffs": cuts, "additional_rows": qualified_pair_rows(extra),
             "historical_source_observations": refs, "additional_files": additional_files, "assurance_partition": subject,
             "qualified_pair_sha256": canonical_hash(pairs), "direct_external_edges": qualified_pair_rows(direct)}
    return local, history, sources, declarations, modules, required, observation, eligibility, graph, subject, pairs
