"""Select the five pinned LongExactSequence inputs for one registered project child."""
from datetime import datetime
from pathlib import Path
import hashlib
import os
import re

import theorem_tree_leaf as leaf
import scoped_parent_union_r12 as union

MODULE = "FinitePGroups.FrontierR4.PGroupRegularDegreeTwoBound"
PARENT = "FinitePGroups.FrontierR4.PGroupBalancedRegularSquare"
LIBRARY = "Mathlib.RepresentationTheory.Homological.GroupCohomology.LongExactSequence"
WITNESS_MODULE = "FinitePGroups.FrontierR4.PGroupOriginalZeroCoefficientCentralizer"
B1 = "B-20261120T211740Z-b03187c1"
PARENT_BUILD = "B-20261120T015656Z-677f67c6"
WITNESS = "B-20261120T185147Z-64a5cfc4"
SOURCE = "64e8ff18790dd70224d158fa39d0676d883fd2bbd3dcd4bca0e09f7b82f5de9f"
REVISION = "de5ce8a9a66a4aa68a9bdbb35b63a06d34d9ca11"
SCHEMA = "SINGLE_PROJECT_PARENT_AND_PINNED_LONG_EXACT_SEQUENCE_V1"
DERIVATION = "ONE_PROJECT_PARENT_PLUS_FIVE_LIBRARY_MODULES_V1"
FACETS = (".olean", ".olean.server", ".olean.private", ".ir.sig", ".ir")
SETUP = {"derivation":"ONE_PROJECT_PARENT_PLUS_FIVE_LIBRARY_MODULES_V1","bytes":1604515,"sha256":"89fcba73ec7560a7a1ae1c8e649a71c72e76e2c2602594394cf0e898289f6ab6"}
ADDED = tuple(["Mathlib.Algebra.Homology.HomologicalComplexAbelian","Mathlib.Algebra.Homology.HomologySequenceLemmas","Mathlib.CategoryTheory.Abelian.DiagramLemmas.Four","Mathlib.RepresentationTheory.Homological.GroupCohomology.Functoriality","Mathlib.RepresentationTheory.Homological.GroupCohomology.LongExactSequence"])
FRONTIER = set(["Mathlib.Algebra.Homology.Additive","Mathlib.Algebra.Homology.ConcreteCategory","Mathlib.Algebra.Homology.ExactSequence","Mathlib.Algebra.Homology.HomologicalComplexLimits","Mathlib.Algebra.Homology.HomologySequence","Mathlib.Algebra.Homology.QuasiIso","Mathlib.Algebra.Homology.ShortComplex.ExactFunctor","Mathlib.Algebra.Homology.ShortComplex.ShortExact","Mathlib.CategoryTheory.Abelian.Refinements","Mathlib.RepresentationTheory.Homological.GroupCohomology.Basic","Mathlib.RepresentationTheory.Homological.GroupCohomology.LowDegree"])
REFS = {
    "inventory": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/five_fixed_library_sources_and_native_facets01.json",
        "bytes": 12441,
        "sha256": "c1437c2d415f28662b5541d8786af92443a17f2b37837959914433e5e06bc7b0"
    },
    "replay": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/g1_paid_60736_original_replay01.stdout.json",
        "bytes": 26983,
        "sha256": "4f143e0ff19d0be5326a358e392c07f17e2d1749f2c141923560b4129e56fe7f"
    },
    "wait": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/g1_paid_60736_original_replay01.wait.json",
        "bytes": 593,
        "sha256": "e48c7e405c6c0d60ab123ecaaef5945eadce5ca04725a08cdd5f1882c050b83b"
    },
    "graph": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/bounded_long_exact_native_direct_import_difference01.json",
        "bytes": 5147,
        "sha256": "338401b934a5c3dbb1348a1fafbb9dc36b7a3ad920d1d96d2e8aedb368f9ef8c"
    },
    "start": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/g1_paid_60736_original_replay01.start.json",
        "bytes": 280,
        "sha256": "e1c06e8ba5e0c5a38d9b825d3a7d68d8e42871e362cbadfb590d40717f8e48eb"
    },
    "program": {
        "path": "work/session/R12-20261119/original-quotient-differential-and-degree-two/observe_paid_60736_library_members01.py",
        "bytes": 8895,
        "sha256": "bda3f71281169ca728e87c1ab5d736b45ea3d51f9526da1b7ff233abe547ed0b"
    },
    "output": {
        "path": ".coord/build_exit/B-20261120T185147Z-64a5cfc4.module.outputs.json",
        "bytes": 2549,
        "sha256": "ca5e7b57d5f32428387a6d8eeadf5b7b8273aa27045d7b0156c2cb29482175c9"
    },
    "meta": {
        "path": ".coord/build_exit/B-20261120T185147Z-64a5cfc4.metadata.json",
        "bytes": 10924,
        "sha256": "60def6d3222c7dd6f9d4a3273b567ee968ace652c27965919cdcb8731cf590f0"
    },
    "witness_setup": {
        "bytes": 6150086,
        "path": ".coord/build_exit/B-20261120T185147Z-64a5cfc4.module.setup.json",
        "sha256": "6dbe1ced4f293da0b66d02b8555145dcfae6d5ac142d047103678413fac2633d"
    }
}


import native_module_contract as native


def need(test, reason):
    if not test:
        raise ValueError("DEGREE_TWO_LIBRARY:" + reason)


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def original(root, key):
    return leaf.strict_json(leaf.bound(root, REFS[key], retain=True, limit=leaf.MAX_JSON_BYTES))


def proof():
    return {"witness_build": WITNESS, "role": "physical_library_membership",
            "event": 60736, "immutable_evidence": REFS}


def bound(spec, b1, parent, prepared, runtime):
    need((spec.module, spec.digest, spec.b1, spec.parent_module, spec.parent_build, spec.registration) ==
         (MODULE, SOURCE, B1, PARENT, PARENT_BUILD, 60952), "EXACT_REGISTERED_SUBJECT")
    need(digest(b1) == "dd88402af1f4f63d2129ca70b309f414dd088ea147b155a648462f177eab83c8", "B1_AUTHORITY")
    need(digest(parent) == "616a19bafb0c7938a887b91e1571686181043085c730ea660332579cf2e40b1c", "PAID_PROJECT_PARENT")
    need(digest({k: runtime[k] for k in ("configs", "toolchain", "package_revisions")}) ==
         "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6", "LOCKED_RUNTIME")
    need(prepared == SETUP, "DERIVED_SETUP")


def check_replay(root, db):
    # The other project's paid job supplies only a historical library membership
    # observation. Its current project's dependency tree is outside this child's imports.
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (WITNESS,)).fetchone()
    event = db.execute("SELECT * FROM events WHERE event_id=60736").fetchone()
    r, out = original(root, "replay"), original(root, "output")
    need(row is not None and row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0
         and row["class"] == row["resource_class"] == "B2" and row["build_kind"] == "LEAN_FRESH_ARTIFACT"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["validated_target"] == WITNESS_MODULE.replace(".", "/") + ".lean", "WITNESS_PRODUCER")
    need(event is not None and r["event"] == event["event_id"] == 60736 and r["build"] == event["build_id"] == WITNESS and
         event["event_type"] == "BUILD_PASS" and not event["agent"] and event["task_id"] == row["task_id"]
         and event["run_id"] == row["run_id"] and
         hashlib.sha256(event["payload"].encode()).hexdigest() == r["event_payload_sha256"] ==
         "ef1fd13e620546624ddf30598c4ea4b69032fad0e6225203e79f6437e63b34cf", "WITNESS_EVENT")
    passed = leaf.strict_json(event["payload"].encode())
    obs = passed["ordinary_module_artifact_observation"]
    need(passed["actual_process_exit_code"] == passed["exit_code"] == 0 and
         passed["strict_inputs_current"] is True and passed["resource_lock_released"] is True and
         passed["resource_quiescence_qualified"] is True and passed["stale_input"] is False and
         passed["content_key"] == row["content_key"] and passed["content_fingerprint"] == row["content_fingerprint"]
         and obs["origin_observation"] == "NEW_NATIVE_LEAF_OUTPUT" and obs["binding"] == REFS["output"]
         and obs["before"] == out["before"] and obs["current"] is True, "WITNESS_NATIVE_PASS")
    old = leaf.strict_json(leaf.bound(root, out["before"], retain=True, limit=leaf.MAX_JSON_BYTES))
    need(old["job"]["build_id"] == out["build_id"] == WITNESS and out["module"] == WITNESS_MODULE and
         out["setup_snapshot"] == old["setup_snapshot"] == r["setup"] == REFS["witness_setup"] and
         out["original_wait"] == passed["ordinary_lean_original_wait"], "WITNESS_SUBJECT")
    native_wait = leaf.strict_json(leaf.bound(root, out["original_wait"], retain=True, limit=65536))
    need(native_wait["basis"] == "ORIGINAL_POPEN_WAIT" and native_wait["actual_child_exit_code"] == 0 and
         native_wait["subject_sha256"] == out["subject_sha256"], "WITNESS_ORIGINAL_WAIT")
    need(r["before_after_map"] == old["artifact_map"] == out["artifact_map_before_and_after"] and
         r["original_parent"] == old["inputs"]["parent"]["historical_complete_map"] and
         r["subject_source"] == REFS["inventory"]["sha256"], "WITNESS_MAPS")
    meta = original(root, "meta")
    inputs = [v["sha256"] for v in meta["subject"]["inputs_before"]
              if v["path"] == "tools/coordinator/scoped_leaf_producer_r12.py"]
    need(inputs == [r["producer"]], "WITNESS_EXECUTABLE")
    start, wait = original(root, "start"), original(root, "wait")
    program = REFS["program"]
    leaf.bound(root, program)
    need(start["program"] == dict(name=Path(program["path"]).name, bytes=program["bytes"], sha256=program["sha256"])
         and start["stated_mode"] == "--replay-60736" and start["waiter_pid"] == wait["waiter_pid"]
         and type(wait["child_pid"]) is int and wait["child_pid"] > 0 and not wait["timeout"] and
         type(wait["original_exit_code"]) is int and wait["original_exit_code"] == 0 and
         datetime.fromisoformat(wait["started_at"]) <= datetime.fromisoformat(wait["finished_at"]), "REPLAY_WAIT")
    for key in ("stdout", "stderr"):
        node = wait[key]
        if key == "stdout":
            need(node == {"name": Path(REFS["replay"]["path"]).name,"bytes": REFS["replay"]["bytes"],
                          "sha256": REFS["replay"]["sha256"]}, "REPLAY_OUTPUT")
        else:
            need(node["name"] == "g1_paid_60736_original_replay01.stderr.txt" and node["bytes"] == 0, "REPLAY_STDERR")
            leaf.bound(root, dict(path=(Path(REFS["wait"]["path"]).parent/node["name"]).as_posix(),
                                  bytes=node["bytes"], sha256=node["sha256"]))
    return r


def facet_paths(root, name, rows):
    base = ".lake/packages/mathlib/.lake/build/lib/lean/" + name.replace(".", "/")
    need(len(rows) == len(FACETS) and [v["path"] for v in rows] == [base + ext for ext in FACETS], "NATIVE_FACET_ORDER")
    paths = [str(root / row["path"]) for row in rows]
    return [paths[:3], paths[3:]]


def no_shadows(root, revisions, names):
    for relative in (Path(*key.split(".")) for key in names):
        for package in [root] + [root / ".lake/packages" / k for k in revisions if k != "mathlib"]:
            source = package / relative
            binary = package / ".lake/build/lib/lean" / relative
            paths = [source.with_suffix(".lean")] + [Path(str(binary) + ext) for ext in FACETS]
            need(not any(os.path.lexists(p) for p in paths), "SHADOW:" + relative.as_posix())


def selected_sources(root, revisions, entries):
    inventory = original(root, "inventory")
    graph = original(root, "graph")
    modules = inventory["five_modules"]
    need(set(modules) == set(ADDED) and inventory["graph"] == REFS["graph"] and
         inventory["git_revision"] == revisions.get("mathlib") == REVISION, "MATHLIB_REVISION")
    no_shadows(root, revisions, ADDED)
    frontier = set()
    for name, row in modules.items():
        base = ".lake/packages/mathlib/" + name.replace(".", "/")
        need(row["source"]["path"] == base + ".lean" and row["matching_ilean"]["path"] ==
             base.replace("/mathlib/", "/mathlib/.lake/build/lib/lean/", 1) + ".ilean", "MODULE_SOURCE")
        raw = leaf.bound(root, row["source"], retain=True, limit=leaf.MAX_SOURCE_BYTES)
        need(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == row["immutable_git_blob_sha256"],
             "PINNED_SOURCE:" + name)
        info = leaf.strict_json(leaf.bound(root, row["matching_ilean"], retain=True, limit=leaf.MAX_JSON_BYTES))
        declared = re.findall(r"(?m)^(?:public\s+)?import[ \t]+([A-Za-z0-9_.]+)[ \t]*\r?$",raw.decode("utf-8-sig"))
        need(info["module"] == name and declared == [x[0] for x in info["directImports"]] and
             declared == [s.split()[-1] for s in row["imports_in_fixed_commit"]] and
             info["directImports"] == graph["direct_imports"][name]["direct_imports"], "DIRECT_SOURCE_EDGES:" + name)
        frontier.update(set(declared) - set(ADDED))
        rows = row["current_hashes_for_the_five_selected_binary_paths"]
        need(entries.get(name) == facet_paths(root, name, rows), "SELECTED_FACETS")
        for item in rows:
            leaf.bound(root, item)
    need(frontier == FRONTIER == set(graph["frontier_within_original_parent"]), "ORIGINAL_FRONTIER")
    return modules


def check_positions(root, entries, modules, replay):
    offset = 0
    expected = []
    for name, groups in sorted(entries.items()):
        if name in modules:
            rows = modules[name]["current_hashes_for_the_five_selected_binary_paths"]
            need(groups == facet_paths(root, name, rows), "WITNESS_FACETS")
            for n, row in enumerate(rows):
                expected.append({"zero_based_offset": offset+n, "module": name, "file": row,
                                 "canonical_record_hex": leaf.canonical([name, row]).hex()})
        offset += sum(map(len, groups))
    need(len(expected) == 25 and expected == replay["ordered_members"], "ORDERED_ORIGINAL_POSITIONS")


def setup(root, parent):
    need(parent["module"] == PARENT and parent["build_id"] == PARENT_BUILD, "SINGLE_PROJECT_PARENT")
    p = leaf.bound(root, parent["setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
    w = leaf.bound(root, REFS["witness_setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
    before, after, rows = union.table_fragments(p, PARENT, MODULE)
    wb, wa, witness = union.table_fragments(w, WITNESS_MODULE, MODULE)
    need(before == wb and after == wa and len(rows) == 2391 and set(ADDED).isdisjoint(rows), "PARENT_ENVELOPE")
    need(all(name in rows and rows[name] == witness.get(name) for name in FRONTIER), "FRONTIER_OVERLAP")
    path = native._output(root, PARENT)
    need(leaf.file_bytes(root, path)[1] == parent["olean"] and PARENT not in rows, "PAID_PARENT_OLEAN")
    rows[PARENT] = union.quote(PARENT) + b':\n  [[' + union.quote(str(path)) + b']]'
    rows.update({name: witness[name] for name in ADDED})
    raw = before + b',\n  '.join(rows[k] for k in sorted(rows, reverse=True)) + after
    need(len(rows) == 2397 and len(raw) == SETUP["bytes"] and hashlib.sha256(raw).hexdigest() == SETUP["sha256"],
         "DERIVED_2397_ROWS")
    return raw


def verify(root, db, spec, b1, parent, runtime):
    replay = check_replay(root, db)
    table = original(root, "witness_setup")["importArts"]
    modules = selected_sources(root, runtime["package_revisions"], table)
    check_positions(root, table, modules, replay)
    raw = setup(root, parent)
    prepared = {"derivation": DERIVATION, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    bound(spec, b1, parent, prepared, runtime)
    return {**runtime, "schema": SCHEMA, "source_sha256": SOURCE, "b1": b1, "parent": parent,
            "derived_setup": prepared, "degree_two_library": proof(), "historical_external_bytes_qualified": True}


class FacetStream:
    """Observe the 25 physical rows inside the actual new full native read."""
    def __init__(self, root):
        self.rows = original(root, "replay")["ordered_members"]
        self.offset = 0

    def update(self, module, serialized, size):
        if module in ADDED:
            need(self.offset < len(self.rows), "EXTRA_RUNTIME_FACET")
            row = self.rows[self.offset]
            need(module == row["module"] and serialized.hex() == row["canonical_record_hex"]
                 and size == row["file"]["bytes"], "CHANGED_RUNTIME_FACET")
            self.offset += 1

    def verify(self, core_count, library_count):
        need(self.offset == len(self.rows) == 25 and (core_count, library_count) == (12592, 9), "RUNTIME_COVERAGE")
