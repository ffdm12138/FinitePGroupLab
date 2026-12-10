"""Read the one additional Functoriality module for the original marked factor."""
import build_records
import owned_native_records
from pathlib import Path
import hashlib

import theorem_tree_leaf as leaf
import scoped_parent_union_r12 as union
from basis_inventory import native_local_imports
import native_module_contract as native
import native_grant_evidence as grants
import scoped_degree_two_library_parent_r12 as old

MODULE = "FinitePGroups.FrontierR4.PGroupActualCyclicFactorRestriction"
SOURCE = "a1b3d9c1dabc680be7c92f0ff8372d636e541417872e9565a40757addecc0eac"
B1 = "B-20261120T232022Z-684fbf79"
PARENT = "FinitePGroups.FrontierR4.PGroupOriginalFactorAutomorphism"
PARENT_BUILD = "B-20261120T225135Z-0e740f73"
WITNESS = "B-20261120T232303Z-1b8085d6"
LIBRARY = "Mathlib.RepresentationTheory.Homological.GroupCohomology.Functoriality"
FRONTIER = ("Mathlib.RepresentationTheory.Homological.GroupCohomology.Basic",
            "Mathlib.RepresentationTheory.Homological.GroupCohomology.LowDegree")
SCHEMA = "SINGLE_PROJECT_PARENT_AND_MARKED_FUNCTORIALITY_V1"
DERIVATION = "ONE_PROJECT_PARENT_PLUS_FUNCTORIALITY_V1"
SETUP = {"derivation":DERIVATION, "bytes":2184336, "sha256":"90277b7e83c22a00c3fdbea3ae6ea024712945397acf70839f39c3dba72c7234"}
SCOPE = {"path":"work/session/R12-20261119/main/r6_original_parent_artifact01/actual_marked_factor_genuine_single_library_scope19.json",
         "bytes":7751, "sha256":"808273f542ab2817d31afa5f2bfd0976d133a575ee6049388e4e970f1167d25d"}
MEMBERSHIP = {"path":"work/session/R12-20261119/main/r6_original_parent_artifact01/marked_factor_single_paid_parent_and_one_extra_library01.json",
              "bytes":8549, "sha256":"ac110f95c3cbd289dad932c9c2a5a6c8cbd611fa354b4fd20077e5b18254b685"}
WITNESS_EVENT = {"event_id":60988, "row_sha256":"49c9d80438ed72bf424cd4380814e9a75223b3a146e105b4d633260b0f545c5c"}
B1_DIGEST = "e0ac2477590ae0817c09de516d8da9760df62b77488f7d0c10e531a7f5e69a2c"
PARENT_DIGEST = "17d1f33a6129898e243534c79289d0b78746be271ed57499558ba90e9d43c3ff"
RUNTIME = "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6"


import fresh_artifact as _static_fresh_artifact

def need(ok, reason):
    if not ok:
        raise ValueError("MARKED_FACTOR_LIBRARY:" + reason)


def original(root, reference):
    return leaf.strict_json(leaf.bound(root, reference, retain=True, limit=leaf.MAX_JSON_BYTES))


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def bound(spec, b1, parent, prepared, runtime):
    need((spec.module, spec.digest, spec.b1, spec.parent_module, spec.parent_build) ==
         (MODULE,SOURCE,B1,PARENT,PARENT_BUILD) and type(spec.registration) is int and spec.registration > 60984,
         "EXACT_REGISTERED_SUBJECT")
    need(digest(b1) == B1_DIGEST, "B1_AUTHORITY")
    need(digest(parent) == PARENT_DIGEST, "PROJECT_PARENT")
    need(digest({k:runtime[k] for k in ("configs","toolchain","package_revisions")}) == RUNTIME, "LOCKED_RUNTIME")
    need(prepared == SETUP, "PREPARED_SETUP")


def proof():
    return {"scope":SCOPE, "selected_originals":MEMBERSHIP, "paid_five_facet_event":60736,
            "paid_narrow_witness":WITNESS, "paid_narrow_event":WITNESS_EVENT, "extra_module":LIBRARY}


def order_and_sources(root, pinned, archived, replay, witness):
    item = archived["single_extra_library"]
    need(item["module"] == LIBRARY and tuple(item["direct_imports"]) == FRONTIER, "EXACT_LIBRARY")
    inventory = old.original(root,"inventory")
    need(inventory["git_revision"] == pinned["mathlib"] == old.REVISION, "MATHLIB_REVISION")
    known = inventory["five_modules"][LIBRARY]
    need(known["source"] == item["source"], "ORIGINAL_SOURCE")
    raw = leaf.bound(root, item["source"], retain=True, limit=leaf.MAX_SOURCE_BYTES)
    header = original(root, known["matching_ilean"])
    need(hashlib.sha256(raw.replace(b"\r\n",b"\n")).hexdigest() == known["immutable_git_blob_sha256"] and
         tuple(native_local_imports(raw.decode("utf-8-sig"))) == FRONTIER and header["module"] == LIBRARY and
         tuple(row[0] for row in header["directImports"]) == FRONTIER, "PINNED_SOURCE_AND_IMPORTS")
    old.no_shadows(root,pinned,(LIBRARY,))
    files = [row["file"] for row in item["current_five_facets"]]
    rows = [row for row in replay["ordered_members"] if row["module"] == LIBRARY]
    need(files == known["current_hashes_for_the_five_selected_binary_paths"] and
         [row["file"] for row in rows] == files and [row["zero_based_offset"] for row in rows] == list(range(33942,33947))
         and [row["canonical_record_hex"] for row in rows] == [leaf.canonical([LIBRARY,f]).hex() for f in files] and
         sum(f["bytes"] for f in files) == item["physical_bytes"] == 3092144, "FIVE_ARCHIVED_POSITIONS")
    need(witness[LIBRARY] == old.facet_paths(root,LIBRARY,files), "NARROW_FIVE_PATHS")
    for entry in files:
        leaf.bound(root,entry)
    return files


def setup(root, parent):
    need(digest(parent) == PARENT_DIGEST, "PROJECT_PARENT")
    scope = original(root,SCOPE)
    inherited = leaf.bound(root,parent["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
    sample = leaf.bound(root,scope["library_witness"]["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
    begin,end,parts = union.table_fragments(inherited,PARENT,MODULE)
    wb,we,donor = union.table_fragments(sample,"FinitePGroups.FrontierR4.PGroupRegularDegreeTwoBound",MODULE)
    need((wb,we) == (begin,end) and len(parts) == 3233 and len(donor) == 2397 and
         PARENT not in parts and LIBRARY not in parts and LIBRARY in donor, "ENVELOPE")
    need(all(k in parts and parts[k] == donor.get(k) for k in FRONTIER), "TWO_EXISTING_IMPORTS")
    published = native._output(root,PARENT)
    need(leaf.file_bytes(root,published)[1] == parent["olean"] == scope["base"]["public"], "PROJECT_PARENT_OLEAN")
    parts[PARENT] = union.quote(PARENT) + b':\n  [[' + union.quote(str(published)) + b']]'
    parts[LIBRARY] = donor[LIBRARY]
    raw = begin+b',\n  '.join(parts[k] for k in sorted(parts,reverse=True))+end
    need(len(parts) == 3235 and len(raw) == SETUP["bytes"] and hashlib.sha256(raw).hexdigest() == SETUP["sha256"],
         "DERIVED_3235")
    return raw


def narrow_publication(root, db, narrow, reader_pin):
    """Verify the historical 60988 publication without revisiting its other current modules."""
    fresh = _static_fresh_artifact

    row = db.execute("SELECT * FROM builds WHERE build_id=?", (WITNESS,)).fetchone()
    event = db.execute("SELECT * FROM events WHERE event_id=?", (WITNESS_EVENT["event_id"],)).fetchone()
    need(row is not None and (row["build_kind"],row["class"],row["resource_class"],row["state"],row["exit_code"],row["tokens"]) ==
         ("LEAN_FRESH_ARTIFACT","B2","B2","DONE",0,0) and row["validated_target"] == old.MODULE.replace(".","/")+".lean"
         and row["command_origin"] == "MAIN_CANONICAL_BUILDER" and not build_records._execution_guard_request_provenance(db,root,row),
         "NARROW_WITNESS")
    need(event is not None and (event["event_type"],event["build_id"],event["task_id"],event["run_id"]) ==
         ("BUILD_PASS",WITNESS,row["task_id"],row["run_id"]) and not event["agent"] and
         fresh.canonical_hash(dict(event)) == WITNESS_EVENT["row_sha256"], "NARROW_PASS_EVENT")
    passed = leaf.strict_json(event["payload"].encode())
    obs = passed["ordinary_module_artifact_observation"]
    need(passed["actual_process_kind"] == "ORIGINAL_NATIVE_LEAN_HEAD" and
         passed["actual_process_exit_code"] == passed["exit_code"] == 0 and passed["resource_quiescence_qualified"] is True and
         passed["resource_lock_released"] is True and passed["stale_input"] is False and passed["strict_inputs_current"] is True and
         passed["content_fingerprint"] == row["content_fingerprint"] and passed["content_key"] == row["content_key"] and
         obs["current"] is True and obs["origin_observation"] == "NEW_NATIVE_LEAF_OUTPUT" and obs["binding"] == narrow["manifest"],
         "NARROW_PASS_BINDING")
    before = original(root,obs["before"])
    manifest = original(root,obs["binding"])
    need(before["job"]["build_id"] == manifest["build_id"] == WITNESS and manifest["module"] == old.MODULE and
         before["source"] == manifest["source"] == narrow["source"] and before["source_snapshot"] == manifest["source_snapshot"] and
         manifest["before"] == obs["before"] and before["setup_snapshot"] == manifest["setup_snapshot"] == narrow["setup"] and
         before["inputs"]["degree_two_reader"] == reader_pin and before["inputs"]["degree_two_library"] == old.proof() and
         before["artifact_map"] == manifest["artifact_map_before_and_after"] and
         before["artifact_map"] == {"bytes":4403567600,"files":24566,"pinned_core_files":12592,"pinned_runtime_libraries":9,
                                    "sha256":"1004e6ebb58f25db787a33ce9b1230fe0f3cd648514fbd449ae01bfeddac805d"} and
         manifest["original_wait"] == passed["ordinary_lean_original_wait"] == narrow["wait"], "NARROW_ORIGINAL_MAP")
    leaf.bound(root,before["source_snapshot"])
    wait = original(root,narrow["wait"])
    grant = grants.grant_owner(root,db,row,direct_output=True,module=old.MODULE,through=row["finished_at"])
    res = passed["resource_observation"]
    resources = original(root,res["binding"])
    need(wait["basis"] == "ORIGINAL_POPEN_WAIT" and wait["actual_child_exit_code"] == 0 and
         wait["subject_sha256"] == manifest["subject_sha256"] == resources["subject_sha256"] and
         resources["build_id"] == WITNESS and resources["actual_child_exit_code"] == 0 and resources["errors"] == [] and
         resources["remaining_descendant_pids"] == [] and resources["owned_descendants_quiescent"] is True and
         resources["reason"] is None and before["grant"] == manifest["grant"] == grant and
         grant["subject_registration"]["event_id"] == 60952, "NARROW_WAIT_GRANT_RESOURCE")
    publication = original(root,passed["scoped_native_publication"])
    need(publication["schema"] == "SCOPED_NATIVE_LEAF_PUBLICATION_V1" and publication["build_id"] == WITNESS and
         publication["output"] == narrow["manifest"] and publication["original_wait"] == narrow["wait"] and
         publication["lock"] == owned_native_records._original_build_lock_receipt(db,row) and publication["resource_observation"] == res and
         publication["stage"] == manifest["stage"] and publication["destination"] == manifest["output"] == narrow["public"] and
         (manifest["stage"]["sha256"],manifest["stage"]["bytes"]) == (narrow["public"]["sha256"],narrow["public"]["bytes"]),
         "NARROW_HISTORICAL_PUBLICATION")




class FacetStream:
    def __init__(self, root):
        refs = original(root,MEMBERSHIP)["single_extra_library"]["current_five_facets"]
        self.files = [entry["file"] for entry in refs]
        self.count = 0

    def update(self, module, serialized, size):
        if module == LIBRARY:
            need(self.count < len(self.files), "EXTRA_FACET")
            expected = self.files[self.count]
            need(serialized == leaf.canonical([LIBRARY,expected]) and size == expected["bytes"], "FACET_SIGNATURE")
            self.count += 1

    def verify(self, core_count, runtime_count):
        need(self.count == len(self.files) == 5 and (core_count,runtime_count) == (12592,9), "RUNTIME_COVERAGE")
