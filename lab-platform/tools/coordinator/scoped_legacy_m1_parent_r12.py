"""Authenticate the exact historical M1 parent for the two coefficient subjects.

Historical native output, signed reuse and the later consumer are three distinct
witnesses.  No synthetic original wait, output manifest or producer-side setup
is attached to the old Lake job.
"""
import build_records
import hashlib
import json
from pathlib import Path

import theorem_tree_leaf as leaf

PREFIX = "FinitePGroups.FrontierR4."
PARENT = PREFIX + "PGroupM1Subgroup"
CHILD = PREFIX + "PGroupM1KernelCyclic"
OLD_BUILD = "B-20261113T043840Z-2d787850"
CHILD_BUILD = "B-20261118T124624Z-26f4d99f"
ASSET = "R11-P02-M1-KERNEL-CYCLIC"
SCHEMA = "SIGNED_HISTORICAL_M1_WITH_QUALIFIED_CHILD_SETUP_V1"
ELIGIBLE = {
    PREFIX + "PGroupFirstCoefficientRetraction": (
        "cf7b43aa11ed98604aee0a6a4679e94e3a3c7bf50a7e17f3cfc6e4ecb9d5cee0",
        "B-20261119T230640Z-52a9d6df", 59587),
    PREFIX + "PGroupCentralBocksteinValue": (
        "1d644555908761051b79fee1df7f8c4e2a9918bbf7f10977da71150126a6abde",
        "B-20261119T231132Z-303276b5", 59594),
}
CERTIFICATE = {"path": "work/session/R11-20261117/main/p02_m1_kernel_cyclic_acceptance01/acceptance_record01.json",
               "sha256": "d2635820534698c334d04c0dd7e85bf9a01ba3a8ad436b7d6df6c5b22d1481fe"}
CURRENT_SETUP = ".lake/build/ir/FinitePGroups/FrontierR4/PGroupM1Subgroup.setup.json"
ARCHIVE_ROOT = "work/r7fb/4762301fdc5c7d83/b"
ARCHIVE_SETUP = ARCHIVE_ROOT + "/ir/FinitePGroups/FrontierR4/PGroupM1Subgroup.setup.json"
CURRENT_HASH = "dc6eda8759553e347e0bf446b43d909ea1fee09d6753ca031bdc980d60be010f"
ARCHIVE_HASH = "3fc62abff5078a069856f7ee3b0ae5d5f16561df5eefa16f3e984ebcc4945303"
RELOCATIONS = {
    PREFIX + "PGroupRegularEmbedding": "49062b11c24fc2c1fde9668a4a274f1a8866af91ee2548331a607a41e86c0f56",
    PREFIX + "H1ZeroRegularEquivalence": "7a0b943bffcffa5d7942d6e1eb3a0ebab6015a50438e767bc7f5999d31d30b5e",
    PREFIX + "PGroupH1Cokernel": "9b57865ed10d2018f7657f1524ec3f20752c78cba2f190a7c1b1c9f0e3102f78",
}
OLD_FILES = {
    "metadata.json": "db1dd8047402aea369e5ea4241e055468265f4ebdcf7d6239b5636503e61ef69",
    "stdout": "94b912171322113a3a22ee363143bb74289291b6f9a51efbb7f48a34fd5098c3",
    "stderr": "748e108972f0f71bfec74b454210444b6f5cb840d9fe30ef5ab0ee7cef03b5b8",
}
PARENT_DIGEST = "f6dec2c2a8c6d7f3d5cb428d8c27338afff4ea97ee2f3257c39f9d1f4e9f6172"

def need(test, reason):
    if not test:
        raise ValueError("SCOPED_LEGACY_M1:" + reason)

def blob(root, rel, digest):
    raw, ref = leaf.file_bytes(root, root / rel, retain=True, limit=64 << 20)
    need(ref["sha256"] == digest, "BYTES:" + rel)
    return raw, ref

def from_ref(root, ref):
    raw, actual = blob(root, ref["path"], ref["sha256"])
    need(all(actual.get(k) == v for k, v in ref.items()), "RECORDED_BINDING")
    return raw, actual

B1_BINDINGS = {
    PREFIX + "PGroupFirstCoefficientRetraction": "6dffc316052b7bfe2a3f4598bd956c27af97e26c7550acbbc440a8d6e0cb77d7",
    PREFIX + "PGroupCentralBocksteinValue": "f33975d9da42da3bdf90f95165c789e44251d313b2be284951b107a299310e4a",
}

def admitted_subject(spec, b1):
    need(spec.module in ELIGIBLE and (spec.digest, spec.b1, b1["event"]) == ELIGIBLE[spec.module]
         and spec.parent_module == PARENT and spec.parent_build == OLD_BUILD
         and b1["build_id"] == spec.b1 and hashlib.sha256(leaf.canonical(b1)).hexdigest() == B1_BINDINGS[spec.module], "SUBJECT")

def selected_row(raw):
    rows = [leaf.strict_json(line) for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith(b"#")]
    expected = dict(acceptance=CERTIFICATE, asset_id=ASSET, profile="CURRENT_MATH_ASSET_V2",
                    schema="MATH_ASSET_ACCEPTANCE_V2")
    need([r for r in rows if r.get("asset_id") == ASSET] == [expected], "REGISTERED_SIGNED_PARENT")
    return expected

def original_run(root, db, source):
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (OLD_BUILD,)).fetchone()
    cmd = ["lake", "build", PARENT]
    need(row is not None and row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == PARENT
         and row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0
         and row["source_fingerprint"] == source["sha256"] and json.loads(row["cmd"]) == cmd
         and row["worker_id"] == "p05_projection_review" and row["class"] == row["resource_class"] == "B2"
         and row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED" and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["source_request_id"] == "BR-R6-P02-M1-SUBGROUP-MODULE-06"
         and row["source_request_sha256"] == "1035e5495c6428819a15fd95ed2387a35f9506fcdee92dc5a9caa6d7d1dedce4"
         and not build_records._execution_guard_request_provenance(db, root, row), "OLD_JOB")
    original_events = db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (OLD_BUILD,)).fetchall()
    event_hashes = [hashlib.sha256(leaf.canonical(dict(e))).hexdigest() for e in original_events]
    need(event_hashes == [
        "eabb3ec83b4139cce67961b9cb476d3a3b6a11a1e182c7563134d102bcea4277",
        "5915e999e20ac6c1aa0237236efaa371bc712d7af425c2bd6b43d762e78edad1",
        "0c28e1dbcb82c14aa3c4881ff2563ee15720d8e005d954a2f32980d79a0fdce7",
        "6d8dfecc0949ae88673da3a0e9efa5bf08d7ed76fdd4b343a3f9b4d49be7a5c0"], "OLD_EVENTS")
    passed = db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'", (OLD_BUILD,)).fetchall()
    need(len(passed) == 1 and passed[0]["event_id"] == 54326 and passed[0]["task_id"] == row["task_id"]
         and passed[0]["run_id"] == row["run_id"] and passed[0]["ts"] == row["finished_at"], "OLD_PASS")
    raw = {}; refs = {}
    for suffix, dg in OLD_FILES.items():
        raw[suffix], refs[suffix] = blob(root, ".coord/build_exit/" + OLD_BUILD + "." + suffix, dg)
    meta = leaf.strict_json(raw["metadata.json"])
    need(meta["schema"] == "BUILD_RUNNER_LOG_V1" and meta["state"] == "FINISHED" and meta["returncode"] == 0
         and meta["command"] == cmd and Path(meta["cwd"]) == root
         and any(("Built " + PARENT + " (10s)") in l for l in raw["stdout"].decode("utf-8").splitlines()), "LEGACY_RESULT")
    return dict(build_id=OLD_BUILD, pass_event=54326, files=refs,
                native_evidence_schema=meta["schema"], fresh_original_wait_bound=False,
                events_sha256=event_hashes, original_request_sha256=row["source_request_sha256"])

def check_tables(root, current, archive, witness, local_rows):
    cm, am, wm = (q["importArts"] for q in (current, archive, witness))
    header = lambda q: {k: v for k,v in q.items() if k != "importArts"}
    need(header(current) == header(archive) and current["name"] == PARENT and witness["name"] == CHILD,
         "SETUP_OWNER")
    need(len(cm) == 2390 and PARENT not in cm and CHILD not in cm and list(cm) == sorted(cm,reverse=True)
         and list(cm) == list(am), "EXACT_PARENT_ORDER")
    need({key for key in cm if cm[key] != am[key]} == set(RELOCATIONS), "ARCHIVE_PATH_RELOCATIONS")
    for name, dg in RELOCATIONS.items():
        expected = local_rows[name]
        path, old = expected["current"], expected["historical"]
        need(path["sha256"] == old["sha256"] == dg and
             cm[name] == [[str(root / path["path"])]] and am[name] == [[str(root / old["path"])]],
             "RELOCATED_SIGNED_BINDING")
        from_ref(root, path)
        from_ref(root, old)
    need(all(wm.get(k) == v for k, v in cm.items())
         and wm.get(PARENT) == [[str(root / local_rows[PARENT]["current"]["path"])]],
         "DIRECT_CONSUMER_RESTRICTION")
    need([k for k in wm if k in cm] == list(cm), "CONSUMER_REORDERED")
    return cm

def parent_material(root, db, spec, b1):
    admitted_subject(spec, b1)
    root=Path(root).resolve()
    raw,_=leaf.file_bytes(root, root/"docs/registry/base_certificates.jsonl", retain=True,limit=4<<20)
    selected_row(raw)
    raw, accept_ref = from_ref(root, CERTIFICATE)
    acceptance = leaf.strict_json(raw)
    need(acceptance["asset_id"] == ASSET and acceptance["profile"] == "CURRENT_MATH_ASSET_V2", "CERTIFICATE")
    eraw, envref = from_ref(root, acceptance["environment_evidence"])
    draw, depref = from_ref(root, acceptance["dependency_evidence"])
    outer, dep = leaf.strict_json(eraw), leaf.strict_json(draw)
    envelope = outer["environment"]; lineage = envelope["lineage"]
    need(outer["asset_id"] == ASSET == dep["asset_id"] and
         outer["contract_sha256"] == dep["contract_sha256"] == acceptance["contract_sha256"]
         and envelope["snapshot_sha256"] == dep["snapshot_sha256"] == acceptance["snapshot_sha256"],
         "SIGNED_SCOPE")
    need(PARENT in dep["local_module_closure"] and PARENT in lineage["historical_local_scope"]
         and PARENT not in lineage["current_local_producers"] and
         lineage["historical_producer"]["historical_producer_build_id"] == "B-20261117T095331Z-c27094ed",
         "SIGNED_ORIGINS")
    _, anchor = from_ref(root, lineage["historical_producer_anchor"])
    src = envelope["current_local_sources"][PARENT]
    _, source = from_ref(root, {k:src[k] for k in ("path","sha256","bytes")})
    local = {v["module"]:v for v in lineage["local_artifact_reuse"] if v["part"] == "olean"}
    m1 = local[PARENT]
    _, contemporary=from_ref(root,m1["current"]); _, history=from_ref(root,m1["historical"])
    need(contemporary["sha256"] == history["sha256"] and contemporary["bytes"] == history["bytes"], "M1_OLEAN")
    legacy = original_run(root,db,source)
    signed_child = lineage["current_local_producers"][CHILD]
    need(any(x["module"] == PARENT for x in envelope["modules"][CHILD]["imports"])
         and signed_child["build_id"] == CHILD_BUILD and signed_child["event"]["event_id"] == 58222,
         "DIRECT_PAID_CHILD")
    return (root, signed_child, accept_ref, envref, depref, anchor, source, contemporary, history, legacy, local)


def parent_input_from_material(material, child, configs, tool):
    (root, signed_child, accept_ref, envref, depref, anchor, source, contemporary, history, legacy, local) = material
    need(child == signed_child, "CHILD_CURRENT_PRODUCER")
    st = leaf.strict_json(from_ref(root, child["before"])[0])
    need(st["configs"] == configs and st["toolchain"] == tool, "QUALIFIED_CONFIG_OR_TOOLCHAIN")
    witness = leaf.strict_json(from_ref(root, child["setup_snapshot"])[0])
    raw, current = blob(root, CURRENT_SETUP, CURRENT_HASH); archived, archived_ref=blob(root,ARCHIVE_SETUP,ARCHIVE_HASH)
    table = check_tables(root,leaf.strict_json(raw),leaf.strict_json(archived),witness,local)
    checked = {"acceptance":accept_ref,"signed_environment":envref,"signed_dependencies":depref,"detached_anchor":anchor,
               "detached_olean":history,"detached_setup":archived_ref,"consumer_build":CHILD_BUILD,
               "consumer_setup":child["setup_snapshot"],"consumer_pass":child["event"],
               "consumer_output":child["output"],"consumer_before":child["before"],"consumer_wait":child["original_wait"],
               "parent_import_module_count":len(table),"relocations":sorted(RELOCATIONS),
               "historical_all_external_bytes_proven":False}
    return dict(module=PARENT, build_id=OLD_BUILD, source=source, olean=contemporary, setup=current,
                historical_complete_map=None, old_native=legacy, signed_reuse=checked)

DERIVED = {
    PREFIX + "PGroupFirstCoefficientRetraction": (1600230, "87b1d33f09877cea1fb28597bc5586c8b1af1fd800bad1ac9fd248450f25db3d"),
    PREFIX + "PGroupCentralBocksteinValue": (1600225, "7ffae92f6aaddb6af18491865c4780b5a462b939cce9340272f7d1978e06e7c3"),
}

def bound_result(spec, b1, entry, prepared):
    admitted_subject(spec, b1)
    size, dg = DERIVED[spec.module]
    need(prepared == {"derivation": "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1",
                      "bytes":size, "sha256":dg}, "EXACT_DERIVED_SETUP")
    bound_parent(entry)

def bound_parent(entry):
    need(hashlib.sha256(leaf.canonical(entry)).hexdigest()==PARENT_DIGEST,
         "FROZEN_PARENT_EVIDENCE")

def bound_runtime(inputs):
    runtime = {k: inputs[k] for k in ("toolchain", "configs", "package_revisions")}
    need(hashlib.sha256(leaf.canonical(runtime)).hexdigest() ==
         "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6", "RUNTIME")
