"""Authenticate the one legacy regular embedding used by the right-coordinate source."""
import build_records
from datetime import datetime
from pathlib import Path
import hashlib
import json

import theorem_tree_leaf as leaf

PREFIX = "FinitePGroups.FrontierR4."
PARENT = PREFIX + "PGroupRegularEmbedding"
CHILD = PREFIX + "PGroupRegularRightCoordinates"
PARENT_BUILD = "B-20261112T225028Z-e4807bcc"
SOURCE_B1 = "B-20261120T114411Z-a4e3ae01"
SOURCE = "0e632755689fba0ae25cb1f9d14129c96acec8222e0948ed0e7a571eaaed332a"
WITNESS = PREFIX + "PGroupSelectedFullCentralPowers"
WITNESS_BUILD = "B-20261120T114933Z-ed88e27f"
SCHEMA = "SIGNED_REGULAR_PARENT_WITH_EXACT_MODERN_SUBMAP_V1"
PART = "FinitePGroups/FrontierR4/PGroupRegularEmbedding"
CURRENT = ".lake/build/"
ARCHIVE = "work/r7fb/4762301fdc5c7d83/b/"
SOURCESHA = "445309e16ae9e921b9dc8abd67fb69f1164ed671c69996e78c3c492c635cc3ee"
OLEANSHA = "49062b11c24fc2c1fde9668a4a274f1a8866af91ee2548331a607a41e86c0f56"
SETUPSHA = "4d489bb7bf94d34dddbc1f09f560fc2daf772de5b9a7b0d9c5b9d648c39f278a"
TRACE_CURRENT = "48ac9462f1a358da5a14a2226e19e15ff646f5fe4d996f9acdfca245b926b1a1"
TRACE_ARCHIVE = "931d1ed872642ebabaf07be7e81235637559a8733489f5a5de1bfe542271da31"
MODERN_SETUP = "b9f90b3b7ec5280144406d8754ce3a94d271b953ad9f3f7c2035d9f22e5d38d7"
DERIVED = {"derivation": "AUTHENTIC_SINGLE_PARENT_PLUS_OWN_OLEAN_V1", "bytes": 1514621,
           "sha256": "ee7262213872f4d8b95816f89bd22af441bac3b827f56cf9798f51271ba884b1"}
OLD_FILES = {"metadata.json": "4afdaef39a234e659281e0608391d453b2bab5e9042bed6d43c0a01b05afafb2",
             "stdout": "cc4f5b795814fc06db887735be3c1918f539798872cddad336bd6aab23900e68",
             "stderr": "748e108972f0f71bfec74b454210444b6f5cb840d9fe30ef5ab0ee7cef03b5b8"}
OLD_EVENTS = ["fb19021d232baff641edae48f5f3408ff779c77d4bd954247cf98522d3457e1d",
              "4e1042577d323af3b1400e9d79a6a866163dfe3f1d3802008825422be1f36f57",
              "f432099fa4b83987f18798dc6636a1a388b287a74e9d322aa421cd3d253f91f8",
              "97544456112eb8a750feb08e607e07600df55afb99b67ac250c6d38158f460bc"]
CERTS = (
    ("R12-P02-SELF-QUOTIENT-COMPLEMENT", "section8_acceptance01.json",
     "411d1c7985b2420ef71223843db737f43dff18b239922598528c492e59801af9",
     "f3bdaf22ee067bb1fc4cf60d065801e6c8267623cfc091791fbf1f5752420233"),
    ("R12-P02-SELF-UPPER-RESTRICTION", "section9_upper_restriction_acceptance01.json",
     "f69cc1c1f500e97aab1f0cd2638c989a266599048716df398b49cbaa3934dfc2",
     "a7cb2695cea6f4a77d28543916e45cd956e5ecedf0cd4addfdb47dae0f4d7725"))
MAIN = "work/session/R12-20261119/main/"
# These two digests bind exactly the original data read by parent_input and the pinned runtime.
B1_DIGEST = "c0d50a6c4b3d87db1142dc64da5f2d426896fac28fca679f9e55bbc292be5906"
PARENT_DIGEST = "c453614b39e88edc0414d0b09b58fb9a462b2fcf6ff1e849fdd44025694b04ab"
RUNTIME_DIGEST = "4cce3d2897f602d455ec06efd2589bd15998b1479e1e019fcea7809f16f5bec6"


def require(condition, reason):
    if not condition:
        raise ValueError("SCOPED_REGULAR_PARENT:" + reason)


def digest(value):
    return hashlib.sha256(leaf.canonical(value)).hexdigest()


def pinned(root, relative, expected):
    raw, ref = leaf.file_bytes(root, root / relative, retain=True, limit=leaf.MAX_JSON_BYTES)
    require(ref["sha256"] == expected, "SOURCE_BYTES:" + relative)
    return raw, ref


def original_run(root, db):
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (PARENT_BUILD,)).fetchone()
    command = ["lake", "build", PARENT]
    require(row is not None and row["build_kind"] == "LAKE_MODULE" and row["validated_target"] == PARENT
            and row["state"] == "DONE" and row["exit_code"] == row["tokens"] == 0
            and row["class"] == row["resource_class"] == "B2" and json.loads(row["cmd"]) == command
            and row["source_fingerprint"] == SOURCESHA and row["worker_id"] == "p02_leaf_audit"
            and row["source_request_sha256"] == "2c6ebd5e59f9daa314b9ba9a093779354507a693dcf9495f0acef5a469bc9a6b"
            and row["provenance_status"] == "LEASE_AND_SCOPE_VALIDATED"
            and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
            and not build_records._execution_guard_request_provenance(db, root, row), "ORIGINAL_REQUEST")
    events = db.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (PARENT_BUILD,)).fetchall()
    require([digest(dict(e)) for e in events] == OLD_EVENTS and events[-1]["event_id"] == 53900,
            "ORIGINAL_EVENTS")
    request, admission, grant, final = events
    require(request["ts"] == row["created_at"] and grant["ts"] == row["started_at"]
            and final["ts"] == row["finished_at"], "ORIGINAL_ROW_TIMES")
    logs = {k: pinned(root, ".coord/build_exit/" + PARENT_BUILD + "." + k, v) for k,v in OLD_FILES.items()}
    meta = leaf.strict_json(logs["metadata.json"][0])
    require(meta["command"] == command and Path(meta["cwd"]) == root and meta["state"] == "FINISHED"
            and meta["returncode"] == 0 and meta["schema"] == "BUILD_RUNNER_LOG_V1"
            and any("Built " + PARENT + " (6.8s)" in line for line in logs["stdout"][0].decode().splitlines()),
            "ORIGINAL_LOG")
    timeline = [request["ts"], admission["ts"], grant["ts"],
                meta["started_at_utc"], meta["finished_at_utc"], final["ts"]]
    times = [datetime.fromisoformat(value) for value in timeline]
    require(all(value.utcoffset() is not None for value in times) and times == sorted(times),
            "ORIGINAL_RUNNER_CHRONOLOGY")
    return {"build_id": PARENT_BUILD, "pass_event": 53900, "events_sha256": OLD_EVENTS,
            "files": {name: item[1] for name,item in logs.items()}, "original_wait_bound": False}


def signed_rows(raw):
    rows = [leaf.strict_json(line) for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith(b"#")]
    require(all(isinstance(row, dict) and isinstance(row.get("asset_id"), str) and row["asset_id"] for row in rows), "REGISTRY_STRUCTURE")
    for asset, name, accept_sha, _ in CERTS:
        ref = {"path": MAIN + name, "sha256": accept_sha}
        expected = {"asset_id": asset, "profile": "CURRENT_MATH_ASSET_V2",
                    "schema": "MATH_ASSET_ACCEPTANCE_V2", "acceptance": ref}
        require([row for row in rows if row.get("asset_id") == asset] == [expected], "REGISTERED_CERTIFICATE")


def signed_parent(root, asset, acceptance_file, acceptance_hash, env_hash, source, current, archive):
    raw, acceptance = pinned(root, MAIN + acceptance_file, acceptance_hash)
    a = leaf.strict_json(raw)
    e = a["environment_evidence"]
    require(a["asset_id"] == asset and a["profile"] == "CURRENT_MATH_ASSET_V2" and e["sha256"] == env_hash,
            "SIGNED_ACCEPTANCE")
    env_raw, env_ref = pinned(root, e["path"], env_hash)
    dep = a["dependency_evidence"]
    dep_raw, dep_ref = pinned(root, dep["path"], dep["sha256"])
    env, deps = leaf.strict_json(env_raw), leaf.strict_json(dep_raw)
    inner = env["environment"]
    lineage = inner["lineage"]
    require(env["asset_id"] == deps["asset_id"] == asset and
            env["contract_sha256"] == deps["contract_sha256"] == a["contract_sha256"] and
            inner["snapshot_sha256"] == deps["snapshot_sha256"] == a["snapshot_sha256"] and
            PARENT in deps["local_module_closure"] and PARENT in lineage["historical_local_scope"] and
            PARENT not in lineage["current_local_producers"], "SIGNED_OWNERSHIP")
    require(inner["current_local_sources"][PARENT] == dict(source, module=PARENT), "SIGNED_SOURCE")
    selected = [r for r in lineage["local_artifact_reuse"] if r["module"] == PARENT and r["part"] == "olean"]
    require(selected == [{"module": PARENT, "part": "olean", "current": current, "historical": archive}],
            "SIGNED_OLEAN")
    anchor = lineage["historical_producer_anchor"]
    leaf.bound(root, anchor, retain=False, limit=32 << 20)
    anchor_ref = anchor
    return {"asset_id": asset, "acceptance": acceptance, "environment": env_ref, "dependencies": dep_ref,
            "historical_anchor": anchor_ref}


def check_tables(root, old, archived, witness):
    require(old == archived and old["name"] == PARENT and witness["name"] == WITNESS, "OWNER")
    require(set(old) == set(witness) and {k:v for k,v in old.items() if k not in ("name","importArts")} ==
            {k:v for k,v in witness.items() if k not in ("name","importArts")}, "SETUP_CONTEXT")
    entries, paid = old["importArts"], witness["importArts"]
    require(len(entries) == 2270 and list(entries) == sorted(entries, reverse=True) and
            PARENT not in entries and CHILD not in entries and len(paid) == 8752, "PARENT_SCOPE")
    require(all(paid.get(k) == v for k,v in entries.items()) and
            paid.get(PARENT) == [[str(root / (CURRENT + "lib/lean/" + PART + ".olean"))]]
            and [k for k in paid if k in entries] == list(entries), "WITNESS_SUBMAP")




def bound_result(spec, b1, entry, prepared, runtime):
    require(spec.module == CHILD and spec.digest == SOURCE and spec.b1 == b1["build_id"] == SOURCE_B1 and
            spec.parent_module == PARENT and spec.parent_build == PARENT_BUILD and spec.registration == 60394 and digest(b1) == B1_DIGEST,
            "FINGERPRINT_SUBJECT")
    require(prepared == DERIVED and digest(entry) == PARENT_DIGEST, "FINGERPRINT_EVIDENCE")
    require(digest({k:runtime[k] for k in ("toolchain","configs","package_revisions")}) == RUNTIME_DIGEST,
            "FINGERPRINT_RUNTIME")
