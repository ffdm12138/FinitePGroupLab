"""Read-only, exact SELF0 publication input inspection for the R128 Main broker.

The four paid producers retain their own validators. A bounded sample is useful
for diagnosis. Only a guarded full scan can supply a proposed V4 registration.
Neither entry point registers a subject, publishes a file, or grants a build.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import asset_math_io
import build_records as requests
import owned_native_records as native_records
import frontier_authority as authority
import fresh_artifact
import performance_resource_scheduling_r122 as scheduling
import scoped_leaf_producer_r12 as direct
import scoped_parent_setup_r12 as parent
import stage_policy
import theorem_tree_leaf as leaf

MODULE = "FinitePGroups.FrontierR4.SelfZeroSquareZeroActualFactorClass"
TARGET = MODULE.replace(".", "/") + ".lean"
SOURCE = "24d88f0e9160fa54e54e1dddad5293ced0515b10f3a1d57933dc32f0fb78d3a7"
PREFIX = "TASK-FRONTIER-20261123-R122-P02-R128-LEAN-LEAF-SELFZERO-FOUR-PARENT-FRESH-"
SOURCE_TASK = PREFIX + "B1-OWNER"
PUBLISH_TASK = PREFIX + "B2-PUBLICATION"
B1 = "B-20261123T142129Z-057fdae3"
RECORD_SHA = {
    SOURCE_TASK: "e3711d51c92493b1cbc920a99d494a8fbeb692d03fd0468837f671c7d0ce04bb",
    PUBLISH_TASK: "889085528b578942981bef13ea753faf4b2f4bb09f3ebbdf698fda1b5909b341",
}
PARENT_LEDGER = "work/session/R12-20261119/r128-selfzero-original-lift-four-parent-publication/result.json"
PARENT_LEDGER_SHA = "8db2d735377be1a075ae00475b9d0a002c5f6810e56a58cad7f9d980580f32d4"
REGISTRATION_KIND = "MAIN_P02_R128_FOUR_PARENT_PUBLICATION_INPUTS_V4"


def need(condition, reason):
    if not condition:
        raise ValueError("SELF0_V4:" + reason)


def instant(value):
    parsed = datetime.fromisoformat(value)
    need(parsed.utcoffset() is not None, "TIMEZONE_REQUIRED")
    return parsed


def one(rows, reason):
    items = list(rows)
    need(len(items) == 1, reason)
    return items[0]


def _ledger(root, conn):
    db = one((r for r in conn.execute("PRAGMA database_list") if r[1] == "main"), "MAIN_LEDGER")
    need(bool(db[2]) and Path(db[2]).resolve() == root / ".coord/state.sqlite", "WRONG_LEDGER")


def _signed_card(root, conn, task, stage):
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task,)).fetchone()
    need(row is not None and stage.stage == stage_policy.STAGE_B
         and stage_policy.dispatch_allowed(stage, root, row), "EXACT_SIGNED_STAGE_B_CARD")
    txid = "TX-" + task.split("-", 3)[3] + "-01"
    ref = authority.admission_reference(root, txid)
    need(ref["record_sha256"] == RECORD_SHA[task], "ORIGINAL_ADMISSION_CHANGED")
    card = leaf.strict_json(row["jsonl_raw"].encode())
    klass = "B1" if task == SOURCE_TASK else "B2"
    need(row["target"] == TARGET and row["build_class"] == klass
         and card["owner_role"] == "CHILD_WORKER", "SIGNED_LEAF_SCOPE")
    bindings = card["source_bindings"]
    need(len({r["path"] for r in bindings}) == len(bindings), "DUPLICATE_SOURCE_BINDING")
    for refsrc in bindings:
        path = refsrc["path"]
        need(path in card["read_set"]
             and leaf.file_bytes(root, root / path)[1]["sha256"] == refsrc["sha256"], "SOURCE_DRIFT:" + path)
    return row, card, ref


def _live_slot(root, conn, task, run, admission):
    owner = authority.current_owner_binding(root, conn, task, run, admission["transaction_id"])
    actor, attempt = owner["worker_id"], owner["attempt_id"]
    lease = one(conn.execute("SELECT * FROM worker_leases WHERE lease_id=? AND task_id=? AND run_id=?",
                             (owner["lease_id"], task, run)), "CURRENT_LEASE")
    need(owner["owner_role"] == "CHILD_WORKER" and attempt == "ATTEMPT-" + run, "CHILD_OWNER")
    claim = one(conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='CLAIM'",
                             (task, run)), "UNIQUE_CLAIM")
    starts = conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='PROGRESS'", (task, run))
    start = one((e for e in starts if leaf.strict_json(e["payload"].encode()) == {"state": "RUNNING"}),
                "UNIQUE_START")
    slot = one(conn.execute("SELECT * FROM agent_slots WHERE task_id=? AND state='HELD'", (task,)), "HELD_SLOT")
    out = one(conn.execute("SELECT * FROM spawn_outbox WHERE task_id=? AND attempt_id=? AND role='root_child'",
                           (task, attempt)), "UNIQUE_ATTEMPT_OUTBOX")
    claims = conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? AND event_type='SLOT_CLAIM' "
                          "AND event_id>?", (task, actor, start["event_id"]))
    event = one((e for e in claims if leaf.strict_json(e["payload"].encode()).get("slot_id") == slot["slot_id"]),
                "UNIQUE_SLOT_CLAIM")
    payload = leaf.strict_json(event["payload"].encode())
    need(slot["holder"] == actor and slot["role"] == out["role"] == payload["role"] == "root_child"
         and slot["slot_id"] == out["slot_id"] and out["state"] == "ACKED" and not out["ack_error"]
         and out["host_actor_id"] == actor and payload.get("identity_bound") is True, "ACKNOWLEDGED_OWNER")
    need(claim["agent"] == actor and not claim["build_id"] and not start["agent"] and not start["build_id"]
         and not event["agent"] and not event["build_id"]
         and leaf.strict_json(claim["payload"].encode()) == {
             "lane": "proof", "target": TARGET, "owner_role": "CHILD_WORKER"}, "CLAIM_CONTENT")
    need(lease["state"] == "ACTIVE" and not lease["invalidated_at"] and lease["worker_id"] == actor
         and lease["attempt_id"] == attempt and lease["fencing_generation"] == owner["fencing_generation"]
         and instant(lease["issued_at"]) <= instant(start["ts"])
         and instant(lease["issued_at"]) <= instant(lease["last_heartbeat"]) < instant(lease["expires_at"]),
         "SLOT_LEASE_WINDOW")
    need(claim["event_id"] < start["event_id"] < event["event_id"]
         and instant(claim["ts"]) <= instant(start["ts"]) <= instant(slot["claimed_at"])
         <= instant(event["ts"]) <= instant(out["created_at"]) <= instant(out["acked_at"])
         <= datetime.now(timezone.utc), "SLOT_WINDOW")
    for closing_event in conn.execute("SELECT task_id,payload FROM events WHERE event_id>? "
            "AND event_type IN ('CLAIM','TASK_BLOCKED','TASK_DONE','SLOT_RELEASE') AND task_id IN ('',?)",
            (event["event_id"], task)):
        body = leaf.strict_json(closing_event["payload"].encode())
        need(closing_event["task_id"] != task and body.get("slot_id") != slot["slot_id"]
             and not (body.get("reconcile") is True and body.get("released") != 0), "CLOSED_SLOT_WINDOW")
    return {**owner, "slot_id": slot["slot_id"], "outbox_id": out["outbox_id"], "acked_at": out["acked_at"],
            "claim_event": claim["event_id"], "start_event": start["event_id"], "slot_event": event["event_id"]}


def _parent_list(root, signed):
    need({"path": PARENT_LEDGER, "sha256": PARENT_LEDGER_SHA} in signed["source_bindings"], "UNSIGNED_PARENT_LIST")
    raw, ref = leaf.file_bytes(root, root / PARENT_LEDGER, retain=True, limit=1 << 20)
    need(ref["sha256"] == PARENT_LEDGER_SHA, "PARENT_LIST_CHANGED")
    parents = leaf.strict_json(raw)["verified_parent_references"]
    need(len(parents) == 4 and len({r["build"] for r in parents}) == 4, "FOUR_DISTINCT_PAID_BUILDS")
    return parents


def _parent_subjects(conn, references, b1):
    subjects = []
    for ref in references:
        name = ref["source"]["path"].removesuffix(".lean").replace("/", ".")
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (ref["build"],)).fetchone()
        need(row is not None and row["state"] == "DONE" and row["exit_code"] == 0 and row["tokens"] == 0
             and row["class"] == row["resource_class"] == "B2" and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["source_fingerprint"] == ref["source"]["sha256"]
             and instant(row["finished_at"]) <= instant(b1["started_at"]), "PAID_PARENT_IDENTITY:" + name)
        kind = row["build_kind"]
        need((kind == "LAKE_MODULE" and row["validated_target"] == name)
             or (kind == direct.KIND and row["validated_target"] == ref["source"]["path"]), "PAID_PARENT_TARGET")
        subjects.append(parent.ParentSubject(name, row["build_id"], kind))
    return tuple(subjects)


def _bounded_parent(root, conn, subject, ref):
    """Authenticate the scoped original custody records. Full direct input maps remain a separate obligation."""
    row = conn.execute("SELECT * FROM builds WHERE build_id=?", (subject.parent_build,)).fetchone()
    need(not requests._execution_guard_request_provenance(conn, root, row), "PARENT_REQUEST")
    for binding in (ref["source"], ref["olean"]):
        need(leaf.file_bytes(root, root / binding["path"])[1] == binding, "PARENT_BYTES:" + binding["path"])
    if subject.kind == "LAKE_MODULE":
        evidence = parent.paid_parent(root, conn, subject)
        need(evidence["source"] == ref["source"] and evidence["olean"] == ref["olean"], "ORDINARY_PARENT")
        return evidence
    event = one(conn.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",
                             (row["build_id"],)), "PARENT_PASS")
    record = leaf.strict_json(event["payload"].encode())
    need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"] and not event["agent"]
         and record["actual_process_exit_code"] == 0 and record["strict_inputs_current"] is True
         and record["resource_lock_released"] is True and record["stale_input"] is False, "PARENT_PASS_BINDING")
    obs = record["ordinary_module_artifact_observation"]
    before = leaf.strict_json(leaf.bound(root, obs["before"], retain=True, limit=leaf.MAX_JSON_BYTES))
    out = leaf.strict_json(leaf.bound(root, obs["binding"], retain=True, limit=leaf.MAX_JSON_BYTES))
    pub = leaf.strict_json(leaf.bound(root, record["scoped_native_publication"], retain=True, limit=65536))
    need(pub["schema"] == "SCOPED_NATIVE_LEAF_PUBLICATION_V1" and pub["build_id"] == row["build_id"]
         and pub["output"] == obs["binding"] and before["source"] == ref["source"] and out["output"] == ref["olean"]
         and pub["destination"] == ref["olean"] and pub["original_wait"] == record["ordinary_lean_original_wait"]
         and pub["lock"] == native_records._original_build_lock_receipt(conn, row)
         and direct._stage(root, row["build_id"], ref["source"]["path"]).samefile(direct._output(root, subject.parent_module)),
         "PARENT_PUBLICATION")
    direct._verify_original_publication_owner(root, conn, row, subject.parent_module, before, out)
    policy = asset_math_io.prior_native
    policy.require_build(row["build_id"])
    policy.require_recorded_inputs(before["inputs"])
    setup_bytes = leaf.bound(root, out["setup_snapshot"], retain=True, limit=leaf.MAX_JSON_BYTES)
    policy.require_inherited_setup(root, setup_bytes, before["inputs"], asset_math_io.module_producer)
    return {"module": subject.parent_module, "build_id": row["build_id"], "source": ref["source"],
            "olean": ref["olean"], "setup": out["setup_snapshot"], "output": obs["binding"],
            "before": obs["before"], "event": {"event_id": event["event_id"], "row_sha256": fresh_artifact.canonical_hash(dict(event))},
            "original_wait": pub["original_wait"], "historical_complete_map": before["artifact_map"]}


def _check_inputs(root, conn, task, run):
    need(task == PUBLISH_TASK, "EXACT_PUBLICATION_TASK")
    stage = stage_policy.current_stage(conn, root)
    source_row, _, source_tx = _signed_card(root, conn, SOURCE_TASK, stage)
    _, card, publication_tx = _signed_card(root, conn, task, stage)
    need(source_row["state"] == "DONE" and card["depends_on"] == [SOURCE_TASK], "SIGNED_B1_DEPENDENCY")
    owner = _live_slot(root, conn, task, run, publication_tx)
    b1 = conn.execute("SELECT * FROM builds WHERE build_id=?", (B1,)).fetchone()
    need(b1 is not None and b1["task_id"] == SOURCE_TASK and b1["run_id"] != run, "DISTINCT_ORIGINAL_B1")
    references = _parent_list(root, card)
    subjects = _parent_subjects(conn, references, b1)
    # No registration event exists at this point. The original four-parent readers
    # only use module/source/B1/parent identities on this side of registration.
    spec = parent.FourParentSubject(MODULE, SOURCE, B1, subjects, None)
    source = parent._source_header(root, spec)
    original = parent.original_b1(root, conn, spec)
    done = one(conn.execute("SELECT event_id FROM events WHERE event_type='TASK_DONE' AND task_id=? AND run_id=?",
                            (SOURCE_TASK, b1["run_id"])), "B1_SETTLEMENT")
    need(original["source_owner"]["task_id"] == SOURCE_TASK
         and original["event"] < done[0] < owner["claim_event"], "B1_SETTLEMENT_ORDER")
    evidence = [_bounded_parent(root, conn, s, r) for s, r in zip(subjects, references)]
    _, derived = parent.multiple_setup(root, spec, evidence)
    return spec, {"source": source, "source_admission": source_tx, "publication_admission": publication_tx,
                  "publisher": owner, "original_b1": original, "original_b1_done": done[0],
                  "parents": evidence, "derived_setup": derived}


def inspect(root, conn, task_id, run_id, *, full=False):
    """Return a quick read-only sample, or a guarded verified set for one new Main registration."""
    root = Path(root).resolve()
    _ledger(root, conn)
    need(not conn.in_transaction, "FRESH_LEDGER_VIEW_REQUIRED")
    if not full:
        _, evidence = _check_inputs(root, conn, task_id, run_id)
        return {"schema": "SELF0_FOUR_PARENT_INPUT_SAMPLE_V4", **evidence, "registration": False}
    with guarded_recipe(root, conn, task_id, run_id) as (recipe, _check):
        return recipe


@contextmanager
def guarded_recipe(root, conn, task_id, run_id):
    """Keep the same native mutex and memory observer alive through a caller's short journal commit."""
    root = Path(root).resolve()
    _ledger(root, conn)
    need(not conn.in_transaction, "FRESH_LEDGER_VIEW_REQUIRED")
    with scheduling.heavy_verification(root, conn, operation="PAID_SCAN", transaction_id=run_id) as check:
        check()
        spec, initial = _check_inputs(root, conn, task_id, run_id)
        with parent.publication_read(root, integrated_inputs=True):
            verified = parent.trusted_inputs(root, spec)
        check()
        _, final = _check_inputs(root, conn, task_id, run_id)
        need(final == initial and verified["b1"] == final["original_b1"] and verified["parents"] == final["parents"]
             and verified["derived_setup"] == final["derived_setup"] and verified["source_sha256"] == SOURCE
             and verified["schema"] == parent.FOUR_SCHEMA, "FULL_INPUTS_OR_OWNER_CHANGED")
        recipe = {"kind": REGISTRATION_KIND, "source": final["source"], "source_admission": final["source_admission"],
                "publication_admission": final["publication_admission"], "publisher": final["publisher"],
                "original_b1_done": final["original_b1_done"], "module": MODULE, "inputs": verified}
        check()
        yield recipe, check


def registration_recipe(root, conn, task_id, run_id):
    """Propose V4 inputs before the first B2 request. Callers own atomic insertion/revalidation."""
    def before_request():
        need(conn.execute("SELECT 1 FROM events WHERE task_id=? AND run_id=? AND event_type='BUILD_REQUEST' LIMIT 1",
                          (task_id, run_id)).fetchone() is None, "REGISTRATION_MUST_PRECEDE_REQUEST")
    before_request()
    recipe = inspect(root, conn, task_id, run_id, full=True)
    before_request()
    return recipe
