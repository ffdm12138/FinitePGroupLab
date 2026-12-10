"""Original registered review identities and bounded slot-history validation.

These read-only predicates authenticate the original Main, reviewer, lease,
fencing and ACK/slot intervals. They do not load a mathematical environment,
validate kernel replay, grant current task authority or issue a certificate.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sqlite3

import public_evidence_io as evidence
import review_run_identity as review_identity

PROFILE = "CURRENT_MATH_ASSET_V2"
ACCEPTANCE_SCHEMA = "MATH_ASSET_ACCEPTANCE_V2"


_SLOT_SCAN_LIMIT = 4096


_SLOT_FILE_REVISION = "4510450b5628ab879e08110c6d7ff427346ffb9e3500d0448c85d9ff5d97e2ed"


_SLOT_PREVIOUS_REVISION = "2b1f140195dd972a2cc5d52a66688dde981bf010906009000a133e95900ab272"


_SLOT_PERF_EVENT_REVISION = "760530997e8cb285b0874279f13a9a6ac19cd1abe60cbc2b64925b306f2a5556"


def _registered(root, asset):
    registry = "docs/registry/base_certificates.jsonl"
    if not (Path(root) / registry).is_file():
        return None
    row = evidence.read_rows_strict(root, registry, "asset_id").get(asset)
    if row is None:
        return None
    evidence.need(row["schema"] == ACCEPTANCE_SCHEMA and row["profile"] == PROFILE,
           "ARCHIVED_REVIEW_REGISTRY_PROFILE")
    value = evidence.bound_json(root, row["acceptance"])
    evidence.need(value["asset_id"] == asset, "ARCHIVED_REVIEW_REGISTRY_ASSET")
    return value


def registered_closed_review(root, conn, record, acceptance):
    if _registered(root, acceptance["asset_id"]) != acceptance:
        return False
    lease = conn.execute("SELECT state FROM worker_leases WHERE lease_id=?",
                         (record["lease_id"],)).fetchone()
    return bool(lease and lease["state"] == "INVALIDATED")


def _only_performance_event_change(original, live):
    header = b"def cmd_event(args: argparse.Namespace) -> int:\n"
    if original.count(header) != 1:
        return False
    preceding, rest = original.split(header)
    guard = b"    if et not in EVENT_TYPES:\n"
    next_event = b'    if et == "OBJECT_UPSERT" and not args.object_id:\n'
    if rest.count(guard) != 1 or rest.count(next_event) != 1:
        return False
    rest = rest.replace(guard, b'    if et != "PERF_ACCEPTED" and et not in EVENT_TYPES:\n')
    rest = rest.replace(next_event,
        b'    if et == "PERF_ACCEPTED":\n'
        b'        from performance_acceptance_r122 import cmd_performance_event\n'
        b'        return cmd_performance_event(args, payload)\n' + next_event)
    return live == preceding + header + rest


def _slot_sources(root, first_time):

    # The R10 and R11 source observations bracket the reviewed change. Both
    # versions use the same ordering, including the priority of anonymous fillers.
    pre_dir = "work/session/R10-20261117/main/compat_snapshot/"
    post_dir = "work/session/R11-20261117/main/journal_install02/"
    def pinned(path, expected):
        data = evidence.inside_file(root, path).read_bytes()
        if len(data) > 256000 or hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("unrecognized slot policy observation")
        return data
    prior = evidence.strict_json(pinned(pre_dir+"manifest.json",
        "959edf9ff7b9bd9867e2a324b413b54e11966307726bf1b78db72336196add8b"))
    installed = evidence.strict_json(pinned(post_dir+"receipt.json",
        "66b4da132e754421e520c265c732a77b09388225ad1adaf6a2809c16029fd600"))
    target = next(v for v in installed["targets"] if v["target"]=="tools/coordinator/tasks.py")
    if (evidence.timestamp(first_time) < evidence.timestamp(prior["at_utc"])
            or target["source"]["sha256"] != _SLOT_FILE_REVISION
            or target["before"]["sha256"] != _SLOT_PREVIOUS_REVISION):
        raise ValueError("slot generation is outside the authenticated observations")
    pinned(pre_dir+"tools/coordinator/tasks.py",_SLOT_PREVIOUS_REVISION)
    pinned(post_dir+"before/tools/coordinator/tasks.py",_SLOT_PREVIOUS_REVISION)
    original = pinned(target["source"]["path"], _SLOT_FILE_REVISION)
    path = evidence.inside_file(root, "tools/coordinator/tasks.py")
    if path.stat().st_size not in (len(original), 101491):
        raise ValueError("unrecognized slot policy observation")
    with path.open("rb") as stream:
        live = stream.read(101492)
    if live == original:
        return
    # The only admitted successor adds the dedicated PERF_ACCEPTED event
    # route. Every other byte, including the slot reconciliation policy and
    # the SLOT_CLAIM / SLOT_RELEASE event routes, stays the archived revision.
    if len(live) != 101491 or hashlib.sha256(live).hexdigest() != _SLOT_PERF_EVENT_REVISION:
        raise ValueError("unrecognized slot policy observation")
    if not _only_performance_event_change(original, live):
        raise ValueError("slot reconciliation source differs from historical policy")


def _fill_summary(payload):
    return (set(payload)=={"reconcile","want","held","created","released"}
            and payload["reconcile"] is True
            and all(type(payload[k]) is int and payload[k]>=0 for k in ("want","held","created","released"))
            and payload["held"]<=payload["want"] and not (payload["created"] and payload["released"]))


def _replayed_filler_release(events, slots, requested, slot_id):
    """Use original event order and all independent slot creation rows between endpoints."""
    by_id={r["slot_id"]:r for r in slots}
    by_time=defaultdict(list)
    for r in slots:
        by_time[r["claimed_at"]].append(r)
    if len(by_id)!=len(slots) or not events:
        return False
    held={}; inserted=set(); last_id=-1; last_time=None; survived=False
    def priority(row):
        role=0 if row["role"]=="harness_reconcile" else (1 if not row["task_id"] or not row["holder"] else 2)
        return role,evidence.timestamp(row["claimed_at"])
    for row in events:
        event_id=row["event_id"]; tag=row["event_type"]; data=evidence.strict_json(row["payload"])
        when=evidence.timestamp(row["ts"])
        if type(event_id) is not int or event_id<=last_id or last_time is not None and when<last_time:
            return False
        last_id,last_time=event_id,when
        if data.get("reconcile") is True:
            if not _fill_summary(data) or row["task_id"] or row["run_id"]:
                return False
            added, removed, total=data["created"],data["released"],data["held"]
            if tag!=("SLOT_CLAIM" if added else "SLOT_RELEASE") or len(held)+added-removed!=total:
                return False
            if added:
                born=[r for r in by_time[row["ts"]] if r["role"]=="harness_reconcile"]
                if (len(born)!=added or any(r["slot_id"] in inserted or r["task_id"]
                        or not r["slot_id"].startswith("SLOT-REC-") or not r["holder"].startswith("HARNESS-REC-")
                        for r in born)):
                    return False
                for r in born:
                    inserted.add(r["slot_id"]);held[r["slot_id"]]=r
            elif removed:
                ranked=sorted(held,key=lambda k:priority(held[k]))
                if removed>len(ranked) or (removed<len(ranked)
                        and priority(held[ranked[removed-1]])==priority(held[ranked[removed]])):
                    return False
                victims=ranked[:removed]
                if event_id==requested:
                    survived=slot_id in held and slot_id not in victims and all(held[k]["role"]=="harness_reconcile" for k in victims)
                for k in victims:
                    del held[k]
        elif tag=="SLOT_CLAIM" and data.get("identity_bound") is True:
            k=data["slot_id"];r=by_id.get(k)
            if (r is None or k in inserted or not r["holder"] or not r["task_id"]
                    or r["role"]=="harness_reconcile" or row["task_id"]!=r["task_id"]
                    or row["run_id"]!=r["holder"] or row["ts"]!=r["claimed_at"]
                    or data["role"]!=r["role"] or type(data["held"]) is not int
                    or data["held"]!=len(held)+1):
                return False
            inserted.add(k);held[k]=r
        elif tag=="SLOT_RELEASE" and data.get("slot_id"):
            held.pop(data["slot_id"],None)
        elif tag=="SLOT_RELEASE" and data.get("reason")=="task_left_live" and row["task_id"]:
            gone=[k for k,r in held.items() if r["task_id"]==row["task_id"]]
            if type(data["n"]) is not int or len(gone)!=data["n"]:
                return False
            for k in gone:
                del held[k]
        elif tag=="SLOT_RELEASE" and data.get("reason")=="sweep_stale" and type(data.get("n")) is int and data["n"]==0:
            continue
        else:
            return False
    return survived and last_id==requested and inserted==set(by_id)


def _count_release_preserves_slot(root, conn, change, box):

    try:
        history=[]; zero=None
        # All global slot activity is relevant, including activity on other tasks.
        for row in conn.execute("SELECT event_id,ts,event_type,task_id,run_id,payload FROM events WHERE "
                "event_id<=? AND event_type IN ('SLOT_CLAIM','SLOT_RELEASE') ORDER BY event_id DESC LIMIT ?",
                (change["event_id"],_SLOT_SCAN_LIMIT)):
            data=evidence.strict_json(row["payload"])
            if (row["event_type"]=="SLOT_RELEASE" and not row["task_id"] and not row["run_id"]
                    and _fill_summary(data) and data["held"]==0):
                zero=row
                break
            history.append(row)
        if (zero is None or not history or history[0]["event_id"]!=change["event_id"]
                or history[0]["payload"]!=change["payload"] or history[0]["ts"]!=change["ts"]):
            return False
        _slot_sources(root,zero["ts"])
        slots=list(conn.execute("SELECT slot_id,role,holder,task_id,claimed_at FROM agent_slots "
              "WHERE claimed_at>=? AND claimed_at<=? ORDER BY claimed_at,slot_id LIMIT ?",
              (zero["ts"],change["ts"],_SLOT_SCAN_LIMIT+1)))
        if len(slots)>_SLOT_SCAN_LIMIT or any(r["claimed_at"]==zero["ts"] for r in slots):
            return False
        return _replayed_filler_release(list(reversed(history)),slots,change["event_id"],box["slot_id"])
    except (KeyError,IndexError,TypeError,ValueError,StopIteration,OSError,sqlite3.Error,evidence.BasisError):
        return False


def _structured_governance_progress(event, payload):
    """Recognize Main's structured progress record, without granting task authority."""
    state = payload.get("state")
    return (event["event_type"] == "PROGRESS" and event["agent"] == "main"
            and payload.get("kind") == "ARC_GOVERNANCE_V43"
            and payload.get("validated_by") == "MAIN_ARC_GOVERNANCE_V43"
            and type(state) is dict
            and type(payload.get("action")) is str and bool(payload["action"])
            and type(payload.get("previous_event_id")) is int and payload["previous_event_id"] >= 0
            and payload.get("state_sha256") == hashlib.sha256(json.dumps(
                state, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")).hexdigest())


def _review_actor_outboxes(conn, task, actor):
    return conn.execute("SELECT o.outbox_id,o.attempt_id,o.slot_id,o.host_actor_id,o.created_at,"
        "o.acked_at,o.ack_error,s.claimed_at,s.holder FROM spawn_outbox o JOIN agent_slots s "
        "ON s.slot_id=o.slot_id AND s.task_id=o.task_id AND s.role=o.role "
        "WHERE o.task_id=? AND o.host_actor_id=? AND o.role='root_child' AND o.state='ACKED'",
        (task,actor)).fetchall()


def check(root, conn, record, acceptance, main_event, action_times):

    need = evidence.need
    when = evidence.timestamp
    task, run, worker, actor = (record[k] for k in ("task_id", "run_id", "worker_id", "actor_id"))
    need(_registered(root, acceptance["asset_id"]) == acceptance, "ARCHIVED_REVIEW_NOT_REGISTERED")
    need(main_event["event_id"] == acceptance["main_event_id"] and main_event["agent"] == "MAIN"
         and main_event["event_type"] == "PROGRESS"
         and main_event["payload"]["asset_id"] == acceptance["asset_id"]
         and main_event["payload"]["decision"] == "ACCEPT_EXACT_SCOPE"
         and main_event["payload"]["semantic_dossier"] == acceptance["semantic_dossier"],
         "ARCHIVED_REVIEW_MAIN_ANCHOR")

    claim = review_identity.official_event(conn, record["claim_event_id"])
    need(claim["task_id"] == task and claim["run_id"] == run and claim["agent"] == worker
         and claim["event_type"] == "CLAIM" and claim["payload"]["owner_role"] == "CHILD_WORKER",
         "ARCHIVED_REVIEW_CLAIM")
    leases = conn.execute("SELECT lease_id,run_id,worker_id,issued_at,last_heartbeat,expires_at,"
        "invalidated_at,state,attempt_id,fencing_generation FROM worker_leases WHERE task_id=? "
        "ORDER BY issued_at", (task,)).fetchall()
    matches = [x for x in leases if x["run_id"] == run]
    need(len(matches) == 1, "ARCHIVED_REVIEW_AMBIGUOUS_ATTEMPT")
    lease = matches[0]
    need(lease["lease_id"] == record["lease_id"] and lease["worker_id"] == worker
         and lease["state"] == "INVALIDATED" and lease["invalidated_at"]
         and lease["attempt_id"] == "ATTEMPT-" + run,
         "ARCHIVED_REVIEW_LEASE")
    issued, beat, expiry, invalidated = map(when, (
        lease["issued_at"], lease["last_heartbeat"], lease["expires_at"], lease["invalidated_at"]))
    need(issued <= beat < expiry and beat <= invalidated, "ARCHIVED_REVIEW_LEASE_CLOCK")
    # The reviewer's last authenticated heartbeat bounds past work. Main's
    # independent acceptance may legitimately follow the end of that run.
    upper = min(beat, when(main_event["ts"]))
    prior = [x for x in leases if when(x["issued_at"]) < issued]
    generation = lease["fencing_generation"]
    need(type(generation) is int and generation >= 0
         and [x["fencing_generation"] for x in prior] == list(range(generation))
         and all(x["state"] == "INVALIDATED" and x["invalidated_at"]
                 and when(x["invalidated_at"]) <= issued for x in prior),
         "ARCHIVED_REVIEW_FENCE_PREDECESSORS")
    later = [x for x in leases if x["lease_id"] != lease["lease_id"] and x not in prior]
    need(all(when(x["issued_at"]) > upper and x["fencing_generation"] > generation
             and x["attempt_id"] != lease["attempt_id"] for x in later), "ARCHIVED_REVIEW_OVERLAP")
    fence = conn.execute("SELECT current_attempt_id,fencing_generation,updated_at "
                         "FROM task_fencing WHERE task_id=?", (task,)).fetchone()
    need([x["fencing_generation"] for x in leases] == list(range(len(leases)))
         and len({x["attempt_id"] for x in leases}) == len(leases)
         and all(x["invalidated_at"] and when(x["invalidated_at"]) <= when(y["issued_at"])
                 for x,y in zip(leases,leases[1:])), "ARCHIVED_REVIEW_FENCE_SEQUENCE")
    need((not fence and len(leases) == 1 and generation == 0) or
         (fence and ((fence["fencing_generation"] == generation
                      and fence["current_attempt_id"] == lease["attempt_id"]) or
                     (fence["fencing_generation"] > generation and when(fence["updated_at"]) > upper
                      and fence["fencing_generation"] == leases[-1]["fencing_generation"]
                      and fence["current_attempt_id"] == leases[-1]["attempt_id"]))),
         "ARCHIVED_REVIEW_FENCING")
    starts = [s for s in conn.execute("SELECT * FROM events WHERE task_id=? AND run_id=? "
              "AND event_type='PROGRESS'", (task,run)) if evidence.strict_json(s["payload"]) == {"state":"RUNNING"}]
    need(len(starts) == 1 and claim["event_id"] < starts[0]["event_id"] < main_event["event_id"]
         and issued <= when(starts[0]["ts"]) <= upper, "ARCHIVED_REVIEW_START")
    start = starts[0]
    need(issued <= when(claim["ts"]) <= when(start["ts"]), "ARCHIVED_REVIEW_CLAIM_TIME")
    task_events = conn.execute("SELECT event_id,ts,event_type,run_id,agent,payload FROM events "
        "WHERE task_id=? AND event_id>? AND event_id<=? AND event_type IN "
        "('CLAIM','TASK_DONE','TASK_BLOCKED','PROGRESS') ORDER BY event_id",
        (task, start["event_id"], main_event["event_id"]))
    disown = None
    for e in task_events:
        data = evidence.strict_json(e["payload"])
        state = data.get("state")
        if e["event_type"] != "PROGRESS" or (state and not _structured_governance_progress(e, data)
                and (state != "RUNNING" or e["run_id"] != run)):
            disown = when(e["ts"])
            break
    boxes = _review_actor_outboxes(conn, task, actor)
    intervals = {}
    for box in boxes:
        if (box["attempt_id"] not in ("",lease["attempt_id"]) or box["ack_error"]
                or box["holder"] not in (actor,run,worker) or not box["acked_at"]
                or not when(claim["ts"]) <= when(box["claimed_at"]) <= when(box["created_at"])
                       <= when(box["acked_at"]) <= upper):
            continue
        claims = [s for s in conn.execute("SELECT * FROM events WHERE task_id=? AND run_id IN (?,?,?) "
            "AND event_type='SLOT_CLAIM' AND event_id>? AND event_id<?",
            (task,run,worker,actor,claim["event_id"],main_event["event_id"]))
            if evidence.strict_json(s["payload"]).get("slot_id") == box["slot_id"]]
        need(len(claims) == 1 and claims[0]["ts"] == box["claimed_at"]
             and evidence.strict_json(claims[0]["payload"]).get("identity_bound") is True
             and evidence.strict_json(claims[0]["payload"]).get("role") == "root_child"
             and (when(claims[0]["ts"]) <= when(start["ts"])
                  if claims[0]["event_id"] < start["event_id"]
                  else when(start["ts"]) <= when(claims[0]["ts"])),
             "ARCHIVED_REVIEW_SLOT_CLAIM")
        if disown is not None and when(box["acked_at"]) >= disown:
            continue
        end, exclusive = (disown, True) if disown is not None and disown <= upper else (upper, False)
        changes = conn.execute("SELECT event_id,event_type,ts,payload,task_id,run_id,agent FROM events WHERE event_id>? "
            "AND event_id<=? AND ((event_type='SLOT_RELEASE' AND (task_id='' OR task_id=?)) OR "
            "(task_id=? AND event_type IN ('CLAIM','TASK_DONE','TASK_BLOCKED','PROGRESS'))) ORDER BY event_id",
            (claims[0]["event_id"],main_event["event_id"],task,task))
        for change in changes:
            kind, data = change["event_type"], evidence.strict_json(change["payload"])
            if kind == "PROGRESS" and ("state" not in data or
                    data["state"] == "RUNNING" and change["run_id"] == run
                    or _structured_governance_progress(change, data)):
                continue
            if kind == "SLOT_RELEASE":
                if data.get("slot_id"):
                    if data["slot_id"] != box["slot_id"]:
                        continue
                elif change["task_id"] == task and change["run_id"] in (actor,worker,run):
                    pass
                elif data.get("reconcile") is True and type(data.get("released")) is int:
                    if data["released"] == 0 or _count_release_preserves_slot(root,conn,change,box):
                        continue
                elif data.get("reason") == "sweep_stale" and type(data.get("n")) is int:
                    if data["n"] == 0:
                        continue
                # A global release without resolvable identity ends this slot interval.
            if when(change["ts"]) <= end:
                end,exclusive = when(change["ts"]), True
            break
        intervals[box["outbox_id"]] = (max(when(start["ts"]),when(box["acked_at"])),end,exclusive)
    need(record["outbox_id"] in intervals and bool(action_times),"ARCHIVED_REVIEW_ACK")
    ticks = [when(t) for t in action_times]
    for tick in ticks:
        need(any(lo <= tick and (tick < hi if exclusive else tick <= hi)
                 for lo,hi,exclusive in intervals.values()), "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT")
    # A second host actor can have its own ACK without a second task claim.
    # An explicit prior fence revocation or slot release can prove disjointness.
    foreign = conn.execute("SELECT slot_id,attempt_id,acked_at FROM spawn_outbox WHERE task_id=? "
        "AND role='root_child' AND state='ACKED' AND host_actor_id<>?", (task, actor))
    for slot in foreign:
        ack = when(slot["acked_at"])
        if ack > max(ticks):
            continue
        if any(slot["attempt_id"] == other["attempt_id"]
               and ack <= when(other["invalidated_at"]) <= issued for other in prior):
            continue
        ends = [when(e["ts"]) for e in conn.execute("SELECT ts,payload FROM events "
                "WHERE event_type='SLOT_RELEASE' AND (task_id=? OR task_id='') AND event_id<=?",
                (task, main_event["event_id"]))
                if evidence.strict_json(e["payload"]).get("slot_id") == slot["slot_id"]
                and when(e["ts"]) > ack]
        end = min(ends) if ends else None
        need(not any(ack <= tick and (end is None or tick <= end) for tick in ticks),
             "ARCHIVED_REVIEW_COMPETING_ACTOR")
