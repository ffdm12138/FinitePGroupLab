"""REQ-FPG-054. Source-level checks for new Main-admitted Stage B HAND cards.

The existing engineering admission is the durable rollout boundary. Older signed
cards keep their original acceptance contract. This gate never certifies Lean.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

import stage_policy
from research_paths import _covered, _path

ROLLOUT = "TASK-FRONTIER-20261123-R122-P02-R1212-NEW-HAND-FORMAL-GATE"
SCHEMA = "P02_HAND_FORMAL_V2"
RESULT = "P02_HAND_RESULT_V2"


import frontier_authority as _static_frontier_authority


def require(condition, reason):
    if not condition:
        raise ValueError("R1212_" + reason)


def fields(value, names, reason):
    require(isinstance(value, dict) and set(value) == set(names.split()), reason)


def words(value):
    return isinstance(value, str) and bool(value.strip())


def hand(card):
    match = stage_policy.SCIENCE_TASK.fullmatch(str(card.get("task_id", "")))
    return match is not None and match[1] == "RESEARCH"


def anchor(root, card, ref, cache):
    fields(ref, "path sha256 lines", "ANCHOR_FIELDS")
    rel = ref["path"]
    path = _path(root, rel)
    require(_covered(rel, card.get("read_set")) or _covered(rel, card.get("write_set")),
            "ANCHOR_OUT_OF_SCOPE")
    if rel not in cache:
        data = path.read_bytes()
        cache[rel] = hashlib.sha256(data).hexdigest(), data.decode("utf-8-sig").splitlines()
    sha, lines = cache[rel]
    require(ref["sha256"] == sha, "ANCHOR_SHA_MISMATCH:" + rel)
    span = ref["lines"]
    require(isinstance(span, list) and len(span) == 2 and all(type(x) is int for x in span)
            and 1 <= span[0] <= span[1] <= len(lines), "ANCHOR_LINES:" + rel)
    excerpt = "\n".join(lines[span[0]-1:span[1]])
    require(words(excerpt), "EMPTY_ANCHOR")
    return excerpt


def contract(root, card):
    link = card.get("formal_link")
    fields(link, "schema asset_id original lean parents consumer formal_goal minimal_act",
           "NEW_HAND_FORMAL_CONTRACT_REQUIRED")
    require(link["schema"] == SCHEMA, "CONTRACT_VERSION")
    require(all(words(link[k]) for k in ("asset_id", "formal_goal", "minimal_act")), "GOAL_REQUIRED")
    cache = {}
    original = anchor(root, card, link["original"], cache)
    lean = anchor(root, card, link["lean"], cache)
    require(link["original"]["path"].endswith(".md"), "ORIGINAL_TEXT_REQUIRED")
    require(link["lean"]["path"].startswith("FinitePGroups/") and link["lean"]["path"].endswith(".lean"),
            "LEAN_SOURCE_REQUIRED")
    require(isinstance(link["parents"], list) and link["parents"], "PARENTS_REQUIRED")
    seen = set()
    for ref in link["parents"]:
        anchor(root, card, ref, cache)
        key = (ref["path"], *ref["lines"])
        require(ref != link["lean"] and key not in seen, "DUPLICATE_OR_SELF_PARENT")
        seen.add(key)
    anchor(root, card, link["consumer"], cache)
    require(link["consumer"] not in (link["lean"], link["original"]), "SELF_CONSUMER")
    return original, lean


def continuation(root, conn, card):
    """Use one explicitly named unpaid settlement or the latest V2 settlement."""
    explicit = card.get("resolves_formal_event")
    since = conn.execute("SELECT min(event_id) FROM events WHERE task_id=? AND event_type='CLAIM'",
                         (ROLLOUT,)).fetchone()[0]
    require(since is not None, "ROLLOUT_CLAIM_REQUIRED")
    condition, args = "event_id > ?", [since]
    if explicit is not None:
        require(type(explicit) is int and explicit > since, "UNPAID_EVENT_REQUIRED")
        condition, args = "event_id = ?", [explicit]
    debt = conn.execute(
        "SELECT event_id,task_id,payload FROM events WHERE " + condition +
        " AND event_type='TASK_DONE' AND json_extract(payload,'$.pcr_formal_link.schema')=? "
        "ORDER BY event_id DESC LIMIT 1", [*args, RESULT]).fetchone()
    if debt is None:
        require(explicit is None, "UNPAID_EVENT_REQUIRED")
        return
    settled = json.loads(debt["payload"])["pcr_formal_link"]
    previous = conn.execute("SELECT * FROM tasks WHERE task_id=?", (debt["task_id"],)).fetchone()
    require(previous is not None and previous["state"] == "DONE"
            and settled.get("formal_status") == "FORMAL_UNPAID" and settled.get("certifies_lean") is False
            and stage_policy._committed_maintenance(root, previous, exact_card=True), "UNPAID_SOURCE_NOT_SIGNED")
    raw = json.loads(previous["jsonl_raw"])
    prior = raw["formal_link"]
    require(settled["asset_id"] == prior["asset_id"]
            and hashlib.sha256(_path(root, raw["expected_artifact"]).read_bytes()).hexdigest()
            == settled["evidence_sha256"], "UNPAID_EVIDENCE_DRIFT")
    current = card["formal_link"]
    require(any(current[k] != prior[k] for k in ("original", "lean", "consumer", "parents", "formal_goal", "minimal_act")),
            "DUPLICATE_FORMAL_ACT")
    same_goal = (current["original"] == prior["original"] and current["formal_goal"] == prior["formal_goal"]
                 and current["lean"]["path"] == prior["lean"]["path"])
    reaches_consumer = prior["consumer"] in (current["original"], current["lean"])
    returns_to_parent = current["lean"] in prior["parents"] or current["original"] in prior["parents"]
    require(same_goal or reaches_consumer or returns_to_parent, "ADDRESS_UNPAID_EVENT:" + str(debt["event_id"]))


def admission_error(root, conn, card):
    if not hand(card):
        return ""
    if "formal_link" not in card and conn.execute("SELECT 1 FROM tasks WHERE task_id=?", (ROLLOUT,)).fetchone() is None:
        return ""  # A database that has never admitted the rollout retains its version.
    try:
        require(card.get("state") == "READY", "ADMISSION_REQUIRES_READY")
        contract(root, card)
        continuation(root, conn, card)
        return ""
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error) as exc:
        return str(exc)




def transaction_done_error(conn, task_id):
    row = conn.execute("SELECT state,jsonl_raw FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if row is not None and row["state"] != "DONE":
        card = json.loads(row["jsonl_raw"])
        if hand(card) and "formal_link" in card:
            return "R1212_USE_EVIDENCE_CHECKED_FINISH"
    return ""


def finish(root, conn, row, card):
    current_owner_binding = _static_frontier_authority.current_owner_binding
    owner = current_owner_binding(root, conn, row["task_id"], row["owner_run_id"], "")
    require(stage_policy._committed_maintenance(root, row, exact_card=True), "SIGNED_CARD_REQUIRED")
    original, lean = contract(root, card)
    path = _path(root, card["expected_artifact"])
    require(_covered(card["expected_artifact"], card["write_set"]), "RESULT_OUT_OF_SCOPE")
    data = path.read_bytes()
    record = json.loads(data.decode("utf-8-sig"))
    fields(record, "schema task_id run_id artifact review next_action", "RESULT_FIELDS")
    require(record["schema"] == RESULT and record["task_id"] == row["task_id"]
            and record["run_id"] == owner["run_id"], "RESULT_IDENTITY")
    require(words(record["next_action"]), "NEXT_ACTION_REQUIRED")
    report = record["artifact"]
    fields(report, "path sha256", "REPORT_FIELDS")
    rel = report["path"]
    report_path = _path(root, rel)
    require(_covered(rel, card["write_set"]) and report_path != path
            and report_path.suffix.lower() == ".md", "REPORT_OUT_OF_SCOPE")
    report_data = report_path.read_bytes()
    require(hashlib.sha256(report_data).hexdigest() == report["sha256"], "REPORT_SHA")
    written = report_data.decode("utf-8-sig").replace("\r\n", "\n")
    review = record["review"]
    fields(review, "kind original_quote lean_quote quantifiers hypotheses conclusion verdict", "REVIEW_FIELDS")
    require(review["kind"] == "SOURCE_COMPARISON" and review["verdict"] in {"SOURCE_ALIGNED", "GAP_REMAINS"},
            "SOURCE_REVIEW_ONLY")
    for name, excerpt in (("original_quote", original), ("lean_quote", lean)):
        quote = review[name]
        require(words(quote) and quote in excerpt and quote in written, "QUOTE_NOT_BOUND:" + name)
    for name in ("quantifiers", "hypotheses", "conclusion"):
        require(words(review[name]) and review[name] in written, "REVIEW_NOT_IN_REPORT:" + name)
    return {"schema": RESULT, "formal_status": "FORMAL_UNPAID", "certifies_lean": False,
            "asset_id": card["formal_link"]["asset_id"], "verdict": review["verdict"],
            "artifact": report, "evidence_sha256": hashlib.sha256(data).hexdigest(),
            "owner": owner, "next_action": record["next_action"]}
