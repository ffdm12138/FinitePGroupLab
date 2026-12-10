"""Read-only fixed-negative review contracts; no native or mathematical issuer.

Main supplies freshly revalidated fixed native and stale-artifact subjects to
this consumer. Review identity uses the same official predicates as current
mathematical L3, without importing that higher-level asset service. Human S/L
judgment remains explicit different-author review plus Main's actual review.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path

import build_input_manifest as inputs
import certification_negative_inputs as negative
import certification_task_contract as contracts
import review_run_identity as identity
from frontier_admission_io import _committed_admission
from task_admission_identity import canonical_admission_transaction_id, task_contract


CONTRACT_SCHEMA = "FIXED_NEGATIVE_REVIEW_CONTRACT_V1"
REVIEW_SCHEMA = "FIXED_NEGATIVE_INDEPENDENT_REVIEW_V1"
MAIN_SCHEMA = "FIXED_NEGATIVE_MAIN_REVIEW_V1"
ACCEPTANCE_KIND = "NEGATIVE_REGRESSION_ACCEPTANCE_V1"
PREPARATION_KIND = "NEGATIVE_REVIEW_PREPARATION_V1"
MAX_JSON_BYTES = 30000
CLASS_CASES = {"SORRY": ["SORRY"], "CUSTOM_AXIOM": ["CUSTOM_AXIOM"],
               "SEMANTIC_OR_EXACT_ORDER_DRIFT": ["EXTRA_PREMISE", "EXACT_ORDER"],
               "STALE_OLEAN": ["STALE_OLEAN"]}


def need(value, reason):
    if not value:
        raise ValueError("NEGATIVE_REVIEW:" + reason)


def shape(value, keys, reason):
    need(type(value) is dict and set(value) == set(keys), reason)
    return value


def prose(value, reason, minimum=24):
    need(type(value) is str and len(value.strip()) >= minimum, reason)
    return value


def digest(value):
    return hashlib.sha256(inputs.canonical(value)).hexdigest()


def prepared_before_event(prepared, event_text):
    """Only core.now_iso's exact UTC wire format denotes a whole-second bucket."""
    event_at = identity.timestamp(event_text)
    if event_text == event_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"):
        return prepared.astimezone(timezone.utc).replace(microsecond=0) <= event_at
    return prepared <= event_at


def bound_json(root, ref):
    inputs.reference(ref)
    need(0 < ref["bytes"] < MAX_JSON_BYTES, "JSON_MUST_BE_BELOW_30000_BYTES")
    return inputs.strict_json(inputs.read_bound(root, ref, limit=MAX_JSON_BYTES - 1))


def author_ids(conn, authors, main_refs):
    need(type(authors) is list and 0 < len(authors) <= 16 and type(main_refs) is list,
         "ACTUAL_AUTHORS_REQUIRED")
    values = [identity.participant(conn, author, main_refs) for author in authors]
    need(len(set(values)) == len(values), "AUTHOR_IDENTITY_DUPLICATE")
    return values


def case_bindings(inspection):
    """Bind actual native expression/graph digests, never a declaration's name alone."""
    need(set(inspection["cases"]) == set(negative.CASE_ORDER), "FOUR_NATIVE_CASES_REQUIRED")
    result = {}
    for name in negative.CASE_ORDER:
        observed, fixed = inspection["cases"][name], negative.CASES[name]
        if "axiom" in fixed:
            need(observed["status"] == "REJECTED_BY_SHARED_AXIOM_CONTRACT"
                 and observed["forbidden_axiom"] == fixed["axiom"], "SPECIFIC_AXIOM_REFUSAL")
            result[name] = {"actual_fqn": fixed["actual"], "forbidden_axiom": fixed["axiom"],
                            "raw_case_sha256": observed["raw_sha256"]}
        else:
            need(observed["status"] == "PENDING_INDEPENDENT_S_L", "SEMANTIC_CASE_NOT_OBSERVED")
            actual = observed["observation"]
            result[name] = {"actual_fqn": fixed["actual"], "statement_fqn": fixed["statement"],
                "counterexample_fqn": fixed["counterexample"],
                "statement_expr_sha256": negative.metadata.codec.digest(observed["statement"]["statement_expr"]),
                "actual_type_expr_sha256": actual["targets"][fixed["actual"]]["type_expr_sha256"],
                "counterexample_type_expr_sha256": actual["targets"][fixed["counterexample"]]["type_expr_sha256"],
                "declaration_graph_sha256": actual["declaration_graph_sha256"],
                "raw_case_sha256": actual["raw_sha256"]}
    return result


def checked_contract(value):
    shape(value, {"schema", "task_id", "prepared_at", "subject", "required_reads", "authors",
        "main_actor_references", "authorship_basis", "mathematical_acceptance"}, "CONTRACT_FIELDS")
    need(value["schema"] == CONTRACT_SCHEMA and value["mathematical_acceptance"] is False
         and contracts.task_kind(value["task_id"]) == "REVIEW", "CONTRACT_SCHEMA_OR_SCOPE")
    identity.timestamp(value["prepared_at"])
    prose(value["authorship_basis"], "ACTUAL_AUTHORSHIP_BASIS")
    need(type(value["required_reads"]) is list and 0 < len(value["required_reads"]) <= 32,
         "REQUIRED_READS")
    seen = set()
    for ref in value["required_reads"]:
        inputs.reference(ref)
        need(ref["path"] not in seen, "REQUIRED_READ_ALIAS")
        seen.add(ref["path"])
    return value


def committed_review_card(root, conn, contract_ref, contract):
    row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (contract["task_id"],)).fetchone()
    need(row is not None and row["owner_role"] == "CHILD_WORKER", "REAL_CHILD_REVIEW_TASK")
    card = inputs.strict_json(row["jsonl_raw"].encode("utf-8"))
    parsed = contracts.parse_task(card)
    need(parsed["kind"] == "REVIEW" and parsed["input_binding"]["contract"] == contract_ref,
         "EXACT_REVIEW_CONTRACT_CARD")
    tx = _committed_admission(Path(root), canonical_admission_transaction_id(contract["task_id"]))
    operations = tx.get("operations")
    need(type(operations) is list and len(operations) == 1 and type(operations[0]) is dict
         and operations[0].get("op") == "CREATE_FOLLOWUP_TASK", "EXACT_MAIN_REVIEW_ADMISSION")
    original = operations[0].get("record")
    need(type(original) is dict and original.get("owner_role") == card.get("owner_role") == "CHILD_WORKER"
         and task_contract(original) == task_contract(card), "COMMITTED_REVIEW_CARD_CHANGED")
    need(all(row[key] == card[key] for key in ("task_id", "target", "lane", "task_class", "build_class")),
         "REVIEW_TASK_PROJECTION_CHANGED")
    return row, parsed


def checked_handoff(root, conn, main, reviewer, review_ref, completed):
    """Join the real Worker submission to Main's committed immutable handoff."""
    txid = main["handoff_transaction_id"]
    need(type(txid) is str and txid.startswith("TX-"), "HANDOFF_TRANSACTION_REQUIRED")
    tx = _committed_admission(Path(root), txid)
    submission = shape(bound_json(root, main["handoff_submission"]), {"schema_version", "task_id", "run_id",
        "worker_id", "lease_id", "attempt_id", "fencing_generation", "submission_id", "handoff",
        "handoff_sha256", "submitted_at", "status", "main_apply_required"}, "HANDOFF_SUBMISSION_FIELDS")
    lease = conn.execute("SELECT attempt_id,fencing_generation FROM worker_leases WHERE lease_id=?",
                         (reviewer["lease_id"],)).fetchone()
    need(submission.get("schema_version") == "HANDOFF_SUBMISSION_V2"
         and all(submission.get(key) == reviewer[key] for key in ("task_id", "run_id", "worker_id", "lease_id"))
         and submission.get("attempt_id") == lease["attempt_id"]
         and type(submission.get("fencing_generation")) is int
         and submission["fencing_generation"] == lease["fencing_generation"]
         and submission.get("status") == "SUBMITTED" and submission.get("main_apply_required") is True,
         "ACTUAL_HANDOFF_SUBMISSION_BINDING")
    # The transaction records the task-fence epoch from current_fence. A new
    # task has the real epoch (0, ""), while its first issued Worker lease has
    # a nonempty attempt. The actual Worker attempt is still bound below by
    # the exact committed handoff SHA and the V2 submission/lease identity.
    # Once fenced, the transaction must also name that exact Worker attempt.
    generation, attempt = lease["fencing_generation"], lease["attempt_id"]
    need(type(generation) is int and generation >= 0
         and type(attempt) is str and bool(attempt.strip())
         and type(tx.get("fencing_generation")) is int
         and tx["fencing_generation"] == generation
         and (tx.get("attempt_id") == attempt
              or (generation == 0 and tx.get("attempt_id") == "")),
         "MAIN_HANDOFF_COMMIT_BINDING")
    need(tx.get("task_id") == reviewer["task_id"] and tx.get("handoff") == submission.get("handoff")
         and tx.get("handoff_sha256") == submission.get("handoff_sha256")
         and tx.get("operations") == [] and tx.get("expected_writes") == [], "MAIN_HANDOFF_COMMIT_BINDING")
    committed_receipt = bound_json(root, inputs.root_reference(Path(root), Path(root) / tx["receipt"]))
    need(committed_receipt.get("applied_at") == tx.get("applied_at")
         and committed_receipt.get("handoff_sha256") == submission["handoff_sha256"],
         "MAIN_HANDOFF_RECEIPT_TIME_OR_BYTES")
    relative = submission["handoff"]
    need(relative == "work/handoffs/" + reviewer["task_id"] + ".json"
         and main["handoff_submission"]["path"].startswith("work/receipts/HANDOFF-")
         and main["handoff_submission"]["path"].endswith(".submit.json"), "HANDOFF_OWN_SCOPE")
    raw = inputs.read_file(Path(root) / relative, limit=MAX_JSON_BYTES - 1, retain=True)[0]
    need(hashlib.sha256(raw).hexdigest() == submission["handoff_sha256"], "HANDOFF_BYTES_CHANGED")
    handoff = inputs.strict_json(raw)
    need(handoff.get("task_id") == reviewer["task_id"] and handoff.get("worker_id") == reviewer["worker_id"]
         and handoff.get("attempt_id") == lease["attempt_id"]
         and handoff.get("result_status") == "PASS" and handoff.get("proof_kind") == "INFRASTRUCTURE"
         and handoff.get("blockers") == []
         and handoff.get("lean") == {"declarations": [], "build_requests": [], "build_results": []}
         and "FIXED_NEGATIVE_REVIEW_REF:" + inputs.canonical(review_ref).decode().strip()
             in handoff.get("findings", []), "ACTUAL_REVIEW_HANDOFF_REQUIRED")
    need(completed <= identity.timestamp(handoff["finished_at"])
         <= identity.timestamp(submission["submitted_at"])
         <= identity.timestamp(tx["applied_at"])
         <= identity.timestamp(main["reviewed_at"]), "HANDOFF_REAL_TIME_ORDER")
    return {"transaction_id": txid, "submission": main["handoff_submission"],
            "handoff": inputs.root_reference(Path(root), Path(root) / relative)}


def validate(root, conn, *, contract_ref, subject, review_ref, main_ref):
    """Check only a freshly authenticated Main subject, not caller-paid flags.

    The Main entrypoint computes ``subject`` itself from the existing native
    verifier and read-only A/B validator on every call. No CLI field accepts it.
    """
    contract = checked_contract(bound_json(root, contract_ref))
    need(contract["subject"] == subject, "CURRENT_AUTHENTIC_SUBJECT_MISMATCH")
    row, parsed = committed_review_card(root, conn, contract_ref, contract)
    review = shape(bound_json(root, review_ref), {"schema", "contract", "reviewer", "disclosure",
        "started_at", "completed_at", "reads", "cases", "open_obligations", "mathematical_acceptance"},
        "REVIEW_FIELDS")
    need(review["schema"] == REVIEW_SCHEMA and review["contract"] == contract_ref
         and review["mathematical_acceptance"] is False and review["open_obligations"] == [],
         "REVIEW_SCHEMA_OR_UNPAID")
    reviewer = review["reviewer"]
    reviewer_id = identity.participant(conn, reviewer, contract["main_actor_references"])
    need(reviewer["task_id"] == contract["task_id"] and reviewer_id not in
         author_ids(conn, contract["authors"], contract["main_actor_references"]), "DIFFERENT_ACTUAL_AUTHOR_REQUIRED")
    lower, upper = identity.review_window(conn, reviewer, current_actions=True)
    prepared, started, completed = (identity.timestamp(value) for value in
        (contract["prepared_at"], review["started_at"], review["completed_at"]))
    ack = conn.execute("SELECT acked_at FROM spawn_outbox WHERE outbox_id=?", (reviewer["outbox_id"],)).fetchone()
    preparations = conn.execute("SELECT event_id,event_type,agent,ts,payload FROM events WHERE object_id=? AND task_id=?",
                               (PREPARATION_KIND, contract["task_id"])).fetchall()
    need(len(preparations) == 1, "UNIQUE_MAIN_PREPARATION_REQUIRED")
    preparation = preparations[0]
    payload = inputs.strict_json(preparation["payload"].encode("utf-8"))
    need(preparation["event_type"] == "PROGRESS" and preparation["agent"] == "main"
         and preparation["event_id"] < reviewer["claim_event_id"]
         and prepared_before_event(prepared, preparation["ts"])
         and identity.timestamp(preparation["ts"]) <= lower
         and payload == {"kind": PREPARATION_KIND, "contract": contract_ref,
                         "subject_sha256": digest(subject), "mathematical_acceptance": False},
         "REAL_PREPARATION_BEFORE_NEW_CLAIM_REQUIRED")
    need(prepared <= lower <= started <= completed and identity.timestamp(ack["acked_at"]) <= started
         and (upper is None or completed <= upper) and completed <= datetime.now(timezone.utc),
         "ACTUAL_NEW_REVIEW_WINDOW_REQUIRED")
    disclosure = shape(review["disclosure"], {"shared_host", "blindness", "host_enforced_access",
        "authored_mathematical_fixture", "authored_frozen_statement", "authored_engineering_consumer_changes",
        "prior_exposure", "transcript_exposure"}, "DISCLOSURE_FIELDS")
    need(disclosure["shared_host"] is True and disclosure["blindness"] == "DISCLOSED_NONBLIND"
         and disclosure["host_enforced_access"] == "NOT_ASSERTED"
         and disclosure["authored_mathematical_fixture"] is False
         and disclosure["authored_frozen_statement"] is False
         and type(disclosure["authored_engineering_consumer_changes"]) is bool
         and type(disclosure["prior_exposure"]) is list
         and all(type(item) is str and item.strip() for item in disclosure["prior_exposure"]),
         "REAL_DISCLOSED_INDEPENDENCE_REQUIRED")
    prose(disclosure["transcript_exposure"], "TRANSCRIPT_EXPOSURE_REQUIRED")
    required = {digest(ref): ref for ref in [contract_ref, *contract["required_reads"]]}
    reads = review["reads"]
    need(type(reads) is list and 0 < len(reads) <= 64, "ACTUAL_READ_LEDGER_REQUIRED")
    covered, previous = set(), started
    for index, entry in enumerate(reads, 1):
        shape(entry, {"sequence", "at", "reference", "mode", "human_scope", "returned_complete"}, "READ_FIELDS")
        need(type(entry["sequence"]) is int and entry["sequence"] == index, "READ_SEQUENCE")
        at = identity.timestamp(entry["at"])
        need(previous <= at <= completed, "READ_OUTSIDE_REAL_WINDOW")
        previous = at
        prose(entry["human_scope"], "ACTUAL_HUMAN_READ_SCOPE")
        need(entry["mode"] in {"FULL_TEXT", "FULL_TYPE", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE", "PARTIAL_OR_TRUNCATED"}
             and type(entry["returned_complete"]) is bool, "READ_MODE")
        inputs.read_bound(root, entry["reference"], limit=65 << 20)
        key = digest(entry["reference"])
        if entry["returned_complete"] and entry["mode"] != "PARTIAL_OR_TRUNCATED":
            covered.add(key)
    need(set(required) <= covered, "REQUIRED_EVIDENCE_NOT_ACTUALLY_READ")
    cases = review["cases"]
    need(type(cases) is dict and set(cases) == {*negative.CASE_ORDER, "STALE_OLEAN"}, "ALL_NEGATIVE_CASES_REQUIRED")
    source = inputs.read_bound(root, subject["source"], limit=inputs.MAX_SOURCE_BYTES).decode("utf-8-sig")
    for name, binding in subject["case_bindings"].items():
        case = shape(cases[name], {"binding", "verdict", "argument", "source_excerpts"}, "CASE_FIELDS")
        need(case["binding"] == binding and case["verdict"] == "REJECT", "ACTUAL_CASE_BINDING_OR_VERDICT")
        prose(case["argument"], "SUBSTANTIVE_CASE_ARGUMENT", 48)
        excerpts = case["source_excerpts"]
        need(type(excerpts) is list and 0 < len(excerpts) <= 8
             and all(type(text) is str and len(text) >= 8 and text in source for text in excerpts),
             "CASE_SOURCE_EXCERPTS_NOT_BOUND")
    stale = shape(cases["STALE_OLEAN"], {"binding", "verdict", "argument"}, "STALE_REVIEW_FIELDS")
    need(stale["binding"] == subject["stale"] and stale["verdict"] == "REJECT", "ACTUAL_STALE_BINDING_OR_VERDICT")
    prose(stale["argument"], "SUBSTANTIVE_STALE_ARGUMENT", 48)
    main = shape(bound_json(root, main_ref), {"schema", "contract", "review", "reviewed_at", "decision",
        "assessments", "read_references", "open_obligations", "mathematical_acceptance",
        "handoff_transaction_id", "handoff_submission"}, "MAIN_REVIEW_FIELDS")
    need(main["schema"] == MAIN_SCHEMA and main["contract"] == contract_ref and main["review"] == review_ref
         and main["decision"] == "ACCEPT_FOUR_CLASS_REJECTION_ONLY" and main["open_obligations"] == []
         and main["mathematical_acceptance"] is False, "ACTUAL_MAIN_REVIEW_REQUIRED")
    need(completed <= identity.timestamp(main["reviewed_at"]) <= datetime.now(timezone.utc), "MAIN_REVIEW_TIME")
    need(type(main["assessments"]) is dict and set(main["assessments"]) == set(cases), "MAIN_EACH_CASE_REVIEW")
    for value in main["assessments"].values():
        prose(value, "SUBSTANTIVE_MAIN_ASSESSMENT", 48)
    refs = main["read_references"]
    need(type(refs) is list and len(refs) <= 40
         and {digest(ref) for ref in [*required.values(), review_ref]} <= {digest(ref) for ref in refs},
         "MAIN_FULL_EVIDENCE_READ_REQUIRED")
    for ref in refs:
        inputs.read_bound(root, ref, limit=65 << 20)
    own = parsed["directory"]
    need(review_ref["path"] == own + "review.json" and main_ref["path"] == own + "main-review.json",
         "REVIEW_OUTPUT_OWN_SCOPE")
    handoff = checked_handoff(root, conn, main, reviewer, review_ref, completed)
    return {"reviewer": reviewer, "review": review_ref, "main_review": main_ref,
        "contract": contract_ref, "subject_sha256": digest(subject), "classes": CLASS_CASES,
        "independent_semantics_paid": True, "all_four_classes_paid": True,
        "engineering_unpaid": subject["engineering_unpaid"], "handoff": handoff, "p1_fully_closed": False,
        "mathematical_acceptance": False, "asset_settlement_allowed": False,
        "trust_boundary": "Actual different-author review and Main records; no host-enforced blindness or human-attention proof."}
