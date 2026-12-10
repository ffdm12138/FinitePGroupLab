"""Original task/transaction source permission and pinned prior-input policy.

This module reads historical facts only. It grants no build or mathematical
qualification, and has no dependency on an asset context or native launcher.
"""
from pathlib import Path
import prior_native_input_qualification_r123 as prior_policy
import scoped_native_runtime as runtime_sources
import re
import theorem_tree_leaf as leaf
import strict_evidence_io as io
from basis_inventory import _current_leaf_need as need

def _prior_native_policy():
    path = Path(__file__).resolve().with_name("prior_native_input_qualification_r123.py")
    raw, binding = leaf.file_bytes(path.parent, path, retain=True, limit=32768)
    expected = '7bfd5ade1e6c5a7c29c06e2b0c0e5fda6b71e0f6fdf1eb31cfad0684d341a192'
    need(binding["sha256"] == expected, "HISTORICAL_NATIVE_POLICY_SOURCE")
    runtime_sources.require_reader_implementation(prior_policy, path, raw, expected)
    return prior_policy


def _worker_scope(root, row, module, expected, claim, *, direct_output=False):
    """Authenticate the child's exact source permission at the original claim."""
    source = leaf.resources.module_source_relative(module)
    if direct_output:
        source = ".lake/build/lib/lean/" + source.removesuffix(".lean") + ".olean"
    txid = expected.get("task_admission_transaction")
    if txid is None:
        # Conventional run names are only a lookup hint for old descriptors.
        # Unconventionally named transactions can be explicitly located.
        stem, sep, ordinal = row["run_id"].rpartition("-")
        need(sep and ordinal.isdigit() and re.fullmatch(r"RUN-[A-Za-z0-9._-]+", stem),
             "EXPLICIT_TASK_ADMISSION_TRANSACTION_REQUIRED")
        candidates = sorted((root / "work/transactions").glob("TX-" + stem[4:] + "-*.json"))
    else:
        need(type(txid) is str and re.fullmatch(r"TX-[A-Za-z0-9._-]+", txid),
             "TASK_ADMISSION_TRANSACTION_ID")
        candidates = [root / "work/transactions" / (txid + ".json")]
    scope = []
    for path in candidates:
        data = leaf.strict_json(leaf.file_bytes(root, path, retain=True, limit=4 << 20)[0])
        if not any(op.get("op") == "CREATE_FOLLOWUP_TASK" and
                   op.get("record", {}).get("task_id") == row["task_id"]
                   for op in data.get("operations", [])):
            continue
        tx = data
        need(tx["transaction_id"] == path.stem and tx["state"] == "COMMITTED"
             and tx["actor"] == "main" and tx["receipt"] == "work/receipts/" + path.stem + ".receipt.json",
             "MAIN_COMMITTED_TASK_ADMISSION")
        # transaction_prepare_journal seals APPLYING. _finish_projection_journal
        # appends these two projection results only after COMMITTED; the original
        # projection_journal_before capture stays inside both authenticated digests.
        after_apply = {"record_sha256", "updated_at", "applied_at", "ledger_hash_before",
                       "ledger_hash_after", "receipt", "projection_journal_completed",
                       "projection_journal_result"}
        sealed = {k: v for k, v in tx.items() if k not in after_apply}
        sealed.update(state="APPLYING", files_changed=[], operations_applied=[])
        need(io.digest(sealed) == tx["record_sha256"]
             and io.digest({k: v for k, v in sealed.items() if k != "journal_sha256"})
             == tx["journal_sha256"], "TASK_ADMISSION_JOURNAL_DIGEST")
        receipt_path = root / tx["receipt"]
        receipt = leaf.strict_json(leaf.file_bytes(root, receipt_path, retain=True, limit=1 << 20)[0])
        need(not (receipt_path.parent / (path.stem + ".rollback.receipt.json")).exists()
             and all(receipt[k] == tx[k] for k in ("transaction_id", "task_id", "state", "applied_at",
                 "record_sha256", "expected_writes", "files_changed", "operations_applied",
                 "handoff_sha256", "ledger_hash_before", "ledger_hash_after"))
             and "docs/dispatch/tasks.jsonl" in tx["files_changed"]
             and "CREATE_FOLLOWUP_TASK" in tx["operations_applied"]
             and io.instant(tx["applied_at"]) <= io.instant(claim["ts"]),
             "TASK_ADMISSION_WINDOW")
        scope.extend(op["record"] for op in tx["operations"] if op["op"] == "CREATE_FOLLOWUP_TASK"
                     and op["record"]["task_id"] == row["task_id"])
    need(len(scope) == 1, "UNIQUE_COMMITTED_WORKER_TASK_SCOPE")
    task = scope[0]
    need(task["owner_role"] == "CHILD_WORKER" and type(task["write_set"]) is list
         and source in task["write_set"] and io.exact_json(claim["payload"]) == {
             "lane": task["lane"], "target": task["target"], "owner_role": "CHILD_WORKER"},
         "WORKER_ORIGINAL_EXACT_SOURCE_SCOPE")


prior_native = _prior_native_policy()
