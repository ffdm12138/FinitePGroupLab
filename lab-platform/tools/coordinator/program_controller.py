"""Main-only literature-program command composition.

Pure specs live in program; existing tasks/transactions own every mutation.
No scheduler database, process launcher or mathematical certificate is added.
"""
from __future__ import annotations
import argparse
import json
import sqlite3
from pathlib import Path
from typing import Any
import program as spec
from program import ProgramError, require, digest, load_manifest, task_packet, admission_operations, program_snapshot_read
from core import require_main_actor
from tasks import claim_preflight
from transactions import cmd_transaction


@program_snapshot_read
def program_plan(root: Path, *, db: Path | None = None) -> dict[str, Any]:
    plan = spec.program_plan(root, db=db)
    cards = plan["current_executable_frontier"] + plan["non_executable_frontier"]
    path = db or root / ".coord/state.sqlite"
    if path.is_file():
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3) as conn:
            conn.row_factory = sqlite3.Row
            for card in cards:
                if not card["actionable"] or card["status"] != "READY":
                    continue
                row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (card["id"],)).fetchone()
                if row is None:
                    card.update(actionable=False, reason="RUNTIME_TASK_DISAPPEARED")
                    continue
                check = claim_preflight(conn, row, root)
                card["claim_checked"] = True
                card["dispatchable"] = bool(check.ok)
                if not check.ok:
                    card.update(actionable=False, reason=str(check.code) + ":" + str(check.reason))
    cards.sort(key=lambda c: (c["priority"], c["id"]))
    ready = [c for c in cards if c["actionable"]]
    plan.update(selected=ready[0] if ready else None, current_executable_frontier=ready,
                non_executable_frontier=[c for c in cards if not c["actionable"]])
    return plan


def planner_projection(root: Path) -> dict[str, Any]:
    try:
        return spec.planner_projection(root, plan=program_plan(root))
    except (ProgramError, sqlite3.Error) as exc:
        return {"mode":"EXPLICIT", "selected_frontier":"", "score":None,
                "why":"PROGRAM_FAIL_CLOSED", "frontier_actionable":False,
                "residual_obligation":str(exc), "actionability_reason":"PROGRAM_ERROR",
                "alternatives":[], "channels":[], "saturated_clusters":[], "forbid_further_mint":[],
                "next_representation":"repair_program_contract", "ask_user":"",
                "forbidden":["thesis_fallback"], "ladder":[], "program_error":str(exc)}


@program_snapshot_read
def cmd_program(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    try:
        action = args.program_action
        if action == "check":
            value = load_manifest(root)
            out = {"status": "PASS", "program_id": value["program_id"], "active_scope": value["active_scope"],
                   "targets": len(value["targets"]), "tasks": len(value["tasks"]), "mathematical_completion": False}
        elif action == "plan":
            out = program_plan(root, db=Path(args.db))
        elif action == "packet":
            out = task_packet(root, args.task_id)
        elif action == "admit":
            require(require_main_actor(args, "program_admit"), "MAIN_REQUIRED")
            ops, skipped = admission_operations(root, list(getattr(args, "task", None) or []))
            out = {"status": "PROPOSED", "operations": ops, "skipped_existing": skipped}
            if args.apply and ops:
                txid = "TX-PROGRAM-ADMIT-" + digest(ops)[:20]
                owner = getattr(args, "owner_task", "")
                require(bool(owner), "OWNER_TASK_REQUIRED_FOR_APPLY")
                common = dict(vars(args), _control_plane="main", transaction_id=txid, task_id=owner)
                common.update(expected_writes=json.dumps(["docs/dispatch/tasks.jsonl"]), operations=json.dumps(ops, ensure_ascii=False), operations_file="", handoff="", preconditions="[]", postconditions="[]", note="Versioned program task admission; idempotent; no proof promotion")
                for stage in ("create", "validate", "apply"):
                    code = cmd_transaction(argparse.Namespace(**dict(common, transaction_action=stage)))
                    require(code == 0, f"ADMISSION_TRANSACTION_FAILED:{stage}")
                out = {"status": "ADMITTED_NEEDS_SYNC", "transaction_id": txid, "admitted": len(ops), "skipped_existing": skipped}
            elif args.apply:
                out = {"status": "ALREADY_ADMITTED", "admitted": 0, "skipped_existing": skipped}
        else:
            raise ProgramError(f"UNKNOWN_PROGRAM_ACTION:{action}")
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 1 if out.get("status") in {"ERROR", "INCONSISTENT"} else 0
    except (ProgramError, OSError, json.JSONDecodeError, sqlite3.Error) as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc), "mathematical_completion": False}, ensure_ascii=False))
        return 1
