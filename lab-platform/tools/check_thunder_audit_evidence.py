#!/usr/bin/env python3

"""Read-only corroboration of the finite p-group THUNDER audit documents.



This is an anti-misreporting gate, NOT a Lean kernel checker, not human

semantic adjudication, and not a replacement for coordinator completion-check.

It does not mutate SQLite, registries, task states, or historical receipts.

"""

from __future__ import annotations

from pathlib import Path

from collections import Counter

import argparse

import json

import re

import sqlite3

import subprocess

import sys



ROOT = Path(__file__).resolve().parent.parent

REPORTS = ROOT / "docs/research/reliability-audit-20261017"

PLAN = ROOT / "docs/exec-plans/active/2026-10-19-thunder-mathematical-reliability-and-trusted-base.md"

GOAL = ROOT / "docs/reference/gemini-thunder-longrun-goal-20261019.md"

BS = chr(96)

BUILD_RE = re.compile(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}")





def rows_by_id(path: Path, key: str) -> dict[str, dict]:

    out: dict[str, dict] = {}

    for line in path.read_text(encoding="utf-8-sig").splitlines():

        if not line.strip():

            continue

        row = json.loads(line)

        value = row[key]

        if value in out:

            raise ValueError("Duplicate ID in registry: " + str(value))

        out[value] = row

    return out





def report_build_table(text: str) -> list[dict[str, str]]:

    records = []

    for line in text.splitlines():

        if not line.startswith("|"):

            continue

        columns = [s.strip() for s in line.strip("|").split("|")]

        if len(columns) < 5:

            continue

        m = BUILD_RE.search(columns[0])

        if not m:

            continue

        kind_match = re.search(r"\b(?:LEAN_FILE|LAKE_MODULE|BASIS_REPLAY)\b", columns[2])

        state_match = re.search(r"\b(DONE|FAILED)\s*/\s*(-?\d+)\b", columns[3])

        if kind_match is None or state_match is None:

            raise ValueError("Build report has incomplete status/kind: " + line[:180])

        records.append({"build_id": m.group(), "kind": kind_match.group(),

                        "state": state_match.group(1),

                        "exit": int(state_match.group(2))})

    return records





def main() -> int:

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("--json", action="store_true", help="print machine-readable result")

    args = parser.parse_args()

    fail: list[str] = []

    notes: list[str] = []

    files = sorted(REPORTS.glob("0?_*.md"))

    if len(files) != 9:

        fail.append("NINE_REPORT_FILES_EXPECTED: found " + str(len(files)))

    for file in files:

        text = file.read_text(encoding="utf-8")

        if text.count("AUDIT_STATUS: PARTIAL_NOT_ACCEPTED") != 1:

            fail.append("UNSUPPORTED_FINAL_AUDIT_CLAIM_OR_MISSING_MARKER:" + file.name)

    trusted = subprocess.run([sys.executable, "tools/trusted_base.py", "summary"],

                             cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)

    if trusted.returncode:

        fail.append("TRUSTED_BASE_TOOL_FAILED:" + trusted.stderr[-150:])

        trusted_summary = {}

    else:

        trusted_summary = json.loads(trusted.stdout)

    comp = subprocess.run([sys.executable, "tools/coordinator/coord.py", "completion-check", "--scope", "thesis"],

                          cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)

    try:
        completion = json.loads(comp.stdout)
    except Exception:
        completion = {}
        if comp.returncode:
            fail.append("COMPLETION_CHECK_TOOL_FAILED:" + comp.stderr[-150:])

    project_state = completion.get("project_state")

    cert = completion.get("completion_certificate") or {}

    current_export_ready = trusted_summary.get("counts", {}).get("scoped_export_ready")

    base_ready = trusted_summary.get("base_export_ready")

    plan_text = PLAN.read_text(encoding="utf-8")

    goal_text = GOAL.read_text(encoding="utf-8")

    final = REPORTS / "09_final_acceptance_and_completion_report.md"

    final_text = final.read_text(encoding="utf-8")

    if "Status: ACTIVE" not in plan_text:

        fail.append("AUDIT_EXECPLAN_NOT_ACTIVE")

    if project_state != "COMPLETE":

        if re.search(r"(?m)^- \[x\] M8:", plan_text):

            fail.append("FINAL_MILESTONE_CHECKED_WHILE_PROJECT_NOT_COMPLETE")

        if "NOT_COMPLETE" not in final_text:

            fail.append("INCOMPLETE_PROJECT_NOT_DISCLOSED_IN_FINAL_REPORT")

        if "CERTIFICATE_NOT_FOUND" not in final_text and cert.get("code") == "CERTIFICATE_NOT_FOUND":

            fail.append("MISSING_CERTIFICATE_NOT_DISCLOSED")

        if base_ready is False and "0/15" not in final_text:

            fail.append("UNACCEPTED_BASE_ASSETS_NOT_DISCLOSED")

    if "READY=0" not in goal_text or "NOT_COMPLETE" not in goal_text:

        fail.append("LONGRUN_GOAL_MISSING_READY0_NONTERMINAL_RULE")

    if "FIRST_UNPAID_GAP" not in goal_text or "BASIS_REPLAY" not in goal_text:

        fail.append("LONGRUN_GOAL_MISSING_UNPAID_MATH_OR_REPLAY_BOUNDARY")



    source_matrix = (REPORTS / "02_mathematical_semantics_report.md").read_text(encoding="utf-8")

    registry = rows_by_id(ROOT / "docs/registry/theorems.jsonl", "theorem_id")

    table = []

    for line in source_matrix.splitlines():

        if line.startswith("| THESIS-") or line.startswith("| EXT-"):

            columns = [v.strip() for v in line.strip("|").split("|")]

            if len(columns) < 6:

                fail.append("MALFORMED_SOURCE_TABLE_ROW:" + line[:85])

            else:

                table.append((columns[0], columns[2]))

    if set(x[0] for x in table) != set(registry):

        fail.append("SOURCE_ROW_IDS_DIFFER_FROM_REGISTRY")

    if len(table) != len(registry):

        fail.append("SOURCE_TABLE_ROW_COUNT_MISMATCH")

    for theorem_id, terminal in table:

        expected = str(registry.get(theorem_id, {}).get("proof_terminal_status"))

        if expected != terminal:

            fail.append(f"SOURCE_STATUS_MISMATCH:{theorem_id}:{terminal}!={expected}")



    literature_data = json.loads(

        (REPORTS / "literature/research_database.json").read_text(encoding="utf-8"))

    literature_ids = {str(a["id"]) for a in literature_data.get("articles", [])}

    literature_doc = (REPORTS / "03_published_literature_knowledge_base.md").read_text(encoding="utf-8")

    literature_rows = []

    for line in literature_doc.splitlines():

        if not line.startswith("|"):

            continue

        columns = [v.strip() for v in line.strip("|").split("|")]

        if len(columns) >= 6 and columns[0] in literature_ids:

            literature_rows.append(columns[0])

    if set(literature_rows) != literature_ids or len(literature_rows) != len(literature_ids):

        fail.append("LITERATURE_ROWS_DIFFER_FROM_DATABASE")

    if "UNVERIFIED_PROVENANCE" not in literature_doc:

        fail.append("THESIS_ORIGINAL_YEAR_AND_SCHOOL_MUST_REMAIN_UNVERIFIED")



    verification_doc = (REPORTS / "07_test_and_compilation_report.md").read_text(encoding="utf-8")

    displayed_builds = report_build_table(verification_doc)

    conn = sqlite3.connect((ROOT / ".coord/state.sqlite").as_uri()+"?mode=ro",uri=True,timeout=10)

    conn.row_factory = sqlite3.Row

    try:

        for record in displayed_builds:

            job = conn.execute(

                "SELECT build_kind,state,exit_code FROM builds WHERE build_id=?",

                (record["build_id"],)).fetchone()

            if job is None:

                fail.append("BUILD_ID_NOT_FOUND:" + record["build_id"])

                continue

            if str(job["build_kind"]) != record["kind"]:

                fail.append("BUILD_KIND_MISMATCH:" + record["build_id"])

            if str(job["state"]) != record["state"] or int(job["exit_code"]) != record["exit"]:

                fail.append("BUILD_STATE_OR_EXIT_MISMATCH:" + record["build_id"])

    finally:

        conn.close()

    if not displayed_builds:

        fail.append("NO_BUILD_ROWS_FOUND_IN_TEST_REPORT")

    positive_table = verification_doc.split("## 二、声明名", 1)[0]
    if "FinitePGroups.Arithmetic.L39Probe.counterexample_subtraction_truncation" in positive_table:

        fail.append("NONEXISTENT_LEAN_DECLARATION_IN_TEST_REPORT")

    if "FinitePGroups.Preliminaries.AbelianMaximal.card_group_eq_p_mul_derived_mul_center" in positive_table:

        fail.append("NONEXISTENT_ABELIANMAXIMAL_NAME_IN_TEST_REPORT")

    if "FAILED" not in verification_doc or "-9" not in verification_doc:

        fail.append("L36_FAILED_BUILDS_NOT_DISCLOSED")

    notes.extend([

        "check scope: report/doc consistency only; not Lean kernel or semantic validation",

        "project_state=" + str(project_state),

        "trusted_base_scoped_export_ready=" + str(current_export_ready),

        "source_rows=" + str(len(table)),

        "literature_rows=" + str(len(literature_rows)),

        "build_rows_crosschecked=" + str(len(displayed_builds)),

    ])

    result = {"schema": "THUNDER_AUDIT_EVIDENCE_CHECK_V1",

              "status": "PASS" if not fail else "FAIL",

              "failures": fail, "facts": notes}

    if args.json:

        print(json.dumps(result,ensure_ascii=False,indent=2))

    else:

        print("THUNDER_AUDIT_EVIDENCE_CHECK=" + result["status"])

        for item in notes:print("NOTE=" + item)

        for item in fail:print("FAIL=" + item)

    return 0 if not fail else 1





if __name__ == "__main__":

    raise SystemExit(main())
