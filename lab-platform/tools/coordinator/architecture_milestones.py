"""Main-produced Windows P2 measurements; no scheduler or mathematical credit.

Only tasks.cmd_event writes events. Measurements and tests run before its write
transaction. Consumers check the recorded source identity; no gate reruns them.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

COMMAND_KIND = "ARC_P2_MILESTONE_COMMAND_V1"
BASELINE_KIND = "ARC_P2_BASELINE_V1"
ACCEPTANCE_KIND = "ARC_ARCHITECTURE_ACCEPTANCE_V1"
RESERVED_KINDS = frozenset({BASELINE_KIND, ACCEPTANCE_KIND})
# V2 requires a fresh baseline from this exact instrument; historical V1
# receipts retain their original bytes and comparison semantics.
PRODUCER = "MAIN_WINDOWS_P2_MEASUREMENT_V2"
PYTHON = os.environ.get("FPG_PYTHON", sys.executable)
CHECKER = "tools/check_coordinator_boundaries.py"
SOURCE = "tools/coordinator/architecture_milestones.py"
SEAL_BASELINE = "docs/architecture/V5_FINAL_SEAL_BASELINE.json"
PRIMARY_METRICS = (
    "FULL_DEPENDENCY_SCC_COUNT", "CYCLIC_MODULE_TOTAL", "LARGEST_SCC_SIZE",
    "CYCLIC_RELATION_PAIRS", "DEFERRED_IMPORT_CYCLES", "DEFERRED_CYCLIC_RELATION_PAIRS",
    "DIRECTIONAL_IMPORT_VIOLATIONS", "COORDINATOR_DEFERRED_INTERNAL_IMPORTS",
)
OTHER_DEBTS = (
    "UNREGISTERED_MODULE_COUNT", "UNREFERENCED_TOP_LEVEL_FUNCTIONS",
    "UNUSED_IMPORT_ALIASES", "UNDEFINED_GLOBAL_NAMES",
    "HIDDEN_COMMAND_SURFACE_COUNT", "WORKER_IMPORTS_MAIN_CONTROL", "PARSE_ERROR_COUNT",
)
CHECKS = (
    "MODULE_SIZE_GATE", "FUNCTION_SIZE_GATE", "RUNTIME_REGISTRY_ABSENT",
    "GLOBAL_NAMESPACE_INJECTION", "CORE_STAR_IMPORTS", "DYNAMIC_COORDINATOR_IMPORTS",
    "CLOSEOUT_IMPORTS_COORD", "SNAPSHOT_IMPORTS_COORD", "MODULARITY_BOUNDARIES",
    "COORDINATOR_MODULARITY_REPORT",
)
TEST_MARKER = "ARC_P2_TEST_RESULT="
TEST_DRIVER = """import json,sys,unittest
from test_support import install_test_guard
install_test_guard()
loader=unittest.TestLoader()
suite=loader.loadTestsFromNames(sys.argv[1:])
if loader.errors or suite.countTestCases()!=len(sys.argv[1:]):
    raise SystemExit('ARC_P2_TEST_SELECTION_INVALID')
result=unittest.TextTestRunner(stream=sys.stdout,verbosity=2).run(suite)
summary={'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
 'skipped':len(result.skipped),'expected_failures':len(result.expectedFailures),
 'unexpected_successes':len(result.unexpectedSuccesses)}
print('ARC_P2_TEST_RESULT='+json.dumps(summary,sort_keys=True))
raise SystemExit(0 if result.wasSuccessful() and not result.skipped and not result.expectedFailures else 1)
"""


class ArchitectureMilestoneError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ArchitectureMilestoneError(message)


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8")).hexdigest()


def _bounded(record: dict) -> None:
    # Leave room for Main's separately bounded event envelope and identifiers.
    _require(len(json.dumps(record, ensure_ascii=False).encode("utf-8")) < 24_000,
             "ARCH_MEASUREMENT_RECEIPT_TOO_LARGE")


def _runtime(root: Path) -> None:
    _require(sys.platform == "win32" and os.path.normcase(str(Path(sys.executable).resolve()))
             == os.path.normcase(str(Path(PYTHON).resolve())), "ARCH_PINNED_WINDOWS_PYTHON_REQUIRED")
    _require(Path(__file__).resolve() == (root / SOURCE).resolve(), "ARCH_LOADED_SOURCE_PATH_MISMATCH")


def _sources(root: Path) -> dict:
    """Hash only the finite Python input tree actually read by the checker.

    The checker scans tools/*.py recursively, coordinator tests, and this one
    seal baseline. No Lean, .lake, work, receipts or database bytes are read.
    """
    paths = sorted(path for path in (root / "tools").rglob("*.py")
                   if "__pycache__" not in path.parts)
    paths.append(root / SEAL_BASELINE)
    _require(len(paths) <= 4096, "ARCH_SOURCE_SCOPE_TOO_LARGE")
    manifest, total = [], 0
    for path in paths:
        _require(path.is_file() and not path.is_symlink()
                 and path.resolve().is_relative_to(root), "ARCH_SOURCE_PATH_INVALID")
        data = path.read_bytes()
        total += len(data)
        _require(total < 64 * 1024 * 1024, "ARCH_SOURCE_BYTES_TOO_LARGE")
        manifest.append((path.relative_to(root).as_posix(), hashlib.sha256(data).hexdigest()))
    hashes = dict(manifest)
    _require(CHECKER in hashes and SOURCE in hashes, "ARCH_MEASUREMENT_SOURCE_MISSING")
    return {"sha256": _digest(manifest), "files": len(manifest), "bytes": total,
            "checker_sha256": hashes[CHECKER], "producer_sha256": hashes[SOURCE]}


def _run(command: list[str], cwd: Path, source: Path, git_sha: str) -> dict:
    print("ARCH_LOADED_SOURCE=" + str(source.resolve()), flush=True)
    print("ARCH_GIT_SHA=" + git_sha, flush=True)
    started = datetime.now(timezone.utc).isoformat()
    clock = time.perf_counter()
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="strict",
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        output, _ = child.communicate()  # Own child, actual wait; no wall-clock kill.
        pid, returncode = child.pid, child.returncode
    _require(len(output.encode("utf-8")) < 14_000, "ARCH_NATIVE_OUTPUT_TOO_LARGE")
    return {"command": command, "cwd": str(cwd), "pid": pid, "started_at": started,
            "elapsed_seconds": time.perf_counter() - clock,
            "returncode": returncode, "output": output,
            "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest()}


def _metrics(run: dict) -> dict:
    _require(run["returncode"] in (0, 1), "ARCH_CHECKER_EXECUTION_FAILED")
    fields = {}
    names = set(PRIMARY_METRICS + OTHER_DEBTS + CHECKS) | {"SCC_PARTITION"}
    for line in run["output"].splitlines():
        key, separator, value = line.partition("=")
        if separator and key in names:
            _require(key not in fields, "ARCH_CHECKER_DUPLICATE_METRIC")
            fields[key] = value
    _require(set(fields) == names, "ARCH_CHECKER_METRICS_INCOMPLETE")
    for key in PRIMARY_METRICS + OTHER_DEBTS:
        _require(fields[key].isdigit(), "ARCH_CHECKER_METRIC_INVALID")
        fields[key] = int(fields[key])
    _require(all(fields[key] in {"PASS", "FAIL"} for key in CHECKS), "ARCH_CHECKER_STATUS_INVALID")
    _require((run["returncode"] == 0) == (fields["COORDINATOR_MODULARITY_REPORT"] == "PASS"),
             "ARCH_CHECKER_EXIT_STATUS_MISMATCH")
    raw_partition = fields["SCC_PARTITION"]
    try:
        fields["SCC_PARTITION"] = json.loads(raw_partition)
    except (ValueError, TypeError) as exc:
        raise ArchitectureMilestoneError("ARCH_SCC_JSON_INVALID") from exc
    _require(json.dumps(fields["SCC_PARTITION"], sort_keys=True, separators=(",", ":"))
             == raw_partition, "ARCH_SCC_JSON_INVALID")
    _scc_components(fields)
    return fields


def _test_ids(value: Any) -> list[str]:
    _require(isinstance(value, list) and 15 <= len(value) <= 40
             and all(isinstance(name, str) and re.fullmatch(
                 r"test_[A-Za-z0-9_]+\.[A-Za-z0-9_]+\.test_[A-Za-z0-9_]+", name) for name in value)
             and len(set(value)) == len(value), "ARCH_EXACT_TEST_SELECTION_REQUIRED")
    return value


def _tests(run: dict, expected: int) -> dict:
    lines = [line[len(TEST_MARKER):] for line in run["output"].splitlines()
             if line.startswith(TEST_MARKER)]
    _require(run["returncode"] == 0 and len(lines) == 1, "ARCH_WINDOWS_TESTS_FAILED")
    result = json.loads(lines[0])
    keys = {"tests_run", "failures", "errors", "skipped", "expected_failures", "unexpected_successes"}
    _require(isinstance(result, dict) and set(result) == keys
             and all(type(result[key]) is int for key in keys)
             and result["tests_run"] == expected
             and all(result[key] == 0 for key in keys - {"tests_run"}), "ARCH_TEST_RESULT_INVALID")
    return result


def _live_owner(conn, task_id: str, run_id: str) -> None:
    task = conn.execute("SELECT state,owner_run_id,owner_role FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    _require(bool(task_id) and bool(run_id) and task is not None
             and task[0] == "RUNNING" and task[1] == run_id and task[2] == "MAIN_INLINE",
             "ARCH_LIVE_MAIN_TASK_REQUIRED")


def _record(conn, event_id: int, kind: str) -> dict:
    _require(type(event_id) is int and event_id > 0, "ARCH_EVENT_ID_INVALID")
    row = conn.execute("SELECT event_type,agent,payload FROM events WHERE event_id=?", (event_id,)).fetchone()
    _require(row is not None and row[0] == "PROGRESS" and row[1] == "main", "ARCH_MAIN_EVENT_REQUIRED")
    value = json.loads(row[2])
    _require(isinstance(value, dict) and value.get("kind") == kind and value.get("producer") == PRODUCER,
             "ARCH_PRODUCER_RECORD_REQUIRED")
    _bounded(value)
    _require(value.get("evidence_sha256") == _digest({k: v for k, v in value.items() if k != "evidence_sha256"}),
             "ARCH_EVIDENCE_DIGEST_MISMATCH")
    return value


def _scc_components(metrics: dict) -> tuple[list[set[str]], list[set[str]]]:
    """Validate the exact positive-length cyclic relation, including self-loops.

    A named dictionary avoids repeating module names in full/deferred partitions.
    A component of n nodes contributes n*n ordered pairs, including its diagonal;
    the checker only reports singletons when a real self-edge exists.
    """
    value = metrics.get("SCC_PARTITION")
    _require(isinstance(value, dict) and set(value) == {"modules", "full", "deferred"},
             "ARCH_SCC_PARTITION_INVALID")
    names = value["modules"]
    _require(isinstance(names, list) and len(names) <= 4096
             and all(isinstance(name, str) and len(name) <= 128
                     and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in names)
             and names == sorted(set(names)), "ARCH_SCC_DICTIONARY_INVALID")
    result = []
    for key in ("full", "deferred"):
        components = value[key]
        _require(isinstance(components, list), "ARCH_SCC_COMPONENTS_INVALID")
        seen, decoded = set(), []
        for component in components:
            _require(isinstance(component, list) and bool(component)
                     and all(type(index) is int and 0 <= index < len(names) for index in component)
                     and component == sorted(set(component))
                     and not seen.intersection(component), "ARCH_SCC_COMPONENT_INVALID")
            seen.update(component)
            decoded.append({names[index] for index in component})
        _require(components == sorted(components), "ARCH_SCC_ORDER_INVALID")
        if key == "full":
            _require(seen == set(range(len(names))), "ARCH_SCC_DICTIONARY_UNUSED_MEMBER")
        result.append(decoded)
    full, deferred = result
    _require(all(any(part <= whole for whole in full) for part in deferred),
             "ARCH_DEFERRED_SCC_OUTSIDE_FULL_RELATION")
    expected = {
        "FULL_DEPENDENCY_SCC_COUNT": len(full),
        "CYCLIC_MODULE_TOTAL": sum(map(len, full)),
        "LARGEST_SCC_SIZE": max(map(len, full), default=0),
        "CYCLIC_RELATION_PAIRS": sum(len(part) ** 2 for part in full),
        "DEFERRED_IMPORT_CYCLES": len(deferred),
        "DEFERRED_CYCLIC_RELATION_PAIRS": sum(len(part) ** 2 for part in deferred),
    }
    _require(all(type(metrics.get(key)) is int and metrics[key] == total
                 for key, total in expected.items()), "ARCH_SCC_METRIC_MISMATCH")
    return full, deferred


def _improved(before: dict, after: dict) -> None:
    _require(after["PARSE_ERROR_COUNT"] == 0, "ARCH_AFTER_PARSE_OR_REQUIRED_MODULE_ERROR")
    old_parts, new_parts = _scc_components(before), _scc_components(after)
    # Every new component must refine one old component. This rejects mergers,
    # new cyclic members and new pairs even when aggregate sizes happen to fall.
    _require(all(all(any(part <= old for old in old_components) for part in new_components)
                 for old_components, new_components in zip(old_parts, new_parts)),
             "ARCH_NEW_CYCLIC_RELATION")
    counts = {"FULL_DEPENDENCY_SCC_COUNT": "CYCLIC_RELATION_PAIRS",
              "DEFERRED_IMPORT_CYCLES": "DEFERRED_CYCLIC_RELATION_PAIRS"}
    scalar_debts = tuple(key for key in PRIMARY_METRICS + OTHER_DEBTS if key not in counts)
    _require(all(after[key] <= before[key] for key in scalar_debts)
             and all(after[key] <= before[key] or after[pairs] < before[pairs]
                     for key, pairs in counts.items())
             and all(before[key] != "PASS" or after[key] == "PASS" for key in CHECKS),
             "ARCH_BOUNDARY_REGRESSION")
    _require(any(after[key] < before[key] for key in PRIMARY_METRICS if key not in counts),
             "ARCH_NO_SUBSTANTIVE_BOUNDARY_REDUCTION")


def prepare(root: Path, conn, request: dict, governance: dict, task_id: str, run_id: str) -> dict:
    """Measure under Main ownership, outside a database write transaction."""
    root = Path(root).resolve()
    _runtime(root)
    _require(not conn.in_transaction, "ARCH_MEASUREMENT_INSIDE_WRITE_TRANSACTION")
    state = governance.get("state", {})
    _require(governance.get("authority") == "MAIN_EVENT_LOG" and governance.get("initialized")
             and state.get("user_requirement") == "REQ-FPG-066"
             and state.get("authorized_route") == "ARCHITECTURE_THEN_P02_THEN_STAGE_C",
             "ARCH_REQ066_AUTHORIZATION_REQUIRED")
    _live_owner(conn, task_id, run_id)
    action = request.get("action")
    fields = {"kind", "action"} if action == "BASELINE" else {"kind", "action", "baseline_event_id", "tests"}
    _require(request.get("kind") == COMMAND_KIND and action in {"BASELINE", "ACCEPT"}
             and set(request) == fields, "ARCH_COMMAND_FIELDS_INVALID")
    baseline = None
    if action == "ACCEPT":
        baseline = _record(conn, request["baseline_event_id"], BASELINE_KIND)
        _require(request["baseline_event_id"] > max(state["authorization_event_id"],
                 state.get("last_architecture_progress_event_id", 0), state["last_progress_event_id"])
                 and baseline["authorization_event_id"] == state["authorization_event_id"],
                 "ARCH_BASELINE_OLD_OR_CONSUMED")
        _test_ids(request["tests"])
    source = _sources(root)
    if baseline:
        _require(all(source[key] == baseline["source"][key] for key in ("checker_sha256", "producer_sha256")),
                 "ARCH_COMPARISON_INSTRUMENT_CHANGED")
    git = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                         capture_output=True, text=True, encoding="utf-8", check=False)
    git_sha = git.stdout.strip()
    _require(git.returncode == 0 and re.fullmatch(r"[0-9a-f]{40,64}", git_sha), "ARCH_GIT_IDENTITY_REQUIRED")
    checker = _run([PYTHON, "-B", "-X", "utf8", str(root / CHECKER), "--root", str(root), "--no-write"],
                   root, root / CHECKER, git_sha)
    metrics = _metrics(checker)
    value = {"kind": BASELINE_KIND if action == "BASELINE" else ACCEPTANCE_KIND,
             "producer": PRODUCER, "platform": "win32", "authorization_event_id": state["authorization_event_id"],
             "source": source, "git_sha": git_sha, "metrics": metrics, "checker": checker,
             "mathematical_acceptance": False}
    if baseline:
        _improved(baseline["metrics"], metrics)
        tests = _run([PYTHON, "-B", "-X", "utf8", "-c", TEST_DRIVER, *request["tests"]],
                     root / "tools/coordinator", root / SOURCE, git_sha)
        if tests["returncode"] != 0:
            print(tests["output"], end="", flush=True)
        value.update(milestone="P2_BOUNDARY_REDUCTION", baseline_event_id=request["baseline_event_id"],
                     baseline_sha256=baseline["evidence_sha256"], tests=tests,
                     test_result=_tests(tests, len(request["tests"])))
    _require(_sources(root) == source, "ARCH_SOURCE_CHANGED_DURING_MEASUREMENT")
    value["evidence_sha256"] = _digest(value)
    _bounded(value)
    return {"record": value, "previous_governance_event_id": governance["event_id"],
            "task_id": task_id, "run_id": run_id}


def verify_prepared(root: Path, conn, prepared: dict, governance: dict) -> dict:
    """Final small source/owner/CAS check inside Main's commit transaction."""
    _require(governance.get("event_id") == prepared["previous_governance_event_id"], "ARCH_GOVERNANCE_CHANGED")
    _live_owner(conn, prepared["task_id"], prepared["run_id"])
    value = prepared["record"]
    _require(_sources(Path(root).resolve()) == value["source"], "ARCH_SOURCE_CHANGED_BEFORE_COMMIT")
    _require(value["evidence_sha256"] == _digest({k: v for k, v in value.items() if k != "evidence_sha256"}),
             "ARCH_PREPARED_RECORD_CHANGED")
    _bounded(value)
    return value


def verified_acceptance(conn, event_id: int, prepared_record: dict) -> dict:
    """Bind the just-produced native measurement to its actual Main event ID."""
    value = _record(conn, event_id, ACCEPTANCE_KIND)
    _require(value == prepared_record and value.get("milestone") == "P2_BOUNDARY_REDUCTION",
             "ARCH_ACCEPTANCE_NOT_THE_MEASURED_RECORD")
    return {"event_id": event_id, "evidence_sha256": value["evidence_sha256"],
            "milestone": "P2_BOUNDARY_REDUCTION"}
