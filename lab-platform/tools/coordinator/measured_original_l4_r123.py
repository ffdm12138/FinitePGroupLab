"""Bounded, read-only V1/V2 historical L4 capture integrity; no execution authority.

Archived producer Python is read only as bytes. Captured source stability is a
before/after comparison, never a claim about today's changed production code.
Recorded time-bound outcomes describe history and impose no current policy.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat


MAX_FILE_BYTES = 64 << 20
MAX_TOTAL_BYTES = 256 << 20
MAX_FILES = 32
MAX_JSON_BYTES = 4 << 20
MAX_SAMPLES = 10000
MAX_REGISTRY_ROWS = 100000
MAX_SOURCES = 4096
SESSION = "work/session/R12-20261119/"
PREFIX = "TX-R12-P02-PRIME-SHEAR-AND-TRACKED-BINARY-L4-"
PRODUCER = "tools/coordinator/measured_original_l4_r123.py"
SUBJECT = ("actor", "task_id", "attempt_id", "fencing_generation", "expected_writes", "operations",
           "handoff", "preconditions", "postconditions")
BASE_EVIDENCE = {"intent.json", "dispatch.json", "launch.json", "samples.jsonl", "stdout.log", "original_wait.json"}
LIVE_EVIDENCE = {"source-after.json", "terminal.json", "decision.json", "receipt.json", "registry-at-exit.jsonl"}
COUNTERS = ("reads", "writes", "other", "read_bytes", "write_bytes", "other_bytes", "active", "total", "terminated")
SHA = re.compile(r"[0-9a-f]{64}\Z")
VERSIONS = {
    "MEASURED_SUCCESSOR_L4_R123_V1": {
        "version": "03", "previous": "02", "family": "r123-successor-l4-native-measurement",
        "measurement_sha256": "5db1b847324e55c8fedc9b19449996f222202dd16a417192e5979be0ecd42cb4",
        "archive": SESSION + "r123-successor-l4-native-measurement/native_failure_03/measured_original_l4_r123.py",
        "producer_bytes": 29470, "producer_sha256": "2ca08810ddff71935fc6692a39d0c15b36cb2329a8de9cc163cf0e6881efd0d9",
        "historic": {
            "old": "3e7620f82b82637ea523590c312b1f37fccbd24eb2a56a3b97af4ceabc4456de",
            "prepared": "31fb036e3e3748bfce5917bf867e6127eabb821e67c92c7a89bb4190d5900d70",
            "measurement": "b70b2ddbb3306f2e045e63d0b72c25f7190f46ade8465404d596ca19a23608ef",
            "intent": "343823eaf02e13e160709bc246fbc9fd01a5395032e41fef9fd322884a3a9818"}},
    "MEASURED_SUCCESSOR_L4_R123_EXTERNAL_V2": {
        "version": "04", "previous": "03", "family": "r123-external-only-l4",
        "measurement_sha256": "296458e0f8f63c6204364de25a5ca67cecd4104862c9c94f54fcbe2d96a7b28d",
        "archive": SESSION + "r123-external-only-l4/external_observer_at_launch.py",
        "producer_bytes": 30341, "producer_sha256": "4e35700e566eca6de138ed312070323be2932d186d93c5e82a90cfa8bb044820",
        "historic": {
            "old": "1927dfeb0850521d4ae4f496adb3fce9c8c9c0a452e3f8139b9e455b14f03fd7",
            "prepared": "4508e47ea06166d8ec0c8bd1cfaa088f0d5031833d4b62b18f21403fb59e1972",
            "measurement": "5db1b847324e55c8fedc9b19449996f222202dd16a417192e5979be0ecd42cb4",
            "intent": "c76c69465360d33b8f9c8b833e14a9989f227bf82abdf0bb7e6922849f25cb15",
            "wait": "1f2fc87bb989a177ba7138950b4034e204e3696545d3d7b67ffe9ac27b63da18",
            "runner": "2ca08810ddff71935fc6692a39d0c15b36cb2329a8de9cc163cf0e6881efd0d9",
            "result": "de8aaed511f026c423b1429e23dd652be6a5ee0d611726d9b93f3855a1b68cb6",
            "adoption": "deeb3d6bc3b904bcddf5e06b9e4bed2bbbbe8ef36242a7f1076dbd9cb73e3d8f"}},
}


def _need(condition, reason):
    if not condition:
        raise ValueError("HISTORICAL_L4:" + reason)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _json(raw):
    _need(len(raw) <= MAX_JSON_BYTES, "JSON_BYTE_BUDGET")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=lambda _value: _need(False, "NONFINITE_JSON_NUMBER"))


def _json_lines(raw, *, limit, comments=False):
    count = 0
    for line in io.BytesIO(raw):
        if comments and (not line.strip() or line.startswith(b"#")):
            continue
        count += 1
        _need(count <= limit, "JSON_LINE_BUDGET")
        yield _json(line)


def _relative(value):
    _need(type(value) is str and value and not any(c in value for c in '\\:<>"|?*')
          and all(character.isprintable() for character in value), "RELATIVE_PATH")
    parts = value.split("/")
    devices = {"CON", "PRN", "AUX", "NUL", *("COM" + str(i) for i in range(1, 10)),
               *("LPT" + str(i) for i in range(1, 10))}
    _need(all(part and part not in {".", ".."} and not part.endswith((".", " "))
              and part.split(".", 1)[0].upper() not in devices for part in parts), "PATH_COMPONENT")
    return value


def _plain(path):
    for item in (*reversed(path.parents), path):
        status = item.lstat()
        _need(not stat.S_ISLNK(status.st_mode) and not getattr(status, "st_file_attributes", 0) & 0x400,
              "SYMLINK_OR_REPARSE_PATH")
    _need(path.resolve(strict=True) == path, "PATH_ALIAS")
    return path


def _reference(value):
    _need(type(value) is dict and set(value) == {"path", "bytes", "sha256"}, "REFERENCE_FIELDS")
    _relative(value["path"])
    _need(type(value["bytes"]) is int and 0 <= value["bytes"] <= MAX_FILE_BYTES
          and type(value["sha256"]) is str and SHA.fullmatch(value["sha256"]), "REFERENCE_VALUE")
    return value


def _identity(value):
    _need(type(value) is dict and set(value) == {"pid", "creation_filetime"}
          and all(type(value[key]) is int and value[key] > 0 for key in value), "CREATION_IDENTITY")
    return value


class _Reader:
    """Each path is hashed and parsed from the same bounded stable byte snapshot."""
    def __init__(self, root):
        self.root = _plain(Path(root).absolute())
        _need(self.root.is_dir(), "PROJECT_ROOT")
        self.cache, self.names, self.identities, self.total = {}, {}, {}, 0

    def read(self, relative, *, expected=None, limit=MAX_FILE_BYTES):
        relative = _relative(relative)
        _need(relative.casefold() not in self.names or self.names[relative.casefold()] == relative, "CASE_PATH_ALIAS")
        self.names[relative.casefold()] = relative
        if relative not in self.cache:
            _need(len(self.cache) < MAX_FILES, "CAPTURE_FILE_BUDGET")
            path = _plain(self.root / relative)
            with path.open("rb") as stream:
                first = os.fstat(stream.fileno())
                _need(stat.S_ISREG(first.st_mode) and first.st_size <= min(limit, MAX_FILE_BYTES)
                      and self.total + first.st_size <= MAX_TOTAL_BYTES, "CAPTURE_BYTE_BUDGET")
                data, digest, count = [], hashlib.sha256(), 0
                while block := stream.read(1 << 20):
                    count += len(block)
                    _need(count <= first.st_size, "FILE_CHANGED_DURING_READ")
                    data.append(block)
                    digest.update(block)
                last, current = os.fstat(stream.fileno()), _plain(path).lstat()
            identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
            _need(identity(first) == identity(last) == identity(current) and count == first.st_size,
                  "FILE_CHANGED_DURING_READ")
            file_id = (first.st_dev, first.st_ino)
            _need(file_id not in self.identities or self.identities[file_id] == relative, "HARDLINK_PATH_ALIAS")
            self.identities[file_id] = relative
            self.total += count
            self.cache[relative] = (b"".join(data), {"path": relative, "bytes": count, "sha256": digest.hexdigest()})
        raw, ref = self.cache[relative]
        _need(ref["bytes"] <= limit and (expected is None or _reference(expected) == ref), "ALTERED_EVIDENCE:" + relative)
        return raw, ref

    def document(self, relative, *, expected=None):
        raw, ref = self.read(relative, expected=expected, limit=MAX_JSON_BYTES)
        return _json(raw), ref


def _sources(value):
    _need(type(value) is list and 0 < len(value) <= MAX_SOURCES, "SOURCE_VECTOR")
    for ref in value:
        _reference(ref)
    _need(len({ref["path"].casefold() for ref in value}) == len(value), "SOURCE_VECTOR_ALIAS")
    return value


def _supervisor_source(reader, intent, configuration):
    recorded = _reference(intent["supervisor_source"])
    _need(recorded in _sources(intent["spec"]["sources"]), "SUPERVISOR_SOURCE_VECTOR_BINDING")
    if recorded["path"] == PRODUCER and recorded["sha256"] == configuration["producer_sha256"]:
        _need(recorded["bytes"] == configuration["producer_bytes"], "ARCHIVE_SIZE_BINDING")
        physical = configuration["archive"]
    else:
        physical = recorded["path"]
    _raw, ref = reader.read(physical)
    _need(all(recorded[key] == ref[key] for key in ("bytes", "sha256")), "SUPERVISOR_SOURCE_CONTENT")
    return {"logical_reference": recorded, "retained_data_reference": ref, "executed": False}


def _counters(result, launch, samples):
    _need(type(samples) is list and 0 < len(samples) <= MAX_SAMPLES, "SAMPLE_COUNT")
    last_elapsed, last_reads = -1.0, 0
    for sample in samples:
        _need(type(sample) is dict and all(type(sample.get(key)) is int and sample[key] >= 0
              for key in (*COUNTERS, "available", "interval_min_available", "interval_peak_active")), "SAMPLE_COUNTERS")
        elapsed = sample.get("elapsed")
        _need(type(elapsed) in {int, float} and math.isfinite(elapsed) and elapsed >= last_elapsed
              and sample["read_bytes"] >= last_reads
              and sample["interval_min_available"] <= sample["available"]
              and sample["interval_peak_active"] >= sample["active"], "COUNTER_ORDER")
        last_elapsed, last_reads = elapsed, sample["read_bytes"]
    final, initial = result["final_job"], launch["job_initial"]
    _need(type(final) is dict and all(type(final.get(key)) is int and final[key] >= 0 for key in COUNTERS)
          and type(initial) is dict and all(type(initial.get(key)) is int and initial[key] >= 0 for key in COUNTERS)
          and type(result["min_physical_available"]) is int and type(result["sampled_peak_active"]) is int
          and final["active"] == 0 and initial["active"] > 0
          and min(x["interval_min_available"] for x in samples) == result["min_physical_available"]
          and max(x["interval_peak_active"] for x in samples) == result["sampled_peak_active"]
          and last_reads <= final["read_bytes"] and result["sampled_peak_active"] <= final["total"], "NATIVE_COUNTERS_MISMATCH")
    _need(type(result["elapsed_s"]) in {int, float} and math.isfinite(result["elapsed_s"])
          and result["elapsed_s"] >= last_elapsed, "RECORDED_ELAPSED_TIME")


def _native_records(result, records):
    intent, launch, dispatch, wait = (records[name] for name in ("intent.json", "launch.json", "dispatch.json", "original_wait.json"))
    child, supervisor = _identity(launch["identity"]), _identity(launch["supervisor"])
    _need(child == _identity(wait["identity"]) == _identity(result["identity"])
          and supervisor == _identity(dispatch["identity"]) and child != supervisor
          and launch["intent"] == dispatch["intent"] == result["evidence"]["intent.json"]
          and result["quiescent"] is True and launch["kill_on_close"] is True
          and type(launch["creationflags"]) is int and launch["creationflags"] & 0x08000000
          and result["window_mechanism"] == "CREATE_NO_WINDOW", "ORIGINAL_JOB_IDENTITY_MISMATCH")
    _need(wait["basis"] == "ORIGINAL_POPEN_WAIT" and type(wait["rc"]) is int
          and type(wait["native_rc"]) is int and type(result["native_exit"]) is int
          and 0 <= wait["rc"] <= 0xffffffff and wait["rc"] == wait["native_rc"] == result["native_exit"], "ORIGINAL_WAIT_MISMATCH")
    _need(intent["mode"] == result["mode"] and type(result["source_stable"]) is bool
          and (wait["reason"] == result["stop_reason"] or result["stop_reason"] == "DESCENDANTS_DID_NOT_DRAIN"), "MODE_OR_STOP_REASON")
    return intent, launch, wait


def _classification(result, records, registry, spec, transaction_id):
    terminal, durable, disk = (records[name] for name in ("terminal.json", "decision.json", "receipt.json"))
    _need(all(value is None or type(value) is dict for value in (durable, disk)), "DECISION_OR_RECEIPT_SHAPE")
    state = terminal["state"]
    _need(type(state) is str and re.fullmatch(r"[A-Z_]{1,40}", state), "CAPTURED_TRANSACTION_STATE")
    if state == "COMMITTED":
        _need(type(durable) is dict and disk == durable and durable.get("transaction_id") == transaction_id
              and type(terminal.get("record_sha256")) is str and SHA.fullmatch(terminal["record_sha256"])
              and durable.get("record_sha256") == terminal["record_sha256"] and durable.get("state") == "COMMITTED"
              and durable.get("operations_applied") == ["ACCEPT_BASE_ASSET"]
              and terminal.get("projection_journal_completed") is True, "COMMIT_PROVENANCE_INCOMPLETE")
        op = spec["subject"]["operations"][0]["record"]
        matches = sum(row == op for row in _json_lines(registry, limit=MAX_REGISTRY_ROWS, comments=True))
        _need(matches == 1 and hashlib.sha256(registry).hexdigest()
              == durable.get("ledger_hash_after", {}).get("docs/registry/base_certificates.jsonl"), "REGISTRY_COMMIT_MISMATCH")
        return "COMMITTED_MEASURED" if result["native_exit"] == 0 and result["stop_reason"] is None else "COMMITTED_AFTER_NONZERO_OR_BOUND"
    if durable is not None or disk is not None:
        return "COMMIT_DECISION_OR_RECEIPT_PENDING_RECONCILIATION"
    if state == "ROLLED_BACK" and terminal.get("projection_journal_completed") is True:
        return "ROLLED_BACK"
    return "NO_COMMIT_OBSERVED_" + state


def _live_records(reader, result, records, raw, configuration):
    spec = records["intent.json"]["spec"]
    subject, terminal = spec["subject"], records["terminal.json"]
    _need(type(subject) is dict and set(subject) == set(SUBJECT) and subject["actor"] == "main"
          and type(subject["operations"]) is list and len(subject["operations"]) == 1
          and subject["operations"][0]["op"] == "ACCEPT_BASE_ASSET", "CAPTURED_SUBJECT")
    tx = PREFIX + configuration["version"]
    _need(terminal["transaction_id"] == tx and all(terminal.get(key) == subject[key] for key in SUBJECT)
          and spec["command"] == ["transaction", "--actor", "main", "validate-apply", "--transaction-id", tx], "EXIT_SUBJECT_MISMATCH")
    old, old_ref = reader.document("work/transactions/" + PREFIX + configuration["previous"] + ".json")
    _need(type(spec["old_failures"]) is dict and all(type(value) is str and SHA.fullmatch(value)
          for value in spec["old_failures"].values()) and old_ref["sha256"] == spec["old_failures"].get("old")
          and all(old.get(key) == subject[key] for key in SUBJECT), "PUBLISHED_SUBJECT_MISMATCH")
    after = _sources(records["source-after.json"])
    _need(result["source_stable"] == (spec["sources"] == after), "RECORDED_SOURCE_STABILITY_MISMATCH")
    verdict = _classification(result, records, raw["registry-at-exit.jsonl"], spec, tx)
    return verdict, {"subject_sha256": hashlib.sha256(_canonical(subject)).hexdigest(),
        "predecessor_journal": old_ref, "transaction_id": tx, "captured_state": terminal["state"],
        "source_vector_sha256": hashlib.sha256(_canonical(spec["sources"])).hexdigest(),
        "source_count": len(spec["sources"]), "captured_source_stable": result["source_stable"]}


def _fixture_classification(name, result, spec, configuration):
    rc, reason = result["native_exit"], result["stop_reason"]
    if name.startswith("fixture_bound_"):
        command = ["fixture_bound_tree"]
        verdict = "FIXTURE_BOUNDED_TREE_125" if rc == 125 and reason == "TIME_BOUND" and result["sampled_peak_active"] >= 2 else "FIXTURE_FAILED"
    elif name.startswith("fixture_official_") and configuration["version"] == "04":
        command = ["transaction", "--help"]
        verdict = "FIXTURE_OFFICIAL_STARTUP" if rc == 0 and reason is None else "FIXTURE_FAILED"
    else:
        command = ["fixture_exit_23"]
        verdict = "FIXTURE_EXIT_23" if rc == 23 and reason is None else "FIXTURE_FAILED"
    _need(spec["command"] == command, "FIXTURE_COMMAND_BINDING")
    return verdict


def _read_capture(reader, scope, mode):
    scope = _relative(scope)
    result, measurement = reader.document(scope + "/measurement.json")
    _need(type(result) is dict and type(result.get("schema")) is str and result["schema"] in VERSIONS
          and type(mode) is str and mode in {"live", "fixture"}
          and result.get("mode") == mode, "WRONG_MEASUREMENT_SCHEMA_OR_MODE")
    config = VERSIONS[result["schema"]]
    parent, _, scope_name = scope.rpartition("/")
    _need(parent == SESSION + config["family"] and (scope_name == "production_l4_" + config["version"] if mode == "live"
          else re.fullmatch(r"fixture_[A-Za-z0-9_]{1,70}", scope_name) is not None), "CAPTURE_SCOPE")
    required = BASE_EVIDENCE | (LIVE_EVIDENCE if mode == "live" else set())
    if config["version"] == "03":
        required |= {"stacks.log"}
    else:
        _need(result.get("observer") == "EXTERNAL_WINDOWS_JOB_ONLY"
              and not os.path.lexists(reader.root / scope / "stacks.log"), "UNEXPECTED_IN_PROCESS_OBSERVER")
    _need(type(result.get("evidence")) is dict and set(result["evidence"]) == required, "INCOMPLETE_OR_EXTRA_EVIDENCE")
    raw, records = {}, {}
    for name in sorted(required):
        ref = _reference(result["evidence"][name])
        _need(ref["path"] == scope + "/" + name, "EVIDENCE_PATH_BINDING")
        raw[name], _ref = reader.read(ref["path"], expected=ref)
        if name.endswith(".json"):
            records[name] = _json(raw[name])
    intent, launch, _wait = _native_records(result, records)
    samples = list(_json_lines(raw["samples.jsonl"], limit=MAX_SAMPLES))
    _counters(result, launch, samples)
    source = _supervisor_source(reader, intent, config)
    details = {}
    if mode == "live":
        verdict, details = _live_records(reader, result, records, raw, config)
    else:
        verdict = _fixture_classification(scope_name, result, intent["spec"], config)
    _need(verdict == result["outcome"], "UNSUBSTANTIATED_OUTCOME")
    summary = {"schema": "MEASURED_L4_HISTORICAL_INTEGRITY_V1", "scope": "CAPTURED_HISTORY_ONLY",
        "historical_integrity": True, "recorded_schema": result["schema"], "measurement": measurement,
        "mode": mode, "recorded_outcome": verdict, "native_exit": result["native_exit"],
        "stop_reason": result["stop_reason"], "recorded_elapsed_s": result["elapsed_s"],
        "recorded_identity": result["identity"], "recorded_quiescent": result["quiescent"],
        "recorded_min_physical_available": result["min_physical_available"],
        "declared_evidence": result["evidence"], "producer_source": source, **details,
        "current_execution_authority": False, "current_main_qualification": False,
        "native_reexecuted": False, "mathematical_acceptance": False,
        "current_l2": False, "current_l3": False, "current_l4": False}
    return summary, result, intent, config


def read_capture(root, scope, *, mode):
    """Check a captured file set; temporary test data is never original native proof."""
    reader = _Reader(root)
    if isinstance(scope, Path):
        scope = scope.relative_to(reader.root).as_posix() if scope.is_absolute() else scope.as_posix()
    summary, _result, _intent, _config = _read_capture(reader, scope, mode)
    return {**summary, "original_capture_identity_pinned": False,
            "files_read": len(reader.cache), "bytes_read": reader.total}


def read_original(root, version):
    """The two fixed original captures and producer archives; never archived code execution."""
    config = next((value for value in VERSIONS.values() if value["version"] == version), None)
    _need(config is not None, "ORIGINAL_VERSION")
    reader = _Reader(root)
    scope = SESSION + config["family"] + "/production_l4_" + version
    summary, _result, intent, _config = _read_capture(reader, scope, "live")
    _need(summary["measurement"]["sha256"] == config["measurement_sha256"]
          and intent["supervisor_source"] == {"path": PRODUCER, "bytes": config["producer_bytes"], "sha256": config["producer_sha256"]}
          and summary["producer_source"]["retained_data_reference"]["path"] == config["archive"]
          and intent["spec"]["old_failures"] == config["historic"], "FIXED_ORIGINAL_IDENTITY")
    journal_path = "work/transactions/" + PREFIX + version + ".json"
    current = None
    if os.path.lexists(reader.root / journal_path):
        journal, ref = reader.document(journal_path)
        _need(journal.get("transaction_id") == PREFIX + version, "CURRENT_JOURNAL_IDENTITY")
        current = {"reference": ref, "state": journal.get("state"), "rollback_reason": journal.get("rollback_reason"),
                   "current_main_qualification": False}
    return {**summary, "original_capture_identity_pinned": True, "current_journal_observation": current,
            "files_read": len(reader.cache), "bytes_read": reader.total}
