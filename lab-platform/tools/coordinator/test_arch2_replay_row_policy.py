"""Focused replay-row compatibility tests using one isolated actual-schema SQLite DB.

This exercises the three row/admission checks, not full ARCH2 evidence issuance.
All fixture grants/events are synthetic and remain under work/r10row/<attempt>.
No Lean, Lake, Main CLI, production database, lock acquisition, or child launches.
"""
from pathlib import Path
from contextlib import contextmanager
import argparse
import copy
import hashlib
import importlib
import json
import sqlite3
import sys
import unittest

ROOT = Path.cwd().resolve()
PRODUCTION = ROOT / "tools/coordinator"
PINNED = {
    "arch2_collector": "59fc92b9c5e16bac9d84aa3595114a1a36d64ed7f1ae5f8e441c273b0d37579e",
    "arch2_direct_coverage": "0198345f5ee9927acc7866dc1c96b662c44588f03a1c915ad3f29f5686049692",
    "arch2_replay_settlement": "69fdac32b363bdd5daf8225c89dd13523f0c2ea09b59f45545d77869bb317a82",
}
BUILDS_SHA = "b6e5381969e9d68d8edc8196b6dabbe49ea75a4d587ddaf03269a3ff4dc029d9"
SCHEMA_SHA = "7b7c6d9f9a83614faa635e2fa83fb5f5b1235c64c5976115d5b59651fa27071b"
SNAPSHOT = ROOT / "work/session/R10-20261117/main/rowpolicy_inputs/current_schema_and_sample.json"
SNAPSHOT_SHA = "570fa57d11567d98b4f5bef278716a6c9dd2c904169018f89d9254b4ce96b1b1"
CASES = []

def sha_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def observe(name, outcome, detail=""):
    value = {"case": name, "outcome": outcome, "detail": detail}
    CASES.append(value)
    print(json.dumps(value, ensure_ascii=False), flush=True)

class ReplayRowPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = FIXTURE
        cls.root.mkdir(parents=True, exist_ok=False)
        (cls.root / ".coord").mkdir()
        cls.conn = sqlite3.connect(cls.root / ".coord/state.sqlite")
        cls.conn.row_factory = sqlite3.Row
        cls.conn.executescript((PRODUCTION / "schema.sql").read_text(encoding="utf-8"))
        cls.ids = {"collector": "B-20261117T090000Z-a0a0a001",
                   "producer": "B-20261117T090000Z-a0a0a002",
                   "failed": "B-20261117T090000Z-a0a0a003"}
        cls.policy_ref = cls.write_json(C.MAIN + "rowpolicy-fixture-policy.json", {"fixture_only": True})
        cls.approval_ref = cls.write_json(C.MAIN + "rowpolicy-fixture-approval.json", {"fixture_only": True})
        cls.context = {"static": {"policy": cls.policy_ref, "collector_approval": cls.approval_ref},
                       "static_sha256": C.sha({"fixture": "collector"})}
        fingerprint = json.dumps({"arch2_collector": C._fingerprint_payload(cls.context, cls.policy_ref)})
        key = C.sha(C.exact_json(fingerprint))
        cls.add_build("collector", C.TARGET, fingerprint, key)
        cls.admission = {
            "schema": "ARCH2_DIRECT_COLLECTOR_ADMISSION_V1", "purpose": C.PURPOSE, "mode": C.MODE,
            "policy": cls.policy_ref, "collector_approval": cls.approval_ref,
            "build_id": cls.ids["collector"], "task_id": "TASK-ROW-FIXTURE", "run_id": "RUN-ROW-FIXTURE",
            "validated_target": C.TARGET, "source_request_sha256": "a" * 64,
            "content_key": key, "static_inputs_sha256": cls.context["static_sha256"],
            "command": ["BASIS_REPLAY_V1", C.TARGET],
        }
        cls.admission_ref = cls.write_json(C.MAIN + "rowpolicy-fixture-admission.json", cls.admission)
        cls.write_json(C.ADMISSION_INDEX, {"schema": "ARCH2_DIRECT_COLLECTOR_ADMISSION_INDEX_V1",
                                          "admissions": [cls.admission_ref]})
        cls.producer_context = {
            "policy_ref": cls.policy_ref, "static_sha256": C.sha({"fixture": "producer"}),
            "static": {"toolchain_identity": {"fixture_only": True}},
            "checked": {"plan": {"toolchain": {"implementation_refs": [
                {"path": "tools/coordinator/basis_replay.py", "sha256": sha_file(PRODUCTION / "basis_replay.py")},
                {"path": "tools/coordinator/build_runner.py", "sha256": sha_file(PRODUCTION / "build_runner.py")},
            ]}}},
        }
        key2, fp2 = D._producer_fingerprint(cls.producer_context)
        cls.add_build("producer", D.EXTERNAL_TARGET, fp2, key2,
                      source_fingerprint=cls.producer_context["static_sha256"])
        directory = cls.root / D.EXTERNAL_RUN_ROOT / cls.ids["producer"]
        directory.mkdir(parents=True)
        producer_admission = {
            "schema": "ARCH2_EXTERNAL_PRODUCTION_ADMISSION_V1",
            "decision": "EXACT_EXISTING_BASIS_REPLAY_EXTERNAL_PRODUCTION_ADMITTED",
            "build_id": cls.ids["producer"], "task_id": "TASK-ROW-FIXTURE", "run_id": "RUN-ROW-FIXTURE",
            "target": D.EXTERNAL_TARGET, "purpose": D.EXTERNAL_PURPOSE, "policy": cls.policy_ref,
            "static_sha256": cls.producer_context["static_sha256"], "content_key": key2,
            "content_fingerprint": fp2, "source_request_id": "BR-ROW-FIXTURE",
            "source_request_sha256": "a" * 64, "command": ["BASIS_REPLAY_V1", D.EXTERNAL_TARGET],
            "write_root": directory.relative_to(cls.root).as_posix(),
            "command_contract": "BASIS_GENERATION_COMMAND_V2",
        }
        producer_ref = cls.write_json(D.EXTERNAL_MAIN + "rowpolicy-fixture-producer.json", producer_admission)
        cls.write_json(D.EXTERNAL_ADMISSION_INDEX, {"schema": "ARCH2_EXTERNAL_PRODUCTION_ADMISSION_INDEX_V1",
            "entries": [{"build_id": cls.ids["producer"], "admission": producer_ref}]})
        cls.add_build("failed", S.TARGET, fingerprint, key, state="FAILED", exit_code=7)
        row = cls.row("failed")
        holder = "BUILD:" + row["build_id"] + ":B2"
        receipt = {"schema": "LEAN_RESOURCE_LOCK_RECEIPT_V1", "evidence_kind": "ACQUIRED_HANDLE",
                   "holder": holder, "identity": {"dev": 1, "ino": 2, "size": len(holder.encode()),
                                                  "mtime_ns": 3, "ctime_ns": 4}}
        acquired = cls.add_event("BUILD_GRANTED", {"drain": True, "class": "B2", "resource_lock_receipt": receipt})
        failed = cls.add_event("PROGRESS", {
            "kind": "BUILD_RESULT_UNQUALIFIED", "exit_code": 7,
            "supervisor_exit_observed": True, "supervisor_exit_code": 1,
            "process_started": True, "execution_observed": False,
            "resource_lock_receipt_present": True, "resource_lock_released": False,
            "class": "B2", "content_key": row["content_key"], "content_fingerprint": row["content_fingerprint"],
        })
        cls.grant = {"expected_build": {"build_id": row["build_id"], "row_sha256": S.digest(row)},
                     "original_grant_event": acquired, "failed_result_event": failed,
                     "resource_lock_receipt": receipt}
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    @classmethod
    def write_json(cls, relative, value):
        path = cls.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(value, sort_keys=True) + "\n").encode()
        with path.open("xb") as f:
            f.write(raw)
        return {"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    @classmethod
    def add_build(cls, route, target, fingerprint, key, **changes):
        policy = B.build_policy("BASIS_REPLAY", target)
        values = dict(build_id=cls.ids[route], **{"class": policy["build_class"]},
            cost=1, state="DONE", target_key="fixture", cmd=json.dumps(policy["command"]),
            task_id="TASK-ROW-FIXTURE", run_id="RUN-ROW-FIXTURE", tokens=0,
            exclusive=int(policy["exclusive"]), created_at="2026-11-17T09:00:00Z", pid=12345, exit_code=0,
            build_kind="BASIS_REPLAY", validated_target=target,
            command_origin="MAIN_CANONICAL_BUILDER", provenance_status="MAIN_STRUCTURED_VALIDATED",
            resource_class=policy["resource_class"], policy_version=policy["policy_version"],
            scheduling_policy=policy["scheduling_policy"], command_template_version="BUILD_INTENT_V1",
            source_request_id="BR-ROW-FIXTURE", source_request_sha256="a" * 64,
            source_fingerprint=cls.context["static_sha256"], content_key=key, content_fingerprint=fingerprint)
        values.update(changes)
        assert "weight" not in values  # Exercise the actual canonical writer/default shape.
        cls.conn.execute("INSERT INTO builds (" + ",".join(values) + ") VALUES (" +
                         ",".join("?" for _ in values) + ")", list(values.values()))
        cls.conn.commit()

    @classmethod
    def row(cls, route):
        return dict(cls.conn.execute("SELECT * FROM builds WHERE build_id=?", (cls.ids[route],)).fetchone())

    @classmethod
    def add_event(cls, event_type, payload):
        cursor = cls.conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) "
            "VALUES(?,?,?,?,?,?,?)", ("2026-11-17T09:00:00Z", event_type, "TASK-ROW-FIXTURE",
             "RUN-ROW-FIXTURE", cls.ids["failed"], "main", json.dumps(payload)))
        row = dict(cls.conn.execute("SELECT * FROM events WHERE event_id=?", (cursor.lastrowid,)).fetchone())
        return {"event_id": row["event_id"], "row_sha256": S.digest(row)}

    @contextmanager
    def change(self, route, **changes):
        before = self.row(route)
        sql = "UPDATE builds SET " + ",".join(k + "=?" for k in changes) + " WHERE build_id=?"
        self.conn.execute(sql, list(changes.values()) + [self.ids[route]])
        self.conn.commit()
        try:
            yield
        finally:
            self.conn.execute(sql, [before[k] for k in changes] + [self.ids[route]])
            self.conn.commit()

    def call(self, route, *, rebind_failed=True):
        if route == "collector":
            return C._admission(self.root, self.admission_ref, self.context, finished=True)
        if route == "producer":
            return D._producer_job(self.root, self.producer_context, self.ids[route], finished=True)
        grant = copy.deepcopy(self.grant)
        if rebind_failed:
            grant["expected_build"]["row_sha256"] = S.digest(self.row("failed"))
        return S._failed_build(self.conn, grant)

    def refused(self, name, function, reason=None):
        with self.assertRaises(ValueError) as raised:
            function()
        if reason:
            self.assertIn(reason, str(raised.exception))
        observe(name, "REFUSED_AS_EXPECTED", str(raised.exception))

    def test_01_real_schema_positive_routes_are_read_only(self):
        columns = [dict(r) for r in self.conn.execute("PRAGMA table_info(builds)")]
        snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        self.assertEqual([x["name"] for x in columns], [x["name"] for x in snapshot["columns"]])
        self.assertNotIn("resource_tier", self.row("collector"))
        self.assertNotIn("verification_scope", self.row("collector"))
        for route in self.ids:
            before = self.row(route)
            self.assertEqual(before["weight"], "LIGHT")
            policy = B.build_policy(before["build_kind"], before["validated_target"])
            self.assertEqual((policy["resource_tier"], policy["verification_scope"]), ("HEAVY", "MODULE"))
            self.call(route)
            self.assertEqual(self.row(route), before)
            observe(route + "_actual_schema_default_LIGHT_derived_HEAVY", "ACCEPTED_READ_ONLY")

    def test_02_missing_required_and_unknown_helper_fields(self):
        row = self.row("collector")
        for key in ("build_kind", "validated_target", "class", "resource_class", "weight",
                    "exclusive", "policy_version", "scheduling_policy", "cmd"):
            variant = dict(row)
            del variant[key]
            with self.subTest(missing=key):
                self.assertFalse(C.canonical_replay_row_policy(variant, C.TARGET))
                observe("missing_" + key, "REFUSED_AS_EXPECTED")
        for value in (None, "", "UNKNOWN", "HEAVY"):
            variant = {**row, "weight": value}
            self.assertFalse(C.canonical_replay_row_policy(variant, C.TARGET))
            observe("weight_" + repr(value), "REFUSED_AS_EXPECTED")
        self.assertFalse(C.canonical_replay_row_policy({**row, "exclusive": False}, C.TARGET))
        observe("bool_exclusive", "REFUSED_AS_EXPECTED")

    def test_03_persisted_axis_mismatches_all_three_routes(self):
        mutations = [
            {"weight": "HEAVY"}, {"class": "B1"}, {"resource_class": "B3"},
            {"policy_version": "UNKNOWN"}, {"scheduling_policy": "MAIN_POLICY_DEFAULT"},
            {"exclusive": 1}, {"build_kind": "UNKNOWN"}, {"validated_target": "WRONG_TARGET"},
            {"cmd": json.dumps(["BASIS_REPLAY_V1", "WRONG_TARGET"])},
        ]
        for route in self.ids:
            for mutation in mutations:
                with self.subTest(route=route, mutation=mutation), self.change(route, **mutation):
                    self.refused(route + "_bad_" + next(iter(mutation)), lambda: self.call(route))

    def test_04_owner_and_provenance_all_three_routes(self):
        for route in self.ids:
            for key, value in [("worker_id", "worker"), ("lease_id", "LEASE-fake"),
                               ("command_origin", "WORKER"), ("provenance_status", "UNKNOWN")]:
                with self.subTest(route=route, key=key), self.change(route, **{key: value}):
                    self.refused(route + "_" + key, lambda: self.call(route))

    def test_05_real_exit_and_state_rules_remain(self):
        for route in ("collector", "producer"):
            for exit_code in (None, 7):
                with self.change(route, exit_code=exit_code):
                    self.refused(route + "_exit_" + repr(exit_code), lambda: self.call(route))
        for mutation in [{"exit_code": None}, {"exit_code": 0}, {"state": "DONE"}, {"pid": 0}]:
            with self.change("failed", **mutation):
                self.refused("failed_" + repr(mutation), lambda: self.call("failed"))

    def test_06_collector_active_tokens_and_exit(self):
        with self.change("collector", state="RUNNING", tokens=1, exit_code=None):
            C._admission(self.root, self.admission_ref, self.context, finished=False)
            observe("collector_active_one_token_unknown_exit", "ACCEPTED_RUNNING_ONLY")
            with self.change("collector", tokens=0):
                self.refused("collector_active_missing_token",
                    lambda: C._admission(self.root, self.admission_ref, self.context, finished=False))
            with self.change("collector", exit_code=7):
                self.refused("collector_active_known_exit",
                    lambda: C._admission(self.root, self.admission_ref, self.context, finished=False))

    def test_07_failed_exact_row_and_event_receipt_preserved(self):
        with self.change("failed", weight="CHANGED"):
            self.refused("failed_changed_row_before_axis_check",
                         lambda: self.call("failed", rebind_failed=False), "FAILED_BUILD_CHANGED")
        grant = copy.deepcopy(self.grant)
        grant["original_grant_event"]["row_sha256"] = "0" * 64
        self.refused("failed_original_event_digest", lambda: S._failed_build(self.conn, grant), "EVENT_CHANGED")
        grant = copy.deepcopy(self.grant)
        grant["resource_lock_receipt"]["holder"] = "BUILD:another:B2"
        self.refused("failed_original_lock_receipt", lambda: S._failed_build(self.conn, grant), "ORIGINAL_ACQUIRED_EVENT")

    def test_99_optional_axis_columns_are_cross_checked(self):
        # Only this isolated fixture is extended, after all actual-schema cases.
        self.conn.execute("ALTER TABLE builds ADD COLUMN resource_tier TEXT")
        self.conn.execute("ALTER TABLE builds ADD COLUMN verification_scope TEXT")
        self.conn.execute("UPDATE builds SET resource_tier='HEAVY', verification_scope='MODULE'")
        self.conn.commit()
        for route in self.ids:
            before = self.row(route)
            self.call(route)
            self.assertEqual(self.row(route), before)
            observe(route + "_consistent_optional_axes", "ACCEPTED_READ_ONLY")
            for mutation in [{"resource_tier": "LIGHT"}, {"verification_scope": "NO_LEAN"},
                             {"resource_tier": None}, {"verification_scope": None}]:
                with self.subTest(route=route, mutation=mutation), self.change(route, **mutation):
                    self.refused(route + "_optional_" + repr(mutation), lambda: self.call(route))

def main():
    global FIXTURE, C, D, S, B
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--implementation-dir", default=str(PRODUCTION))
    args = parser.parse_args()
    if not __import__("re").fullmatch(r"[a-z][a-z0-9]{1,15}", args.attempt):
        raise ValueError("FINITE_ATTEMPT_NAME_REQUIRED")
    implementation = Path(args.implementation_dir).resolve()
    allowed = {PRODUCTION.resolve(), (ROOT / "work/session/R10-20261117/rowpolicy/candidate").resolve()}
    if implementation not in allowed:
        raise ValueError("IMPLEMENTATION_SCOPE")
    assert sha_file(PRODUCTION / "builds.py") == BUILDS_SHA
    assert sha_file(PRODUCTION / "schema.sql") == SCHEMA_SHA
    assert sha_file(SNAPSHOT) == SNAPSHOT_SHA
    for name, expected in PINNED.items():
        assert sha_file(implementation / (name + ".py")) == expected, name
    FIXTURE = ROOT / "work/r10row" / args.attempt
    sys.dont_write_bytecode = True
    def audit(event, values):
        if event == "subprocess.Popen":
            raise RuntimeError("ROW_FIXTURE_CHILD_LAUNCH_FORBIDDEN")
        if event == "sqlite3.connect":
            database = str(values[0])
            if database.startswith("file:"):
                from urllib.parse import urlsplit, unquote
                uri = urlsplit(database)
                if uri.netloc:
                    raise RuntimeError("ROW_FIXTURE_DATABASE_AUTHORITY")
                database = unquote(uri.path)
                if sys.platform == "win32" and database.startswith("/") and database[2:3] == ":":
                    database = database[1:]
            path = Path(database).resolve()
            if not path.is_relative_to(FIXTURE):
                raise RuntimeError("ROW_FIXTURE_DATABASE_SCOPE")
    sys.addaudithook(audit)
    sys.path[:0] = [str(implementation), str(PRODUCTION)]
    C, D, S = [importlib.import_module(n) for n in PINNED]
    B = importlib.import_module("builds")
    for name in PINNED:
        assert Path(sys.modules[name].__file__).resolve() == implementation / (name + ".py")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReplayRowPolicyTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    assert sha_file(PRODUCTION / "builds.py") == BUILDS_SHA
    assert sha_file(PRODUCTION / "schema.sql") == SCHEMA_SHA
    report = {"schema": "R10_REPLAY_ROW_POLICY_FOCUSED_TEST_V1", "attempt": args.attempt,
              "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "successful": result.wasSuccessful(), "cases": CASES,
              "fixture": FIXTURE.relative_to(ROOT).as_posix(),
              "boundary": "Isolated row/admission regression; synthetic fixture records do not certify a real build, lock, producer, collector or ARCH2."}
    if FIXTURE.is_dir():
        with (FIXTURE / "test_summary.json").open("x", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write("\n")
    print(json.dumps({k: v for k, v in report.items() if k != "cases"}, ensure_ascii=False), flush=True)
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    raise SystemExit(main())
