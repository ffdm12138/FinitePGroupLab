"""Controlled temporary Broker fixtures; no Lean or real certification runs.

The fake binaries/logs/database are visibly SYNTHETIC. They test the validator
mechanics inside independent TemporaryDirectory instances, never the project
ledger, Main state or a real mathematical acceptance.
"""
from __future__ import annotations

from contextlib import closing
import copy
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

COORD = Path(__file__).resolve().parent / "coordinator"
if str(COORD) not in sys.path:
    sys.path.insert(0, str(COORD))
import basis_replay
from basis_environment import current_snapshot, parse_environment_output, validate_environment_evidence
from basis_inventory import BasisError, file_hash


class SyntheticEnvironmentFixture:
    """Known output and protected-DB simulation, not a claimed actual job."""
    def __init__(self, root: Path, contract: dict, snapshot: dict, definition: str = "1"):
        self.root = root.resolve()
        if not self.root.is_relative_to(Path(tempfile.gettempdir()).resolve()):
            raise ValueError("SYNTHETIC_FIXTURE_REQUIRES_INDEPENDENT_TEMP_ROOT")
        self.contract, self.snapshot = contract, snapshot
        self.build_id = "B-SYNTHETIC-ENVIRONMENT-NOT-A-REAL-BUILD"
        self.output = self.root / ".coord/basis_replay" / self.build_id
        self.output.mkdir(parents=True, exist_ok=True)
        self._copy_producer("basis_replay.py")
        self._copy_producer("build_runner.py")
        self.identity = {"pinned": "SYNTHETIC_PINNED_TOOLCHAIN_NO_EXECUTION", "tools": {}}
        for name in ("lake", "lean", "leanchecker"):
            path = self.root / "synthetic-tools" / (name + ".fixture")
            self.put(path, "SYNTHETIC_NOT_AN_EXECUTABLE:" + name)
            self.identity["tools"][name] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.patch = patch("basis_replay.toolchain_identity", side_effect=self.toolchain_identity)
        self.patch.start()
        try:
            self._write_job(definition)
        except BaseException:
            self.close()
            raise

    def close(self):
        self.patch.stop()

    def toolchain_identity(self, root: Path):
        if root.resolve() != self.root:
            raise BasisError("SYNTHETIC_TOOLCHAIN_PATCH_OUTSIDE_OWN_TEMP_ROOT")
        return copy.deepcopy(self.identity)

    def _copy_producer(self, name: str):
        path = self.root / "tools/coordinator" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((COORD / name).read_bytes())

    def put(self, path: Path, value: str):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8", newline="\n")

    def _write_job(self, definition: str):
        context = {"asset_id": self.contract["asset_id"], "contract": self.contract, "snapshot": self.snapshot}
        key, fingerprint = basis_replay.replay_fingerprint(self.root, self.contract["asset_id"])
        self.job = {"build_id": self.build_id, "task_id": "SYNTHETIC-TASK-NOT-REAL",
                    "run_id": "SYNTHETIC-MAIN-NOT-REAL", "build_kind": "BASIS_REPLAY",
                    "validated_target": self.contract["asset_id"], "command_origin": "MAIN_CANONICAL_BUILDER",
                    "source_request_id": "SYNTHETIC-REQUEST-NOT-REAL", "source_request_sha256": "a" * 64,
                    "source_fingerprint": self.snapshot["snapshot_sha256"], "content_key": key,
                    "content_fingerprint": fingerprint, "provenance_status": "MAIN_STRUCTURED_VALIDATED",
                    "command": ["BASIS_REPLAY_V1", self.contract["asset_id"]]}
        self.inspection_rows = [{"name": name, "declaration_kind": "definition",
                                "elaborated_type": "Nat", "type_expr": "Lean.Expr.const `Nat []",
                                "definition": definition,
                                "definition_expr": "Lean.Expr.lit (Lean.Literal.natVal " + definition + ")",
                                "body_status": "PRESENT", "dependencies": ["Nat"], "axioms": []}
                               for name in self.contract["declarations"]]
        source = basis_replay.inspection_source_for_contract(self.contract, self.snapshot["local_module_closure"])
        self.put(self.output / "inspect.lean", source)
        self.commands = basis_replay.expected_commands(context, self.output, self.identity)
        raw = []
        for spec in self.commands:
            header = {"schema": "BASIS_REPLAY_COMMAND_V1", "role": spec["role"],
                      "argv": spec["argv"], "execution_status": "EXECUTED"}
            body = "SYNTHETIC_TEST_ONLY_NO_PROCESS_EXECUTED\n"
            if spec["role"] == "inspection":
                body += self.machine_lines()
            elif spec["role"].startswith("replay:"):
                body += "replaying " + spec["role"][7:] + " with --fresh\n"
            self.put(spec["path"], json.dumps(header) + "\n" + body + "\nBASIS_REPLAY_EXIT_CODE=0\n")
            rel = spec["path"].relative_to(self.root).as_posix()
            raw.append({"role": spec["role"], "argv": spec["argv"], "exit_code": 0,
                        "execution_status": "EXECUTED", "path": rel, "sha256": file_hash(self.root, rel)})
        declarations, axioms = basis_replay.parse_inspection(
            (self.output / "inspection.log").read_text(encoding="utf-8"), self.contract["declarations"])
        self.environment = {"schema": "TRUSTED_BASE_ENVIRONMENT_V1", "asset_id": self.contract["asset_id"],
                            "contract_sha256": self.snapshot["contract_sha256"],
                            "snapshot_sha256": self.snapshot["snapshot_sha256"],
                            "local_module_closure": self.snapshot["local_module_closure"],
                            "checked_modules": self.contract["modules"], "execution_status": "EXECUTED", "exit_code": 0,
                            "declarations": declarations, "axioms_by_declaration": axioms,
                            "broker_job": self.job, "toolchain_identity": self.identity, "raw_evidence": raw,
                            "inspection_source": {"path": (self.output / "inspect.lean").relative_to(self.root).as_posix(),
                                                  "sha256": file_hash(self.root, (self.output / "inspect.lean").relative_to(self.root).as_posix())},
                            "adapter_sha256": file_hash(self.root, "tools/coordinator/basis_replay.py"),
                            "runner_sha256": file_hash(self.root, "tools/coordinator/build_runner.py"),
                            "test_scope": "SYNTHETIC_TEMP_FIXTURE_ONLY_NOT_A_REAL_BUILD_OR_CERTIFICATE"}
        db = self.root / ".coord/state.sqlite"
        with closing(sqlite3.connect(db)) as conn, conn:
            fields = ", ".join(key + " TEXT" + (" PRIMARY KEY" if key == "build_id" else "")\
                               for key in basis_replay.JOB_FIELDS)
            conn.execute("CREATE TABLE IF NOT EXISTS builds (" + fields + ", cmd TEXT, state TEXT, exit_code INTEGER, "
                         "started_at TEXT, finished_at TEXT, class TEXT, tokens INTEGER, worker_id TEXT, lease_id TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS events (event_id INTEGER PRIMARY KEY, event_type TEXT, "
                         "build_id TEXT, task_id TEXT, run_id TEXT, payload TEXT)")
            columns = list(basis_replay.JOB_FIELDS) + ["cmd", "state", "exit_code", "started_at", "finished_at",
                                                     "class", "tokens", "worker_id", "lease_id"]
            values = [self.job[key] for key in basis_replay.JOB_FIELDS] + [json.dumps(self.job["command"]), "DONE", 0,
                      "2026-10-09T00:00:00Z", "2026-10-09T00:00:01Z", "B2", 0, "", ""]
            conn.execute("INSERT OR REPLACE INTO builds (" + ",".join(columns) + ") VALUES (" +
                         ",".join("?" for _ in columns) + ")", values)
        self.save(bind_main=True)

    def machine_lines(self):
        return "".join("FPG_ENV_V1 " + json.dumps(row) + "\n" for row in self.inspection_rows)

    def save(self, *, bind_main: bool = False):
        """bind_main simulates the protected Main write only inside this fixture."""
        path = self.output / "environment.json"
        self.put(path, json.dumps(self.environment, ensure_ascii=False, indent=2))
        self.reference = {"path": path.relative_to(self.root).as_posix(), "sha256": file_hash(self.root, path.relative_to(self.root).as_posix())}
        if bind_main:
            payload = {"exit_code": 0, "stale_input": False, "content_key": self.job["content_key"],
                       "content_fingerprint": self.job["content_fingerprint"], "basis_environment_evidence": self.reference}
            with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
                conn.execute("INSERT OR REPLACE INTO events VALUES (1, ?, ?, ?, ?, ?)",
                             ("BUILD_PASS", self.build_id, self.job["task_id"], self.job["run_id"], json.dumps(payload)))

    def raw_ref(self, role: str):
        record = next(record for record in self.environment["raw_evidence"] if record["role"] == role)
        return {"path": record["path"], "sha256": record["sha256"]}

    def mutate_raw(self, role: str, text: str, *, bind_main: bool = True):
        record = next(record for record in self.environment["raw_evidence"] if record["role"] == role)
        self.put(self.root / record["path"], text)
        record["sha256"] = file_hash(self.root, record["path"])
        self.save(bind_main=bind_main)


class BasisEnvironmentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fpg-synthetic-environment-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        files = {"FinitePGroups.lean": "import FinitePGroups.Foundations.A\n",
                 "FinitePGroups/Foundations/A.lean": "namespace FinitePGroups\ndef A : Nat := 1\nend FinitePGroups\n",
                 "lean-toolchain": "SYNTHETIC_ONLY\n", "lakefile.toml": "name = 'fixture'\n",
                 "lake-manifest.json": '{"packages":[]}\n', "article/source.tex": "A is the numeral one.\n",
                 "docs/registry/objects.jsonl": '{"object_id":"OBJ-A"}\n',
                 "docs/registry/object_gates.jsonl": '{"object_id":"OBJ-A"}\n'}
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.contract = {"asset_id": "OBJ-A", "legacy_object_id": "OBJ-A", "modules": ["FinitePGroups.Foundations.A"],
                         "declarations": ["FinitePGroups.A"], "source_files": ["article/source.tex"]}
        portfolio = self.root / "docs/registry/base_contracts.json"
        portfolio.write_text(json.dumps({"schema": "TRUSTED_BASE_PORTFOLIO_V1", "assets": [self.contract]}), encoding="utf-8")
        self.snapshot = current_snapshot(self.root, self.contract)
        self.fixture = SyntheticEnvironmentFixture(self.root, self.contract, self.snapshot)
        self.addCleanup(self.fixture.close)

    def validate(self):
        return validate_environment_evidence(self.root, self.contract, self.snapshot, self.fixture.reference)

    def rejected(self, reason):
        with self.assertRaisesRegex(BasisError, reason):
            self.validate()

    def test_controlled_synthetic_extraction_validates_without_running_lean(self):
        result = self.validate()
        self.assertEqual(result["declarations"]["FinitePGroups.A"]["definition"], "1")
        self.assertIn("SYNTHETIC", result["test_scope"])

    def test_validator_is_read_only(self):
        before = {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        self.validate()
        self.assertEqual(before, {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()})

    def test_missing_environment_fails_closed(self):
        with self.assertRaisesRegex(BasisError, "ENVIRONMENT_EVIDENCE_REQUIRED"):
            validate_environment_evidence(self.root, self.contract, self.snapshot, None)

    def test_environment_not_run_rejected(self):
        self.fixture.environment["execution_status"] = "NOT_RUN"
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_NOT_EXECUTED")

    def test_forged_completed_build_rejected(self):
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
            conn.execute("DELETE FROM builds")
        self.rejected("ENVIRONMENT_UNKNOWN_BROKER_BUILD")

    def test_queued_or_failed_job_rejected(self):
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
            conn.execute("UPDATE builds SET state='QUEUED'")
        self.rejected("ENVIRONMENT_BROKER_JOB_NOT_COMPLETED")

    def test_forged_job_id_cannot_reuse_actual_build_path(self):
        self.fixture.environment["broker_job"]["build_id"] = "B-FORGED"
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_OUTSIDE_IMMUTABLE_BROKER_DIRECTORY")

    def test_worker_origin_rejected(self):
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as conn, conn:
            conn.execute("UPDATE builds SET worker_id='worker'")
        self.rejected("ENVIRONMENT_BROKER_NOT_MAIN_ONLY")

    def test_forged_main_manifest_digest_rejected(self):
        self.fixture.environment["test_scope"] = "attacker replaced manifest"
        self.fixture.save()
        self.rejected("ENVIRONMENT_MAIN_EVENT_MANIFEST_DIGEST")

    def test_raw_hash_rejects_log_tampering(self):
        self.fixture.put(self.fixture.output / "inspection.log", "forged PASS\n")
        self.rejected("ENVIRONMENT_RAW_HASH_MISMATCH")

    def test_rehashed_fake_log_still_requires_actual_main_digest(self):
        self.fixture.mutate_raw("inspection", "forged PASS\n", bind_main=False)
        self.rejected("ENVIRONMENT_MAIN_EVENT_MANIFEST_DIGEST")

    def test_raw_not_run_rejected(self):
        self.fixture.environment["raw_evidence"][0]["execution_status"] = "NOT_RUN"
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_RAW_NOT_EXECUTED")

    def test_wrong_raw_command_rejected(self):
        self.fixture.environment["raw_evidence"][0]["argv"] = ["fake-lean"]
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_RAW_COMMAND_NOT_CANONICAL")

    def test_wrong_raw_log_path_rejected(self):
        self.fixture.environment["raw_evidence"][0]["path"] = "docs/fake.log"
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_RAW_OUTSIDE_BROKER_DIRECTORY")

    def test_real_type_disagrees_with_manifest(self):
        record = self.fixture.environment["declarations"]["FinitePGroups.A"]
        record["elaborated_type"] = "Prop"
        record["type_sha256"] = hashlib.sha256(b"Prop").hexdigest()
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_DECLARATIONS_NOT_ACTUAL_OUTPUT")

    def test_real_body_disagrees_with_manifest(self):
        record = self.fixture.environment["declarations"]["FinitePGroups.A"]
        record["definition"] = "0"
        record["definition_sha256"] = hashlib.sha256(b"0").hexdigest()
        self.fixture.save(bind_main=True)
        self.rejected("ENVIRONMENT_DECLARATIONS_NOT_ACTUAL_OUTPUT")

    def test_stale_current_sources_rejected(self):
        (self.root / "FinitePGroups/Foundations/A.lean").write_text("def changed := 0\n", encoding="utf-8")
        self.rejected("ENVIRONMENT_CURRENT_INPUTS_STALE")

    def test_stale_adapter_rejected(self):
        with (self.root / "tools/coordinator/basis_replay.py").open("a", encoding="utf-8") as stream:
            stream.write("\n# changed producer\n")
        self.rejected("ENVIRONMENT_BROKER_CURRENT_FINGERPRINT")

    def test_no_machine_output_cannot_claim_pass(self):
        for payload in ("PASS", "", "FPG_ENV_V2 {}"):
            with self.subTest(payload=payload), self.assertRaises(BasisError):
                parse_environment_output(payload)

    def test_unknown_kind_malformed_missing_or_duplicate_fields(self):
        for field, value in (("declaration_kind", "UNKNOWN"), ("body_status", "NOT_RUN"),
                             ("definition", ""), ("type_expr", None), ("axioms", ["sorryAx", "sorryAx"])):
            row = copy.deepcopy(self.fixture.inspection_rows[0])
            row[field] = value
            with self.subTest(field=field), self.assertRaises(BasisError):
                parse_environment_output("FPG_ENV_V1 " + json.dumps(row))
        with self.assertRaises(BasisError):
            parse_environment_output(self.fixture.machine_lines() * 2)

    def test_opaque_requires_actual_body_and_no_body_is_explicit(self):
        row = copy.deepcopy(self.fixture.inspection_rows[0])
        row.update(declaration_kind="opaque", body_status="NO_BODY", definition="", definition_expr="")
        with self.assertRaisesRegex(BasisError, "ENVIRONMENT_UNEXPECTED_MISSING_BODY"):
            parse_environment_output("FPG_ENV_V1 " + json.dumps(row))
        row["declaration_kind"] = "constructor"
        records, _ = parse_environment_output("FPG_ENV_V1 " + json.dumps(row))
        self.assertEqual(records["FinitePGroups.A"]["body_status"], "NO_BODY")


if __name__ == "__main__":
    unittest.main()
