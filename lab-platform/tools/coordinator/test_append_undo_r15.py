"""Eleven bounded transaction-undo regressions; no production database or large fixture."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock
import uuid

HERE = Path(__file__).resolve().parent
REL = "docs/dispatch/tasks.jsonl"
BASE_REL = "docs/registry/base_contracts.json"
THEOREM_REL = "docs/registry/theorems.jsonl"
STAMP = "2026-12-01T09:00:00+00:00"


def digest(value):
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def atomic_bytes(path, payload, *, overwrite=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def atomic_json(path, value):
    atomic_bytes(path, (json.dumps(
        value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode())


def relative(root, path):
    root = Path(root).resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    return candidate.resolve().relative_to(root).as_posix()


def frozen_function(filename, name, values):
    tree = ast.parse((HERE / filename).read_text(encoding="utf-8"))
    node = next(node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == name)
    values = dict(values)
    exec(compile(ast.Module(body=[node], type_ignores=[]), filename, "exec"), values)
    return values[name]


def load_journal():
    core = types.ModuleType("core")
    values = {
        "Optional": __import__("typing").Optional,
        "Any": __import__("typing").Any,
        "Iterable": __import__("typing").Iterable,
        "Path": Path, "hashlib": hashlib, "json": json,
        "now_iso": lambda: STAMP, "root_relative_path": relative,
        "transaction_dir": lambda root: Path(root) / "work/transactions",
        "atomic_write_bytes": atomic_bytes, "atomic_write_json": atomic_json,
        "file_sha256": lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest(),
        "TRANSACTION_OPERATION_PATHS": {
            "CREATE_FOLLOWUP_TASK": REL, "TASK_STATUS_UPDATE": REL,
            "UPSERT_BASE_CONTRACT": BASE_REL, "UPDATE_THEOREM": THEOREM_REL},
        "SHARED_PROJECTION_MANIFEST_REL": Path("work/projection_manifest.json"),
        "SHARED_PROJECTION_PROTECTED_FILES": (REL, BASE_REL, THEOREM_REL),
        "SHARED_PROJECTION_PROTECTED_PREFIXES": (),
        "SHARED_PROJECTION_TRANSIENT_SUFFIXES": (".tmp",),
        "SHARED_PROJECTION_VOLATILE_PREFIXES": (),
        "SHARED_PROJECTION_VOLATILE_RELS": (),
    }
    core.__dict__.update(values)
    spec = importlib.util.spec_from_file_location(
        "_append_undo_journal_under_test", HERE / "projection_journal.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"core": core}):
        spec.loader.exec_module(module)
    return module


class AppendUndoTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.root = Path(self.scratch.name)
        self.addCleanup(self.scratch.cleanup)
        self.journal = load_journal()
        # Real policy is >10 MiB. Lower the threshold only in this isolated
        # module so every synthetic fixture remains far below 1 MiB.
        self.journal._APPEND_UNDO_MIN_BYTES = 1
        self.upsert = frozen_function("transactions.py", "transaction_upsert_jsonl_many", {
            "Path": Path, "Any": object, "json": json, "atomic_write_bytes": atomic_bytes})
        self.old = '{"task_id":"OLD","notes":"原始 spacing"}\n'.encode()
        self.card = {"task_id": "NEW", "state": "READY", "notes": "新的"}
        self.counter = 0

    def prepare(self, old=None, cards=None, txid=None, operation=None):
        old = self.old if old is None else old
        cards = [self.card] if cards is None else cards
        self.counter += 1
        txid = txid or f"TX-APPEND-{self.counter}-01"
        atomic_bytes(self.root / REL, old)
        manifest = {
            "schema_version": "SHARED_PROJECTION_MANIFEST_V1",
            "files": [{"path": REL, "sha256": hashlib.sha256(old).hexdigest(), "size": len(old)}],
            "file_count": 1,
        }
        atomic_json(self.root / self.journal.SHARED_PROJECTION_MANIFEST_REL, manifest)
        record = {
            "transaction_id": txid, "state": "VALIDATED", "actor": "main",
            "task_id": cards[0]["task_id"], "created_at": STAMP, "validated_at": STAMP,
            "expected_writes": [REL],
            "operations": ([{"op": "CREATE_FOLLOWUP_TASK", "record": card} for card in cards]
                           if operation is None else operation),
            "files_changed": [], "operations_applied": [], "handoff_sha256": "",
        }
        record["projection_journal_before"] = self.journal.capture_shared_projection(
            self.root, [REL], operation="TRANSACTION:" + txid)
        path = self.root / "work/transactions" / (txid + ".json")
        self.journal.transaction_prepare_journal(path, self.root, record, {REL: old}, [])
        return path, record

    def apply_cards(self, record):
        self.upsert(self.root / REL, "task_id", [op["record"] for op in record["operations"]])
        self.journal.verify_append_undo_after(self.root, record)

    def backup_path(self, record):
        return self.root / record["backup_manifest"][0]["backup"]

    def finish_commit(self, path, record, old):
        count = len(record["operations"])
        receipt = self.journal._applied_receipt(
            self.root, record, {REL: old}, {REL}, [REL],
            ["CREATE_FOLLOWUP_TASK"] * count, "")
        record.update({key: receipt[key] for key in (
            "state", "applied_at", "handoff_sha256", "files_changed", "operations_applied",
            "ledger_hash_before", "ledger_hash_after")})
        record["updated_at"] = STAMP
        record["receipt"] = "work/receipts/" + record["transaction_id"] + ".receipt.json"
        atomic_json(self.root / record["receipt"], receipt)
        atomic_json(path, record)
        self.journal._finish_projection_journal(self.root, path, record)

    def recovered_consumer(self):
        def need(ok, label):
            if not ok:
                raise AssertionError(label)
        def file_bytes(root, path, *, retain=True, limit=None):
            raw = Path(path).read_bytes()
            if limit is not None and len(raw) > limit:
                raise AssertionError("READ_LIMIT")
            return raw, {}
        return frozen_function("native_grant_evidence.py", "_recovered_task_ledger", {
            "Path": Path, "hashlib": hashlib, "json": json,
            "need": need,
            "leaf": types.SimpleNamespace(file_bytes=file_bytes, strict_json=json.loads),
            "strict_io": types.SimpleNamespace(digest=digest),
        })

    def test_01_successful_new_card_creates_no_full_backup(self):
        path, record = self.prepare()
        self.assertEqual(record["append_undo"]["schema"], "TRANSACTION_APPEND_UNDO_V1")
        self.assertFalse(self.backup_path(record).exists())
        self.apply_cards(record)
        current = (self.root / REL).read_bytes()
        self.assertTrue(current.startswith(self.old))
        self.assertEqual(hashlib.sha256(current).hexdigest(), record["append_undo"]["after_sha256"])
        self.finish_commit(path, record, self.old)
        self.assertFalse(self.backup_path(record).exists())
        self.assertLess(path.stat().st_size, 10_000)
        after_apply = {
            "record_sha256", "updated_at", "applied_at", "ledger_hash_before",
            "ledger_hash_after", "receipt", "projection_journal_completed",
            "projection_journal_result"}
        sealed = {key: value for key, value in record.items() if key not in after_apply}
        sealed.update(state="APPLYING", files_changed=[], operations_applied=[])
        self.assertEqual(digest(sealed), record["record_sha256"])
        self.assertEqual(digest({key: value for key, value in sealed.items()
                                 if key != "journal_sha256"}), record["journal_sha256"])

    def test_02_all_original_line_endings_restore_byte_exactly(self):
        fixtures = [
            b'{"task_id":"OLD"}\n',
            b'{"task_id":"OLD"}\r\n',
            b'{"task_id":"OLD"}\r',
            b'{"task_id":"OLD"}',
            '\n {"task_id" : "OLD", "notes":"汉字"} \r\n\n'.encode(),
            b'# unchanged historical text\n{"task_id":"OLD"}\n',
        ]
        for old in fixtures:
            with self.subTest(old=old):
                path, record = self.prepare(old=old)
                sealed_bytes = path.read_bytes()
                self.apply_cards(record)
                self.journal.restore_transaction_files(self.root, record)
                self.assertEqual((self.root / REL).read_bytes(), old)
                self.assertEqual(self.backup_path(record).read_bytes(), old)
                self.assertEqual(path.read_bytes(), sealed_bytes)
                self.journal.restore_transaction_files(self.root, record)
                self.assertEqual((self.root / REL).read_bytes(), old)

    def test_03_batch_append_uses_one_lightweight_undo(self):
        cards = [self.card, {"task_id": "NEW2", "notes": "second"}]
        _, record = self.prepare(cards=cards)
        self.assertEqual(len(record["backup_manifest"]), 1)
        self.assertFalse(self.backup_path(record).exists())
        self.apply_cards(record)
        actual = (self.root / REL).read_bytes()
        expected = self.old + b"".join(
            json.dumps(card, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
            for card in cards)
        self.assertEqual(actual, expected)
        self.journal.restore_transaction_files(self.root, record)
        self.assertEqual((self.root / REL).read_bytes(), self.old)

    def test_04_crash_before_file_publication_preserves_failure_original(self):
        path, record = self.prepare()
        before_seal = path.read_bytes()
        self.journal._APPEND_UNDO_MIN_BYTES = 10 * 1024 * 1024
        self.journal.restore_transaction_files(self.root, record)
        self.assertEqual((self.root / REL).read_bytes(), self.old)
        self.assertEqual(self.backup_path(record).read_bytes(), self.old)
        self.assertEqual(path.read_bytes(), before_seal)

    def test_05_live_failure_uses_verified_memory_image_and_cold_receipt_materializes(self):
        _, record = self.prepare()
        self.apply_cards(record)
        self.journal.materialize_append_undo_backup(self.root, record, {REL: self.old})
        self.journal.restore_projection_bytes(self.root, {REL: self.old})
        self.assertEqual(self.backup_path(record).read_bytes(), self.old)
        with self.assertRaises(ValueError):
            self.journal.materialize_append_undo_backup(self.root, record, {REL: b"wrong"})
        _, second = self.prepare(txid="TX-COLD-COMMIT-01")
        self.apply_cards(second)
        current = (self.root / REL).read_bytes()
        self.journal.materialize_append_undo_backup(self.root, second)
        self.assertEqual((self.root / REL).read_bytes(), current)
        self.assertEqual(self.backup_path(second).read_bytes(), self.old)

    def test_06_existing_upserts_small_files_and_retry_keep_legacy_contract(self):
        variants = [
            ([{"task_id": "OLD", "state": "READY"}], None),
            ([self.card], [{"op": "TASK_STATUS_UPDATE", "task_id": "OLD", "new_state": "READY"}]),
        ]
        for cards, operations in variants:
            with self.subTest(cards=cards, operations=operations):
                _, record = self.prepare(cards=cards, operation=operations)
                self.assertNotIn("append_undo", record)
                self.assertEqual(self.backup_path(record).read_bytes(), self.old)
        self.journal._APPEND_UNDO_MIN_BYTES = 1024
        _, record = self.prepare()
        self.assertNotIn("append_undo", record)
        self.assertEqual(self.backup_path(record).read_bytes(), self.old)

    def test_07_drift_tampering_and_corrupt_backup_fail_without_overwrite(self):
        for kind in ("prefix", "suffix", "later_append", "descriptor", "manifest", "backup"):
            with self.subTest(kind=kind):
                _, record = self.prepare()
                self.apply_cards(record)
                current = (self.root / REL).read_bytes()
                if kind == "prefix":
                    atomic_bytes(self.root / REL, b"X" + current[1:])
                elif kind == "suffix":
                    atomic_bytes(self.root / REL, current[:-1] + b"X")
                elif kind == "later_append":
                    atomic_bytes(self.root / REL, current + b'{"task_id":"OTHER"}\n')
                elif kind == "descriptor":
                    record["append_undo"]["before_size"] += 1
                elif kind == "manifest":
                    record["backup_manifest"][0]["backup"] = "../foreign.bin"
                else:
                    atomic_bytes(self.backup_path(record), b"corrupted-original")
                if kind in {"prefix", "suffix", "later_append", "descriptor", "manifest"}:
                    with self.assertRaises(ValueError):
                        self.journal.verify_append_undo_after(self.root, record)
                before_attempt = (self.root / REL).read_bytes()
                backup_before = (self.backup_path(record).read_bytes()
                                 if self.backup_path(record).is_file() else None)
                with self.assertRaises((ValueError, OSError)):
                    self.journal.restore_transaction_files(self.root, record)
                self.assertEqual((self.root / REL).read_bytes(), before_attempt)
                if backup_before is not None:
                    self.assertEqual(self.backup_path(record).read_bytes(), backup_before)

    def test_08_unmodified_failed_retry_consumer_accepts_materialized_originals(self):
        path, record = self.prepare(txid="TX-COMPAT-01")
        self.apply_cards(record)
        self.journal.restore_transaction_files(self.root, record)
        record.update(state="ROLLED_BACK", recovered_at=STAMP,
                      recovery="STALE_APPLYING_ROLLED_BACK", updated_at=STAMP)
        atomic_json(path, record)
        self.journal._finish_projection_journal(self.root, path, record)
        consumer = self.recovered_consumer()
        consumer(self.root, record, rollback=True)
        retry_path, retry = self.prepare(txid="TX-COMPAT-02")
        self.assertNotIn("append_undo", retry)
        self.assertEqual(self.backup_path(retry).read_bytes(), self.old)
        self.apply_cards(retry)
        self.finish_commit(retry_path, retry, self.old)
        consumer(self.root, retry, rollback=False)


    def base_writer(self):
        tree = ast.parse((HERE / "transactions.py").read_text(encoding="utf-8"))
        apply = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == "apply_transaction_operations")
        branch = next(node for node in ast.walk(apply) if isinstance(node, ast.If)
                      and ast.unparse(node.test) == "kind == 'UPSERT_BASE_CONTRACT'")
        wrapper = ast.parse("def write_base(path, payload):\n    pass\n").body[0]
        wrapper.body = branch.body
        module = ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[]))
        namespace = {"json": json, "atomic_write_json": atomic_json,
                     "validate_portfolio": lambda value: value["assets"]}
        exec(compile(module, "transactions.py:actual-UPSERT_BASE_CONTRACT", "exec"), namespace)
        return namespace["write_base"]

    def contract(self, asset_id, purpose="bounded fixture"):
        return {"asset_id": asset_id, "family": "test", "purpose": purpose, "domain": "test",
                "statement_track": "CONDITIONAL", "modules": ["M"], "declarations": ["M.t"],
                "source_files": [], "consumer_theorem_ids": [], "dependency_asset_ids": [],
                "claim_status": "CONTRACT_ONLY_NOT_CERTIFIED", "counterexample_questions": ["q"]}

    def prepare_base(self, *, payload=None, operations=None, portfolio=None):
        self.counter += 1
        payload = self.contract("ASSET-NEW") if payload is None else payload
        portfolio = ({"schema": "TRUSTED_BASE_PORTFOLIO_V1",
                      "assets": [self.contract("ASSET-OLD-1"), self.contract("ASSET-OLD-2")]}
                     if portfolio is None else portfolio)
        old = (json.dumps(portfolio, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
        theorem_old = b'{"theorem_id":"THEOREM-OLD","state":"DRAFT"}\n'
        before = {BASE_REL: old, THEOREM_REL: theorem_old}
        for rel, raw in before.items():
            atomic_bytes(self.root / rel, raw)
        atomic_json(self.root / self.journal.SHARED_PROJECTION_MANIFEST_REL, {
            "schema_version": "SHARED_PROJECTION_MANIFEST_V1", "file_count": 2,
            "files": [{"path": rel, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
                      for rel, raw in before.items()]})
        txid = f"TX-BASE-{self.counter}-01"
        record = {
            "transaction_id": txid, "state": "VALIDATED", "actor": "main",
            "task_id": "DQ", "created_at": STAMP, "validated_at": STAMP,
            "expected_writes": [BASE_REL, THEOREM_REL],
            "operations": ([
                {"op": "UPSERT_BASE_CONTRACT", "record": payload},
                {"op": "UPDATE_THEOREM", "record": {
                    "theorem_id": "THEOREM-NEW", "state": "DRAFT"}}]
                if operations is None else operations),
            "files_changed": [], "operations_applied": [], "handoff_sha256": "",
        }
        record["projection_journal_before"] = self.journal.capture_shared_projection(
            self.root, before, operation="TRANSACTION:" + txid)
        path = self.root / "work/transactions" / (txid + ".json")
        self.journal.transaction_prepare_journal(path, self.root, record, before, [])
        return path, record, before

    def apply_base(self, record, count=2):
        for operation in record["operations"][:count]:
            if operation["op"] == "UPSERT_BASE_CONTRACT":
                self.base_writer()(self.root / BASE_REL, operation["record"])
            else:
                self.upsert(self.root / THEOREM_REL, "theorem_id", [operation["record"]])
        if count == 2:
            self.journal.verify_append_undo_after(self.root, record)

    def base_backup(self, record):
        item = next(item for item in record["backup_manifest"] if item["path"] == BASE_REL)
        return self.root / item["backup"]

    def test_09_base_upsert_and_theorem_write_keep_only_small_old_middle(self):
        path, record, before = self.prepare_base()
        descriptor = record["base_splice_undo"]
        middle_path = self.root / descriptor["old_middle"]["path"]
        self.assertLessEqual(middle_path.stat().st_size, 1024)
        self.assertFalse(self.base_backup(record).exists())
        other = next(item for item in record["backup_manifest"] if item["path"] == THEOREM_REL)
        self.assertEqual((self.root / other["backup"]).read_bytes(), before[THEOREM_REL])
        self.apply_base(record)
        self.assertEqual(hashlib.sha256((self.root / BASE_REL).read_bytes()).hexdigest(),
                         descriptor["after_sha256"])
        self.assertFalse(self.base_backup(record).exists())
        receipt = self.journal._applied_receipt(
            self.root, record, before, set(before), list(before),
            ["UPSERT_BASE_CONTRACT", "UPDATE_THEOREM"], "")
        record.update({key: receipt[key] for key in (
            "state", "applied_at", "handoff_sha256", "files_changed", "operations_applied",
            "ledger_hash_before", "ledger_hash_after")})
        record.update(updated_at=STAMP,
                      receipt="work/receipts/" + record["transaction_id"] + ".receipt.json")
        atomic_json(self.root / record["receipt"], receipt)
        atomic_json(path, record)
        self.journal._finish_projection_journal(self.root, path, record)
        self.assertFalse(self.base_backup(record).exists())

    def test_10_base_partial_writes_and_live_failure_restore_all_original_bytes(self):
        for count in (0, 1, 2):
            with self.subTest(writes=count):
                path, record, before = self.prepare_base()
                sealed_bytes = path.read_bytes()
                self.apply_base(record, count=count)
                self.journal.restore_transaction_files(self.root, record)
                for rel, raw in before.items():
                    self.assertEqual((self.root / rel).read_bytes(), raw)
                self.assertEqual(self.base_backup(record).read_bytes(), before[BASE_REL])
                self.assertEqual(path.read_bytes(), sealed_bytes)
                self.journal.restore_transaction_files(self.root, record)
        _, record, before = self.prepare_base()
        self.apply_base(record)
        self.journal.materialize_append_undo_backup(self.root, record, before)
        self.journal.restore_projection_bytes(self.root, before)
        self.assertEqual(self.base_backup(record).read_bytes(), before[BASE_REL])

    def test_11_base_splice_rejects_large_or_ambiguous_deltas_and_tampering(self):
        for kind in ("current", "middle", "descriptor"):
            with self.subTest(tamper=kind):
                _, record, _ = self.prepare_base()
                self.apply_base(record)
                if kind == "current":
                    raw = (self.root / BASE_REL).read_bytes()
                    atomic_bytes(self.root / BASE_REL, raw[:-1] + b"X")
                elif kind == "middle":
                    atomic_bytes(self.root / record["base_splice_undo"]["old_middle"]["path"], b"bad")
                else:
                    record["base_splice_undo"]["prefix_size"] += 1
                unchanged = (self.root / BASE_REL).read_bytes()
                with self.assertRaises((ValueError, OSError)):
                    self.journal.restore_transaction_files(self.root, record)
                self.assertEqual((self.root / BASE_REL).read_bytes(), unchanged)
                self.assertFalse(self.base_backup(record).exists())
        operations = [
            {"op": "UPSERT_BASE_CONTRACT", "record": self.contract("ONE")},
            {"op": "UPSERT_BASE_CONTRACT", "record": self.contract("TWO")},
        ]
        with self.assertRaisesRegex(ValueError, "EXACT_UPSERT_SCOPE_REQUIRED"):
            self.prepare_base(operations=operations)
        next_id = self.counter + 1
        self.journal._BASE_SPLICE_MIDDLE_MAX_BYTES = 32
        with self.assertRaisesRegex(ValueError, "MIDDLE_LIMIT_EXCEEDED"):
            self.prepare_base(payload=self.contract("ASSET-NEW", "x" * 1024))
        self.assertFalse((self.root / "work/transactions" / f"TX-BASE-{next_id}-01.backup").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
