"""The historical task-admission path locates one ordinary producer."""
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import asset_math_io as io
import scoped_parent_setup_r12 as parents


ROOT = Path(io.__file__).resolve().parents[2]
EVIDENCE = (ROOT / "work/session/R12-20261119/main/selected_original_marked_extension07"
            / "ordinary_native_evidence_57981_current_named_input23.json")
BUILD = "B-20261118T050603Z-2ae406e2"
MODULE = "FinitePGroups.FrontierR4.PCentralPowerLowerAssembly"
TASK = "TASK-FRONTIER-20261117-R11-P02-WHOLE-D-CARRIERS"
RUN = "RUN-R11-P02-WHOLE-D-01"


class LegacyOrdinaryAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # This 1,498-byte independent observation is required only by the test.
        raw = EVIDENCE.read_bytes()
        if len(raw) != 1498 or hashlib.sha256(raw).hexdigest() != (
            "67a9a8b66c945efa28d458f2f0acaf88cb83856f31d28f2bca5db81c7c86650c"
        ):
            raise AssertionError("wrong original 57981 observation")
        cls.observed = json.loads(raw)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        rel = Path(self.observed["original_admission"]["path"])
        self.tx = self.root / rel
        self.tx.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / rel, self.tx)
        self.data = json.loads(self.tx.read_bytes())
        self.receipt = self.root / self.data["receipt"]
        self.receipt.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / self.data["receipt"], self.receipt)
        self.row = dict(build_id=BUILD, task_id=TASK, run_id=RUN, validated_target=MODULE, build_kind="LAKE_MODULE")
        self.expected = dict(build_id=BUILD, output=self.observed["output_descriptor"])

    def descriptor(self):
        return parents._ordinary_parent_descriptor(self.root, self.row, MODULE, self.expected)

    def test_actual_evidence_locates_transaction_and_original_worker_scope(self):
        self.assertEqual(self.observed["original_build"], BUILD)
        self.assertEqual(self.observed["original_module"], MODULE)
        self.assertEqual(self.observed["named"]["event"]["event_id"], 57981)
        self.assertEqual(hashlib.sha256(self.tx.read_bytes()).hexdigest(),self.observed["original_admission"]["sha256"])
        desc = self.descriptor()
        self.assertEqual(desc, dict(self.expected, task_admission_transaction=self.tx.stem))
        op, = [x["record"] for x in self.data["operations"] if x["op"]=="CREATE_FOLLOWUP_TASK"]
        claim = dict(ts=self.data["applied_at"],payload=json.dumps({key:op[key] for key in ("lane","target","owner_role")}))
        io._worker_scope(self.root, self.row, MODULE, desc, claim)
        with self.assertRaisesRegex(ValueError,"UNIQUE_COMMITTED_WORKER_TASK_SCOPE"):
            io._worker_scope(self.root, self.row, MODULE, self.expected, claim)
        self.receipt.write_text("{}",encoding="utf8")
        with self.assertRaises((KeyError, ValueError)):
            io._worker_scope(self.root, self.row, MODULE, desc, claim)

    def test_wrong_identity_or_output_does_not_gain_admission(self):
        for key, value in (("task_id","other"),("run_id","other"),("validated_target","other"),
                           ("build_kind","LEAN_FRESH_ARTIFACT"),("build_id","other")):
            with self.subTest(key=key),self.assertRaisesRegex(ValueError, "NAMED_ORDINARY_PARENT_IDENTITY"):
                parents._ordinary_parent_descriptor(self.root,dict(self.row,**{key:value}),MODULE,self.expected)
        with self.assertRaisesRegex(ValueError,"NAMED_ORDINARY_PARENT_IDENTITY"):
            parents._ordinary_parent_descriptor(self.root,self.row,"other",self.expected)
        for key,value in (("path","other"),("bytes",123),("sha256","0"*64)):
            expected=dict(self.expected, output=dict(self.expected["output"],**{key:value}))
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"NAMED_ORDINARY_PARENT_OUTPUT"):
                parents._ordinary_parent_descriptor(self.root,self.row,MODULE,expected)

    def test_named_original_raw_bytes_are_required(self):
        original=self.tx.read_bytes()
        for value in (original+b" ", b"null", original.replace(b"COMMITTED",b"ROLLBACK!")):
            self.tx.write_bytes(value)
            with self.assertRaisesRegex(ValueError,"NAMED_ORDINARY_ADMISSION_BYTES"):
                self.descriptor()
        self.tx.unlink()
        with self.assertRaises(OSError):
            self.descriptor()

    def test_competing_or_malformed_conventional_claim_is_refused(self):
        other=self.tx.parent/"TX-R11-P02-WHOLE-D-SECOND.json"
        other.write_bytes(self.tx.read_bytes())
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_ORDINARY_ADMISSION"):
            self.descriptor()
        for raw in (b"null",b'{"operations":{}}',b'{"operations":[null]}',
                    b'{"operations":[{"op":"CREATE_FOLLOWUP_TASK","record":{}}]}',
                    b'{"operations":[],"operations":[]}'):
            other.write_bytes(raw)
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                self.descriptor()
        other.write_text(json.dumps({"operations":[{"op":"CREATE_FOLLOWUP_TASK","record":{"task_id":"different"}}]}))
        self.assertEqual(self.descriptor()["task_admission_transaction"],self.tx.stem)

    def test_conventional_57925_does_not_consult_historical_locator(self):
        self.tx.unlink()
        desc={"build_id":"B-20261118T032702Z-57d17070","output":{"existing":"unchanged"}}
        self.assertIs(desc,parents._ordinary_parent_descriptor(self.root,{}, "FinitePGroups.FrontierR4.NativePowerInvariantsConsumer",desc))


if __name__ == "__main__":
    unittest.main()
