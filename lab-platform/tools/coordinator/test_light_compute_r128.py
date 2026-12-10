"""Exercise real contract publication in temporary, controller-owned directories."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import light_compute_r128 as lc


class RawEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.entry = self.file("work/session/demo/read.py", b"raise SystemExit(7)\n")
        self.source = self.file("work/session/demo/value.txt", b"input")
        self.q = {"schema":lc.SCHEMA, "job_id":"FPGC-SHORT-01",
                  "entry":self.entry, "reads":[self.source], "kind":"NON_CERTIFYING_READ_ONLY_DIAGNOSTIC",
                  "output_dir":"work/compute/FPGC-SHORT-01/", "min_available_physical_bytes":3<<30,
                  "exclusive_resource":"LEAN_OR_PAID_SCAN_ONE_HEAD", "retry_policy":"NO_AUTOMATIC_REPLAY"}

    def file(self, rel, value):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
        return {"path":rel, "sha256":hashlib.sha256(value).hexdigest()}

    def example_observation(self):
        return {"request_sha256":hashlib.sha256(lc.encoded(self.q)).hexdigest(),
                "pid":12, "creation_filetime":42, "native_exit_code":0, "wait_result":0,
                "cpu_100ns":25, "wall_100ns":40, "read_bytes":1, "write_bytes":2,
                "read_operations":1, "write_operations":1, "physical_available_min_bytes":3<<30,
                "private_peak_bytes":4096, "commit_safe":True, "disk_safe":True,
                "job_limit_safe":True, "restricted_execution":True, "descendants_empty":True,
                "result":self.file(self.q["output_dir"]+"result.json",b'{"sample":1}')}

    def test_concurrent_submission_and_terminal_write_once(self):
        def publish(_):
            try:
                return lc.create_request(self.root, self.q)["job_started"]
            except FileExistsError:
                return "EXISTS"
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(publish, range(2)), [False, "EXISTS"])
        r = self.example_observation()
        actual = lc.record_terminal(self.root, self.q, r)
        self.assertEqual(actual["classification"], "RAW_EVIDENCE_REVIEW_NEEDED")
        self.assertFalse(actual["proof_certified"] or actual["performance_accepted"])
        with self.assertRaises(FileExistsError):
            lc.record_terminal(self.root, self.q, r)

    def test_changed_input_and_native_failure_remain_observations(self):
        lc.create_request(self.root, self.q)
        r = self.example_observation()
        # Only this small, fixed test program runs, synchronously. The fixture
        # supplies the other measurements and makes no restricted-host claim.
        child = subprocess.Popen([sys.executable, "-I", "-B", str(self.root / self.entry["path"])])
        r.update(pid=child.pid, native_exit_code=child.wait(), restricted_execution=False)
        self.assertEqual(r["native_exit_code"], 7)
        (self.root / self.source["path"]).write_bytes(b"changed")
        rec = lc.record_terminal(self.root, self.q, r)
        self.assertEqual(rec["classification"], "RAW_FAILURE_REVIEW_NEEDED")
        self.assertEqual(rec["observation"]["native_exit_code"], 7)
        self.assertFalse(rec["inputs_current"])

    def test_namespace_source_and_memory_restrictions(self):
        for name, changes in [
            ("MEMORY", {"min_available_physical_bytes":1}),
            ("OUTPUT", {"output_dir":"FinitePGroups/"}),
            ("SHA", {"entry":dict(self.entry, sha256="a"*64)}),
            ("NON_CERTIFYING", {"kind":"L4"}),
            ("FIELDS", {"arguments":["lake","build"]}),
            ("DUPLICATE", {"reads":[self.entry]}),
            ("PATH", {"reads":[dict(self.source,path="work/../FinitePGroups/X.lean")]}),
            ("PATH", {"reads":[dict(self.source,path="C:/windows/system32")]}),
            ("PATH", {"reads":[dict(self.source,path="work/con.txt")]}),
        ]:
            with self.subTest(name=name), self.assertRaisesRegex(lc.ComputeContractError,name):
                lc.inspect(self.root, dict(self.q, **changes))

    def test_fake_acceptance_and_zeroed_host_identity_refused(self):
        lc.create_request(self.root, self.q)
        r = self.example_observation()
        for changes in [{"proof_certified":True},{"performance_accepted":True},{"pid":0},
                        {"creation_filetime":0},{"request_sha256":"b"*64},{"read_operations":True},
                        {"result":self.source}]:
            with self.subTest(changes=changes), self.assertRaises(lc.ComputeContractError):
                lc.record_terminal(self.root,self.q,dict(r,**changes))

    def test_actual_wait_or_resource_violation_never_reports_success(self):
        lc.create_request(self.root,self.q)
        r = self.example_observation()
        r.update(wait_result=258, descendants_empty=False, result=None)
        rec = lc.record_terminal(self.root,self.q,r)
        self.assertEqual(rec["classification"],"RAW_FAILURE_REVIEW_NEEDED")
