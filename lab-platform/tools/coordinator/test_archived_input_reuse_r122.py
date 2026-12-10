"""Differential tests for the reviewed archive reader and transaction final checks."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ancestor_kernel as kernel
import archived_review_authority as archive
from basis_inventory import BasisError
from build_resources import hidden_process_options
import scoped_l4_read_snapshot_r122 as scoped


class SlotSourceCompatibility(unittest.TestCase):
    def test_actual_historical_slot_source_and_only_approved_successor(self):
        import hashlib
        root = Path.cwd().resolve()
        source = root / "work/session/R11-20261117/arch_completion/frozen_journal02/tasks.py"
        if not source.is_file():
            self.skipTest("signed historical source is unavailable")
        old = source.read_bytes()
        live = (root / "tools/coordinator/tasks.py").read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(), archive._SLOT_FILE_REVISION)
        if live == old:
            archive._slot_sources(root, "2026-11-17T23:18:47Z")
            self.skipTest("only the historical slot reader is installed")
        self.assertEqual(hashlib.sha256(live).hexdigest(), archive._SLOT_PERF_EVENT_REVISION)
        self.assertTrue(archive._only_performance_event_change(old,live))
        self.assertFalse(archive._only_performance_event_change(old,live.replace(b"PERF_ACCEPTED",b"SLOT_RELEASE")))
        self.assertFalse(archive._only_performance_event_change(old,live.replace(b"\n",b"\r\n")))
        self.assertFalse(archive._only_performance_event_change(old,live+b"\n# unrelated slot change\n"))
        archive._slot_sources(root, "2026-11-17T23:18:47Z")


@unittest.skipUnless(os.name == "nt", "native Windows file sharing")
class ArchiveCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(self.temp.cleanup)
        root = self.root = Path(self.temp.name).resolve()
        self.original = Path(kernel.__file__).read_bytes()
        self.write(kernel.IMPLEMENTATION_PATHS[0], self.original)
        for path in kernel.IMPLEMENTATION_PATHS[1:]:
            self.write(path, b"native template")
        self.write("lean-toolchain", b"leanprover/lean4:v1.0")
        self.write("lakefile.toml", b"")
        self.tool = root / ".elan/toolchains/leanprover--lean4---v1.0"
        for name in ("lean.exe", "lake.exe", "leanchecker.exe", "core.dll"):
            self.write(self.tool / "bin" / name, b"t" * 70000)
        for name in ("Lean/Replay.lean", "Lean/Setup.lean", "Lean/Util/FoldConsts.lean"):
            self.write(self.tool / "src/lean" / name, b"source")
        self.pkg = root / ".lake/packages/tiny"
        self.src = self.write(self.pkg / "Probe.lean", b"original")
        self.write(self.pkg / ".gitignore", b".lake/\n")
        self.artifact = self.write(self.pkg / ".lake/build/lib/lean/Probe.olean", b"a" * 130000)
        self.git("init", "-q")
        self.git("add", "Probe.lean", ".gitignore")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@invalid", "-c", "commit.gpgsign=false",
                 "commit", "-qm", "fixture")
        head = self.git("rev-parse", "HEAD")
        self.write("lake-manifest.json", json.dumps({"packages":[{"name":"tiny","rev":head}]}).encode())
        self.obs = {"closure_sha256": "c"*64, "modules": {"Probe":{"artifacts":[{"path":str(self.artifact)}]}}}
        self.enterContext(patch.object(kernel, "__file__", str(root / kernel.IMPLEMENTATION_PATHS[0])))
        self.enterContext(patch.dict(os.environ, ELAN_HOME=str(root / ".elan"),
                             PATH=str(self.tool / "bin") + os.pathsep + os.environ["PATH"]))

    def write(self, name, data):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def git(self, *args):
        return subprocess.check_output(["git","-C",str(self.pkg),*args],text=True,
                                       **hidden_process_options()).strip()

    def test_full_native_capture_equality_live_git_and_fresh_namespace(self):
        control = kernel.capture_inputs(self.root, self.obs)
        with scoped.transaction_evaluation(self.root, "fixture") as w:
            for _ in range(2):
                got = archive._archive_current_capture(kernel, self.root, self.obs)
                self.assertEqual({k:v for k,v in got.items() if k!="captured_at"},
                                 {k:v for k,v in control.items() if k!="captured_at"})
                w.keep_archive_capture(self.obs, got)
            self.assertGreater(w.stats["reused_bytes"], self.artifact.stat().st_size)
            self.assertEqual(len(w.archive_captures), 1)
            w.verify_for_commit("fixture")
            self.write(self.tool / "bin/later.dll", b"new namespace member")
            with self.assertRaisesRegex(BasisError, "ARCHIVE_CHANGED_BEFORE_COMMIT"):
                w.verify_for_commit("fixture")

    def test_source_mtime_can_be_restored_but_git_and_source_are_fresh(self):
        with scoped.transaction_evaluation(self.root, "fixture") as w:
            first = archive._archive_current_capture(kernel, self.root, self.obs)
            w.keep_archive_capture(self.obs, first)
            st=self.src.stat()
            self.src.write_bytes(b"altered!")
            os.utime(self.src,ns=(st.st_atime_ns,st.st_mtime_ns))
            current = archive._archive_current_capture(kernel, self.root, self.obs)
            self.assertNotEqual(first["module_sources"]["Probe"], current["module_sources"]["Probe"])
            self.assertNotEqual(first["relevant_sha256"],current["relevant_sha256"])
            with self.assertRaisesRegex(BasisError, "ARCHIVE_CHANGED_BEFORE_COMMIT"):
                w.verify_for_commit("fixture")

    def test_genuine_git_head_change_and_reader_source_substitution_refused(self):
        with scoped.transaction_evaluation(self.root, "fixture") as w:
            w.keep_archive_capture(self.obs, archive._archive_current_capture(kernel,self.root,self.obs))
            self.git("-c","user.name=Fixture","-c","user.email=fixture@invalid","-c","commit.gpgsign=false",
                     "commit","--allow-empty","-qm","new HEAD")
            with self.assertRaisesRegex(ValueError, "PACKAGE_HEAD_LOCK_MISMATCH"):
                w.verify_for_commit("fixture")
            self.write(kernel.IMPLEMENTATION_PATHS[0], self.original+b"\n# additional\n")
            with self.assertRaisesRegex(ValueError, "READER_NOT_REVIEWED"):
                archive._archive_current_capture(kernel,self.root,self.obs)

    def test_default_reader_preserved_without_native_identity_or_window(self):
        with patch.object(kernel,"capture_inputs",wraps=kernel.capture_inputs) as native:
            archive._archive_current_capture(kernel,self.root,self.obs)
            with scoped.evaluation(self.root) as w:
                w.api=None
                archive._archive_current_capture(kernel,self.root,self.obs)
            self.assertEqual(native.call_count,2)


if __name__ == "__main__":
    unittest.main()
