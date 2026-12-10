"""Private Windows file-handle and Main binding tests; never starts Lean/a Job."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import build_input_manifest as manifest
import test_build_input_manifest as manifest_tests

if os.name == "nt":
    import builds
    import build_input_guards as input_guards
    import build_runner
    import owned_job_production_protocol as protocol
    import leaf_command_profile as commands


@unittest.skipUnless(os.name == "nt", "actual Windows input sharing semantics required")
class OwnedInputManifestTests(unittest.TestCase):
    def setUp(self):
        self.files = manifest_tests.ManifestTests()
        self.addCleanup(self.files.doCleanups)
        self.files.setUp()
        self.root = self.files.root
        _basis, _value, self.arguments = self.files.prepare()
        self.binding = {"schema": manifest.TASK_SCHEMA,
                        "manifest": self.arguments["manifest_reference"],
                        "basis": self.arguments["basis_reference"],
                        "setup": self.arguments["setup_reference"],
                        "basis_authority": self.arguments["authority"]["binding"]}
        self.source = manifest.root_reference(self.root, self.files.source)
        self.job = {"build_kind": "LAKE_MODULE", "validated_target": self.files.target}
        self.api = patch.object(builds, "_owned_lean_api", return_value=(build_runner, protocol))
        self.api.start()
        self.addCleanup(self.api.stop)
        guard_api = patch.object(input_guards, "_guard_protocol", return_value=(build_runner, protocol))
        guard_api.start()
        self.addCleanup(guard_api.stop)
        self.real_basis_authority = input_guards._owned_lean_basis_authority
        guard_authority = patch.object(input_guards, "_owned_lean_basis_authority", return_value=self.arguments["authority"])
        guard_authority.start()
        self.addCleanup(guard_authority.stop)

    def guard(self):
        return builds._owned_lean_input_guard(self.root, [self.binding["manifest"], self.source],
            certification=self.binding, environment={}, job=self.job)

    def test_real_handles_hold_target_source_imported_artifact_and_setup_until_exit(self):
        paths = [self.files.source, Path(self.files.groups("Mathlib.Basic", package=True)[0][0]),
                 self.root / self.binding["setup"]["path"]]
        original = {p: p.read_bytes() for p in paths}
        with self.guard() as selection:
            self.assertTrue(set(paths) <= set(selection["paths"]))
            for path in paths:
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden concurrent mutation")
            manifest.verify_files(selection)
        for path in paths:
            path.write_bytes(original[path])  # Guard handles really closed.

    def test_b2_output_is_writable_while_parent_inputs_are_retained(self):
        output = self.root / ".lake/build/lib/lean/FinitePGroups/Leaf.olean"
        with self.guard() as selection:
            self.assertNotIn(output, selection["paths"])
            output.write_bytes(b"private output-write probe; not Lean evidence")
        self.assertTrue(output.exists())

    def test_guarded_staging_can_publish_hardlink_and_collision_is_no_overwrite(self):
        stage = self.root / "work/session/fixture/staged-guard-probe"
        destination = self.root / "work/session/fixture/published-guard-probe"
        stage.write_bytes(b"guarded bytes")
        ref = manifest.root_reference(self.root, stage)
        with builds._owned_lean_input_guard(self.root, [ref]):
            os.link(stage, destination)
            self.assertTrue(os.path.samefile(stage, destination))
            self.assertEqual(destination.read_bytes(), b"guarded bytes")
            with self.assertRaises(FileExistsError):
                os.link(stage, destination)

    def test_more_than_8192_retained_file_handles_do_not_exhaust_crt_descriptors(self):
        folder = self.root / "work/session/fixture/handle-capacity"
        folder.mkdir()
        payload = b"private native input guard capacity fixture\n"
        digest = manifest.hashlib.sha256(payload).hexdigest()
        references = []
        paths = [folder / (str(index) + ".bin") for index in range(8200)]
        for path in paths:
            path.write_bytes(payload)
            references.append({"path": path.relative_to(self.root).as_posix(),
                               "bytes": len(payload), "sha256": digest})
        with builds._owned_lean_input_guard(self.root, references):
            for path in (paths[0], paths[len(paths) // 2], paths[-1]):
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(b"forbidden mutation")
                with self.subTest(delete=path), self.assertRaises(OSError):
                    path.unlink()
        for path in (paths[0], paths[len(paths) // 2], paths[-1]):
            self.assertEqual(path.read_bytes(), payload)
            path.write_bytes(b"guard released")

    def test_hash_mismatch_before_go_refuses_and_releases_previously_opened_handles(self):
        artifact = Path(self.files.groups("Mathlib.Basic", package=True)[0][0])
        before, raw = artifact.stat(), artifact.read_bytes()
        artifact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(artifact, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "GUARDED_INPUT_CHANGED"):
            with self.guard():
                self.fail("changed imported artifact reached the guarded execution interval")
        self.files.source.write_bytes(self.files.source.read_bytes())

    def test_task_contract_requires_every_manifest_basis_and_setup_pin(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE tasks(task_id TEXT,jsonl_raw TEXT)")
        card = {"certification_inputs": self.binding,
                "read_set": [self.binding[k]["path"] for k in ("manifest", "basis", "setup")],
                "source_bindings": [{"path": self.binding[k]["path"], "sha256": self.binding[k]["sha256"]}
                                    for k in ("manifest", "basis", "setup")]}
        conn.execute("INSERT INTO tasks VALUES(?,?)", ("private-fixture", json.dumps(card)))
        job = {**self.job, "task_id": "private-fixture"}
        self.assertEqual(builds._owned_lean_manifest_binding(self.root, job, conn), self.binding)
        card["source_bindings"].pop()
        conn.execute("UPDATE tasks SET jsonl_raw=?", (json.dumps(card),))
        with self.assertRaisesRegex(builds.PolicyError, "MANIFEST_NOT_PINNED_IN_TASK"):
            builds._owned_lean_manifest_binding(self.root, job, conn)

    def test_small_ipc_vector_commits_manifest_and_shared_implementation_once(self):
        base = build_runner._owned_lean_inputs(self.job["build_kind"], self.job["validated_target"])
        selected = build_runner._owned_lean_inputs(self.job["build_kind"], self.job["validated_target"],
                                                  certification=self.binding)
        self.assertEqual(selected[-1], self.source["path"])
        self.assertEqual(len(selected), len(set(selected)))
        self.assertEqual(selected.count(self.binding["manifest"]["path"]), 1)
        for name in ("build_input_manifest.py", "leaf_command_profile.py", "leaf_compilation_evidence.py"):
            self.assertIn("tools/coordinator/" + name, selected)
            self.assertIn("tools/coordinator/" + name, base)
        self.assertNotIn(self.binding["setup"]["path"], selected)
        self.assertNotIn(self.binding["basis"]["path"], selected)

    def profile(self):
        return commands.canonical_leaf_command(self.root, build_id="B-directory-fixture",
            build_kind="LAKE_MODULE", target=self.files.target, source=self.source,
            setup=self.binding["setup"], is_module=False)

    def test_exact_output_directory_is_retained_and_private_stage_reservation_is_exclusive(self):
        profile = self.profile()
        stage = self.root / profile["output_paths"]["olean"]
        with builds._owned_lean_artifact_directories(self.root, profile, stage=True):
            self.assertTrue(stage.parent.is_dir())
            with self.assertRaises(OSError):
                stage.parent.rename(stage.parent.with_name("unexpected-redirect"))
            stage.write_bytes(b"staging write is allowed under retained directory")
        renamed = stage.parent.with_name("released-directory-probe")
        stage.parent.rename(renamed)
        renamed.rename(stage.parent)
        with self.assertRaises(FileExistsError):
            with builds._owned_lean_artifact_directories(self.root, profile, stage=True):
                self.fail("a prior BuildID staging directory was reused")

    def test_publication_requires_existing_parent_kept_nonempty_by_a_held_import(self):
        profile = self.profile()
        parent = (self.root / profile["published_paths"]["olean"]).parent
        with self.assertRaisesRegex(builds.PolicyError, "PUBLICATION_PARENT_NOT_PROTECTED_BY_IMPORT"):
            with builds._owned_lean_artifact_directories(self.root, profile, selection={"paths": []}):
                self.fail("unprotected destination was admitted")
        (self.root / ".coord/build_exit").mkdir(parents=True)
        with self.guard() as selection:
            with builds._owned_lean_artifact_directories(self.root, profile, selection=selection):
                with self.assertRaises(OSError):
                    parent.rename(parent.with_name("unexpected-publication-redirect"))

    def test_publication_missing_preexisting_evidence_directory_remains_refused(self):
        profile = self.profile()
        self.assertFalse((self.root / ".coord/build_exit").exists())
        with self.guard() as selection:
            with self.assertRaisesRegex(builds.PolicyError, "PUBLICATION_PARENT_SCOPE"):
                with builds._owned_lean_artifact_directories(self.root, profile, selection=selection):
                    self.fail("publication silently created a missing evidence directory")

    def test_basis_authority_reads_exact_existing_main_event_and_refuses_missing_or_worker_row(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE events(event_id INTEGER,event_type TEXT,agent TEXT,build_id TEXT,payload TEXT)")
        with self.assertRaisesRegex(builds.PolicyError, "BASIS_AUTHORITY_EVENT_MISSING"):
            self.real_basis_authority(self.root, self.job, self.binding, conn)
        payload = manifest.canonical(self.arguments["authority"]["payload"]).decode()
        conn.execute("INSERT INTO events VALUES(1,'PROGRESS','main','',?)", (payload,))
        self.assertEqual(self.real_basis_authority(self.root, self.job, self.binding, conn), self.arguments["authority"])
        conn.execute("UPDATE events SET agent='worker'")
        with self.assertRaisesRegex(manifest.ManifestError, "MAIN_BASIS_AUTHORITY_EVENT"):
            self.real_basis_authority(self.root, self.job, self.binding, conn)


if __name__ == "__main__":
    unittest.main()
