"""Real private-file publication regressions; fixtures are not native/Lean proofs."""
from __future__ import annotations

import copy
import os
from pathlib import Path
import unittest

import build_input_manifest as inputs
import leaf_command_profile as commands
import leaf_compilation_evidence as evidence
import test_build_input_manifest as manifest_tests


class ExplicitEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.files = manifest_tests.ManifestTests()
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.root = self.files.root
        for name in ("lean", "lake"):
            self.files.write(self.files.pinned / "bin" / name, ("fixture:" + name).encode())
        _basis, _manifest, self.arguments = self.files.prepare()
        self.build_id = "B-explicit-fixture"
        self.profile = commands.canonical_leaf_command(self.root, build_id=self.build_id,
            build_kind="LAKE_MODULE", target=self.files.target,
            source=inputs.root_reference(self.root, self.files.source),
            setup=self.arguments["setup_reference"], is_module=False)
        self.job = {"build_id": self.build_id, "build_kind": "LAKE_MODULE",
                    "validated_target": self.files.target,
                    "source_fingerprint": self.profile["source"]["sha256"]}
        (self.root / ".coord/build_exit").mkdir(parents=True)
        self.subject_sha = "a" * 64
        self.wait = self.record(".ordinary.wait.json", {"fixture": "not a native wait"})
        self.authority = {key: self.record(suffix, {"fixture": key}) for key, suffix in (
            ("main_ack", ".owned.main.ack.json"), ("main_closure", ".owned.main.closure.json"),
            ("controller_wait", ".ordinary.controller.wait.json"))}

    def record(self, suffix, value):
        path = self.root / ".coord/build_exit" / (self.build_id + suffix)
        self.files.write(path, inputs.canonical(value))
        return inputs.root_reference(self.root, path)

    def produced(self):
        # This test creates only fixture directories. The production runner uses
        # actual retained Windows directory handles and exclusive reservation.
        for path in self.profile["output_paths"].values():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        prepared = evidence.prepare(self.root, self.job, self.profile)
        for key, path in self.profile["output_paths"].items():
            self.files.write(self.root / path, ("not-a-Lean-artifact-fixture:" + key).encode())
        output = evidence.finish(self.root, self.job, prepared, self.subject_sha, self.wait, 0)
        return prepared, output

    def publish(self, prepared, output):
        return evidence.publish(self.root, self.job, prepared["reference"], output,
                                self.subject_sha, self.wait, self.authority)

    def validate(self, prepared, output):
        return evidence.validate_recorded(self.root, self.job, prepared["reference"], output,
            self.subject_sha, self.wait, 0, authority=self.authority)

    def test_fresh_staging_is_published_no_overwrite_and_never_claims_math_acceptance(self):
        prepared, output = self.produced()
        canonical = self.root / self.profile["published_paths"]["olean"]
        self.assertFalse(canonical.exists())
        published = self.publish(prepared, output)
        observed = self.validate(prepared, output)
        self.assertEqual(observed["publication"], published)
        self.assertEqual(observed["recipe"], evidence.RECIPE)
        self.assertTrue(observed["current"])
        self.assertFalse(observed["mathematical_acceptance"])
        self.assertFalse(observed["fresh_kernel_replay"])
        self.assertTrue(os.path.samefile(canonical, self.root / self.profile["output_paths"]["olean"]))

    def test_target_creation_after_absence_observation_is_preserved_and_rejected(self):
        prepared, output = self.produced()
        canonical = self.root / self.profile["published_paths"]["olean"]
        self.files.write(canonical, b"existing valuable target")
        with self.assertRaises(FileExistsError):
            self.publish(prepared, output)
        self.assertEqual(canonical.read_bytes(), b"existing valuable target")
        self.assertFalse(evidence.paths(self.root, self.build_id)["publication"].exists())

    def test_preexisting_target_is_never_deleted_or_overwritten(self):
        canonical = self.root / self.profile["published_paths"]["olean"]
        self.files.write(canonical, b"old certified target")
        with self.assertRaisesRegex(ValueError, "PUBLISHED_TARGET_ALREADY_EXISTS"):
            evidence.prepare(self.root, self.job, self.profile)
        self.assertEqual(canonical.read_bytes(), b"old certified target")

    def test_staged_same_size_tampering_with_restored_mtime_is_rejected(self):
        prepared, output = self.produced()
        stage = self.root / self.profile["output_paths"]["olean"]
        before, raw = stage.stat(), stage.read_bytes()
        stage.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(stage, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "STAGED_OUTPUT_CHANGED"):
            self.publish(prepared, output)
        self.assertFalse((self.root / self.profile["published_paths"]["olean"]).exists())

    def test_unpublished_producer_is_not_current_canonical_output_evidence(self):
        prepared, output = self.produced()
        with self.assertRaises(OSError):
            self.validate(prepared, output)

    def test_wrong_native_wait_and_other_build_authority_cannot_bind_publication(self):
        prepared, output = self.produced()
        wrong = {**self.wait, "sha256": "b" * 64}
        with self.assertRaisesRegex(ValueError, "OUTPUT_FIELDS"):
            evidence.publish(self.root, self.job, prepared["reference"], output,
                             self.subject_sha, wrong, self.authority)
        authority = copy.deepcopy(self.authority)
        authority["main_ack"]["path"] = ".coord/build_exit/B-other.owned.main.ack.json"
        with self.assertRaisesRegex(ValueError, "MAIN_AUTHORITY_PATH"):
            evidence.publish(self.root, self.job, prepared["reference"], output,
                             self.subject_sha, self.wait, authority)

    def test_source_drift_preserves_historical_records_but_removes_current_reuse(self):
        prepared, output = self.produced()
        self.publish(prepared, output)
        self.files.source.write_bytes(b"import Init\n-- changed source\n")
        self.assertFalse(self.validate(prepared, output)["current"])

    def test_time_only_changes_do_not_invalidate_content_authority(self):
        prepared, output = self.produced()
        self.publish(prepared, output)
        for path in (self.files.source, self.root / self.profile["published_paths"]["olean"]):
            before = path.stat()
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1000000000))
        self.assertTrue(self.validate(prepared, output)["current"])

    def test_byte_identical_recreation_keeps_reuse_but_changed_bytes_do_not(self):
        prepared, output = self.produced()
        self.publish(prepared, output)
        canonical = self.root / self.profile["published_paths"]["olean"]
        before, raw = canonical.stat(), canonical.read_bytes()
        canonical.unlink()
        canonical.write_bytes(raw)
        self.assertFalse(os.path.samefile(canonical, self.root / self.profile["output_paths"]["olean"]))
        self.assertTrue(self.validate(prepared, output)["current"])
        canonical.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(canonical, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertFalse(self.validate(prepared, output)["current"])


if __name__ == "__main__":
    unittest.main()
