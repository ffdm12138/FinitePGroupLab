"""Small public-owner contracts; no process, native proof or shared database."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import build_fingerprint as fingerprints
import build_resources as resources
import build_runner as runner
import build_terminal as terminal
import native_data_contracts as data
import owned_job_production_protocol as protocol
import owned_native_inputs as profiles

REFERENCE = json.loads("{\r\n  \"schema\": \"OLD_VECTOR_REFERENCE_V1\",\r\n  \"source_sha256\": \"77a003bb50201e17e1f76c875ee24ec5c393a3e6c61b551b16b161a6bebe8ef1\",\r\n  \"profiles\": [\r\n    null,\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9\"\r\n  ],\r\n  \"vectors\": {\r\n    \"None/LEAN_FILE\": {\r\n      \"sha256\": \"94c85b07bdbb31d491a6781f5b5568d8342dcb195c250f9712011e95e12d075f\",\r\n      \"count\": 29\r\n    },\r\n    \"None/LAKE_MODULE\": {\r\n      \"sha256\": \"579343575ec4ef650515c3d94aeb80dbe5e8b4a30b3c55526586d784d0e353ef\",\r\n      \"count\": 32\r\n    },\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"84bb6a14fff94aba2baf3183f0e536c896682e45606686fc8ec65ac0b6837fed\",\r\n      \"count\": 36\r\n    },\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"0f4e62a0f431c3b3ca9353ddc57da43d40b7162d01ff7cbf2abc4a97d88c3a78\",\r\n      \"count\": 39\r\n    },\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"fdd9c762bf0d446a35b82674760ca9da90aac171d7ac101dd09bbf012508eff7\",\r\n      \"count\": 42\r\n    },\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"bca0492013e3b64b8e648b8de99a99886f8cb406b1883f76d0ba797e082a1c30\",\r\n      \"count\": 45\r\n    },\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"060abecf06ae104691e696975d0700347c3d063fc07feba31900d64ea742e8c2\",\r\n      \"count\": 44\r\n    },\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"eaaeddf558bc65f384713a270037120dd2eecad7890c5c2411ce1ce51f8be88d\",\r\n      \"count\": 47\r\n    },\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"a11c6e8db60ee2e0b456fd73419f345b65abfb8f039dca19644c040e30d15cb5\",\r\n      \"count\": 46\r\n    },\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"a321c5c4bd40d97446b918ab326499408c7c6630645bcd5d169009cf9dd24589\",\r\n      \"count\": 49\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2/LEAN_FILE\": {\r\n      \"sha256\": \"a3ef7b6e1217f22a54b1f839e5e04a4b5fd6306e13c5a70c62864b33d07bc8f3\",\r\n      \"count\": 46\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2/LAKE_MODULE\": {\r\n      \"sha256\": \"9a095ca0dfdcb0e5bf16fcb5bcbb6986991b8f76220fd325e607e487140761cb\",\r\n      \"count\": 49\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3/LEAN_FILE\": {\r\n      \"sha256\": \"c9e36531f9437f25c9125cd7a0a46792259dbc71990ad7bfcf7f39bd2d9e62d2\",\r\n      \"count\": 47\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3/LAKE_MODULE\": {\r\n      \"sha256\": \"e2ed038abc9133813142f2d8bc260da30f7dd44757d6d665322f4fc669821330\",\r\n      \"count\": 50\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4/LEAN_FILE\": {\r\n      \"sha256\": \"7a53a0a39d46d01320d79d84d256e580ab80168060b5e7a3cd49873383e36bc5\",\r\n      \"count\": 50\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4/LAKE_MODULE\": {\r\n      \"sha256\": \"24bf0f5b804f13d55ab93795095ab90ce86a364ddfe1a162ab76d84c3e702be7\",\r\n      \"count\": 53\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5/LEAN_FILE\": {\r\n      \"sha256\": \"6b1874e68474ceb4f15220196378098a1ac929a76f17120f5d94c59b27a9e806\",\r\n      \"count\": 52\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5/LAKE_MODULE\": {\r\n      \"sha256\": \"abdb69ed5d127f1b1bda2b1a70b01a93cc008e91f568b1640b052bc191b6a292\",\r\n      \"count\": 55\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6/LEAN_FILE\": {\r\n      \"sha256\": \"28670e69e2a68fa4de5d9c2b5631c93dbf62d2c40019939b13986eb1e0a258ed\",\r\n      \"count\": 58\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6/LAKE_MODULE\": {\r\n      \"sha256\": \"baffb3cb310505871a5ce0bc752fd2dddad18a1fdfc9dc232c19d096c1033654\",\r\n      \"count\": 61\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7/LEAN_FILE\": {\r\n      \"sha256\": \"ca4adb795574787be21506fa9fb3971460581799a865f48d3cc84e645ec71cef\",\r\n      \"count\": 53\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7/LAKE_MODULE\": {\r\n      \"sha256\": \"cbfef313c1191e4ed1c4b2b4160dcbc6a549a4cbad3fb7c630821d4881256a4f\",\r\n      \"count\": 56\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8/LEAN_FILE\": {\r\n      \"sha256\": \"d83b7f7171f905ad1f67fd113ac05aff17afa96e745e4464192e372b0f0ea715\",\r\n      \"count\": 55\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8/LAKE_MODULE\": {\r\n      \"sha256\": \"45a4f45d310b04025f4d208a83a20a4e698d2d6e9eff253be65e869ffd2617b6\",\r\n      \"count\": 58\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9/LEAN_FILE\": {\r\n      \"sha256\": \"7c482b99fe5c4c6a9b65ba083c0feca15544c62ea820d21084373a49eced3056\",\r\n      \"count\": 61\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9/LAKE_MODULE\": {\r\n      \"sha256\": \"a77b59c394dfd801e06f6b3fd845f34b50662a222ab0e15d313beb130ca86101\",\r\n      \"count\": 64\r\n    }\r\n  },\r\n  \"typed_v9\": {\r\n    \"LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"5abfe3fefcc1eba2ae143acbb2203997fa09b1d282d4e4e8f46c1612eb5d6b94\",\r\n      \"count\": 67\r\n    },\r\n    \"LEAN_BOUNDED_METADATA_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"a9e0be7502f696c40a776060beea6d9ef8717832640d2b9bed1ae17216c64b45\",\r\n      \"count\": 72\r\n    },\r\n    \"LEAN_FIXED_NEGATIVE_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"f482922682a32527b9359ac2818bc1df12ec91c14f40c05975e16777b33d86de\",\r\n      \"count\": 70\r\n    },\r\n    \"LEAN_ANCESTOR_DATA_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"585381728151838c310922baec2740edd12794b6f00fc987a9617c90a7457426\",\r\n      \"count\": 72\r\n    },\r\n    \"LEAN_ANCESTOR_DATA_TASK_INPUTS_V2\": {\r\n      \"sha256\": \"db057836e6448bb276036e9e3d483ff1b670a48616e95a30edf175e8966904bd\",\r\n      \"count\": 73\r\n    }\r\n  }\r\n}\r\n")
V9 = "OWNED_LEAN_PRODUCER_INPUTS_V9"
V10 = "OWNED_LEAN_PRODUCER_INPUTS_V10"


def vector_digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def typed_bindings():
    fields = {
        data.HEADER_TASK_SCHEMA: data.HEADER_REFERENCE_FIELDS,
        data.METADATA_TASK_SCHEMA: data.METADATA_REFERENCE_FIELDS,
        data.NEGATIVE_TASK_SCHEMA: data.NEGATIVE_REFERENCE_FIELDS,
        data.ANCESTOR_TASK_SCHEMA: data.ANCESTOR_REFERENCE_FIELDS,
        data.ANCESTOR_ROOT_TASK_SCHEMA: data.ANCESTOR_ROOT_REFERENCE_FIELDS,
    }
    return [
        {"schema": schema, **{name: {"path": "work/session/vector/" + name + ".json",
         "bytes": 1, "sha256": "1" * 64} for name in names}}
        for schema, names in fields.items()
    ]


class PublicBrokerOwnerTests(unittest.TestCase):
    def test_all_original_vectors_keep_exact_order_and_membership(self):
        for profile in REFERENCE["profiles"]:
            for kind, target in (("LEAN_FILE", "FinitePGroups/Fixture.lean"),
                                 ("LAKE_MODULE", "FinitePGroups.Fixture")):
                with self.subTest(profile=profile, kind=kind):
                    value = profiles._owned_lean_inputs(kind, target, input_profile=profile)
                    expected = REFERENCE["vectors"][str(profile) + "/" + kind]
                    self.assertEqual(len(value), expected["count"])
                    self.assertEqual(vector_digest(value), expected["sha256"])
        for binding in typed_bindings():
            with self.subTest(typed=binding["schema"]):
                value = profiles._owned_lean_inputs("LEAN_FILE", "work/session/vector/bounded_inspector.lean",
                    header_data=binding, input_profile=V9)
                expected = REFERENCE["typed_v9"][binding["schema"]]
                self.assertEqual(len(value), expected["count"])
                self.assertEqual(vector_digest(value), expected["sha256"])

    def test_v10_binds_only_real_new_pre_go_owner(self):
        self.assertEqual(data.CURRENT_PRODUCER_INPUT_PROFILE, V10)
        for kind, target, binding in (
                ("LEAN_FILE", "FinitePGroups/Fixture.lean", None),
                ("LAKE_MODULE", "FinitePGroups.Fixture", None),
                *(("LEAN_FILE", "work/session/vector/bounded_inspector.lean", b) for b in typed_bindings())):
            with self.subTest(kind=kind, typed=binding and binding["schema"]):
                previous = profiles._owned_lean_inputs(kind, target, header_data=binding, input_profile=V9)
                current = profiles._owned_lean_inputs(kind, target, header_data=binding, input_profile=V10)
                self.assertEqual(current, (*previous[:-1], "tools/coordinator/build_fingerprint.py", previous[-1]))
                self.assertNotIn("tools/coordinator/build_terminal.py", current)
        with self.assertRaisesRegex(Exception, "INPUT_PROFILE_SCOPE"):
            profiles._owned_lean_inputs("LEAN_FILE", "FinitePGroups/Fixture.lean",
                                       input_profile="OWNED_LEAN_PRODUCER_INPUTS_V11")

    def test_runtime_origin_and_owned_protocol_remain_mandatory(self):
        root = Path(fingerprints.__file__).resolve().parents[2]
        self.assertIs(fingerprints.ordinary_runtime(root), runner)
        self.assertEqual(fingerprints.owned_runtime(root), (runner, protocol))
        with self.assertRaisesRegex(Exception, "RUNNER_HELPER_ORIGIN"):
            fingerprints.ordinary_runtime(root / "foreign")
        with patch.object(protocol, "SCHEMA", "UNTRUSTED_PROTOCOL"):
            with self.assertRaisesRegex(Exception, "VERSIONED_PRODUCTION_BRIDGE_REQUIRED"):
                fingerprints.owned_runtime(root)

    def test_unbound_or_failed_fingerprint_never_becomes_a_current_key(self):
        root = Path(fingerprints.__file__).resolve().parents[2]
        target = "FinitePGroups/Fixture.lean"
        command = ["lake", "env", "lean", target]
        row = {"class": "B1", "build_kind": "LEAN_FILE", "validated_target": target,
               "target_key": target, "cmd": json.dumps(command)}
        with patch.object(fingerprints.bnc, "ordinary_content_fingerprint", return_value=("key", "{}")):
            with self.assertRaisesRegex(fingerprints.BuildFingerprintError, "producer_result_unbound"):
                fingerprints.content_fingerprint_for_build(root, "B1", command, target)
        with patch.object(fingerprints.bnc, "ordinary_content_fingerprint",
                          side_effect=ValueError("lost original input")), patch.object(fingerprints, "emit_err"):
            key, value, error = fingerprints.observe_job_fingerprint(root, row)
        self.assertEqual((key, value), ("", ""))
        self.assertIn("lost original input", error)

    def test_acquired_receipt_copy_cannot_release_or_forget_another_owner(self):
        with tempfile.TemporaryDirectory(prefix="public-lock-") as folder:
            root = Path(folder).resolve()
            lock = resources.lean_resource_lock_path(root)
            lock.parent.mkdir(parents=True)
            holder = "BUILD:B-public-owner:B1"
            self.assertTrue(resources.acquire_lean_resource_lock(root, holder))
            receipt = resources.acquired_lean_resource_receipt(root, holder)
            changed = dict(receipt, holder="BUILD:foreign:B1")
            resources.forget_acquisition(root, changed)
            self.assertEqual(resources.acquired_lean_resource_receipt(root, holder), receipt)
            changed["identity"] = dict(receipt["identity"], ino=receipt["identity"]["ino"] + 1)
            self.assertFalse(resources.release_lean_resource_lock(root, changed))
            self.assertTrue(lock.exists())
            copy = resources.acquired_lean_resource_receipt(root, holder)
            copy["identity"]["ino"] += 1
            self.assertEqual(resources.acquired_lean_resource_receipt(root, holder), receipt)
            self.assertTrue(resources.release_lean_resource_lock(root, receipt))
            self.assertIsNone(resources.acquired_lean_resource_receipt(root, holder))
            self.assertFalse(lock.exists())

    def test_version_selector_refuses_downgrade_before_any_original_reader(self):
        with tempfile.TemporaryDirectory(prefix="public-wire-") as folder:
            root = Path(folder).resolve()
            paths = terminal._ordinary_lean_paths(root, "B-public-wire")
            paths["metadata"].parent.mkdir(parents=True)
            conn = sqlite3.connect(root / ".coord/state.sqlite")
            try:
                conn.execute("CREATE TABLE events(event_id INTEGER,event_type TEXT,build_id TEXT,payload TEXT)")
                cases = (
                    ("BUILD_RUNNER_ORDINARY_LEAN_LOG_V2",
                     {"ordinary_execution_protocol": protocol.SCHEMA,
                      "ordinary_runner_mode": "BUILD_RUNNER_ORDINARY_LEAN_V3"}),
                    ("BUILD_RUNNER_ORDINARY_LEAN_LOG_V4", {}),
                    ("BUILD_RUNNER_ORDINARY_LEAN_LOG_V4",
                     {"ordinary_execution_protocol": protocol.SCHEMA,
                      "ordinary_runner_mode": "BUILD_RUNNER_ORDINARY_LEAN_V2"}),
                )
                for schema, grant in cases:
                    with self.subTest(schema=schema, grant=grant):
                        paths["metadata"].write_bytes(json.dumps({"schema": schema}).encode("utf-8"))
                        conn.execute("DELETE FROM events")
                        conn.execute("INSERT INTO events VALUES(1,'BUILD_GRANTED','B-public-wire',?)",
                                     (json.dumps(grant),))
                        conn.commit()
                        with patch.object(terminal, "ordinary_runtime", return_value=runner), \
                                patch.object(terminal, "_owned_lean_terminal_observation") as owned, \
                                patch.object(terminal, "_ordinary_lean_terminal_observation_v2") as old:
                            result = terminal.terminal_observation(root, {"build_id": "B-public-wire"}, 0)
                        self.assertFalse(result["terminal"])
                        self.assertEqual(result["reason"], "ORDINARY_LEAN_VERSIONED_TERMINAL_UNKNOWN")
                        owned.assert_not_called()
                        old.assert_not_called()
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
