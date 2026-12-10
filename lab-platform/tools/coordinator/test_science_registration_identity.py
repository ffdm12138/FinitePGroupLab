"""Synthetic original/current science authority and static implementation guards."""
import builtins
import copy
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

import native_subject_registry as subjects
import science_native_registration_r131 as writer
import science_registration_inputs as inputs
from test_science_native_registration_r131 import RegistrationTests


class ImplementationIdentityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = RegistrationTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_original_v1_and_current_v2_keep_distinct_genuine_sources(self):
        f = self.fixture
        payload = f.prepared()["payload"]
        auth = payload["authority"]
        self.assertEqual(auth["schema"], inputs.CURRENT_SCHEMA)
        self.assertEqual(auth["implementation_sha256"],
                         hashlib.sha256(Path(writer.__file__).read_bytes()).hexdigest())
        self.assertEqual(auth["reader"]["sha256"],
                         hashlib.sha256(Path(inputs.__file__).read_bytes()).hexdigest())
        self.assertNotEqual(auth["implementation_sha256"], inputs.HISTORICAL_WRITER["sha256"])
        current = f.append_registration(payload)
        self.assertEqual(inputs.read_registration(f.root, f.db, current, payload)["b1"], f.b1)
        original = copy.deepcopy(payload)
        original["authority"].pop("reader")
        original["authority"].update(schema=inputs.SCHEMA,
            implementation_sha256=inputs.historical_implementation()["sha256"])
        old_event = f.append_registration(original)
        self.assertEqual(inputs.read_registration(f.root, f.db, old_event, original)["b1"], f.b1)
        self.assertEqual(subjects.science_registration_api(), inputs)

    def test_current_authority_cannot_borrow_old_writer_or_forge_reader(self):
        f = self.fixture
        payload = f.prepared()["payload"]
        event = f.append_registration(payload)
        mutations = [
            {"implementation_sha256": inputs.HISTORICAL_WRITER["sha256"]},
            {"reader": {**payload["authority"]["reader"], "sha256": "0" * 64}},
            {"reader": {**payload["authority"]["reader"], "path": "elsewhere.py"}},
            {"schema": "CALLER_ASSERTED_QUALIFIED"},
            {"qualified": True},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                bad = copy.deepcopy(payload)
                bad["authority"].update(mutation)
                with self.assertRaisesRegex(inputs.Refused, "SEALED_AUTHORITY_INPUTS"):
                    inputs.read_registration(f.root, f.db, event, bad)
        missing = copy.deepcopy(payload)
        missing["authority"].pop("reader")
        with self.assertRaisesRegex(inputs.Refused, "SEALED_AUTHORITY_INPUTS"):
            inputs.read_registration(f.root, f.db, event, missing)

    def test_static_reader_never_executes_archive_and_rejects_loaded_code_drift(self):
        self.fixture.prepared()
        with patch.object(builtins, "exec", side_effect=AssertionError("source exec forbidden")):
            self.assertIs(subjects.science_registration_api(), inputs)
        with patch.object(inputs, "paid_build", lambda *args: None):
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_"):
                subjects.science_registration_api()
