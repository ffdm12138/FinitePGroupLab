"""Private pure admission identity regressions; no production state or IO."""
import unittest

from task_admission_identity import (
    canonical_admission_transaction_id,
    maintenance_admission_errors,
    maintenance_admission_identity,
)

TASK = "TASK-FRONTIER-20261128-R122-P02-R140-MAINTENANCE-SHARED-INPUTS"
TX = "TX-R122-P02-R140-MAINTENANCE-SHARED-INPUTS-01"


def record():
    return {"task_id": TASK, "transaction_id": TX,
            "expected_writes": ["docs/dispatch/tasks.jsonl"],
            "operations": [{"op": "CREATE_FOLLOWUP_TASK", "record": {"task_id": TASK}}]}


class AdmissionIdentityTests(unittest.TestCase):
    def test_current_producer_and_reader_share_exact_existing_name(self):
        value = record()
        self.assertEqual(maintenance_admission_identity(value["operations"]), (TASK, TX))
        self.assertEqual(canonical_admission_transaction_id(TASK), TX)
        self.assertEqual(maintenance_admission_errors(value), [])

    def test_historical_r126_consumer_identity_is_unchanged(self):
        self.assertEqual(canonical_admission_transaction_id(
            "TASK-FRONTIER-20261122-R122-P02-R126-APPLY-ZERO-DURATION"),
            "TX-R122-P02-R126-APPLY-ZERO-DURATION-01")

    def test_arbitrary_txid_is_refused_before_it_can_form_unusable_admission(self):
        value = record()
        value["transaction_id"] = "TX-ARBITRARY"
        self.assertEqual(maintenance_admission_errors(value),
                         ["MAINTENANCE_ADMISSION_TRANSACTION_ID_REQUIRED:" + TX])

    def test_outer_task_cannot_name_a_different_card(self):
        value = record()
        value["task_id"] += "-OTHER"
        self.assertIn("MAINTENANCE_ADMISSION_TASK_ID_MISMATCH", maintenance_admission_errors(value))

    def test_consumer_one_operation_rule_is_enforced_before_commit(self):
        value = record()
        value["operations"].append({"op": "APPEND_FINDING", "record": {}})
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_SINGLE_CREATE_REQUIRED"])

    def test_two_maintenance_cards_cannot_share_one_derived_transaction(self):
        value = record()
        value["operations"].append({"op": "CREATE_FOLLOWUP_TASK", "record": {"task_id": TASK + "-OTHER"}})
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_SINGLE_CREATE_REQUIRED"])

    def test_alias_operation_key_is_not_misrepresented_as_canonical_receipt(self):
        value = record()
        value["operations"][0]["operation"] = value["operations"][0].pop("op")
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_CANONICAL_OPERATION_REQUIRED"])

    def test_mixed_case_operation_cannot_pass_an_exact_consumer(self):
        value = record()
        value["operations"][0]["op"] = "create_followup_task"
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_CANONICAL_OPERATION_REQUIRED"])

    def test_extra_write_is_refused_by_the_same_consumer_contract(self):
        value = record()
        value["expected_writes"].append("docs/registry/anything.jsonl")
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_EXACT_TASK_LEDGER_REQUIRED"])

    def test_other_task_families_and_operations_keep_existing_admission(self):
        value = record()
        value["operations"][0]["record"]["task_id"] = "TASK-LF-ORDINARY"
        value["transaction_id"] = "TX-OTHER"
        self.assertEqual(maintenance_admission_errors(value), [])
        self.assertIsNone(maintenance_admission_identity([{"op": "APPEND_FINDING"}]))

    def test_bad_task_names_cannot_derive_transaction_paths(self):
        for bad in (None, "", TASK + "\n", TASK + "/../x", TASK + "\\x", TASK.lower()):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "ADMISSION_TASK_ID_NOT_CANONICAL"):
                canonical_admission_transaction_id(bad)

    def test_non_list_operations_stay_with_outer_schema_validation(self):
        self.assertIsNone(maintenance_admission_identity(None))
        self.assertIsNone(maintenance_admission_identity({"op": "CREATE_FOLLOWUP_TASK"}))

    def test_duplicate_same_card_still_cannot_make_a_two_operation_receipt(self):
        value = record()
        value["operations"] *= 2
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_SINGLE_CREATE_REQUIRED"])

    def test_single_write_string_is_not_the_consumers_one_element_list(self):
        value = record()
        value["expected_writes"] = "docs/dispatch/tasks.jsonl"
        self.assertEqual(maintenance_admission_errors(value), ["MAINTENANCE_ADMISSION_EXACT_TASK_LEDGER_REQUIRED"])

    def test_shared_historical_derivation_does_not_silently_change_date_semantics(self):
        self.assertEqual(canonical_admission_transaction_id(TASK.replace("20261128", "20261127")), TX)


if __name__ == "__main__":
    unittest.main()
