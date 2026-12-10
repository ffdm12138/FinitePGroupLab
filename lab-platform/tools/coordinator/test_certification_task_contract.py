"""Pure proposal/route-record regressions; no files, database, native or Lean runs."""
from __future__ import annotations

import copy
import hashlib
import unittest

import certification_task_contract as contract


def reference(path):
    raw = ("private contract fixture:" + path).encode()
    return {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class CertificationTaskTests(unittest.TestCase):
    def card(self, kind="HEADER", grade="HIGH_RISK_STRUCTURE"):
        tid = "TASK-FRONTIER-20261127-R122-P02-R140-" + kind + "-IF-BINARY"
        directory = "work/session/R14-20261127/" + kind.lower() + "-if-binary/"
        observing = kind in {"HEADER", "OBSERVE"}
        target = (directory + "bounded_inspector.lean" if observing else
                  "FinitePGroups/FrontierR4/OriginalBinaryImplementerFunctional.lean")
        card = {"task_id": tid, "state": "READY", "lane": "verification" if observing else "proof",
                "task_class": "INTEGRATION" if observing else "PROOF_RECONSTRUCTION",
                "build_class": "B1" if observing else "B2", "owner_role": "CHILD_WORKER",
                "authorization_ref": contract.PLAN, "value_ref": contract.PLAN,
                "requirement_ids": ["REQ-FPG-063", "REQ-FPG-064"], "promotion_candidate": "NO",
                "route_key": "R140_CERTIFICATION:REQ-FPG-064:" + kind + ":IF-BINARY",
                "target": target, "expected_artifact": directory + "result.json",
                "requires_proof_route": kind == "LEAF",
                "independent_verification": kind == "LEAF" and grade != "TECHNICAL_HELPER",
                "read_set": [contract.PLAN, contract.ENTRY, contract.REQUIREMENTS, contract.MINIMAL_CONTRACT],
                "write_set": [directory, "work/resume/" + tid + ".md"], "source_bindings": []}
        refs = [reference(target)]
        if kind == "HEADER":
            fields = ("basis", "query", "reader_toolchain", "reader_setup")
            bound = {key: reference(directory + key + ".json") for key in fields}
            card["artifact_header_inputs"] = {"schema": "LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1", **bound}
            refs.extend(bound.values())
        elif kind == "OBSERVE":
            bound = {key: reference(directory + key + ".json") for key in contract.data_contracts.METADATA_REFERENCE_FIELDS}
            card["artifact_metadata_inputs"] = {"schema": contract.data_contracts.METADATA_TASK_SCHEMA, **bound}
            subject = {"schema": contract.SUBJECT_SCHEMA, "asset_id": "R135-P02-IF-BINARY",
                "fqns": ["FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional.implementerFunctional"],
                "frozen_statement": reference("work/session/frozen/if-statement.md"), "source_grade": grade}
            card["certification_subject"] = subject
            refs.extend([*bound.values(), subject["frozen_statement"]])
        else:
            bound = {key: reference(directory + key + ".json") for key in ("manifest", "basis", "setup")}
            card["certification_inputs"] = {"schema": "LEAN_LEAF_TASK_INPUTS_V1", **bound,
                "basis_authority": {"event_id": 7, "event_sha256": "7" * 64}}
            subject = {"schema": contract.SUBJECT_SCHEMA, "asset_id": "R135-P02-IF-BINARY",
                       "fqns": [target[:-5].replace("/", ".") + ".implementerFunctional",
                                target[:-5].replace("/", ".") + ".implementerFunctional_apply"],
                       "frozen_statement": reference("work/session/frozen/if-statement.md"),
                       "source_grade": grade}
            card["certification_subject"] = subject
            card["write_set"].extend([target, target[:-5] + ".proof.md"])
            card["read_set"].append(contract.REGISTRY)
            card["literature_route_ids"] = ["PROOF-R4C-P02-ORIGINAL-R3-REVIEW"]
            refs.extend([*bound.values(), subject["frozen_statement"], reference("article/P02/route-source.md")])
        for ref in refs:
            card["read_set"].append(ref["path"])
            card["source_bindings"].append({key: ref[key] for key in ("path", "sha256")})
        return card

    def registry(self, card):
        rid = card["literature_route_ids"][0]
        ref = next(pin for pin in card["source_bindings"] if pin["path"] == "article/P02/route-source.md")
        return {rid: {"route_id": rid, "applicable_task_classes": ["PROOF", "PROOF_RECONSTRUCTION"],
                      "supported_domains": ["FINITE_P_GROUPS"], "source_artifacts": [copy.deepcopy(ref)]}}

    def test_header_is_exact_b1_data_shape_with_all_reader_tcb_pins(self):
        card = self.card()
        before = copy.deepcopy(card)
        parsed = contract.parse_task(card)
        self.assertEqual(card, before)
        self.assertEqual(parsed["kind"], "HEADER")
        self.assertEqual(parsed["semantic_review"], "HEADER_DATA_ONLY")
        self.assertEqual(parsed["input_binding"], card["artifact_header_inputs"])
        self.assertIsNone(parsed["subject"])
        self.assertEqual(parsed["route_ids"], [])
        self.assertTrue(contract.build_scope(card, card["target"], "LEAN_FILE"))
        self.assertFalse(contract.build_scope(card, card["target"], "LAKE_MODULE"))
        for key in ("main_commit_verified", "native_authority", "mathematical_acceptance"):
            self.assertIs(parsed[key], False)

    def test_leaf_carries_both_if_endpoints_and_exact_registered_route_source_pins(self):
        card = self.card("LEAF")
        parsed = contract.parse_task(card)
        self.assertEqual(parsed["subject"]["fqns"], card["certification_subject"]["fqns"])
        self.assertEqual(parsed["semantic_review"], "INDEPENDENT_DEEP")
        self.assertEqual(parsed["source"], card["source_bindings"][0])
        self.assertTrue(contract.build_scope(card, card["target"][:-5].replace("/", "."), "LAKE_MODULE"))
        self.assertEqual(contract.proof_route_sources(card, self.registry(card)), [card["source_bindings"][-1]])
        self.assertIs(parsed["main_commit_verified"], False)
        self.assertIs(parsed["mathematical_acceptance"], False)

    def test_technical_helper_keeps_a_lightweight_semantic_obligation(self):
        card = self.card("LEAF", "TECHNICAL_HELPER")
        parsed = contract.parse_task(card)
        self.assertEqual(parsed["semantic_review"], "LIGHTWEIGHT_TYPE_USE_CONSUMER")
        self.assertIs(parsed["mathematical_acceptance"], False)

    def test_old_r128_cards_do_not_inherit_new_r14_authority(self):
        card = self.card("LEAF")
        card["task_id"] = "TASK-FRONTIER-20261126-R122-P02-R128-LEAN-LEAF-ORIGINAL-BINARY-IMPLEMENTER-FUNCTIONAL"
        self.assertFalse(contract.is_task_id(card["task_id"]))
        with self.assertRaisesRegex(contract.ContractError, "TASK_ID"):
            contract.parse_task(card)

    def test_changing_only_header_id_does_not_create_a_metadata_task(self):
        card = self.card()
        card["task_id"] = card["task_id"].replace("-HEADER-", "-OBSERVE-")
        self.assertTrue(contract.is_task_id(card["task_id"]))
        self.assertEqual(contract.task_kind(card["task_id"]), "OBSERVE")
        with self.assertRaises(ValueError):
            contract.parse_task(card)

    def test_observe_requires_typed_fixed_source_all_inputs_and_frozen_subject(self):
        card = self.card("OBSERVE")
        parsed = contract.parse_task(card)
        self.assertEqual(parsed["kind"], "OBSERVE")
        self.assertEqual(parsed["build_kind"], "LEAN_FILE")
        self.assertEqual(parsed["input_binding"], card["artifact_metadata_inputs"])
        self.assertEqual(parsed["subject"], card["certification_subject"])
        self.assertEqual(parsed["semantic_review"], "METADATA_ONLY_INDEPENDENT_REVIEW_UNPAID")
        self.assertFalse(parsed["mathematical_acceptance"])
        self.assertFalse(parsed["main_commit_verified"])
        self.assertFalse(parsed["native_authority"])
        self.assertTrue(contract.build_scope(card, card["target"], "LEAN_FILE"))

    def test_observe_never_inherits_production_write_scope_or_semantic_review_authority(self):
        for key, value in (("independent_verification", True), ("requires_proof_route", True),
                           ("build_class", "B2"), ("owner_role", "MAIN_INLINE")):
            card = self.card("OBSERVE")
            card[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                contract.parse_task(card)
        card = self.card("OBSERVE")
        card["write_set"].append("FinitePGroups/FrontierR4/OriginalBinaryImplementerFunctional.lean")
        with self.assertRaisesRegex(ValueError, "EXACT_OWN_WRITE_SCOPE"):
            contract.parse_task(card)

    def test_observe_all_five_input_refs_source_and_statement_are_signed(self):
        for index in range(7):
            card = self.card("OBSERVE")
            card["source_bindings"].pop(index)
            with self.subTest(index=index), self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_observe_cannot_borrow_header_or_leaf_binding(self):
        for key in ("artifact_header_inputs", "certification_inputs"):
            card = self.card("OBSERVE")
            card[key] = {}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "EXCLUSIVE_TYPED_CONTRACT"):
                contract.parse_task(card)

    def test_malformed_ids_and_calendar_dates_fail_closed(self):
        for value in (None, True, "", "TASK-FRONTIER-20260230-R122-P02-R140-HEADER-IF",
                      "TASK-FRONTIER-20261127-R122-P02-R140-HEADER-../IF",
                      "TASK-FRONTIER-20261127-R122-P02-R140-HEADER-" + "A" * 121):
            card = self.card()
            card["task_id"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                contract.parse_task(card)
        self.assertTrue(contract.is_task_id("TASK-FRONTIER-20261127-R122-P02-R140-HEADER-../IF"))

    def test_requirement_link_is_typed_complete_and_unique(self):
        for value in (None, "REQ-FPG-064", [], ["REQ-FPG-064"], ["REQ-FPG-063"],
                      ["REQ-FPG-063", "REQ-FPG-064", True], ["REQ-FPG-063", "REQ-FPG-064", "REQ-FPG-064"]):
            card = self.card()
            card["requirement_ids"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_r14_authorization_refs_role_and_no_promotion_are_exact(self):
        for key, value in (("authorization_ref", "old-plan.md"), ("value_ref", "old-plan.md"),
                           ("owner_role", "MAIN_INLINE"), ("promotion_candidate", "YES"),
                           ("semantic_override_reason", "override"), ("route_key", "unbound-route")):
            card = self.card()
            card[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                contract.parse_task(card)

        for kind in ("HEADER", "LEAF"):
            original = self.card(kind)
            preserved = copy.deepcopy(original)
            contract.parse_task(original)
            self.assertEqual(original, preserved)
            current = copy.deepcopy(original)
            current.update(authorization_ref=contract.CURRENT_PLAN, value_ref=contract.CURRENT_PLAN)
            current["read_set"] = [contract.CURRENT_PLAN if p == contract.PLAN else p
                                   for p in current["read_set"]]
            current["requirement_ids"].append("REQ-FPG-067")
            contract.parse_task(current)
            for field, value in (
                ("authorization_ref", contract.PLAN),
                ("value_ref", contract.PLAN),
                ("requirement_ids", ["REQ-FPG-063", "REQ-FPG-064"]),
                ("read_set", original["read_set"]),
            ):
                changed = copy.deepcopy(current)
                changed[field] = value
                with self.subTest(kind=kind, revision_field=field), self.assertRaises(ValueError):
                    contract.parse_task(changed)

    def test_unowned_or_broad_writes_are_refused(self):
        for kind in ("HEADER", "LEAF"):
            for path in ("work/session/", "work/session/R14-20261127/other/", ".coord/", "FinitePGroups/",
                         contract.REGISTRY, "work/resume/other-task.md", "tools/coordinator/builds.py"):
                card = self.card(kind)
                card["write_set"][0] = path
                with self.subTest(kind=kind, path=path), self.assertRaisesRegex(ValueError, "EXACT_OWN_WRITE_SCOPE"):
                    contract.parse_task(card)

    def test_missing_duplicate_or_unread_source_pins_are_refused(self):
        for kind in ("HEADER", "LEAF"):
            original = self.card(kind)
            for index in range(len(original["source_bindings"]) - (1 if kind == "LEAF" else 0)):
                card = copy.deepcopy(original)
                card["source_bindings"].pop(index)
                with self.subTest(kind=kind, index=index), self.assertRaises(ValueError):
                    contract.parse_task(card)
            card = copy.deepcopy(original)
            card["source_bindings"].append(card["source_bindings"][0])
            with self.assertRaisesRegex(ValueError, "DUPLICATE"):
                contract.parse_task(card)
            card = copy.deepcopy(original)
            card["read_set"].remove(card["target"])
            with self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_no_card_supplied_commands_options_or_qualification_flags(self):
        for field in contract.EXECUTION_FIELDS:
            card = self.card()
            card[field] = True
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "EXECUTION_OVERRIDE"):
                contract.parse_task(card)

    def test_header_never_selects_other_work_lean_or_production_source(self):
        for target in ("work/session/R14-20261127/other/bounded_inspector.lean",
                       "work/session/R14-20261127/header-if-binary/arbitrary.lean",
                       "FinitePGroups/FrontierR4/OriginalBinaryImplementerFunctional.lean"):
            card = self.card()
            self.assertFalse(contract.build_scope(card, target, "LEAN_FILE"))
            card["target"] = target
            with self.assertRaisesRegex(ValueError, "HEADER_TASK_SHAPE"):
                contract.parse_task(card)

    def test_cross_protocol_extensions_are_not_silently_ignored(self):
        for kind, key in (("HEADER", "certification_inputs"), ("HEADER", "certification_subject"),
                          ("LEAF", "artifact_header_inputs")):
            card = self.card(kind)
            card[key] = None
            with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_kind_lane_and_class_are_not_interchangeable(self):
        changes = [("lane", "research"), ("task_class", "AUDIT"), ("build_class", "B3"),
                   ("requires_proof_route", 1), ("independent_verification", 1)]
        for kind in ("HEADER", "LEAF"):
            for key, value in changes:
                card = self.card(kind)
                card[key] = value
                with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                    contract.parse_task(card)

    def test_only_leaf_module_kind_and_exact_target_can_match(self):
        card = self.card("LEAF")
        target = card["target"][:-5].replace("/", ".")
        for kind, name in (("LEAN_FILE", card["target"]), ("LEAN_FRESH_ARTIFACT", card["target"]),
                           ("LAKE_MODULE", "FinitePGroups"), ("LAKE_MODULE", target + "Extra"),
                           ("LAKE_MODULE", card["target"])):
            with self.subTest(kind=kind, name=name):
                self.assertFalse(contract.build_scope(card, name, kind))

    def test_fqns_are_nonempty_unique_bounded_without_assuming_module_namespace(self):
        original = self.card("LEAF")
        prefix = original["target"][:-5].replace("/", ".")
        values = ([], [""], ["invalid..name"], [prefix + ".t", prefix + ".t"],
                  [prefix + ".t" + str(i) for i in range(33)], [True], [prefix + ".bad;code"])
        for fqns in values:
            card = copy.deepcopy(original)
            card["certification_subject"]["fqns"] = fqns
            with self.subTest(fqns=fqns), self.assertRaises(ValueError):
                contract.parse_task(card)
        card = self.card("LEAF")
        card["certification_subject"]["fqns"] = [prefix + ".t" + str(i) for i in range(32)]
        self.assertEqual(len(contract.parse_task(card)["subject"]["fqns"]), 32)
        card["certification_subject"]["fqns"] = ["DifferentNamespace.implementerFunctional", prefix]
        self.assertEqual(contract.parse_task(card)["subject"]["fqns"], card["certification_subject"]["fqns"])

    def test_subject_exact_schema_and_frozen_statement_binding(self):
        for mutation in ("missing", "extra", "alias", "bytes", "sha", "unknown_grade"):
            card = self.card("LEAF")
            subject = card["certification_subject"]
            if mutation == "missing":
                del subject["frozen_statement"]
            elif mutation == "extra":
                subject["mathematical_acceptance"] = True
            elif mutation == "alias":
                subject["frozen_statement"] = card["certification_inputs"]["basis"]
            elif mutation == "bytes":
                subject["frozen_statement"]["bytes"] = 0
            elif mutation == "sha":
                subject["frozen_statement"]["sha256"] = "0" * 64
            else:
                subject["source_grade"] = "ALREADY_PROVED"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_semantic_review_level_cannot_be_changed_by_a_boolean(self):
        for grade in sorted(contract.GRADES):
            card = self.card("LEAF", grade)
            card["independent_verification"] = not card["independent_verification"]
            with self.subTest(grade=grade), self.assertRaisesRegex(ValueError, "SEMANTIC_REVIEW_REQUIREMENT"):
                contract.parse_task(card)

    def test_real_route_records_are_required_not_a_boolean_or_unbound_id(self):
        card = self.card("LEAF")
        for registry in (True, {}, {card["literature_route_ids"][0]: True}):
            with self.subTest(registry=registry), self.assertRaises(ValueError):
                contract.proof_route_sources(card, registry)

    def test_proof_route_class_domain_sources_and_signed_pin_are_joined(self):
        for mutation in ("id", "class", "domain", "empty_sources", "pin", "source_read"):
            card = self.card("LEAF")
            registry = self.registry(card)
            route = registry[card["literature_route_ids"][0]]
            if mutation == "id":
                route["route_id"] = "PROOF-P02-OTHER"
            elif mutation == "class":
                route["applicable_task_classes"] = ["INTEGRATION"]
            elif mutation == "domain":
                route["supported_domains"] = ["OTHER_DOMAIN"]
            elif mutation == "empty_sources":
                route["source_artifacts"] = []
            elif mutation == "pin":
                route["source_artifacts"][0]["sha256"] = "0" * 64
            else:
                card["read_set"].remove(route["source_artifacts"][0]["path"])
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                contract.proof_route_sources(card, registry)

    def test_paths_cannot_escape_use_device_aliases_or_windows_alternate_streams(self):
        for path in ("../outside.md", "/absolute.md", "C:/outside.md", "work\\outside.md",
                     "work/alias./x.md", "work/CON.md", "work/x.md:stream", "work//x.md"):
            card = self.card()
            pin = card["source_bindings"][-1]
            card["read_set"].remove(pin["path"])
            pin["path"] = path
            card["read_set"].append(path)
            with self.subTest(path=path), self.assertRaises(ValueError):
                contract.parse_task(card)

    def test_exact_runtime_fields_do_not_turn_a_shape_into_a_main_commit(self):
        for state in ("READY", "RUNNING", "DONE"):
            card = self.card()
            card.update(state=state, owner_run_id="private-run", heartbeat="private-heartbeat")
            parsed = contract.parse_task(card)
            self.assertIs(parsed["main_commit_verified"], False)
            self.assertIs(parsed["native_authority"], False)


if __name__ == "__main__":
    unittest.main()
