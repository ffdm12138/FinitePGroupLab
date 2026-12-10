"""Strict R14 task shapes; no Main signature, native execution, or acceptance.

The Main caller must validate its exact committed transaction and task projection,
current source pins, real registered proof routes, lease and global build gates.
HEADER additionally needs artifact_header_inputs.plan's fixed-reader byte check;
LEAF additionally needs the qualified input manifest and mathematical gates.
FQN syntax is not provenance: the elaborated receipt must independently bind
each declaration's actual declaring module to the selected leaf module.
This pure module does not read files, launch processes, or mutate any state.
"""
from __future__ import annotations

from datetime import date
import re

import build_input_manifest as inputs
import native_data_contracts as data_contracts


SCHEMA = "R14_CERTIFICATION_TASK_CONTRACT_V1"
MATH_REVIEW_SCHEMA_V1 = "CURRENT_MATH_REVIEW_TASK_V1"
MATH_REVIEW_SCHEMA_V2 = "CURRENT_MATH_REVIEW_TASK_V2"
MATH_REVIEW_SCHEMAS = frozenset({MATH_REVIEW_SCHEMA_V1, MATH_REVIEW_SCHEMA_V2})
MATH_REVIEW_V2_MAX_CONTRACT_BYTES = 128 * 1024


def math_review_contract_size_ok(schema, byte_count):
    """Fixed review-data bounds only; actual V2/V3 binding is checked at intake."""
    if type(byte_count) is not int or byte_count <= 0:
        return False
    if schema == MATH_REVIEW_SCHEMA_V1:
        return byte_count < 30000
    if schema == MATH_REVIEW_SCHEMA_V2:
        return byte_count <= MATH_REVIEW_V2_MAX_CONTRACT_BYTES
    return False

SUBJECT_SCHEMA = "LEAN_CERTIFICATION_SUBJECT_V1"
PLAN = "docs/exec-plans/active/2026-11-27-r14-architecture-refactor-and-p02.md"
CURRENT_PLAN = "docs/exec-plans/active/2026-12-01-r15-science-first.md"
# Original signed cards retain their document identity; new preparations bind R15.
PLAN_REQUIREMENTS = {
    PLAN: frozenset({"REQ-FPG-063", "REQ-FPG-064"}),
    CURRENT_PLAN: frozenset({"REQ-FPG-063", "REQ-FPG-064", "REQ-FPG-067"}),
}
ENTRY = "CURRENT_CANONICAL_ENTRY.md"
REQUIREMENTS = "docs/requirements/USER_REQUIREMENTS.md"
MINIMAL_CONTRACT = "docs/design-docs/lean-certification-minimal-contract.md"
REGISTRY = "docs/registry/PROOF_ROUTE_REGISTRY.jsonl"
TASK = re.compile(r"TASK-FRONTIER-(?P<date>[0-9]{8})-R122-P02-R140-"
                  r"(?P<kind>HEADER|LEAF|OBSERVE|NEGATIVE|REVIEW|ANCESTOR)-(?P<slug>[A-Z0-9]+(?:-[A-Z0-9]+)*)\Z")
RESERVED = re.compile(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R140-(?:HEADER|LEAF|OBSERVE|NEGATIVE|REVIEW|ANCESTOR)(?:-|\Z)")
NAME = r"[A-Za-z_][A-Za-z_0-9']*"
LEAF = re.compile(r"FinitePGroups/(?P<name>" + NAME + r"(?:/" + NAME + r")*)[.]lean\Z")
FQN = re.compile(NAME + r"(?:[.]" + NAME + r")*\Z")
GRADES = frozenset({"SOURCE_THEOREM", "FINAL_UNIVERSAL", "HIGH_RISK_STRUCTURE", "TECHNICAL_HELPER"})
AGGREGATES = frozenset({"finitepgroups", "finitepgroups.audit.fullcertification"})
EXECUTION_FIELDS = frozenset({"argv", "command", "actual_command", "build_command", "options",
    "environment", "env", "native_execution", "native_qualified", "mathematical_acceptance",
    "proof_route_ids", "route_valid", "main_signed", "signature_qualified"})
DEVICES = frozenset({"CON", "PRN", "AUX", "NUL", *("COM" + str(n) for n in range(1, 10)),
                     *("LPT" + str(n) for n in range(1, 10))})


class ContractError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise ContractError("R14_CERTIFICATION_TASK:" + reason)


def is_task_id(value):
    """Route this reserved protocol to its strict gate, including unsupported OBSERVE."""
    return type(value) is str and RESERVED.match(value) is not None


def task_kind(value):
    match = TASK.fullmatch(value) if type(value) is str else None
    return match["kind"] if match else None


def _path(value, *, directory=False):
    need(type(value) is str and value and all(c.isprintable() for c in value)
         and "\\" not in value and ":" not in value, "PATH_LITERAL")
    raw = value[:-1] if directory and value.endswith("/") else value
    need(all(p and p not in {".", ".."} and not p.endswith((".", " "))
             and p.split(".", 1)[0].upper() not in DEVICES for p in raw.split("/")), "PATH_COMPONENT")
    return value


def _strings(value, *, limit=4096, nonempty=False):
    need(type(value) is list and len(value) <= limit and (value or not nonempty)
         and all(type(item) is str and item for item in value)
         and len(value) == len(set(value)), "STRING_COLLECTION")
    return value


def _pin(value):
    need(type(value) is dict and set(value) == {"path", "sha256"}, "SOURCE_PIN_FIELDS")
    _path(value["path"])
    need(type(value["sha256"]) is str and inputs.SHA.fullmatch(value["sha256"]), "SOURCE_PIN_SHA")
    return value


def _reference(value):
    inputs.reference(value)
    _path(value["path"])
    need(0 < value["bytes"] <= inputs.MAX_MANIFEST_BYTES, "REFERENCE_BYTE_LIMIT")
    return value


def _collections(card):
    reads = _strings(card.get("read_set"), nonempty=True)
    writes = _strings(card.get("write_set"), limit=4, nonempty=True)
    for path in [*reads, *writes]:
        _path(path, directory=True)
    need({card["authorization_ref"], ENTRY, REQUIREMENTS, MINIMAL_CONTRACT} <= set(reads),
         "CURRENT_CONTRACT_READS")
    values = card.get("source_bindings")
    need(type(values) is list and 0 < len(values) <= 4096, "SOURCE_PIN_COLLECTION")
    pins = {}
    for value in values:
        value = _pin(value)
        need(value["path"] in reads and value["path"] not in pins, "SOURCE_PIN_READ_OR_DUPLICATE")
        pins[value["path"]] = value["sha256"]
    return reads, writes, pins


def _required_refs(refs, pins):
    paths = []
    for ref in refs:
        _reference(ref)
        need(pins.get(ref["path"]) == ref["sha256"], "EXACT_INPUT_PIN_REQUIRED")
        paths.append(ref["path"])
    need(len(paths) == len(set(paths)), "INPUT_REFERENCE_ALIAS")


def _common(card):
    need(type(card) is dict and not (set(card) & EXECUTION_FIELDS), "TASK_FIELDS_OR_EXECUTION_OVERRIDE")
    match = TASK.fullmatch(card.get("task_id", "")) if type(card.get("task_id")) is str else None
    need(match is not None and len(match["slug"]) <= 120, "TASK_ID")
    stamp = match["date"]
    try:
        date(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:]))
    except ValueError as exc:
        raise ContractError("R14_CERTIFICATION_TASK:TASK_DATE") from exc
    requirements = _strings(card.get("requirement_ids"), limit=64, nonempty=True)
    authority = card.get("authorization_ref")
    need(type(authority) is str and authority in PLAN_REQUIREMENTS, "CURRENT_AUTHORIZATION_SHAPE")
    need(all(re.fullmatch(r"REQ-FPG-[0-9]{3}", item) for item in requirements)
         and PLAN_REQUIREMENTS[authority] <= set(requirements), "REQUIREMENT_BINDING")
    need(authority == card.get("value_ref")
         and card.get("owner_role") == "CHILD_WORKER"
         and card.get("promotion_candidate") == "NO" and not card.get("semantic_override_reason"),
         "CURRENT_AUTHORIZATION_SHAPE")
    need(card.get("route_key") == "R140_CERTIFICATION:REQ-FPG-064:" + match["kind"] + ":" + match["slug"],
         "ROUTE_KEY")
    directory = "work/session/R14-" + stamp + "/" + match["kind"].lower() + "-" + match["slug"].lower() + "/"
    need(card.get("expected_artifact") == directory + "result.json", "OWN_RESULT_PATH")
    reads, writes, pins = _collections(card)
    return match, directory, reads, writes, pins


def _subject(value):
    need(type(value) is dict and set(value) == {"schema", "asset_id", "fqns", "frozen_statement", "source_grade"}
         and value["schema"] == SUBJECT_SCHEMA, "SUBJECT_FIELDS")
    need(type(value["asset_id"]) is str
         and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}", value["asset_id"]), "ASSET_ID")
    fqns = _strings(value["fqns"], limit=32, nonempty=True)
    need(all(FQN.fullmatch(name) for name in fqns), "DECLARATION_FQNS")
    _reference(value["frozen_statement"])
    need(type(value["source_grade"]) is str and value["source_grade"] in GRADES, "SOURCE_GRADE")
    return value


def _header(card, directory, pins):
    target = directory + "bounded_inspector.lean"
    need(card.get("target") == target and card.get("lane") == "verification"
         and card.get("task_class") == "INTEGRATION" and card.get("build_class") == "B1"
         and card.get("requires_proof_route") is False and card.get("independent_verification") is False
         and not {"certification_subject", "artifact_metadata_inputs", "artifact_negative_inputs"}.intersection(card)
         and card.get("literature_route_ids", []) == []
         and card.get("route_id", "") == "", "HEADER_TASK_SHAPE")
    need(target in pins, "FIXED_READER_SOURCE_PIN")
    value = data_contracts.header_task_binding(card, build_kind="LEAN_FILE", target=target, source_fingerprint=pins[target])
    _required_refs([ref for key, ref in value.items() if key != "schema"], pins)
    return "LEAN_FILE", target, value, None, "HEADER_DATA_ONLY", []


def _leaf(card, directory, pins):
    target = card.get("target")
    need(type(target) is str and LEAF.fullmatch(target) is not None, "SINGLE_LEAN_SOURCE")
    _path(target)
    module = target[:-5].replace("/", ".")
    need(module.casefold() not in AGGREGATES and card.get("lane") == "proof"
         and card.get("task_class") in {"PROOF", "PROOF_RECONSTRUCTION"}
         and card.get("build_class") == "B2" and card.get("requires_proof_route") is True
         and not {"artifact_header_inputs", "artifact_metadata_inputs", "artifact_negative_inputs"}.intersection(card), "LEAF_TASK_SHAPE")
    need(target in pins, "LEAF_SOURCE_PIN")
    value = inputs.task_binding(card.get("certification_inputs"))
    subject = _subject(card.get("certification_subject"))
    refs = [value[key] for key in ("manifest", "basis", "setup")] + [subject["frozen_statement"]]
    _required_refs(refs, pins)
    if value["schema"] == inputs.RECOMPILE_TASK_SCHEMA:
        inputs.leaf_commands.publication_policy(value["publication_policy"], target=module)
        for ref in inputs.publication_references(value):
            # Artifact bytes are streamed by the native guard, not embedded in
            # a bounded JSON document; the document byte limit is inapplicable.
            _path(ref["path"])
            need(pins.get(ref["path"]) == ref["sha256"], "EXACT_PUBLICATION_INPUT_PIN_REQUIRED")
            need(ref["path"] not in {item["path"] for item in refs}, "PUBLICATION_INPUT_ALIAS")
            refs.append(ref)
    need(target not in {ref["path"] for ref in refs}, "SOURCE_INPUT_ALIAS")
    deep = subject["source_grade"] != "TECHNICAL_HELPER"
    need(card.get("independent_verification") is deep, "SEMANTIC_REVIEW_REQUIREMENT")
    routes = _strings(card.get("literature_route_ids"), limit=16, nonempty=True)
    need(all(re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,159}", rid) and "-P02-" in rid for rid in routes)
         and card.get("route_id", routes[0]) == routes[0]
         and REGISTRY in card["read_set"], "REGISTERED_PROOF_ROUTE_IDS")
    return "LAKE_MODULE", module, value, subject, "INDEPENDENT_DEEP" if deep else "LIGHTWEIGHT_TYPE_USE_CONSUMER", routes


def _observe(card, directory, pins):
    target = directory + "bounded_inspector.lean"
    need(card.get("target") == target and card.get("lane") == "verification"
         and card.get("task_class") == "INTEGRATION" and card.get("build_class") == "B1"
         and card.get("requires_proof_route") is False and card.get("independent_verification") is False
         and card.get("literature_route_ids", []) == [] and card.get("route_id", "") == "", "OBSERVE_TASK_SHAPE")
    need(target in pins, "FIXED_METADATA_SOURCE_PIN")
    value = data_contracts.metadata_task_binding(card, build_kind="LEAN_FILE", target=target, source_fingerprint=pins[target])
    subject = _subject(card.get("certification_subject"))
    _required_refs([value[key] for key in data_contracts.METADATA_REFERENCE_FIELDS] + [subject["frozen_statement"]], pins)
    return "LEAN_FILE", target, value, subject, "METADATA_ONLY_INDEPENDENT_REVIEW_UNPAID", []


def _ancestor(card, directory, pins):
    target = directory + "bounded_inspector.lean"
    need(card.get("target") == target and card.get("lane") == "verification"
         and card.get("task_class") == "INTEGRATION" and card.get("build_class") == "B1"
         and card.get("requires_proof_route") is False and card.get("independent_verification") is False
         and card.get("literature_route_ids", []) == [] and card.get("route_id", "") == "",
         "ANCESTOR_TASK_SHAPE")
    need(target in pins, "FIXED_ANCESTOR_SOURCE_PIN")
    value = data_contracts.ancestor_task_binding(card, build_kind="LEAN_FILE", target=target,
                                                 source_fingerprint=pins[target])
    subject = _subject(card.get("certification_subject"))
    _required_refs([value[key] for key in data_contracts.ancestor_reference_fields(value)]
                   + [subject["frozen_statement"]], pins)
    return "LEAN_FILE", target, value, subject, "ANCESTOR_REPLAY_SEPARATE_FROM_SEMANTICS", []


def _negative(card, directory, pins):
    target = directory + "bounded_inspector.lean"
    need(card.get("target") == target and card.get("lane") == "verification"
         and card.get("task_class") == "INTEGRATION" and card.get("build_class") == "B1"
         and card.get("requires_proof_route") is False and card.get("independent_verification") is False
         and card.get("literature_route_ids", []) == [] and card.get("route_id", "") == "", "NEGATIVE_TASK_SHAPE")
    need(target in pins, "FIXED_NEGATIVE_SOURCE_PIN")
    value = data_contracts.negative_task_binding(card, build_kind="LEAN_FILE", target=target, source_fingerprint=pins[target])
    _required_refs([value[key] for key in data_contracts.NEGATIVE_REFERENCE_FIELDS], pins)
    return "LEAN_FILE", target, value, None, "FIXED_NEGATIVE_NEVER_MATHEMATICAL_ACCEPTANCE", []


def _review(card, directory, pins):
    """Select one precise review protocol; neither branch grants acceptance."""
    target = directory + "contract.json"
    need(card.get("target") == target and card.get("lane") == "verification"
         and card.get("task_class") == "INTEGRATION" and card.get("build_class") == "NONE"
         and card.get("requires_proof_route") is False and card.get("independent_verification") is True
         and card.get("literature_route_ids", []) == [] and card.get("route_id", "") == ""
         and not {"certification_subject", "certification_inputs", "artifact_metadata_inputs",
                  "artifact_negative_inputs", "artifact_header_inputs"}.intersection(card), "REVIEW_TASK_SHAPE")
    choices = {"negative_review_inputs", "math_review_inputs"}.intersection(card)
    need(len(choices) == 1, "EXACT_REVIEW_PROTOCOL")
    if "math_review_inputs" in choices:
        value = card["math_review_inputs"]
        need(type(value) is dict and set(value) == {"schema", "contract", "environment", "snapshot_sha256"}
             and value["schema"] in MATH_REVIEW_SCHEMAS, "MATH_REVIEW_INPUTS")
        _required_refs([value["contract"], value["environment"]], pins)
        need(value["contract"]["path"] == target
             and math_review_contract_size_ok(value["schema"], value["contract"]["bytes"]),
             "MATH_REVIEW_CONTRACT_PATH_OR_SIZE")
        need(type(value["snapshot_sha256"]) is str
             and inputs.SHA.fullmatch(value["snapshot_sha256"]), "MATH_REVIEW_SNAPSHOT")
        need({"docs/registry/base_contracts.json", "docs/registry/base_certificates.jsonl",
              "docs/registry/theorems.jsonl"} <= set(card["read_set"]), "MATH_REVIEW_REGISTRY_READS")
        return "NO_NATIVE_BUILD", "", value, None, "CURRENT_MATH_REVIEW_REQUIRES_COMMITTED_L4", []
    value = card.get("negative_review_inputs")
    need(type(value) is dict and set(value) == {"schema", "contract"}
         and value["schema"] == "FIXED_NEGATIVE_REVIEW_TASK_V1", "REVIEW_INPUTS")
    _required_refs([value["contract"]], pins)
    need(value["contract"]["path"] == target, "REVIEW_CONTRACT_PATH")
    return "NO_NATIVE_BUILD", "", value, None, "FIXED_NEGATIVE_REJECTION_REVIEW_ONLY", []


def parse_task(card):
    """Validate a proposal's shape only; unsigned dictionaries never grant dispatch."""
    match, directory, _reads, writes, pins = _common(card)
    need(match["kind"] == "ANCESTOR" or "artifact_ancestor_inputs" not in card, "ANCESTOR_TYPED_FIELD_ONLY")
    need(match["kind"] == "REVIEW" or not {"negative_review_inputs", "math_review_inputs"}.intersection(card),
         "REVIEW_TYPED_FIELDS_ONLY")
    allowed = {directory, "work/resume/" + card["task_id"] + ".md"}
    if match["kind"] == "REVIEW":
        allowed.add("work/handoffs/" + card["task_id"] + ".json")
    if match["kind"] == "LEAF":
        need(type(card.get("target")) is str, "SINGLE_LEAN_SOURCE")
        allowed.update({card["target"], card["target"][:-5] + ".proof.md"})
    need(set(writes) == allowed, "EXACT_OWN_WRITE_SCOPE")
    parser = {"HEADER": _header, "LEAF": _leaf, "OBSERVE": _observe, "NEGATIVE": _negative,
              "REVIEW": _review, "ANCESTOR": _ancestor}[match["kind"]]
    parsed = parser(card, directory, pins)
    kind, target, value, subject, review, routes = parsed
    return {"schema": SCHEMA, "task_id": card["task_id"], "kind": match["kind"], "directory": directory,
            "build_kind": kind, "build_target": target,
            "source": {"path": card["target"], "sha256": pins[card["target"]]},
            "input_binding": value, "subject": subject, "semantic_review": review,
            "route_ids": routes, "main_commit_verified": False, "native_authority": False,
            "mathematical_acceptance": False}


def build_scope(card, target, kind):
    """Exact selection, not authority to schedule a build or bypass full-build guards."""
    try:
        parsed = parse_task(card)
        return parsed["kind"] != "REVIEW" and (kind, target) == (parsed["build_kind"], parsed["build_target"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def proof_route_sources(card, registry):
    """Join records from Main's actual validated registry; return pins to hash.

    This does not authenticate an arbitrary registry dictionary. Main must load
    the real registry with its existing validator and verify each returned file's
    current SHA before admission/consumption. No caller Boolean replaces either.
    """
    parsed = parse_task(card)
    need(parsed["kind"] == "LEAF" and type(registry) is dict, "ACTUAL_PROOF_ROUTE_RECORDS_REQUIRED")
    pins = {ref["path"]: ref["sha256"] for ref in card["source_bindings"]}
    result = {}
    for rid in parsed["route_ids"]:
        route = registry.get(rid)
        need(type(route) is dict and route.get("route_id") == rid
             and card["task_class"] in _strings(route.get("applicable_task_classes"), limit=64, nonempty=True)
             and "FINITE_P_GROUPS" in _strings(route.get("supported_domains"), limit=64, nonempty=True),
             "PROOF_ROUTE_CLASS_OR_DOMAIN")
        sources = route.get("source_artifacts")
        need(type(sources) is list and 0 < len(sources) <= 256, "PROOF_ROUTE_SOURCES")
        for ref in sources:
            ref = _pin(ref)
            need(pins.get(ref["path"]) == ref["sha256"] and ref["path"] in card["read_set"],
                 "PROOF_ROUTE_SOURCE_PIN")
            need(ref["path"] not in result or result[ref["path"]] == ref, "PROOF_ROUTE_SOURCE_CONFLICT")
            result[ref["path"]] = ref
    return [result[path] for path in sorted(result)]
