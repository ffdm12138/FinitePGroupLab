"""Versioned ordinary input vectors shared by producer and historical readers.

This module only computes exact path vectors. It never launches or observes a
process, reads a ledger, or qualifies reuse. Historical profile membership and
ordering remain immutable when a new current producer generation is introduced.
"""
from __future__ import annotations

import owned_job_fault_contract as faults
import native_data_contracts as data_contracts
import build_input_manifest as input_manifest
import leaf_command_profile as leaf_commands
from core import PolicyError
import build_resources as resources
import theorem_tree_leaf as leaf

LEGACY_HEADER_INPUT_PROFILE = data_contracts.HEADER_INPUT_PROFILE
LEGACY_METADATA_INPUT_PROFILE = data_contracts.METADATA_INPUT_PROFILE
LEGACY_NEGATIVE_INPUT_PROFILE = data_contracts.NEGATIVE_INPUT_PROFILE
LEGACY_RECORD_INPUT_PROFILE = data_contracts.RECORD_INPUT_PROFILE
OWNED_LEAN_INPUT_PROFILE = data_contracts.CURRENT_PRODUCER_INPUT_PROFILE
JOURNAL_PRODUCER_INPUT_PROFILE = "OWNED_LEAN_PRODUCER_INPUTS_V3"


def _owned_lean_need(condition, reason):
    if not condition:
        raise ValueError("ORDINARY_LEAN_V3:" + reason)


def _active_ordinary_lean_inputs(kind, target):
    # The owned protocol admits only B1 LEAN_FILE and B2 LAKE_MODULE. Neither
    # named R126 execution nor SELF0 rewrites are part of these historical vectors.
    values = resources.RUNNER_INPUTS
    if kind == "LAKE_MODULE":
        values = (*values[:-1], *leaf.MODULE_INPUTS, values[-1])
    return (*values[:-1], "tools/coordinator/full_build_guard_r12.py",
            "tools/coordinator/basis_inventory.py", values[-1])


def _ordinary_lean_source_relative(kind, target):
    return resources.module_source_relative(target) if kind == "LAKE_MODULE" else target


def _historical_owned_lean_inputs(kind, target, *, certification=None, header_data=None,
                                  input_profile="OWNED_LEAN_PRODUCER_INPUTS_V6"):
    """Complete current source vector, with the actual target source last.

    Do not change the V2 vectors: their exact order is part of paid history.
    Both Main and this runner bind this same deduplicated V3 vector before GO.
    """
    _owned_lean_need(kind in {"LEAN_FILE", "LAKE_MODULE"}, "SUPPORTED_OWNED_BUILD_KIND")
    _owned_lean_need((input_profile is None or input_profile in data_contracts.HISTORICAL_INPUT_PROFILES)
        and not (certification is not None and header_data is not None)
        and (header_data is None or data_contracts.input_profile_allows(header_data, input_profile)), "INPUT_PROFILE_SCOPE")
    additional = (
        "tools/coordinator/build_request_queue.py",
        "tools/coordinator/build_resource_native.py",
        "tools/coordinator/build_input_manifest.py",
        "tools/coordinator/leaf_command_profile.py",
        "tools/coordinator/leaf_compilation_evidence.py",
        "tools/coordinator/basis_inventory.py",
        "tools/coordinator/owned_job_production_protocol.py",
        "tools/coordinator/owned_job_production_backend.py",
        "tools/coordinator/owned_job_controller.py",
        "tools/coordinator/arch2_job_members.py",
        "tools/coordinator/lean_resource_lock.py",
        "tools/coordinator/frontier_authority.py",
        "tools/coordinator/frontier_continuation.py",
        "tools/coordinator/worker_protocol.py",
        "tools/coordinator/scoped_paid_windows_change_bindings_r12.py",
        "tools/coordinator/policy.py", "tools/coordinator/store.py",
        "tools/coordinator/core.py", "tools/coordinator/stage_policy.py",
        "lean-toolchain", "lake-manifest.json", "lakefile.toml",
    )
    source = _ordinary_lean_source_relative(kind, target)
    values = (*_active_ordinary_lean_inputs(kind, target), *additional)
    if data_contracts.input_profile_allows(None, input_profile):
        values = (*values, "tools/coordinator/artifact_header_inputs.py",
                  "tools/coordinator/artifact_import_graph.py", "tools/coordinator/arch7_history.py",
                  "tools/coordinator/certification_task_contract.py", "tools/coordinator/literature.py",
                  "tools/coordinator/certification_scope.py", "tools/coordinator/build_dispatch.py")
    if input_profile in {LEGACY_METADATA_INPUT_PROFILE, LEGACY_NEGATIVE_INPUT_PROFILE,
                          LEGACY_RECORD_INPUT_PROFILE, *data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES}:
        values = (*values, "tools/coordinator/metadata_observer_inputs.py",
                  "tools/coordinator/bounded_metadata.py",
                  "tools/coordinator/bounded_inspector.lean", "tools/coordinator/theorem_tree.py")
        if input_profile not in data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES:
            values = (*values, "tools/coordinator/certification_observe.py", "tools/coordinator/certification_service.py")
    if input_profile in {LEGACY_NEGATIVE_INPUT_PROFILE, LEGACY_RECORD_INPUT_PROFILE, *data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES}:
        values = (*values, "tools/coordinator/certification_negative_inputs.py")
        if input_profile not in data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES:
            values = (*values, "tools/coordinator/certification_negative.py")
    if input_profile in {LEGACY_RECORD_INPUT_PROFILE, *data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES}:
        values = (*values, "tools/coordinator/build_request_protocol.py",
                  "tools/coordinator/build_records.py")
    if input_profile in data_contracts.HISTORICAL_PRODUCER_INPUT_PROFILES:
        values = (*values, "tools/coordinator/build_evidence_io.py",
                  "tools/coordinator/build_input_guards.py",
                  "tools/coordinator/windows_file_identity.py")
    if input_profile in {JOURNAL_PRODUCER_INPUT_PROFILE, "OWNED_LEAN_PRODUCER_INPUTS_V4",
                         "OWNED_LEAN_PRODUCER_INPUTS_V5", "OWNED_LEAN_PRODUCER_INPUTS_V6"}:
        values = (*values, "tools/coordinator/maintenance_journal.py")
    if input_profile in {"OWNED_LEAN_PRODUCER_INPUTS_V4", "OWNED_LEAN_PRODUCER_INPUTS_V5",
                         "OWNED_LEAN_PRODUCER_INPUTS_V6"}:
        # Only executable producer/planning dependencies belong to this vector.
        # The immutable post-run evidence readers remain independent consumers.
        values = (*values, "tools/coordinator/owned_native_inputs.py",
                  "tools/coordinator/owned_native_records.py",
                  "tools/coordinator/planning_input_paths.py")
    if input_profile in {"OWNED_LEAN_PRODUCER_INPUTS_V5", "OWNED_LEAN_PRODUCER_INPUTS_V6"}:
        # Main pre-GO owner binding calls the shared admission and task-contract codecs.
        # The separate planner, stop-state and research-path readers are not producer inputs.
        values = (*values, "tools/coordinator/frontier_admission_io.py",
                  "tools/coordinator/task_admission_identity.py")
    if input_profile == "OWNED_LEAN_PRODUCER_INPUTS_V6":
        # Actual shared command, task and current-grant execution owners.
        # Main-only reaping and historical evidence consumption stay outside.
        values = (*values, "tools/coordinator/owned_build_authority.py",
                  "tools/coordinator/build_task_scope.py",
                  "tools/coordinator/self0_execution_contract.py",
                  "tools/coordinator/build_intent_policy.py",
                  "tools/coordinator/build_neg_cache.py",
                  "tools/coordinator/ancestor_query_contract.py")
    if certification is not None:
        binding = input_manifest.task_binding(certification)
        if binding["schema"] == input_manifest.RECOMPILE_TASK_SCHEMA:
            _owned_lean_need(input_profile == "OWNED_LEAN_PRODUCER_INPUTS_V6",
                             "FRESH_RECOMPILATION_REQUIRES_V6_PRODUCER")
        values = (*values, binding["manifest"]["path"])
        values = (*values, *(ref["path"] for ref in input_manifest.publication_references(binding)))
    if header_data is not None:
        _owned_lean_need(kind == "LEAN_FILE", "HEADER_DATA_B1_ONLY")
        binding = data_contracts.binding(header_data)
        values = (*values, *(binding[key]["path"] for key in data_contracts.reference_fields(header_data)))
    return (*dict.fromkeys(item for item in values if item != source), source)


# V7 is a separate executed-control vector, not a filtered reinterpretation of V6.
_V7_COMMON_PRODUCER_INPUTS = (
    'tools/coordinator/build_request_queue.py',
    'tools/coordinator/build_resource_native.py',
    'tools/coordinator/build_input_manifest.py',
    'tools/coordinator/leaf_command_profile.py',
    'tools/coordinator/leaf_compilation_evidence.py',
    'tools/coordinator/basis_inventory.py',
    'tools/coordinator/owned_job_production_protocol.py',
    'tools/coordinator/owned_job_production_backend.py',
    'tools/coordinator/owned_job_controller.py',
    'tools/coordinator/arch2_job_members.py',
    'tools/coordinator/lean_resource_lock.py',
    'tools/coordinator/frontier_authority.py',
    'tools/coordinator/frontier_continuation.py',
    'tools/coordinator/worker_protocol.py',
    'tools/coordinator/scoped_paid_windows_change_bindings_r12.py',
    'tools/coordinator/policy.py',
    'tools/coordinator/store.py',
    'tools/coordinator/core.py',
    'tools/coordinator/stage_policy.py',
    'lean-toolchain',
    'lake-manifest.json',
    'lakefile.toml',
    'tools/coordinator/arch7_history.py',
    'tools/coordinator/certification_task_contract.py',
    'tools/coordinator/literature.py',
    'tools/coordinator/certification_scope.py',
    'tools/coordinator/build_dispatch.py',
    'tools/coordinator/build_request_protocol.py',
    'tools/coordinator/build_records.py',
    'tools/coordinator/build_evidence_io.py',
    'tools/coordinator/build_input_guards.py',
    'tools/coordinator/windows_file_identity.py',
    'tools/coordinator/maintenance_journal.py',
    'tools/coordinator/owned_native_inputs.py',
    'tools/coordinator/owned_native_records.py',
    'tools/coordinator/planning_input_paths.py',
    'tools/coordinator/frontier_admission_io.py',
    'tools/coordinator/task_admission_identity.py',
    'tools/coordinator/owned_build_authority.py',
    'tools/coordinator/build_task_scope.py',
    'tools/coordinator/self0_execution_contract.py',
    'tools/coordinator/build_intent_policy.py',
    'tools/coordinator/build_neg_cache.py',
    'tools/coordinator/native_data_contracts.py',
    'tools/coordinator/bounded_inspection_source.py',
    'tools/coordinator/bounded_inspection_contract.py',
)


def _owned_lean_inputs(kind, target, *, certification=None, header_data=None,
                       input_profile=OWNED_LEAN_INPUT_PROFILE):
    if input_profile not in {"OWNED_LEAN_PRODUCER_INPUTS_V7", "OWNED_LEAN_PRODUCER_INPUTS_V8",
                             "OWNED_LEAN_PRODUCER_INPUTS_V9", "OWNED_LEAN_PRODUCER_INPUTS_V10"}:
        return _historical_owned_lean_inputs(kind, target, certification=certification,
                                            header_data=header_data, input_profile=input_profile)
    _owned_lean_need(kind in {"LEAN_FILE", "LAKE_MODULE"}
        and not (certification is not None and header_data is not None), "INPUT_PROFILE_SCOPE")
    source = _ordinary_lean_source_relative(kind, target)
    values = (*_active_ordinary_lean_inputs(kind, target), *_V7_COMMON_PRODUCER_INPUTS)
    if input_profile in {"OWNED_LEAN_PRODUCER_INPUTS_V8", "OWNED_LEAN_PRODUCER_INPUTS_V9", "OWNED_LEAN_PRODUCER_INPUTS_V10"}:
        # The actual ordinary prelaunch policy now resides in these two owners.
        # Publication/history/certificate consumers are not ordinary producers.
        values = (*values, "tools/coordinator/build_scope_validation.py",
                  "tools/coordinator/native_subject_registry.py")
    if certification is not None:
        binding = input_manifest.task_binding(certification)
        values = (*values, binding["manifest"]["path"],
                  *(ref["path"] for ref in input_manifest.publication_references(binding)))
    if header_data is not None:
        _owned_lean_need(kind == "LEAN_FILE" and data_contracts.input_profile_allows(header_data, input_profile),
                         "HEADER_DATA_B1_ONLY")
        binding = data_contracts.binding(header_data)
        schema = binding["schema"]
        values = (*values, "tools/coordinator/artifact_header_inputs.py",
                  "tools/coordinator/artifact_import_graph.py")
        if schema in {data_contracts.METADATA_TASK_SCHEMA, *data_contracts.ANCESTOR_TASK_SCHEMAS}:
            # The shared typed planner checks ancestor root-scope queries too.
            # Both source owners are real dependencies of that planner; the
            # fixed template itself is only selected by the branch that renders it.
            values = (*values, "tools/coordinator/metadata_observer_inputs.py",
                      "tools/coordinator/ancestor_query_contract.py")
        if schema in {data_contracts.METADATA_TASK_SCHEMA, data_contracts.NEGATIVE_TASK_SCHEMA,
                      *data_contracts.ANCESTOR_TASK_SCHEMAS}:
            values = (*values, "tools/coordinator/metadata_source.py",
                      "tools/coordinator/bounded_inspection_contract.py")
        if schema in {data_contracts.METADATA_TASK_SCHEMA, data_contracts.NEGATIVE_TASK_SCHEMA}:
            values = (*values, "tools/coordinator/bounded_inspector.lean")
        if schema == data_contracts.NEGATIVE_TASK_SCHEMA:
            values = (*values, "tools/coordinator/negative_source_inputs.py")
        values = (*values, *(binding[key]["path"] for key in data_contracts.reference_fields(binding)))
    if input_profile in {"OWNED_LEAN_PRODUCER_INPUTS_V9", "OWNED_LEAN_PRODUCER_INPUTS_V10"}:
        # Shared owners and the small union of possible registration-identity reads.
        # Ordinary prelaunch never executes the Main writer. Older vectors are immutable.
        values = (*values, "tools/coordinator/owned_job_fault_contract.py",
                  "tools/coordinator/owned_job_cold_custody.py",
                  "tools/coordinator/scoped_native_runtime.py",
                  "tools/coordinator/science_registration_inputs.py",
                  "tools/coordinator/history/science_native_registration_r131.source",
                  "tools/coordinator/science_native_registration_r131.py",
                  *faults.input_paths(kind, target))
    if input_profile == "OWNED_LEAN_PRODUCER_INPUTS_V10":
        # The shared fingerprint and runtime-origin owner executes before native GO.
        # Terminal qualification remains an independent post-run consumer.
        values = (*values, "tools/coordinator/build_fingerprint.py")
    return (*dict.fromkeys(item for item in values if item != source), source)


def _owned_lean_recorded_input_profile(record):
    if "input_profile" not in record:
        return None
    if not data_contracts.input_profile_allows(None, record["input_profile"]):
        raise PolicyError("ORDINARY_LEAN_V3:UNKNOWN_RECORDED_INPUT_PROFILE")
    return record["input_profile"]


def _owned_lean_recorded_header(root, job, record):
    """Structural historical reader; does not consult current task/source state."""
    value = data_contracts.recorded_binding(record)
    if value is None:
        return None
    profile = _owned_lean_recorded_input_profile(record)
    if (not data_contracts.input_profile_allows(value, profile)
            or {"certification_inputs", "command_profile"}.intersection(record)):
        raise PolicyError("ORDINARY_LEAN_V3:RECORDED_HEADER_CONTRACT")
    recipe = data_contracts.recorded_recipe(root, job, value,
        data_contracts.field(record, value, "recipe"))
    ref = input_manifest.reference(data_contracts.field(record, value, "workspace"))
    if ref["path"] != recipe["workspace"] + "/.owner.json" or not 0 < ref["bytes"] <= 4096:
        raise PolicyError("ORDINARY_LEAN_V3:RECORDED_HEADER_WORKSPACE")
    return value


def _owned_lean_recorded_profile(root, job, record):
    """Only structural original authority; resource closure ignores current file drift."""
    if "certification_inputs" not in record and "command_profile" not in record:
        return None
    binding = input_manifest.task_binding(record["certification_inputs"])
    profile = leaf_commands.validate_leaf_command_profile(root, record["command_profile"], current=False)
    if (profile["build_id"] != job["build_id"] or profile["build_kind"] != job["build_kind"]
            or profile["target"] != job["validated_target"] or profile["setup"] != binding["setup"]
            or profile["source"]["sha256"] != job["source_fingerprint"]
            or profile.get("publication_policy") != binding.get("publication_policy")
            or not all(ref in record.get("inputs_before", [])
                       for ref in input_manifest.publication_references(binding))):
        raise PolicyError("ORDINARY_LEAN_V3:RECORDED_COMMAND_PROFILE_JOB")
    return binding
