"""Bounded Inputs and exact original native/lease/resource/row records with immutable evidence contracts.

Original evidence literals and rejection logic are preserved; no native work runs on import.
"""

from __future__ import annotations

import ctypes as _c
from ctypes import wintypes as _w
import marshal
import shutil
import subprocess
import sys
import time
import build_resource_native as _resource_native
import runtime_observation as _original_process
import build_input_manifest as _source_reads
import planning_input_paths as _planning_paths
import policy as _mode_policy
import scoped_native_runtime as _runtime_identity

from io import BytesIO
from pathlib import Path
from build_evidence_io import _ordinary_lean_digest
from fresh_artifact import canonical_hash
import gzip
import ast
import hashlib
import strict_evidence_io as io
import json
from theorem_tree_leaf import canonical as leaf_canonical
import math
import os
import re

MAIN = "work/session/R12-20261119/main/perf_first_r122/"

BASELINE = MAIN + "verified_three_pair_baseline01.json"

BASELINE_EVENT = 61800

PAID_PAIRS = ((61705, 61724), (61756, 61760), (61764, 61768))

CROSS = "work/session/R12-20261119/bounded-shared-paid-inputs/result.json"

BROKER = "work/session/R12-20261119/broker-resource-scheduling/result.json"

TX = "TX-R12-P02-PRIME-SHEAR-AND-TRACKED-BINARY-L4-"

REGISTRY = "docs/registry/base_certificates.jsonl"

CONTRACTS = "docs/registry/base_contracts.json"

FROZEN_CONTRACTS = "work/session/R12-20261119/signed-performance-acceptance/original_l4_base_contracts.json"

L4_SOURCES03 = (MAIN+"measured_l4_command03.py", MAIN+"measured_l4_command02.py", MAIN+"measured_l4_command01.py") + tuple(
    "tools/coordinator/"+name+".py" for name in (
        "transactions","performance_resource_scheduling_r122","scoped_l4_read_snapshot_r122","archived_review_authority",
        "theorem_tree_lineage","asset_original_frontier_r12","asset_extension_context_r12","asset_math_io","basis_portfolio",
        "ancestor_kernel","scoped_leaf_producer_r12","bounded_paid_input_batch_r122","scoped_paid_windows_change_bindings_r12",
        "tasks","coord","build_resources","lean_resource_lock","main_cli","store","full_build_guard_r12","scoped_parent_setup_r12",
        "theorem_tree_leaf","scoped_publication_setup_read_r122","operations","stage_policy"))

PARENT_INPUTS = "tools/coordinator/scoped_publication_parent_inputs_r122.py"

ORDINARY_INPUTS = "tools/coordinator/scoped_ordinary_record_inputs_r122.py"

L4_SOURCES04 = (MAIN+"measured_l4_command04.py",*L4_SOURCES03,PARENT_INPUTS)

L4_SOURCES = (MAIN+"measured_l4_command05.py",*L4_SOURCES04,ORDINARY_INPUTS)

RECOVERED = ("ORIGINAL-L4-SAME-SNAPSHOT-CONTEXT-REUSE", "ORIGINAL-PAID-ARTIFACT-CHANGE-JOURNAL-REUSE",
             "ORIGINAL-MARKED-TRANSGRESSION-ON-CENTRALIZER-QUOTIENT")

RESERVE = 3221225472

MEASURE03 = "work/session/R12-20261119/native-publication-provenance-read-cost/measure02/"

APPEND03 = "work/session/R12-20261119/native-publication-provenance-read-cost/append04/"

PROVIDER_ROOT = MEASURE03.rsplit("/",2)[0]+"/"

STREAM06 = PROVIDER_ROOT+"stream06/"

WAVE = PROVIDER_ROOT+"measure03/"

STREAM08 = PROVIDER_ROOT+"stream08/"

APPEND05 = PROVIDER_ROOT+"append05/"

APPEND06 = PROVIDER_ROOT+"append06/"

MEASURE05 = PROVIDER_ROOT+"measure04/"

STREAM09 = PROVIDER_ROOT+"stream09/"

STREAM10 = PROVIDER_ROOT+"stream10/"

APPEND07 = PROVIDER_ROOT+"append07/"

MEASURE06 = PROVIDER_ROOT+"measure05/"

STREAM11 = PROVIDER_ROOT+"stream11/"

APPEND08 = PROVIDER_ROOT+"append08/"

MEASURE07=PROVIDER_ROOT+"measure06/"

STREAM12=PROVIDER_ROOT+"stream12/"

APPEND09=PROVIDER_ROOT+"append09/"

GRANT_CASES={"pair_small07":1,"pair_large07":2,"pair_mid07":3}

SEPARATE_HANDLE_CASES = {"pair_small06":1,"pair_large06":2,"pair_mid06":3}

FINAL_CASES = {"pair_small05":1,"pair_large05":2,"pair_mid05":3}

WAVE_CASES = {"pair_small04":1,"pair_large04":2,"pair_mid04":3}

RESIDUAL02 = PROVIDER_ROOT+"finalprofile02/"

CASES03 = {"pair_small03":1,"pair_large03":2,"pair_mid03":3,"pair_large_cold03":4}

SOURCES03 = (
    "arch2_replay_settlement","asset_math_io","basis_inventory","bounded_paid_input_batch_r122","build_resources",
    "build_runner","builds","failed_native_artifact_receipt_r12","fresh_artifact","fresh_full_tree","full_build_guard_r12",
    "late_native_execution_r12","late_native_publication_r12","lean_resource_lock","performance_resource_scheduling_r122",
    "scoped_degree_two_library_parent_r12","scoped_fixed_fiber_mathlib_r12","scoped_four_parent_r12","scoped_leaf_producer_r12",
    "scoped_legacy_r6_parent_r12","scoped_legacy_regular_parent_r12","scoped_marked_factor_library_r12","scoped_mathlib_import_r12",
    "scoped_original_marked_inputs_r12","scoped_paid_windows_change_bindings_r12","scoped_parent_setup_r12",
    "scoped_parent_union_r12","scoped_publication_setup_read_r122","store","theorem_tree_leaf","worker_protocol")

SQL_PAID_PASSES = "SELECT event_id FROM events WHERE build_id=? AND event_type='BUILD_PASS' ORDER BY event_id"

SQL_BUILD_INDEX = "SELECT sql FROM sqlite_schema WHERE type='index' AND tbl_name='events' AND name=?"

OBSERVERS03 = {
    "bench_provenance.py":"d8908b0e640f1a6a7b62220c20c23b6f5b80e04572a6f0eecd46f1ffd67c96ea",
    "finite_provenance.py":"8a12e1b96806df46c1edc372023585a6cc69e67c8f0aabf2f724b8b729e16aa3",
    "authority02.py":"2d5e624c2c9d5c46615bea2d0ab5308d86bcc8bcaf4762951a75cc7260aca273",
    "native_counters.py":"bb0a40d2f095f457611e413f529831a56a8ad74852d38164362cf46c499e99fc",
}

APPEND_OBSERVERS03 = {
    "append_fixture03.py":"6cf0ef988a0cc64c2d3b9d440d48018d85c23d34dfbfaaa96c7413415efb6bd1",
    "finite_append03.py":"a93c7a805f8fbce092fdb7f2aab207e3d815a092ed6e1a1424b0052000026008",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

WAVE_OBSERVERS = {
    "bench_wave.py":"6f6e0e05fafb6f63237090b37a632e53ea327e16737a33f8afb34dcff31c1984",
    "finite_wave.py":"6ddc5ff264f133e0931ed7cb72e7ec32dad7b170b1ce8d3f869598605d0c15b8",
    "formal_input_observer.py":"27e216259ba46d3bbad70cc99ec82a16a1c6939c055feee172ebcad29d45304e",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

WAVE_APPEND = {
    "append_wave.py":"29f96e898f43992c60cea1943427ae20f397a2a3608b4276ba3727912621ac6f",
    "finite_append_wave.py":"f49b9ac858f33a2684a71e1b7877ff57a930b12d0bfaacffe1d16bd7e306cf18",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

PROBED_APPEND = {
    "append_probed.py":"057fa4d52d451be1b86e2bb2734248deed675e67648fe6c53fdb4971fd1016ce",
    "finite_append_new.py":"896d7125e5c3201c95f2ffc7e6d3b43f509adc5daffa197d28266fb1c0c7225c",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

FINAL_OBSERVERS = {
    "bench_v5.py":"7e3412d06789a765d80a8fbaf7e7d3df400bfe7797d12a318d963888161e234a",
    "finite_v5.py":"91f07166aee60cd3ac97146214baaa86a90cb24cb50f7b30918e714c53790b02",
    "formal_input_observer_v5.py":"afbf167cf660004cd597d3640c230c0a09c7473d268f91c8a49c094890bf030f",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

FINAL_APPEND = {
    "append_v5.py":"7070c8b83d6bfe62b97871d3bd49f3789b0109a6711d14e9793560c0fe8b6aeb",
    "finite_append_v5.py":"b866b5064db756c05d9981dfe3546fa318fe15eb31da7ce6b95c6ee4b578ea92",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

HANDLE_OBSERVERS = {
    "bench_v6.py":"cd0bcf836d091928f13f44c38318ea04522964588cedffbeebff3c22b5f3b37e",
    "finite_v6.py":"5fc92e7e4c22865001e58fe090db49a5e010fc9536ea9bd43e55dfc3523664a1",
    "formal_input_observer_v5.py":FINAL_OBSERVERS["formal_input_observer_v5.py"],
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

HANDLE_APPEND = {
    "append_v6.py":"8a0a236d723c5be5ed14f20ca3e71644c3ec99f1abe7fe2b34d88a2a91115213",
    "finite_append_v6.py":"1c2dac7188a81889f1bd3ff94546be5810f7f6e609750294b5ab3d0c011f0d27",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

GRANT_OBSERVERS={
    "bench_v7.py":"077ce4e89a0f2eefd5988b0c47cca549456cef325ac5e3e9902f5c9ac525b264",
    "finite_v7.py":"308ab1833ffff629b65c64d48f126f1329613326c66121f7ceda5703dd24caea",
    "formal_input_observer_v5.py":FINAL_OBSERVERS["formal_input_observer_v5.py"],
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

GRANT_APPEND={
    "append_v7.py":"55caba487522830106b59e6bf58f3e7bc8dd7f20f00d9d55bd32563e5c485ad3",
    "finite_append_v7.py":"775ab202e5b548ef23fa9163dc1428102df9056f0a45add2e853e6a28be0fb6b",
    "authority02.py":OBSERVERS03["authority02.py"],"native_counters.py":OBSERVERS03["native_counters.py"],
}

CASE_GROUPS={MEASURE07:GRANT_CASES,MEASURE03:CASES03,WAVE:WAVE_CASES,MEASURE05:FINAL_CASES,MEASURE06:SEPARATE_HANDLE_CASES}

LARGE_CASE={MEASURE07:"pair_large07",MEASURE03:"pair_large03",WAVE:"pair_large04",MEASURE05:"pair_large05",MEASURE06:"pair_large06"}

COLD_WAITS={MEASURE07:(STREAM12+"pair_large_stream12.wait.json",),MEASURE03:(STREAM06+"pair_large_stream06.wait.json",MEASURE03+"pair_large_cold03.wait.json"),
            WAVE:(STREAM08+"pair_large_stream08.wait.json",),MEASURE05:(STREAM09+"pair_large_stream09.wait.json",),
            MEASURE06:(STREAM11+"pair_large_stream11.wait.json",)}

CASE_OBSERVERS={
    MEASURE07:(GRANT_OBSERVERS,"bench_v7.py","finite_v7.py","formal_input_observer_v5.py"),
    MEASURE06:(HANDLE_OBSERVERS,"bench_v6.py","finite_v6.py","formal_input_observer_v5.py"),
    MEASURE03:(OBSERVERS03,"bench_provenance.py","finite_provenance.py",None),
    WAVE:(WAVE_OBSERVERS,"bench_wave.py","finite_wave.py","formal_input_observer.py"),
    MEASURE05:(FINAL_OBSERVERS,"bench_v5.py","finite_v5.py","formal_input_observer_v5.py"),
}

STREAMS = {
    STREAM12:("pair_large_stream12",12,MEASURE07,"bench_v7.py","stream_v7.py",
              "5a067bed72f6f8955560966d9eec5ec0b57f3587ff53d2fb9224dc22506b8dba",
              "finite_stream_v7.py","53e13eacf94bee50c196f07f020a45651e950f838fbe2ed4eeb5c5b231494a80"),
    STREAM11:("pair_large_stream11",11,MEASURE06,"bench_v6.py","stream_v6.py",
              "140ffcfa68fda31d36dda6d50b9c92ea3822db9f3c166d6611fbfd3fd2eec70c",
              "finite_stream_v6.py","ffc52c52da94a558bad78c8a7e35e4bdb79829d70c06108639886f854d07a4b4"),
    STREAM10:("pair_large_stream10",10,MEASURE05,"bench_v5.py","independent_v5.py",
              "6a8f8791edf8805c80c006a28597db4dce81958095b8ca0c750609a6b6492817",
              "finite_independent_v5.py","8612d18c370096c6dfb3c474c2dd090f3aaccfe717880fc74bda257892be1b45"),
    STREAM09:("pair_large_stream09",9,MEASURE05,"bench_v5.py","stream_v5.py",
              "5024c8f9359d341f7ccd1fbb2400c83ebf9e61c5c6fc9c022f4a85d6a4d14f27",
              "finite_stream_v5.py","4e98bd00326310f718f0f99d58ea8baacf23a9434e21cbf797d8a0fb339c8941"),
    STREAM06:("pair_large_stream06",6,MEASURE03,"bench_provenance.py", "stream_cold.py",
              "341dc3abf1cba73968e0277f161ba8f6a1ef1b49eb57ab1f1b70b95ba410ddc8",
              "finite_stream.py","410dab92e94e5cceaa009a4e93b67324001850a329a7d75ca98d5186765e41d9"),
    STREAM08:("pair_large_stream08",8,WAVE,"bench_wave.py","stream_wave.py",
              "67d533134cf0aa2aa0c835fbfa9a225cf2af7507e8ff1f64ad6563fc748f8fc9",
              "finite_stream_wave.py","c8b9c197a29e7b8e98a73b30c9ea8414b2a330ebdf60fb7959316fbc83f280ee"),
}

DRIVERS = {
    "bench_final.py":"3e660327369f603af379a3a3d7bf32d825b283b507baaf3cda87d5d65731df5f",
    "finite_final.py":"624a2fb437fc3c5fd6ac065fec1cf682b37645c1156e0811779c050724a37547",
    "append_fixture02.py":"b12a6115b83c082e4b9672f16926557e4ee641f552e84002b30b0346a29c4003",
    "finite_append02.py":"b577e607215337ce863827b23c784742ee0e2b4c0107ba93cffa48f1b698cd37",
}

NATIVE_RESOURCE_OBSERVER="93a48c10f93543bb5191a0739729853e179e3c4c85af7547c6d8bfce021ec3dc"

RESOURCE_CALIBRATION=PROVIDER_ROOT+"nativeaccounting02/"

SQL_FINISHED_BUILD_EVENTS=("SELECT event_id,event_type,task_id,run_id,payload FROM events WHERE build_id=? "
                           "AND event_type IN ('BUILD_GRANTED','BUILD_PASS') ORDER BY event_id")

SQL_ORIGINAL_LEASE=("SELECT lease_id,task_id,run_id,worker_id,fencing_generation,attempt_id,issued_at "
                    "FROM worker_leases WHERE run_id=? ORDER BY issued_at")

SQL_ORIGINAL_CLAIM=("SELECT event_id,agent,task_id,run_id FROM events WHERE run_id=? AND event_type='CLAIM' ORDER BY event_id")

SQL_ORIGINAL_OUTBOX=("SELECT outbox_id,task_id,slot_id,host_actor_id,role,state,created_at,acked_at,ack_error "
                     "FROM spawn_outbox WHERE outbox_id=?")

GUARDS = {
    "test_scoped_paid_windows_change_bindings_r12": ("corrupt_authenticated_manifest", "replacement_and_restore",
        "epoch_checkpoint", "hardlink", "wrong_parent", "renamed_existing_directory", "external_readers",
        "journal_independently", "cold_crash", "writer_mapping"),
    "test_bounded_paid_input_batch_r122": ("two_real_supervisors","exact_settled_new_link","fence_revoked","l4_repeat"),
    "test_scoped_same_snapshot_l4_r12": ("nonstandard_axiom", "wrong_attempt", "mixed_batch_restores",
        "two_applies", "uncommitted_sqlite", "durable_commit"),
    "test_theorem_tree_lineage": ("body_type_origin_and_artifact_substitution", "source_artifact_root"),
    "test_archived_review_authority_r12": ("reviewer_and_main_bindings_on_both_actual_dossiers",),
    "test_full_build_guard_r12": ("refuses_full_syntax", "main_and_worker_refuse"),
    "test_prelaunch_native_recovery_r12": ("original_pid", "crash_after_rename", "foreign_inode"),
    "test_build_resources": ("timeout",),
    "test_performance_resource_scheduling_r122": (),
    "test_indexed_paid_event_lookup_r122": ("new_and_existing_databases_keep_complete_rows_and_late_duplicates",),
    "test_paid_publication_read_cost_r122": ("matching_duplicate_field","old_row_update_delete","external_writer","bound_overflow","normal_original_route",
        "original_callbacks_remain_mandatory","failed_callback_invalidates","wrong_original_map","other_grant_cannot_lend",
        "real_distinct_kernel_objects","wrong_second_handle","hard_link_alias_and_directory","changed_original_task_owner"),
    "test_scoped_publication_setup_read_r122": ("two_shapes","foreign_root","writable_mapping","source_drift","preserved_timestamp","directory_junction"),
    "test_scoped_publication_parent_inputs_r122": ("both_handles_and_digest","eviction_never_discards","swapped_truncated",
        "outside_exact_normal_shapes","wrong_thread","latched_reserve","exact_expected_ref","independent_finite_file_slots","directory_exhaustion",
        "raw_fallback_accounts","growth_before_historical_cold_open"),
    "test_scoped_ordinary_record_inputs_r122": ("mutable_returns","cannot_cross_root_or_owner","preserve_errors","post_original_rejection",
        "post_original_resource_loss","open_writable_alias","tool_resolver","owner_loss","unowned_context"),
    "test_l4_single_snapshot_validate_apply_r122": ("durable_validated_crash","late_original_source_drift","late_fence","recover_commit_decision","across_both_writers"),
    "test_performance_acceptance_r122": ("complete_isolated_chain","real_large02_zero_opens","distinct_cold_original","writer_pin",
        "genuine_paid_repetition","streamed_rows_reject","later_duplicate_original_pass","conserved_nested_native_reads","real_owner_large04","measured_sql_is_disjoint","separate_file_objects_charge",
        "native_job_memory_survives","historical_grant_actor_and_callback",
        "canonical_numbers_reuse_exact_bytes_before_filling_a_gap","numbered_report_needs_matching_main_event_and_complete_waits"),
    "test_performance_authority_dispatch_cost_r122": ("source_once","writable_connection"),
}


class Refused(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def exact(value, keys, reason):
    need(type(value) is dict and set(value) == set(keys), reason)


def unsigned(value):
    return type(value) is int and value >= 0


def measured(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


class Inputs:
    """Record compact file and indexed SQL evidence as it is actually consumed."""

    def __init__(self, root, conn):
        self.root, self.conn = root, conn
        self.files, self.rows = {}, {}
        self.native_resources = {}

    def raw(self, path, ref=None):
        full = io._plain(self.root, path)
        need(full.stat().st_size <= 64 * 1024**2, "UNBOUNDED_EVIDENCE:" + path)
        raw = io.read_bytes(self.root, path)
        actual = {"path": path, "sha256": digest(raw), "bytes": len(raw)}
        if ref is not None:
            need(type(ref) is dict and set(ref) in ({"path","sha256"},set(actual))
                 and all(actual[k] == v for k,v in ref.items()), "CHANGED_EVIDENCE:" + path)
        old = self.files.setdefault(path, actual)
        need(old == actual, "UNSTABLE_EVIDENCE:" + path)
        return raw

    def value(self, path, ref=None):
        return io.exact_json(self.raw(path, ref))

    def bound(self, ref):
        return self.value(ref["path"], ref)

    def query(self, sql, args):
        # All SQL is generated here; issuance stores a digest, never executable SQL from request data.
        rows = [dict(r) for r in self.conn.execute(sql, args)]
        key = canonical([sql, args]).decode()
        old = self.rows.setdefault(key, digest(canonical(rows)))
        need(old == digest(canonical(rows)), "CHANGING_DATABASE_INPUT")
        return rows

    def event(self, event_id, kind):
        need(type(event_id) is int and event_id > 0, "EVENT_ID")
        row, = self.query("SELECT * FROM events WHERE event_id=?", (event_id,))
        need(row["event_type"] == kind, "OFFICIAL_" + kind + "_REQUIRED")
        return row, io.exact_json(row["payload"])

    def commitment(self, event_id, kind, ref):
        row, payload = self.event(event_id, "PROGRESS")
        need(row["agent"].lower() == "main" and payload.get("kind") == kind
             and payload.get("evidence") == ref, "MAIN_OBSERVATION_REQUIRED:" + kind)
        return self.bound(ref)


def historical_build(inputs, data, kind):
    identity, payload = inputs.event(data["event_id"], "BUILD_PASS")
    build_id = identity["build_id"]
    row, = inputs.query("SELECT * FROM builds WHERE build_id=?", (build_id,))
    expected = data["build"]
    need(all(row[k] == v for k,v in expected.items()) and expected["build_id"] == build_id
         and row["state"] == "DONE" and row["exit_code"] == 0 and row["build_kind"] == kind
         and row["run_id"] == identity["run_id"] and row["task_id"] == identity["task_id"]
         and digest(identity["payload"].encode()) == data["event_sha256"], "HISTORICAL_BUILD_IDENTITY")
    path = row["validated_target"]
    need(path.startswith("FinitePGroups/") and path.endswith(".lean") and data["source"]["path"] == path,
         "SCOPED_HISTORICAL_SOURCE")
    source = inputs.raw(path, data["source"]).decode("utf-8-sig")
    receipts = data["receipts"]
    side = ".coord/build_exit/" + build_id
    wait = inputs.value(side + ".ordinary.wait.json", receipts["ordinary.wait"])
    meta = inputs.value(side + ".metadata.json", receipts["metadata"])
    resource = inputs.value(side + ".resources.json", receipts["resources"])
    child = meta["child_creation_identity"]
    need(wait["basis"] == "ORIGINAL_POPEN_WAIT" and wait["returncode_kind"] == "ACTUAL_CHILD_EXIT"
         and wait["actual_child_exit_code"] == meta["child_returncode"] == resource["actual_child_exit_code"] == 0
         and meta["state"] == "FINISHED" and meta["original_wait"] == receipts["ordinary.wait"]
         and wait["subject_sha256"] == meta["subject_sha256"] == resource["subject_sha256"]
         and _ordinary_lean_digest(meta["subject"]) == meta["subject_sha256"]
         and wait["child_pid"] == child["pid"] == meta["child_pid"] == payload["child_pid"]
         and child["basis"] == "ORIGINAL_POPEN_HANDLE" and child["status"] == "OBSERVED"
         and wait["creation_filetime_100ns"] == child["creation_filetime_100ns"] > 0
         and wait["supervisor_pid"] == resource["supervisor_pid"]
         and resource["build_id"] == build_id and resource["owned_descendants_quiescent"] is True
         and resource["budget"]["RESERVE_PHYSICAL_BYTES"] == RESERVE
         and resource["observed_peaks"]["job_peak_commit_bytes"] > 0
         and payload["resource_observation"]["binding"] == receipts["resources"]
         and payload["resource_lock_released"] is True and payload["execution_observed"] is True
         and payload["actual_process_exit_code"] == 0, "ORIGINAL_NATIVE_WAIT_OR_RESOURCES")
    grants = inputs.query("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED' ORDER BY event_id",
                          (build_id,))
    grant, = grants
    gp = io.exact_json(grant["payload"])
    need(grant["task_id"] == row["task_id"] and grant["run_id"] == row["run_id"]
         and grant["event_id"] < identity["event_id"] and gp["tokens"] == 1
         and gp["resource_lock_receipt"]["holder"] == "BUILD:" + build_id + ":" + row["class"],
         "ORIGINAL_BROKER_GRANT")
    return row, grant, meta, source


def historical_pairs(inputs):
    _, prior = inputs.event(BASELINE_EVENT, "PROGRESS")
    need(prior["kind"] == "P02_PERFORMANCE_ENGINEERING_PROGRESS" and prior["status"] == "PERF_UNPAID"
         and prior["evidence"]["path"] == MAIN + "main_partial_performance01.json", "HISTORICAL_BASELINE_AUTHORITY")
    partial = inputs.bound(prior["evidence"])
    baseline = inputs.value(BASELINE, partial["historical_pairs"])
    need(tuple((x["native"]["event_id"], x["consumer"]["event_id"]) for x in baseline["pairs"]) == PAID_PAIRS,
         "THREE_ORIGINAL_DISTINCT_PAID_PAIRS")
    result = {}
    for sample in baseline["pairs"]:
        native, grant, meta, _ = historical_build(inputs, sample["native"], "LEAN_FRESH_ARTIFACT")
        consumer, consumed, _, text = historical_build(inputs, sample["consumer"], "LEAN_FILE")
        key = native["build_id"]
        need(grant["event_id"] < sample["native"]["event_id"] < consumed["event_id"]
             and "import " + native["validated_target"][:-5].replace("/", ".") in [s.strip() for s in text.splitlines()],
             "ACTUAL_DISTINCT_DIRECT_CONSUMER")
        before = inputs.value(".coord/build_exit/" + key + ".module.before.json", sample["before_ref"])
        out = inputs.value(".coord/build_exit/" + key + ".module.outputs.json", meta["module_artifacts"])
        pub = inputs.value(".coord/fresh_artifacts/" + key + "/publication.json", sample["publication_ref"])
        mapping = sample["artifact_map"]
        need(before["job"]["build_id"] == key == out["build_id"] == pub["build_id"]
             and before["grant"] == out["grant"] and before["grant"]["grant_event"] == grant["event_id"]
             and before["source"] == out["source"] == sample["native"]["source"]
             and before["artifact_map"] == out["artifact_map_before_and_after"] == mapping
             and out["before"] == sample["before_ref"] and pub["output"] == meta["module_artifacts"]
             and pub["destination"] == out["output"] and pub["original_wait"] == meta["original_wait"]
             and mapping["files"] > 0 and mapping["bytes"] > 0, "PAID_PUBLICATION_CHAIN")
        inputs.raw(out["output"]["path"], out["output"])
        inputs.raw(before["setup_snapshot"]["path"], before["setup_snapshot"])
        base, = [d for d in partial["map_replays"] if d["before_pass"] == sample["native"]["event_id"]
                 and d["consumer_pass"] == sample["consumer"]["event_id"]]
        observed = inputs.bound(base["source"])
        need(observed["build_id"] == key and observed["expected"] == mapping and observed["rc"] == 0
             and observed["source"] == "historical_current_map_replay", "OBSERVED_BASELINE_MAP")
        result[key] = {"consumer":consumer["build_id"], "grant":grant["event_id"], "consumer_grant":consumed["event_id"],
                       "map":mapping, "setup":before["setup_snapshot"], "wait":meta["original_wait"],
                       "baseline":base}
    return result


def versions(inputs, refs, required):
    need(type(refs) is list and len(refs) == len({r["path"] for r in refs})
         and set(required) <= {r["path"] for r in refs}, "INSTALLED_SOURCE_VECTOR")
    for ref in refs:
        inputs.raw(ref["path"], ref)


def original_entry(inputs, entry):
    paid, payload = inputs.event(entry["pass"], "BUILD_PASS")
    grant, gp = inputs.event(entry["grant"], "BUILD_GRANTED")
    row, = inputs.query("SELECT * FROM builds WHERE build_id=?", (entry["id"],))
    need(row["build_id"] == paid["build_id"] == grant["build_id"] == entry["id"] and row["state"] == "DONE"
         and row["exit_code"] == row["tokens"] == 0 and row["task_id"] == entry["task"] == grant["task_id"] == paid["task_id"]
         and row["run_id"] == entry["run"] == grant["run_id"] == paid["run_id"]
         and entry["kind"] == row["build_kind"] and entry["target"] == row["validated_target"]
         and entry["content_key"] == row["content_key"] and gp["tokens"] == 1 and entry["resource_lock"] == gp["resource_lock_receipt"]
         and entry["event_hashes"] == {"BUILD_GRANTED":canonical_hash(grant),"BUILD_PASS":canonical_hash(paid)}
         and payload["resource_quiescence_qualified"] is True and payload["actual_process_exit_code"] == 0
         and payload["ordinary_lean_original_wait"] == entry["original_native_wait"]
         and payload["resource_observation"] == entry["resource"] and payload["resource_lock_released"] is True,
         "SUBSTITUTED_PAID_GRANT_OR_PROCESS")
    wait = inputs.bound(entry["original_native_wait"])
    res = inputs.bound(entry["resource"]["binding"])
    need(wait == entry["actual_native_wait_content"] and wait["basis"] == "ORIGINAL_POPEN_WAIT"
         and wait["child_pid"] == payload["child_pid"] and wait["actual_child_exit_code"] == res["actual_child_exit_code"] == 0
         and res["build_id"] == entry["id"] and res["subject_sha256"] == wait["subject_sha256"]
         and res["owned_descendants_quiescent"] is True, "ORIGINAL_WAIT_OR_RESOURCE")
    need(grant["event_id"] < paid["event_id"], "GRANT_ORDER")
    if row["build_kind"] == "LEAN_FILE":
        return None
    need(row["build_kind"] == "LEAN_FRESH_ARTIFACT" and entry["before"] == payload["ordinary_module_artifact_observation"]["before"]
         and entry["output"] == payload["ordinary_module_artifact_observation"]["binding"]
         and entry["publication"] == payload["scoped_native_publication"], "CANONICAL_NATIVE_PUBLICATION")
    before, outputs, publication = (inputs.bound(entry[k]) for k in ("before","output","publication"))
    need(before["job"]["build_id"] == outputs["build_id"] == publication["build_id"] == entry["id"]
         and before["grant"] == outputs["grant"] and before["grant"]["grant_event"] == entry["grant"]
         and before["artifact_map"] == outputs["artifact_map_before_and_after"]
         and outputs["source"] == before["source"] and publication["destination"] == outputs["output"]
         and outputs["original_wait"] == publication["original_wait"] == entry["original_native_wait"],
         "CONDITIONAL_NATIVE_SOURCE_OR_SETUP")
    for binding in (before["source"], outputs["output"], before["setup_snapshot"]):
        inputs.raw(binding["path"],binding)
    return before


def native_observation(inputs,wait_ref,folder):
    """Bind the original child handle, finite Job, launch and complete return."""

    need(re.fullmatch(re.escape(folder)+r"[a-z0-9_]+\.wait\.json",wait_ref["path"]), "PROVIDER_ORIGINAL_WAIT_PATH")
    prefix = wait_ref["path"][:-len(".wait.json")]
    wait = inputs.bound(wait_ref)
    orig = inputs.value(prefix+".original_wait.json",wait["original_wait"])
    start = inputs.value(prefix+".start.json",orig["original_start"])
    intent = inputs.value(prefix+".intent.json")
    need(wait["native_exit_code"] == wait["actual_child_exit_code"] == orig["actual_child_exit_code"] == 0
         and wait["stop_reason"] is None and wait["result"],"FAILED_OR_INCOMPLETE_ORIGINAL_WAIT:"+str(wait["stop_reason"]))
    measurement = inputs.value(prefix+".json",wait["result"])
    need(wait["basis"] == orig["basis"] == "ORIGINAL_POPEN_WAIT"
         and all(wait[k] == orig[k] == start[k] for k in ("pid","creation_filetime","supervisor","supervisor_creation"))
         and wait["native"]["creation_filetime"] == start["creation_filetime"] > 0 and start["pid"] != start["supervisor"]
         and wait["native_exit_code"] == wait["actual_child_exit_code"] == orig["actual_child_exit_code"] == measurement["rc"] == 0
         and wait["owned_job_quiescent"] is True and wait["job_quiescence_status"] == "VERIFIED"
         and wait["job_member_samples"][-1] == [start["supervisor"]] and start["single_head"]["limit"] == 2
         and wait["minimum_physical_available"] >= RESERVE and wait["stop_reason"] is None
         and start["worker"] == intent["worker"], "ACTUAL_BOUNDED_REPLAY_WAIT")
    for binding in (wait["stdout"],wait["stderr"]):
        inputs.raw(binding["path"],binding)
    return prefix,wait,start,intent,measurement


def original_job_members(sample,start,*,required=False):
    observed=sample["membership"]
    if "error" in observed:
        need(not required,"ORIGINAL_OPENING_JOB_MEMBERS_REQUIRED")
        return 1
    members=observed["members"]
    need(observed["observation_capacity"]==32 and [m["pid"] for m in members]==observed["member_pids"]
         and len({m["pid"] for m in members})==len(members),"ORIGINAL_MEMBER_OBSERVATION")
    seen=set()
    unresolved=0
    for member in members:
        if member.get("complete") is not True:
            unresolved+=1
            continue
        pid=member["pid"]
        need(unsigned(pid) and pid>0 and member["handle_pid"]==pid and member["in_this_job"] is True
             and member["wait"] in (0,258),"OBSERVED_JOB_MEMBER_IDENTITY")
        if pid==start["pid"]:
            need(member["kind"]=="original_worker" and member["creation_filetime"]==start["creation_filetime"],
                 "ORIGINAL_WORKER_HANDLE_IDENTITY")
        elif pid==start["supervisor"]:
            need(member["kind"]=="original_supervisor" and member["creation_filetime"]==start["supervisor_creation"],
                 "ORIGINAL_SUPERVISOR_HANDLE_IDENTITY")
        else:
            need(member["kind"]=="other" and member["system_console_image"] is True and
                 member["image_name"].casefold()=="conhost.exe" and Path(member["system_image_path"]).name.casefold()=="conhost.exe"
                 and member["parent_pid"]==start["pid"] and member["creation_filetime"]>=start["creation_filetime"],
                 "UNRELATED_OR_UNQUALIFIED_NATIVE_MEMBER")
        seen.add(pid)
    if required:
        need(unresolved==0 and {start["pid"],start["supervisor"]}<=seen,"ORIGINAL_OPENING_JOB_MEMBERS_REQUIRED")
    return unresolved


def checked_native_resources(detail,start,wait):
    samples=detail["samples"]
    end=detail["after_original_exit"]
    opening=start["initial_native_resources"]
    need(samples and len(samples)==wait["resource_samples"] and detail["original_wait"]==wait["original_wait"] and
         opening["utc_ns"]<=samples[0]["utc_ns"] and samples[-1]["utc_ns"]<=end["utc_ns"] and
         all(x["utc_ns"]<y["utc_ns"] for x,y in zip(samples,samples[1:])),"ORDERED_ORIGINAL_RESOURCE_SAMPLES")
    incomplete={"job_limits":0,"worker_memory":0,"worker":0,"membership":0}
    job_fields=("job_peak_commit_bytes","job_peak_process_commit_bytes")
    process_fields=("peak_working_set_bytes","peak_process_commit_bytes")
    max_job=[0,0]
    max_process=[0,0]
    for row in [opening,*samples,end]:
        need(unsigned(row["physical_available"]) and row["physical_available"]>=RESERVE,"ORIGINAL_NATIVE_PHYSICAL_RESERVE")
        # All four Win32 calls return their own success or error on the same held handles.
        # The final class-9 values include the lifetime peaks even after process exit.
        for name in ("job_limits","worker_memory","worker"):
            if "error" in row[name]:
                incomplete[name]+=1
                need(row is not end,"FINAL_ORIGINAL_NATIVE_"+name.upper())
        limits=row["job_limits"]
        if "error" not in limits:
            vals=[limits[k] for k in job_fields]
            need(limits["active_limit"]==2 and limits["flags"]==0x2308 and
                 all(unsigned(n) for n in (*vals,limits["job_commit_limit"],limits["process_commit_limit"])) and
                 0<vals[1]<=vals[0]<=limits["job_commit_limit"] and vals[1]<=limits["process_commit_limit"] and
                 all(old<=new for old,new in zip(max_job,vals)),"AUTHENTIC_JOB_CLASS9_LIMITS_AND_PEAKS")
            max_job=vals
        process=row["worker_memory"]
        if "error" not in process:
            vals=[process[k] for k in process_fields]
            need(all(unsigned(n) for n in (*vals,process["working_set_bytes"],process["private_bytes"])) and
                 process["working_set_bytes"]<=vals[0] and all(old<=new for old,new in zip(max_process,vals)),
                 "ORIGINAL_PROCESS_PSAPI_PEAKS")
            max_process=vals
        if "error" not in row["worker"]:
            need(row["worker"]["creation_filetime"]==start["creation_filetime"],"ORIGINAL_POPEN_MEMORY_IDENTITY")
        incomplete["membership"]+=original_job_members(row,start,required=row is opening)
    need(end["worker"]==wait["native"] and wait["minimum_physical_available"]<=min(r["physical_available"] for r in samples)
         and all(x>0 for x in (*max_job,*max_process)),"ORIGINAL_EXIT_MEMORY_AND_CPU_IO")
    return dict(job_peak_commit_bytes=max_job[0],job_peak_process_commit_bytes=max_job[1],
                process_peak_working_set_bytes=max_process[0],process_peak_commit_bytes=max_process[1],
                resource_samples=len(samples),query_or_membership_gaps=incomplete,
                minimum_physical_available=wait["minimum_physical_available"])


def measured_native_resources(inputs,prefix,wait,start):
    folder=prefix.rsplit("/",1)[0]+"/"
    source=start["direct_sample_source"]
    reviewed_native_source(inputs,folder,"native_job_resources_v7.py",NATIVE_RESOURCE_OBSERVER,source)
    detail=inputs.value(prefix+".resource_samples.json",wait["resource_samples_ref"])
    need(detail["source"]==source,"ORIGINAL_JOB_AND_POPEN_RESOURCE_SAMPLER")
    result=checked_native_resources(detail,start,wait)
    inputs.native_resources[prefix+".wait.json"]={"original_samples":wait["resource_samples_ref"],**result}
    return result


def calibrated_native_resources(inputs):
    folder=RESOURCE_CALIBRATION
    name=folder+"native_job_calibration02"
    wr={"path":name+".wait.json","sha256":"86b63e90d3abbf5f432b3871b28dce5c7ac92de1653d7c87373676d60225a087"}
    prefix,wait,start,intent,worker=native_observation(inputs,wr,folder)
    reviewed_native_source(inputs,folder,"native_job_calibration_v7.py",
        "d1f040e040230c5178a29ad68f11bb5ea39bd0459ce94adf61ca2a56ff851ae1",worker["source"])
    reviewed_native_source(inputs,folder,"finite_job_calibration02.py",
        "99611155f4930c2a1b60892163a30a6a2749fc1858fb22b693ab0ddcf52a7c13",intent["supervisor"])
    need(worker["source"]==start["worker"] and worker["pid"]==start["pid"] and worker["page_stride"]==4096 and
         worker["requested"]==32*1024**2 and worker["start"]<worker["ready"]<worker["release"],
         "REAL_BOUNDED_TOUCHED_PRIVATE_MEMORY")
    summary=measured_native_resources(inputs,prefix,wait,start)
    captures=inputs.bound(wait["resource_samples_ref"])["samples"]
    prior=[r for r in captures if worker["start"]<=r["utc_ns"]<worker["ready"]]
    held=[r for r in captures if worker["ready"]<=r["utc_ns"]<worker["release"]]
    need(prior and held,"ORIGINAL_DURING_ALLOCATION_OBSERVATIONS")
    for scope,key in (("job_limits","job_peak_commit_bytes"),("worker_memory","peak_process_commit_bytes"),
                      ("worker_memory","working_set_bytes"),("worker_memory","private_bytes")):
        need(max(r[scope][key] for r in held)-max(r[scope][key] for r in prior)>=worker["requested"]-1024**2,
             "MEMORY_TOUCH_NOT_VISIBLE_IN_ORIGINAL_"+key.upper())
    # This class-9 value is the maximum across all Job members. The supervisor
    # can already be larger than the worker before the allocation begins.
    need(max(r["job_limits"]["job_peak_process_commit_bytes"] for r in held)>=
         max(r["worker_memory"]["peak_process_commit_bytes"] for r in held) and
         max(r["job_limits"]["job_peak_process_commit_bytes"] for r in held)>
         max(r["job_limits"]["job_peak_process_commit_bytes"] for r in prior),"OBSERVED_LARGEST_JOB_MEMBER_PEAK")
    windows=inputs.value(name+".windows.json",{"path":name+".windows.json",
         "sha256":"c6c5e09c6caa8b319125eba4374b8bb30246384e07df134f2647554c1a82b320"})
    reviewed_native_source(inputs,folder,"native_window_scope_v7.py",
        "80f9aca702f00d9ef376446ac4e072d7a7e7347b367d464e02c3d0ac18d64649",windows["source"])
    watch=windows["observed"]
    need(windows["original_wait"]==wait["original_wait"] and watch["observer_pid"]==start["supervisor"] and
         watch["session"]==1 and {32768,32770}<=set(watch["create_show_self_calibration"]) and
         watch["start_ns"]<=worker["start"]<worker["release"]<=watch["end_ns"] and watch["enumerations"]>0 and
         watch["visible_windows"]==[] and all(not x["visible"] for x in watch["window_events"]),
         "CALIBRATED_NATIVE_FIXTURE_VISIBLE_WINDOWS")
    return summary


def reviewed_native_source(inputs,folder,filename,sha,ref):
    need(ref["path"]==folder+filename and ref["sha256"]==sha,"REVIEWED_NATIVE_SOURCE:"+filename)
    inputs.raw(ref["path"],ref)


def measured_phases(inputs,prefix,wait,start,measurement,parent,child,first,second):
    phases = {}
    io_order = ["ReadOperationCount","WriteOperationCount","OtherOperationCount",
                "ReadTransferCount","WriteTransferCount","OtherTransferCount"]
    native = wait["native"]
    need(measurement["io_order"] == io_order and len(native["io"]) == 6, "NATIVE_IO_COUNTER_LAYOUT")
    previous = None
    for index, p in enumerate(measurement["phases"]):
        phase, bid = p["phase"],p["bid"]
        need((phase,bid) not in phases and bid in (parent["id"], child["id"]), "DUPLICATE_OR_UNRELATED_PHASE")
        before = first if bid == parent["id"] else second
        phase_path = prefix+"."+str(index)+"_"+phase
        acquire = inputs.value(phase_path+".acquired.json")
        need(inputs.value(phase_path+".complete.json") == p, "ORIGINAL_PER_PHASE_COMPLETION")
        need(acquire["mode"] == "PAID_SCAN" and acquire["bid"] == bid and acquire["phase"] == phase
             and acquire["pid"] == start["pid"] and acquire["creation_filetime"] == start["creation_filetime"]
             and p["setup"] == before["setup_snapshot"] and p["canonical"] == before["artifact_map"], "REAL_PHASE_OWNERSHIP")
        v,w = p["before"],p["after"]
        need(measured(p["wall_s"]) and measured(p["cpu_s"]) and p["wall_s"] == (w["wall_ns"]-v["wall_ns"])/1e9 > 0 and p["cpu_s"] == (w["cpu_ns"]-v["cpu_ns"])/1e9 >= 0
             and p["io"] == [y-x for x,y in zip(v["io"],w["io"])] and len(p["io"]) == 6
             and all(unsigned(i) for i in p["io"]) and w["peak_commit"] > 0 and min(v["physical_available"],w["physical_available"]) >= RESERVE,
             "NATIVE_PHASE_WALL_CPU_IO_MEMORY")
        need(len(v["io"]) == len(w["io"]) == 6 and all(0 <= a <= b <= total for a,b,total in zip(v["io"],w["io"],native["io"]))
             and 0 <= v["cpu_ns"] <= w["cpu_ns"] <= (native["kernel_cpu_s"]+native["user_cpu_s"])*1e9
             and (previous is None or (previous["wall_ns"] <= v["wall_ns"] and previous["cpu_ns"] <= v["cpu_ns"]
                  and all(x <= y for x,y in zip(previous["io"],v["io"])))), "COUNTERS_OUTSIDE_ORIGINAL_NATIVE_WAIT")
        previous = w
        phases[phase,bid] = p
    return phases


def verify_stream_rows(raw, signed, counts, project, *, parent_membership=None):
    """Replay the original canonical serialization of every physically opened row."""
    result,paths=hashlib.sha256(),hashlib.sha256()
    files=total=expanded=0
    if parent_membership is not None:
        parent_hash=hashlib.sha256()
        parent_rows=parent_bytes=0
        matched=set()
        removed=set()
    with gzip.GzipFile(fileobj=BytesIO(raw)) as stream:
        while True:
            line=stream.readline(128*1024)
            if not line:
                break
            files+=1
            expanded+=len(line)
            need(files<=signed["files"] and len(line)<128*1024 and expanded<=256*1024**2 and line.endswith(b"\n"),"BOUNDED_COMPLETE_COLD_ROWS")
            row=io.exact_json(line)
            b=row["binding"]
            exact(b,("path","bytes","sha256"),"COLD_ORIGINAL_BINDING")
            opened=Path(row["opened_path"])
            logical=opened.relative_to(project).as_posix() if opened.is_relative_to(project) else str(opened)
            need(opened.is_absolute() and logical==b["path"] and row["ordinal"]==files and isinstance(row["module"],str)
                 and row["module"] and unsigned(b["bytes"]) and b["bytes"]==row["original_full_hash_bytes"]
                 and re.fullmatch("[0-9a-f]{64}",b["sha256"]) and b["sha256"]==row["original_full_hash_sha256"],
                 "COLD_PATH_ORDER_OR_ACTUAL_FULL_HASH")
            encoded=leaf_canonical([row["module"],b])
            result.update(encoded)
            if parent_membership is not None:
                if str(opened) in parent_membership["added"]:
                    removed.add(str(opened))
                else:
                    parent_hash.update(encoded)
                    parent_rows+=1
                    parent_bytes+=b["bytes"]
                    binding=(b["path"],b["bytes"],b["sha256"])
                    if binding in parent_membership["candidates"]:
                        matched.add(binding)
            paths.update(leaf_canonical([row["module"],b["path"]]))
            total+=b["bytes"]
    need(files==signed["files"]==counts["original_full_hash_observations"] and total==signed["bytes"]
         and result.hexdigest()==signed["sha256"]==counts["recomputed_canonical_sha256"]
         and paths.hexdigest()==counts["ordered_observed_path_sha256"],"STREAMED_COLD_SIGNED_ORDERED_ROWS")
    if parent_membership is not None:
        old=parent_membership["signed"]
        need(parent_rows==old["files"] and parent_bytes==old["bytes"] and parent_hash.hexdigest()==old["sha256"]
             and removed==parent_membership["added"],"PRECEDING_GUARDED_PARENT_MAP_SIGNED_ORDER")
        parent_membership["members"]=matched


def residual_rows(doc,paid):
    """Reconcile native per-file read deltas with the original successful call sites."""
    from collections import Counter
    calls,logical,sites,site_bytes=Counter(),Counter(),Counter(),Counter()
    groups,seen,covered={},set(),set()
    for r in doc["successful_original_file_reads"]:
        path,size,sha=r["path"],r["bytes"],r["sha256"]
        identity=(path,size,sha)
        need(identity not in seen and type(path) is str and path and unsigned(size) and re.fullmatch("[0-9a-f]{64}",sha)
             and all(unsigned(r[k]) for k in ("calls","first_reads","first_read_bytes","repeated_reads","repeated_read_bytes"))
             and r["calls"]>0 and sum(r["native_parents"].values())==r["calls"]
             and all(unsigned(v) and v>0 for v in r["native_parents"].values())
             and (r["calls"]>1 or r["repeated_reads"]==r["repeated_read_bytes"]==0),"UNVERIFIED_ORIGINAL_FILE_READS")
        seen.add(identity)
        calls[path]+=r["calls"]
        logical[path]+=size*r["calls"]
        suffix=next((x for x in (".setup.json",".olean",".olean.private",".olean.server",".ir") if path.endswith(x)),None)
        if suffix:
            covered.add(suffix)
            where=doc["attribution"].get("theorem_tree_leaf.file_bytes "+path)
            need(where and where[0]==r["calls"] and where[1][2]==r["first_reads"]+r["repeated_reads"]
                 and where[1][3]==r["first_read_bytes"]+r["repeated_read_bytes"],"FILE_COUNTER_ATTRIBUTION_MISMATCH")
            if identity in paid and size and r["calls"]>1 and r["repeated_read_bytes"]:
                n,b=groups.get(suffix,(0,0))
                groups[suffix]=(n+r["calls"]-1,b+r["repeated_read_bytes"])
    for r in doc["original_file_call_sites"]:
        need(r["source"] and unsigned(r["calls"]) and r["calls"]>0 and unsigned(r["logical_bytes"]),"ORIGINAL_FILE_CALL_SITE")
        sites[r["path"]]+=r["calls"]
        site_bytes[r["path"]]+=r["logical_bytes"]
    need(calls==sites and logical==site_bytes and {".setup.json",".olean"}<=covered,"INCOMPLETE_ORIGINAL_FILE_ATTRIBUTION")
    return groups


def retained_input_rows(trace,paid):
    """Charge disjoint Win32 read deltas to their observed input or to unknown work."""
    from collections import Counter
    totals=[0]*6
    unknown=list(trace["unobserved_process_io"])
    for key in ("overlap_unattributed_process_io","failed_read_process_io"):
        vector=trace[key]
        need(len(vector)==len(unknown)==6 and all(unsigned(n) for n in (*vector,*unknown)),"RETAINED_UNASSIGNED_IO")
        unknown=[a+b for a,b in zip(unknown,vector)]
    frames,firsts,keys=Counter(),Counter(),set()
    repeated=unassigned_paid=0
    calls=0
    known={"original_leaf_file","original_fresh_regular","original_ordinary_read","parent_helper_fallback",
           "parent_held_full_read","parent_held_hit","existing_guard_digest"}
    need(0<len(trace["rows"])<=32768,"COMPLETE_RETAINED_FORMAL_ROWS")
    for entry in trace["rows"]:
        path,size,sha=entry["path"],entry["bytes"],entry["sha256"]
        ref=(path,size,sha)
        key=(entry["reader"],entry["publication"],entry["ordinary_parent"],*ref)
        exclusive,inclusive=entry["exclusive_process_io"],entry["inclusive_process_io"]
        need(key not in keys and entry["reader"] in known and type(path) is str and path and unsigned(size)
             and re.fullmatch("[0-9a-f]{64}",sha) and len(exclusive)==len(inclusive)==6
             and all(unsigned(x) and unsigned(y) and x<=y for x,y in zip(exclusive,inclusive)),"RETAINED_ORIGINAL_ROW_AND_SCOPE")
        keys.add(key)
        n=entry["full_content_reads"]
        numeric=("calls","full_content_reads","full_content_bytes","first_content_bytes","repeated_content_bytes",
                 "first_native_read_bytes","repeated_native_read_bytes")
        need(all(unsigned(entry[x]) for x in numeric) and 0<=n<=entry["calls"] and entry["calls"]>0
             and entry["first_content_bytes"] in (0,size)
             and entry["first_content_bytes"]+entry["repeated_content_bytes"]==entry["full_content_bytes"]==n*size
             and entry["first_native_read_bytes"]+entry["repeated_native_read_bytes"]<=exclusive[3],
             "RETAINED_PHYSICAL_AND_LOGICAL_COUNTERS")
        calls+=entry["calls"]
        frames[ref]+=n
        firsts[ref]+=entry["first_content_bytes"]
        totals=[a+b for a,b in zip(totals,exclusive)]
        if ref in paid:
            repeated+=entry["repeated_native_read_bytes"]
            unassigned_paid+=exclusive[3]-entry["first_native_read_bytes"]-entry["repeated_native_read_bytes"]
    pre,post=trace["pre"],trace["post"]
    need(totals==trace["classified_exclusive_process_io"] and len(pre)==len(post)==6
         and all(unsigned(a) and unsigned(b) and b-a==n+u for a,b,n,u in zip(pre,post,totals,unknown))
         and trace["recorded_calls"]==calls and
         all(firsts[key]==(key[1] if n else 0) for key,n in frames.items()),"COMPLETE_PROCESS_IO_CONSERVATION")
    return repeated,unknown[3]+unassigned_paid


def retained_sql_accounting(trace):
    """Classify measured SQLite reads that are disjoint from the observed file calls."""
    def vector(values):
        return type(values) is list and len(values)==6 and all(unsigned(n) for n in values)

    total=trace["exclusive_sql_process_io"]
    outside=trace["still_unattributed_process_io"]
    unclassified=trace["unobserved_process_io"]
    need(all(vector(v) for v in (total,outside,unclassified)) and
         [a+b for a,b in zip(total,outside)]==unclassified,"SEPARATE_SQL_AND_UNASSIGNED_NATIVE_IO")
    rows=trace["sql_queries"]
    need(isinstance(rows,list) and 0<len(rows)<=4096,"ORIGINAL_SQL_OBSERVATIONS")
    seen=set()
    subtotal=[0]*6
    classified_reads=0
    for row in rows:
        statement,operation,v=row["statement"],row["operation"],row["io"]
        need(isinstance(statement,str) and 0<len(statement)<=300 and " ".join(statement.split())==statement.rstrip()
             and operation in ("connect","execute","fetchone","fetchall","step") and (statement,operation) not in seen
             and vector(v) and unsigned(row["calls"]) and row["calls"]>0,"EXCLUSIVE_NATIVE_SQL_QUERY")
        seen.add((statement,operation))
        subtotal=[a+b for a,b in zip(subtotal,v)]
        # Connection setup and unrecognized statements stay in the conservative bound.
        if operation!="connect" and statement.upper().startswith(("SELECT ","PRAGMA ")):
            classified_reads+=v[3]
    need(subtotal==total,"SQL_QUERY_NATIVE_IO_CONSERVATION")
    return classified_reads


def retained_occurrences(trace):
    """Reproduce first and repeated input accounting in the observer's actual return order."""
    sites=trace["call_sites"]
    order=trace["occurrence_order"]
    need(type(sites) is list and type(order) is list and 0<len(sites)<=len(order)<=32768
         and all(site["index"]==i and isinstance(site["module_file"],str) and site["module_file"] and
                 isinstance(site["function"],str) and site["function"] and unsigned(site["line"])
                 for i,site in enumerate(sites)),"ORIGINAL_FILE_CALL_SITES")
    threads=trace["observed_threads"]
    need(type(threads) is list and threads and all(unsigned(t) and t for t in threads),"ORIGINAL_READER_THREADS")
    expected={}
    for row in trace["rows"]:
        if row["path"].endswith((".setup.json",".olean",".olean.server",".olean.private")):
            key=(row["reader"],row["publication"],row["ordinary_parent"],row["path"],row["bytes"],row["sha256"])
            always=(row["reader"].startswith("parent_") or row["reader"]=="existing_guard_digest")
            count=row["calls"] if always else row["full_content_reads"]
            if count:
                expected[key]=(count,row["full_content_reads"],row["first_native_read_bytes"],row["repeated_native_read_bytes"])
    received={}
    last={}
    for i,item in enumerate(order):
        ref=(item["path"],item["bytes"],item["sha256"])
        key=(item["reader"],item["publication"],item["ordinary_parent"],*ref)
        read=item["successful_content_read"]
        transfer=item["exclusive_transfer"]
        pointer=item["previous_full_read"]
        need(key in expected and unsigned(item["index"]) and item["index"]==i and unsigned(item["caller"]) and item["caller"]<len(sites)
             and item["thread"] in threads and type(read) is bool and unsigned(transfer) and
             (item["retain"] is None or type(item["retain"]) is bool) and
             (item["limit"] is None or unsigned(item["limit"])) and
             (pointer is None or unsigned(pointer)) and pointer==last.get(ref),"ORIGINAL_PAID_OCCURRENCE_ORDER")
        counts=received.setdefault(key,[0,0,0,0])
        counts[0]+=1
        if read:
            counts[1]+=1
            counts[2 if pointer is None else 3]+=transfer
            last[ref]=i
    need({k:tuple(v) for k,v in received.items()}==expected,"OCCURRENCE_AND_NATIVE_FILE_ROW_CONSERVATION")


def paid_membership_costs(trace,original_outputs,held):
    """Report observed full file transfers in disjoint signed-output and held-map classes."""
    from collections import Counter
    fields=("first_full_content_bytes","repeated_full_content_bytes","first_native_read_bytes","repeated_native_read_bytes",
            "other_exclusive_native_read_bytes","full_read_calls")
    groups={name:Counter(dict.fromkeys(fields,0)) for name in ("signed_and_held","signed_only","held_only","neither")}
    def facet(path):
        return next((s for s in (".setup.json",".olean.private",".olean.server") if path.endswith(s)),Path(path).suffix)
    facet_names={facet(r[0]) for r in original_outputs}|{".olean.private",".olean.server"}
    facets={name:{"signed_bindings":0,"first_native_read_bytes":0,"repeated_native_read_bytes":0} for name in facet_names}
    for ref in original_outputs:
        facets[facet(ref[0])]["signed_bindings"]+=1
    def group(ref):
        if ref in original_outputs:
            return groups["signed_and_held" if ref in held else "signed_only"]
        return groups["held_only" if ref in held else "neither"]
    # Full native reads appear even when the underlying API did not request retained bytes.
    # Partial transfers on successful digest/metadata calls are kept separate.
    for r in trace["rows"]:
        ref=(r["path"],r["bytes"],r["sha256"])
        target=group(ref)
        target["first_full_content_bytes"]+=r["first_content_bytes"]
        target["repeated_full_content_bytes"]+=r["repeated_content_bytes"]
        target["first_native_read_bytes"]+=r["first_native_read_bytes"]
        target["repeated_native_read_bytes"]+=r["repeated_native_read_bytes"]
        target["other_exclusive_native_read_bytes"]+=r["exclusive_process_io"][3]-r["first_native_read_bytes"]-r["repeated_native_read_bytes"]
        target["full_read_calls"]+=r["full_content_reads"]
        if ref in original_outputs:
            amounts=facets[facet(r["path"])]
            amounts["first_native_read_bytes"]+=r["first_native_read_bytes"]
            amounts["repeated_native_read_bytes"]+=r["repeated_native_read_bytes"]
    for item in trace["occurrence_order"]:
        ref=(item["path"],item["bytes"],item["sha256"])
        target=group(ref)
        if item["successful_content_read"]:
            retain=item["retain"]
            label="retain_true" if retain is True else "retain_false" if retain is False else "retain_unspecified"
            target[label+"_observed_reads"]+=1
            target[label+"_observed_native_read_bytes"]+=item["exclusive_transfer"]
        elif item["reader"] in ("existing_guard_digest","parent_held_hit"):
            target[item["reader"]+"_calls"]+=1
    return {k:dict(v) for k,v in groups.items()},facets


def original_finish_proof(inputs,parent,first):
    grant=first["grant"]
    events=inputs.query(SQL_FINISHED_BUILD_EVENTS,(parent["id"],))
    need([r["event_id"] for r in events]==[parent["grant"],parent["pass"]] and
         [r["event_type"] for r in events]==["BUILD_GRANTED","BUILD_PASS"] and
         all(r["task_id"]==grant["task_id"] and r["run_id"]==grant["run_id"] for r in events),"EXACT_ORIGINAL_FINISH_EVENTS")
    lease,=inputs.query(SQL_ORIGINAL_LEASE,(grant["run_id"],))
    claim,=inputs.query(SQL_ORIGINAL_CLAIM,(grant["run_id"],))
    box,=inputs.query(SQL_ORIGINAL_OUTBOX,(grant["outbox"],))
    need(lease["worker_id"]==claim["agent"]==box["host_actor_id"]==grant["actor"] and
         lease["fencing_generation"]==grant["generation"] and lease["attempt_id"]==grant["attempt"] and
         lease["task_id"]==claim["task_id"]==box["task_id"]==grant["task_id"] and claim["event_id"]<parent["grant"] and
         grant["grant_event"]==parent["grant"] and box["role"]=="root_child" and box["state"]=="ACKED" and
         box["acked_at"] and not box["ack_error"],"HISTORICAL_ISSUING_ACTOR_LEASE_FENCE_AND_ACK")
    folder=PROVIDER_ROOT+"actorproof01/"
    qualified={"path":folder+"actual_owner01.wait.json","sha256":"77a462d8425b3669d50301052b940c1c160d69482f4003148956a34815e4d7ba"}
    _,_,_,_,trial=native_observation(inputs,qualified,folder)
    need(trial["bid"]==parent["id"] and trial["grant"]==grant and trial["pass_event"]==parent["pass"]
         and trial["before"]==parent["before"] and trial["output"]==parent["output"] and
         trial["original_wait"]==parent["original_native_wait"] and trial["confirmed_clean_original_after_tests"] is True
         and trial["canonical_old_owner_sha256"]==canonical_hash(grant) and trial["modes"]==[
             {"mode":"real","match":True},{"mode":"false_recorded_actor","refusal":"DIRECT_LEAF:ORIGINAL_OWNER_AT_GRANT"},
             {"mode":"false_lease_worker","refusal":"DIRECT_LEAF:GRANT_LEASE_WINDOW"}],
         "ACTUAL_ORIGINAL_AND_FALSE_ACTOR_QUALIFICATION")
    out=inputs.bound(parent["output"])
    need(out["grant"]==grant,"ORIGINAL_OUTPUT_HISTORICAL_ACTOR")
    keys=("event_id","event_type","task_id","run_id","payload")
    sql_rows=[[r[k] for k in keys] for r in events]
    expected={"build_id":parent["id"],"output":parent["output"]}
    key=[parent["target"],canonical_hash(first["inputs"]),canonical_hash(first["setup_snapshot"])]
    return canonical_hash([sql_rows,parent["before"],expected,first["source"],key,first["artifact_map"]])


def verify_native_hot_work(native_cold, hot):
    # Win32 IO_COUNTERS also sees work behind the provider, including SQL and
    # recursive validation. A mapped-file zero alone cannot pay any phase.
    # Compare the whole hot sequence against a fully measured cold map in this
    # same original process, retaining the separate same-target wall comparison.
    need(sum(p["io"][3] for p in hot) < native_cold["io"][3] and
         sum(sum(p["io"][:3]) for p in hot) < sum(native_cold["io"][:3]) and
         sum(p["cpu_s"] for p in hot) < native_cold["cpu_s"], "HOT_OS_IO_OR_CPU_REPEATS_COLD_WORK")


def verify_namespace_journal(inputs,run):
    need(run["prior_refusal"]["path"]==APPEND05+"append_fixture04.wait.json" and
         run["prior_refusal"]["sha256"]=="f92d700d26ad9b5589f138807a5e30bb40a80a065cb5f76ccb6ed1350e1fd279",
         "ORIGINAL_NAMESPACE_JOURNAL_REFUSAL_BINDING")
    failed=inputs.bound(run["prior_refusal"])
    waiter=inputs.bound(failed["original_wait"])
    raw=inputs.bound(failed["result"])
    need(failed["owned_job_quiescent"] is True and waiter["actual_child_exit_code"]==failed["actual_child_exit_code"]==
         failed["native_exit_code"]==raw["rc"]==2 and raw["metrics"]==[] and "BATCH_JOURNAL_UNPROVED" in raw["error"],
         "ORIGINAL_NAMESPACE_JOURNAL_REFUSAL")
    quiet=run["volume_preflight"]
    traces=run["journal_calls"]
    epoch=run["old_epoch"]
    need(len(quiet)>=4 and len({tuple(row["state"]) for row in quiet[-4:]})==1
         and all(x["tick_ns"]<y["tick_ns"] for x,y in zip(quiet,quiet[1:]))
         and quiet[-1]["state"][0]==epoch and traces and
         {r["phase"] for r in traces if r["function"]=="prove"}=={"first_prepare","first_finish","next_prepare","next_finish"},
         "ORIGINAL_NAMESPACE_EPOCH_AND_FOUR_PROVED_PHASES")
    for row in traces:
        result=row["returned"]
        if row["function"]=="prove":
            need(result is True and row["epoch"]==epoch and unsigned(row["start"]),"ORIGINAL_JOURNAL_PROVE_REFUSED")
        else:
            need(row["function"]=="state" and len(result)==3 and result[0]==epoch and 0<=result[1]<=result[2],
                 "ORIGINAL_JOURNAL_STATE_CHANGED")


def contention(inputs):
    folder = MAIN + "l4_real_paid_contention01/"
    _, body = inputs.event(61853,"PROGRESS")
    need(body["kind"] == "R122_REAL_L4_PAID_SCAN_REFUSAL" and body["transaction_id"] == TX+"02"
         and body["measurement"]["path"] == folder+"measurement.json", "HISTORICAL_MAIN_CONTENTION")
    observed = inputs.bound(body["measurement"])
    orig = inputs.value(folder+"original_wait.json",body["original_wait"])
    launch = inputs.value(folder+"launch.json")
    intent = inputs.value(folder+"intent.json")
    owner = inputs.bound(body["observed_owner"])
    stdout = inputs.raw(folder+"output.log",body["official_apply_output"])
    need(b"L4_RESOURCE_DEFERRED:HOST_BUSY" in stdout and orig["basis"] == "ORIGINAL_POPEN_WAIT"
         and observed["native_exit"] == orig["rc"] == 1 and observed["identity"] == launch["identity"] == orig["identity"]
         and orig["reason"] is None and observed["final_job"]["active"] == 0 and observed["certificate_receipt"] is None
         and observed["transaction_after"] == body["source_frozen_before_and_after"] == intent["transaction_before"]
         and owner["mode"] == "PAID_SCAN" and [owner["pid"],owner["creation_filetime"]] == body["owner_native_identity"]
         and owner["pid"] != orig["identity"]["pid"], "GENUINE_RESOURCE_CONTENTION_ORIGINAL_WAIT")


def rollback_and_recovery(inputs):
    for name in RECOVERED:
        tid = "TASK-FRONTIER-20261119-R12-P02-" + name
        rows = inputs.query("SELECT lease_id,run_id,worker_id,state,invalidation_reason,fencing_generation "
            "FROM worker_leases WHERE task_id=? AND fencing_generation=0 AND invalidation_reason='QUARANTINED_RECOVERY_STALE'",
            (tid,))
        need(len(rows) == 1 and rows[0]["state"] == "INVALIDATED", "ORIGINAL_STALE_IDENTITY_NOT_FENCED")
    txid = TX + "01"
    old = inputs.value("work/transactions/" + txid + ".json")
    journal = old["projection_journal_result"]
    need(old["transaction_id"] == txid and old["state"] == "ROLLED_BACK" and old["actor"] == "main"
         and old["operations_applied"] == old["files_changed"] == [] and old["projection_journal_completed"] is True
         and journal["outcome"] == "ROLLED_BACK" and journal["changed_entries"] == []
         and journal["paths"] == [REGISTRY] and journal["status"] == "EXACT_WRITES_RECONCILED", "ORIGINAL_L4_SAFE_ROLLBACK")


def guard_report_number(path):
    match = re.fullmatch(re.escape(MAIN) + r"regression_observations(0[1-9]|[1-9][0-9]+)\.json", path)
    return int(match[1]) if match else None


def select_guard_report(root, content):
    """Reuse exact bytes across all existing reports before allocating the first free number."""
    stem = MAIN + "regression_observations"
    folder = io._plain(root, stem + "01.json", existing=False).parent
    reports = []
    for entry in folder.glob("regression_observations*.json"):
        path = MAIN + entry.name
        number = guard_report_number(path)
        if number is not None:
            reports.append((number, path))
    for _, path in sorted(reports):
        file = io._plain(root, path)
        if file.stat().st_size == len(content) and io.read_bytes(root, path) == content:
            return path
    number = 1
    while os.path.lexists(root / (stem + f"{number:02d}.json")):
        number += 1
    return stem + f"{number:02d}.json"


def guards(inputs, request):
    ref = request["evidence"]
    need(guard_report_number(ref["path"]) is not None, "MAIN_REGRESSION_SCOPE")
    observation = inputs.commitment(request["event_id"], "R122_INSTALLED_REGRESSIONS", ref)
    verify_guard_observations(inputs,observation)


def verify_guard_observations(inputs,observation):
    covered = {module: set() for module in GUARDS}
    for run in observation["runs"]:
        path = run["wait"]["path"]
        historical = "work/session/R12-20261119/l4-verified-parent-input-reuse/installed03.wait.json"
        need(path.startswith(MAIN) or (path == historical and
             run["wait"]["sha256"] == "6509087e664e8b1a375a9f008c22ff09f82abba6118d7034b2d6b6071527a62d"),
             "MAIN_OR_SOURCE_QUALIFIED_REGRESSION_RUN")
        wait = inputs.bound(run["wait"])
        log = inputs.raw(run["stderr"]["path"], run["stderr"])
        need(wait["exit_code"] == 0 and wait["stderr"] == digest(log) and
             Path(wait["stage"]).resolve() == inputs.root.resolve() / "tools/coordinator", "INSTALLED_REGRESSION_WAIT")
        if path.startswith(MAIN):
            need(path.endswith("/original_wait.json") and run["stderr"]["path"] == path.rsplit("/",1)[0]+"/stderr.txt",
                 "MAIN_NATIVE_GUARD_WAIT_PATH")
            folder = path.rsplit("/",1)[0]+"/"
            start = inputs.value(folder+"start.json")
            stdout = inputs.raw(folder+"stdout.txt")
            times = wait["native_filetimes"]
            need(wait["basis"] == "ORIGINAL_POPEN_WAIT" and 0 < wait["pid"] != wait["supervisor_pid"] > 0 and
                 len(times) == 4 and times[1] >= times[0] == wait["creation_filetime_100ns"] > 0
                 and wait["sources_unchanged"] is True and start["sha256"] == wait["sha256"] == wait["post_sha256"]
                 and set(wait["modules"]) <= set(wait["sha256"]) and wait["stdout"] == digest(stdout)
                 and all(wait[k] == start[k] for k in ("pid","creation_filetime_100ns","supervisor_pid","argv","stage")),
                 "ORIGINAL_NATIVE_GUARD_IDENTITIES_AND_VERSIONS")
        text = log.decode("utf-8-sig")
        need(re.search(r"\nRan [1-9][0-9]* tests? in [\d.]+s\s+OK\s*$",text), "REGRESSION_FAILURE_OR_SKIPS")
        for name, sha in wait["sha256"].items():
            path = "tools/coordinator/" + name + ".py"
            inputs.raw(path, {"path":path, "sha256":sha})
        for module in set(wait["modules"]) & set(GUARDS):
            test_ref, = (r for r in run["versions"] if r["path"] == "tools/coordinator/" + module + ".py")
            inputs.raw(test_ref["path"], test_ref)
            names = set(re.findall(r"^(test_\w+) \("+re.escape(module)+r"\.\S+\) \.\.\. ok\s*$", text, re.M))
            covered[module].update(names)
        versions(inputs, run["versions"], [])
    for module, words in GUARDS.items():
        need(covered[module] and all(any(word in n for n in covered[module]) for word in words),
             "MISSING_NEGATIVE_GUARD:" + module)
    # Bind the worker's actual native cross-process crash/ordinary recovery experiment.
    broker = inputs.value(BROKER, observation["broker"])
    verification = inputs.value(BROKER.rsplit("/",1)[0] + "/verification.json", observation["broker_verification"])
    f = broker["native_fixture"]
    need(f == verification["native_fixture"] and f["original_fixture_exit"] == 73
         and f["fixture_process_pid"] > 0 and f["fixture_process_creation_filetime_100ns"] > 0
         and f["build_grant_while_l4"] is False and f["physical_reserve_bytes"] == RESERVE
         and f["physical_available_at_finish"] >= RESERVE and f["l4_after_receipt_bound_release"] is True
         and f["second_l4_while_initial_l4"] == "L4_RESOURCE_DEFERRED:HOST_BUSY"
         and f["l4_during_native_build_lock"] == "L4_RESOURCE_DEFERRED:EXISTING_LEAN_LOCK"
         and f["new_build_after_owner_exited"]["evidence_kind"] == "ACQUIRED_HANDLE", "REAL_RESOURCE_CONTENTION")
    # Preserve original results even when the normal broker gained cross-grant support.
    # Current resource enforcement must also have its own source-bound run in this request.
    need(broker["source_sha256"] == verification["source_sha256"], "HISTORICAL_BROKER_SOURCE_VECTOR")
    expected_resource = {"builds","transactions","lean_resource_lock","build_resources","performance_resource_scheduling_r122"}
    need(any(expected_resource <= set(inputs.bound(run["wait"])["sha256"])
             and "test_performance_resource_scheduling_r122" in inputs.bound(run["wait"])["modules"]
             for run in observation["runs"]), "CURRENT_RESOURCE_SUITE_SOURCE_VECTOR")
    need(observation["historical_resource_failure"] == 58438, "ORIGINAL_RESOURCE_SETTLEMENT_REQUIRED")
    failure_recovery(inputs)


def failure_recovery(inputs):
    auth, first = inputs.event(58437, "PROGRESS")
    event, last = inputs.event(58438, "PROGRESS")
    bid = event["build_id"]
    row, = inputs.query("SELECT * FROM builds WHERE build_id=?", (bid,))
    request = inputs.bound(first["request"])
    need(auth["agent"] == event["agent"] == "main" and bid == auth["build_id"] == request["build_id"]
         and first["kind"] == "MAIN_AUTHORIZE_ORDINARY_V2_INCOMPLETE_RESOURCE_RECOVERY"
         and last["kind"] == "ORDINARY_V2_INCOMPLETE_RESOURCE_FAILURE_SETTLED"
         and last["authorization_event_id"] == auth["event_id"] and first["request"] == last["request"]
         and last["state"] == row["state"] == "FAILED" and last["tokens"] == row["tokens"] == 0
         and last["exit_code"] == row["exit_code"] == 3758096385 and last["build_pass_issued"] is False
         and last["historical_descendant_completeness"] is False and last["resource_lock_released"] is True
         and last["resource_quiescence_qualified"] is False and last["processes_terminated"] == 0
         and len(last["current_workload_absence_observations"]) >= 2, "HISTORICAL_RESOURCE_FAILURE_SETTLEMENT")
    refs = {r["path"]:r for r in last["original_evidence_refs"]}
    for path, ref in refs.items():
        inputs.raw(path, ref)
    base = ".coord/build_exit/" + bid
    resource = inputs.value(base + ".resources.json", refs[base + ".resources.json"])
    wait = inputs.value(base + ".ordinary.wait.json", last["original_wait"])
    need(resource["budget"]["RESERVE_PHYSICAL_BYTES"] == RESERVE and resource["reason"] == "PHYSICAL_RESERVE"
         and resource["actual_child_exit_code"] == wait["actual_child_exit_code"] == row["exit_code"]
         and wait["basis"] == "ORIGINAL_POPEN_WAIT" and resource["owned_descendants_quiescent"] is False
         and resource["errors"] == last["original_resource_errors"] and
         any("Errno 5" in e for e in resource["errors"]), "PRESERVED_ORIGINAL_NONZERO_FAILURE")


def windows(inputs):
    data = inputs.value(MAIN + "verified_window_native_and_recovery01.json")
    inputs.raw(data["observer"]["path"], data["observer"])
    need([s["event_id"] for s in data["native"]] == [61175,59838,59967], "NATIVE_WINDOW_SAMPLES")
    for sample in data["native"]:
        event, payload = inputs.event(sample["event_id"], "BUILD_PASS")
        wait = inputs.bound(sample["original_wait"])
        meta = inputs.bound(sample["metadata"])
        resource = inputs.bound(sample["resources"])
        observed = inputs.bound(sample["window"])
        start = inputs.bound(sample["window_start"])
        inputs.raw(sample["source"]["path"], sample["source"])
        creation_ns = (wait["creation_filetime_100ns"] - 116444736000000000) * 100
        end_ns = int(io.instant(meta["child_exit_observed_after_utc"]).timestamp() * 1e9)
        need(event["build_id"] == resource["build_id"] == observed["build_id"] == sample["build"]["build_id"]
             and payload["resource_observation"]["binding"] == sample["resources"]
             and observed["show_calibration"] > 0 and observed["observed_session"] == 1
             and observed["console_show"] == [] and wait == observed["original_wait"]
             and wait["actual_child_exit_code"] == observed["actual_rc"] == 0
             and sample["original_wait"]["sha256"] == observed["wait_sha256"]
             and sample["metadata"]["sha256"] == observed["metadata_sha256"]
             and start["started_unix_ns"] <= creation_ns <= end_ns <= observed["finished_unix_ns"], "ORIGINAL_WINDOWS_INTERVAL")
    current = {k: inputs.bound(r) for k,r in data["current"].items()}
    need(all(v["observed_session"] == 1 and v["show_calibration"] > 0 and v["console_show"] == [] for v in current.values())
         and current["children"]["tested"]["7"]["exit"] == 7 and current["children"]["tested"]["timeout"]["exit"] != 0
         and current["inventory"]["tested"]["native_inventory"] is True and current["reap"]["returncode"] == 0
         and "ADMITTED_N=0" in current["reap"]["stdout_tail"], "WINDOW_AND_FAILURE_RECOVERY")


# Current engineering measurement. No mathematical authority is issued here.
CURRENT_MEASURE_SCHEMA = "R141_CURRENT_L4_PERFORMANCE_MEASURE_V1"
CURRENT_OBSERVATION_SCHEMA = "R141_CURRENT_L4_PERFORMANCE_OBSERVATION_V1"
CURRENT_SOURCE_SCHEMA_V1 = "R141_CURRENT_PERFORMANCE_SOURCES_V1"
CURRENT_SOURCE_SCHEMA = "R141_CURRENT_PERFORMANCE_SOURCES_V2"
CURRENT_FIXED_SOURCES = (
    "tools/check_coordinator_boundaries.py", "config/coordinator.toml", "lean-toolchain",
    "lakefile.toml", "lake-manifest.json", "docs/requirements/USER_REQUIREMENTS.md",
    "docs/design-docs/lean-certification-minimal-contract.md",
)
CURRENT_COORD = "tools/coordinator/"


def current_source_names(root):
    names = sorted(p.name for p in (root / CURRENT_COORD).glob("*.py")
                   if not p.name.startswith("test_"))
    need(names and len(names) <= 512 and all(re.fullmatch(r"[A-Za-z0-9_]+\.py", n) for n in names),
         "CURRENT_SOURCE_SET")
    return names


def current_source_vector(root, *, schema=None):
    schema = CURRENT_SOURCE_SCHEMA if schema is None else schema
    need(schema in (CURRENT_SOURCE_SCHEMA_V1, CURRENT_SOURCE_SCHEMA), "CURRENT_SOURCE_SCHEMA")
    code = {name: _source_reads.read_file(root / CURRENT_COORD / name, limit=2 * 1024**2)[1]["sha256"]
            for name in current_source_names(root)}
    fixed = {name: _source_reads.read_file(root / name, limit=2 * 1024**2)[1]["sha256"]
             for name in CURRENT_FIXED_SOURCES}
    tools = {p.name: _source_reads.read_file(p, limit=2 * 1024**2)[1]["sha256"]
             for p in sorted((root / "tools").glob("*.py")) if not p.name.startswith("test_")}
    vector = {"schema": schema, "code": code, "tools": tools, "fixed": fixed}
    if schema == CURRENT_SOURCE_SCHEMA:
        raw = _source_reads.read_file(root / "config/coordinator.toml", limit=2 * 1024**2, retain=True)[0]
        vector["policy"] = _mode_policy.performance_mode_policy(raw)
        need(vector["policy"]["sha256"] == fixed["config/coordinator.toml"], "CURRENT_POLICY_READ_CHANGED")
    return vector


def check_current_source_vector(root, vector, *, policy_before=None):
    mode_bound = type(vector) is dict and vector.get("schema") == CURRENT_SOURCE_SCHEMA
    exact(vector, {"schema", "code", "tools", "fixed"} | ({"policy"} if mode_bound else set()),
          "CURRENT_SOURCE_VECTOR")
    need(vector["schema"] in (CURRENT_SOURCE_SCHEMA_V1, CURRENT_SOURCE_SCHEMA)
         and set(vector["code"]) == set(current_source_names(root))
         and set(vector["fixed"]) == set(CURRENT_FIXED_SOURCES), "CURRENT_SOURCE_SET_CHANGED")
    current = current_source_vector(root, schema=vector["schema"])
    if policy_before is not None:
        need(mode_bound, "CURRENT_LEGACY_POLICY_RAW_REQUIRED")
        _mode_policy.check_performance_mode_policy(policy_before, vector["policy"], current["policy"])
        need(vector["fixed"]["config/coordinator.toml"] == vector["policy"]["sha256"],
             "CURRENT_MEASURED_POLICY_SOURCE")
        # Only the comparison view changes; both observed raw vectors remain intact.
        current = dict(current, policy=vector["policy"],
                       fixed=dict(current["fixed"], **{"config/coordinator.toml": vector["fixed"]["config/coordinator.toml"]}))
    need(current == vector, "CURRENT_IMPLEMENTATION_CHANGED")


def current_producer_implementation(root):
    need(_mode_policy is sys.modules.get("policy") and _mode_policy.__name__ == "policy", "CURRENT_MODE_POLICY_OWNER_IDENTITY")
    need(_resource_native._original_process is _original_process, "CURRENT_TERMINAL_CORE_IDENTITY")
    modules = (sys.modules[__name__], _resource_native, _original_process, _source_reads, _planning_paths, _mode_policy)
    for module in modules:
        path = root / CURRENT_COORD / (module.__name__.rsplit(".", 1)[-1] + ".py")
        raw, ref = _source_reads.read_file(path, limit=2 * 1024**2, retain=True)
        _runtime_identity.require_reader_implementation(module, path, raw, ref["sha256"])
    need(type(_original_process.DWORD_MAX) is int and _original_process.DWORD_MAX == 2**32 - 1
         and type(_original_process.UINT64_MAX) is int and _original_process.UINT64_MAX == 2**64 - 1,
         "CURRENT_PROCESS_CONSTANTS")


def current_observation_file(root, folder, name, value):
    return current_observation_bytes(root, folder, name, canonical(value) + b"\n")


def current_observation_bytes(root, folder, name, raw):
    rel = folder + "/" + name
    path = io._plain(root, rel, existing=False)
    need(type(raw) is bytes and len(raw) < 30000, "CURRENT_OBSERVATION_SIZE")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": rel, "bytes": len(raw), "sha256": digest(raw)}


def current_original_identity(proc):
    handle = getattr(proc, "_handle", None)
    need(isinstance(proc, subprocess.Popen) and handle is not None
         and type(proc.pid) is int and proc.pid > 4, "CURRENT_ORIGINAL_POPEN_REQUIRED")
    # The sole producer saves these raw facts before its immediate refusal checks.
    return _original_process._native_query(int(handle), proc.pid)


def current_process_counters(native, proc):
    handle = _w.HANDLE(int(proc._handle))
    class TIMES(_c.Structure):
        _fields_ = [(name, _w.FILETIME) for name in ("creation", "exit", "kernel", "user")]
    class COUNTERS(_c.Structure):
        _fields_ = [(name, _c.c_ulonglong) for name in
                    ("reads", "writes", "other", "read_bytes", "write_bytes", "other_bytes")]
    times, counters, memory = TIMES(), COUNTERS(), native.PMC()
    memory.cb = _c.sizeof(memory)
    native.k.GetProcessTimes.argtypes = [_w.HANDLE] + [_c.POINTER(_w.FILETIME)] * 4
    native.k.GetProcessTimes.restype = _w.BOOL
    native.k.GetProcessIoCounters.argtypes = [_w.HANDLE, _c.POINTER(COUNTERS)]
    native.k.GetProcessIoCounters.restype = _w.BOOL
    native.ok(native.k.GetProcessTimes(handle, *(_c.byref(getattr(times, n))
              for n in ("creation", "exit", "kernel", "user"))), "CurrentProcessTimes")
    native.ok(native.k.GetProcessIoCounters(handle, _c.byref(counters)), "CurrentProcessIo")
    native.ok(native.p.GetProcessMemoryInfo(handle, _c.byref(memory), memory.cb), "CurrentProcessMemory")
    convert = lambda v: (int(v.dwHighDateTime) << 32) | int(v.dwLowDateTime)
    return {"creation_filetime": convert(times.creation), "exit_filetime": convert(times.exit),
            "kernel_100ns": convert(times.kernel), "user_100ns": convert(times.user),
            "io": {n: int(getattr(counters, n)) for n, _ in counters._fields_},
            "peak_working_set_bytes": int(memory.peak_working_set),
            "peak_commit_bytes": int(memory.peak_pagefile)}


def current_profile_metrics(raw, root):
    need(type(raw) is bytes and len(raw) <= 16 * 1024**2, "CURRENT_PROFILE_SIZE")
    stats = marshal.loads(raw)
    need(type(stats) is dict and 0 < len(stats) <= 50000, "CURRENT_PROFILE_SHAPE")
    rows = []
    for key, value in stats.items():
        need(type(key) is tuple and len(key) == 3 and type(key[0]) is str
             and type(key[1]) is int and type(key[2]) is str and type(value) is tuple
             and len(value) == 5, "CURRENT_PROFILE_ROW")
        primitive, calls, own, cumulative, _callers = value
        need(unsigned(primitive) and unsigned(calls) and primitive <= calls
             and all(type(v) in (int, float) and math.isfinite(v) and v >= 0
                     for v in (own, cumulative)), "CURRENT_PROFILE_COUNTER")
        rows.append({"file": key[0], "line": key[1], "name": key[2],
                     "calls": calls, "self_seconds": own, "cumulative_seconds": cumulative})
    selected = [x for x in rows if x["name"] in
                ("cmd_transaction", "apply_transaction_operations", "_l4_verify_window",\
                 "_checked_acceptance_operation", "current_map", "qualified_observe_context",
                 "_hold", "_read_stream", "read_file", "_content_reference", "_record_content_reference")
                or "HASH' objects" in x["name"] or "HASH.update" in x["name"]
                or "openssl_sha256" in x["name"] or "BufferedReader' objects" in x["name"]]
    need(len(selected) <= 100, "CURRENT_PROFILE_SELECTION_SIZE")
    return {"schema": "R141_CURRENT_PROFILE_COUNTS_V1", "selected": selected,
            "top_two_self": sorted(rows, key=lambda x: (-x["self_seconds"], x["file"], x["line"], x["name"]))[:2],
            "count_scope": "Original cProfile call counts, not independent files or unique hashes"}


def current_measure_command(root, txid, folder):
    need(re.fullmatch(r"TX-[A-Za-z0-9._-]+", txid), "CURRENT_TRANSACTION_ID")
    need(os.name == "nt" and sys.version_info[:3] == (3, 11, 9)
         and Path(sys.executable).resolve() ==
         Path(os.environ.get("FPG_PYTHON", sys.executable)).resolve(),
         "CURRENT_WINDOWS_PYTHON_REQUIRED")
    return [sys.executable, "-E", "-s", "-B", "-X", "utf8", "-X",
            "pycache_prefix=" + str(root / folder / "empty-cache"), str(root / CURRENT_COORD / "coord.py"),
            "transaction", "--actor", "main", "validate-apply", "--transaction-id", txid,
            "--performance-profile", folder + "/transaction.prof"]


def observe_current_transaction(root, specification, source_vector):
    """Own one dedicated observer Job and wait the original transaction child."""
    folder, txid = specification["output"], specification["transaction_id"]
    directory = io._plain(root, folder, existing=False)
    need(not directory.exists(), "CURRENT_OUTPUT_ALREADY_EXISTS")
    directory.mkdir()
    current_observation_file(root, folder, "sources.json", source_vector)
    if source_vector["schema"] == CURRENT_SOURCE_SCHEMA:
        policy_before = _source_reads.read_file(root / "config/coordinator.toml", limit=2 * 1024**2, retain=True)[0]
        need(_mode_policy.performance_mode_policy(policy_before) == source_vector["policy"], "CURRENT_POLICY_CAPTURE_CHANGED")
        current_observation_bytes(root, folder, "policy-before.toml", policy_before)
    prepared = io.read_bytes(root, specification["prepared_transaction"]["path"])
    need(digest(prepared) == specification["prepared_transaction"]["sha256"], "CURRENT_PREPARED_CHANGED")
    current_observation_bytes(root, folder, "prepared.json", prepared)
    registry = io.read_bytes(root, REGISTRY)
    need(digest(registry) == specification["registry_before"]["sha256"], "CURRENT_REGISTRY_BEFORE_CHANGED")
    current_observation_bytes(root, folder, "registry-before.jsonl", registry)
    command = current_measure_command(root, txid, folder)
    current_observation_file(root, folder, "intent.json",
                             {"specification": specification, "command": command, "producer": CURRENT_OBSERVATION_SCHEMA})
    budget = _resource_native.load_budget(root)
    need(budget is not None, "CURRENT_RESOURCE_POLICY_REQUIRED")
    native = _resource_native.WindowsNative()
    proc = None
    report = {"schema": CURRENT_OBSERVATION_SCHEMA, "transaction_id": txid, "command": command,
              "started_at": _resource_native.utc(), "failure": None, "actual_exit": None,
              "terminated_member_pids": [], "mathematical_authority": False}
    started = time.perf_counter()
    try:
        first = native.host(root)
        need(not _resource_native.budget_reason(budget, dict(first, output_bytes=0)), "CURRENT_PREFLIGHT_RESOURCE")
        report["first_host"] = first
        report["disk_total_bytes"] = shutil.disk_usage(root).total
        report["sample_interval_ms"] = budget["SAMPLE_INTERVAL_MS"]
        report["disk_scope"] = "Sampled volume occupancy; not command-attributed peak bytes"
        report["job"] = native.create_owner_job(budget)
        need(native.members(budget["MAX_PROCESSES"]) == [os.getpid()], "CURRENT_OBSERVER_JOB_NOT_EXCLUSIVE")
        with (directory / "stdout.txt").open("xb") as stdout, (directory / "stderr.txt").open("xb") as stderr:
            proc = subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    close_fds=True, **_resource_native.hidden_process_options())
            original_handle, original_pid = proc._handle, proc.pid
            original_value = int(original_handle)
            report["identity_before"] = current_original_identity(proc)
            need(proc._handle is original_handle and int(proc._handle) == original_value
                 and proc.pid == original_pid and original_handle.closed is False, "CURRENT_ORIGINAL_HANDLE_CHANGED")
            before = report["identity_before"]
            need(not before["failures"] and not _original_process._validate_observation(dict(before), original_pid)
                 and before["wait_result"] == 0x102, "CURRENT_ORIGINAL_HANDLE_UNVERIFIED")
            minimum_physical, minimum_disk, minimum_commit, samples = None, None, None, 0
            while True:
                sample = dict(native.host(root), **native.job_sample(budget["MAX_PROCESSES"]))
                sample["output_bytes"] = sum(p.stat().st_size for p in directory.iterdir() if p.is_file())
                samples += 1
                minimum_physical = sample["physical_available_bytes"] if minimum_physical is None else min(minimum_physical, sample["physical_available_bytes"])
                minimum_disk = sample["disk_free_bytes"] if minimum_disk is None else min(minimum_disk, sample["disk_free_bytes"])
                available_commit = sample["commit_limit_bytes"] - sample["committed_bytes"]
                minimum_commit = available_commit if minimum_commit is None else min(minimum_commit, available_commit)
                reason = _resource_native.budget_reason(budget, sample, output_bytes=sample["output_bytes"])
                if reason:
                    report["failure"] = "RESOURCE:" + reason
                    report["terminated_member_pids"] = native.stop_descendants(budget)
                try:
                    report["actual_exit"] = proc.wait(timeout=budget["SAMPLE_INTERVAL_MS"] / 1000)
                    break
                except subprocess.TimeoutExpired:
                    continue
            report["identity_after"] = _original_process._native_query(original_value, original_pid)
            report["retained_interval"] = _resource_native.capture_current_terminal_identity(
                proc, original_handle, original_value, original_pid, report["identity_before"],
                report["identity_after"], report["actual_exit"])
            report["process"] = current_process_counters(native, proc)
            report["sample_count"], report["min_physical_available"], report["min_disk_free"] = samples, minimum_physical, minimum_disk
            report["min_commit_available"] = minimum_commit
            report["sampled_peak_volume_used_bytes"] = report["disk_total_bytes"] - minimum_disk
            report["final_job"] = native.job_sample(budget["MAX_PROCESSES"])
            need(report["final_job"]["job_member_pids"] == [os.getpid()], "CURRENT_DESCENDANTS_NOT_QUIESCENT")
        check_current_source_vector(root, source_vector)
    except BaseException as exc:
        report["failure"] = type(exc).__name__ + ":" + str(exc)
        # A returned original child can still have living descendants in its Job.
        if getattr(native, "job", None):
            try:
                report["terminated_member_pids"] = native.stop_descendants(budget)
                report["failure_job"] = native.job_sample(budget["MAX_PROCESSES"])
            except BaseException as cleanup_error:
                report["cleanup_failure"] = type(cleanup_error).__name__ + ":" + str(cleanup_error)
        if proc is not None and proc.poll() is not None:
            report["actual_exit"] = proc.wait()
        elif proc is not None and "cleanup_failure" not in report:
            report["actual_exit"] = proc.wait()
        raise
    finally:
        report["finished_at"], report["elapsed_seconds"] = _resource_native.utc(), time.perf_counter() - started
        native.close()
        current_observation_file(root, folder, "original_wait.json", report)
    return report




def current_test_archive(root, module_name, relative, archived, failed):
    """Keep passed methods, imports, fixtures and helpers exact across test-only repairs."""
    current, _ = _source_reads.read_file(root / relative, limit=2 * 1024**2, retain=True)
    if current == archived:
        return
    allowed = {}
    for identifier in failed:
        prefix = module_name + "."
        if identifier.startswith(prefix):
            tail = identifier[len(prefix):].split(".")
            need(len(tail) == 2 and tail[1].startswith("test_"), "CURRENT_TEST_REPAIR_ID")
            allowed.setdefault(tail[0], set()).add(tail[1])
    bodies = []
    for raw in (archived, current):
        tree = ast.parse(raw, filename=relative, type_comments=True)
        removed = set()
        for node in tree.body:
            if not isinstance(node, ast.ClassDef) or node.name not in allowed:
                continue
            names = allowed[node.name]
            keep = []
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name in names:
                    removed.add((node.name, member.name))
                else:
                    keep.append(member)
            node.body = keep
            for child in ast.walk(node):
                need(not (isinstance(child, ast.Attribute) and child.attr in names)
                     and not (isinstance(child, ast.Name) and child.id in names)
                     and not (isinstance(child, ast.Constant) and type(child.value) is str and child.value in names),
                     "CURRENT_FAILED_TEST_IS_DEPENDENCY")
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id in {
                        "getattr", "setattr", "hasattr", "delattr"} and child.args:
                    need(not (isinstance(child.args[0], ast.Name) and child.args[0].id in {"self", "cls"}),
                         "CURRENT_DYNAMIC_TEST_METHOD_DEPENDENCY")
        need(removed == {(owner, name) for owner, names in allowed.items() for name in names},
             "CURRENT_REPAIRED_TEST_MISSING")
        bodies.append(ast.dump(tree, include_attributes=False))
    need(bodies[0] == bodies[1], "CURRENT_PASSED_TEST_OR_FIXTURE_CHANGED")
