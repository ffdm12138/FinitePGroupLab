#!/usr/bin/env python3
"""Static V5 coordinator boundary and modularity checker.

The checker is intentionally read-only with respect to source semantics.  It
parses the coordinator modules, records an import DAG and size metrics, and
writes one auditable JSON receipt for the closeout.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import hashlib
import json
import re
import symtable
import tempfile
from pathlib import Path
from typing import Any, Iterable


# One current explicit catalogue; prior source snapshots preserve historical registrations.
MODULE_ORDER = (
    "binary_selection_evidence",
    "build_scope_validation",
    "extension_graph_evidence",
    "lineage_evidence",
    "native_grant_evidence",
    "native_module_contract",
    "science_ordinary_history_r131",
    "native_parent_catalog",
    "native_publication_state",
    "native_subject_registry",
    "native_task_evidence",
    "ordinary_module_evidence",
    "original_frontier_evidence",
    "prime_shear_evidence",
    "scoped_native_execution",
    "scoped_native_runtime",
    "direct_native_evidence",
    "native_data_contracts",
    "bounded_inspection_source",
    "metadata_source",
    "negative_source_inputs",
    "bounded_inspection_contract",
    "archived_review_identity",
    "legacy_native_protocol",
    "legacy_native_evidence",
    "strict_evidence_io",
    "public_evidence_io",
    "protected_math_records",
    "verified_read_window_context",
    "asset_section9_history_r12",
    "asset_section9_owners_r12",
    "arch2_external_inputs",
    "arch2_external_production",
    "arch2_external_evidence",
    "ancestor_query_contract",
    "self0_execution_contract",
    "build_task_scope",
    "build_intent_policy",
    "owned_build_authority",
    "build_recovery",
    "frontier_admission_io",
    "stop_gate_state",
    "research_paths",
    "frontier_planning",
    "review_run_identity",
    "negative_review_acceptance",
    "math_review_intake",
    "planning_input_paths",
    "fresh_artifact",
    "owned_native_inputs",
    "owned_native_records",
    "owned_job_evidence",
    "owned_native_evidence",
    "maintenance_journal",
    "architecture_milestones",
    "build_evidence_io",
    "windows_file_identity",
    "task_admission_identity",
    "build_input_guards",
    "certification_stale_olean",
    "stage_policy",
    "core",
    "projection_journal",
    "build_request_queue",
    "build_request_protocol",
    "build_resource_native",
    "status_framing",
    "snapshot_tables",
    "arch7_history",
    "measured_original_l4_r123",
    "program",
    "program_controller",
    "program_completion",
    "basis_inventory",
    "leaf_command_profile",
    "build_input_manifest",
    "leaf_compilation_evidence",
    "artifact_import_graph",
    "artifact_header_inputs",
    "bounded_metadata",
    "certification_negative_inputs",
    "metadata_observer_inputs",
    "certification_task_contract",
    "certification_scope",
    "basis_replay",
    "basis_environment",
    "basis_semantics",
    "basis_evidence",
    "basis_portfolio",
    "architecture_policy",
    "build_neg_cache",
    "build_reuse",
    "build_runner",
    "db_meta",
    "history_schema",
    "policy",
    "store",
    "build_records",
    "leases",
    "task_state",
    "worker_protocol",
    "builds",
    "build_dispatch",
    "build_history",
    "build_history_revalidation",
    "literature",
    "tasks",
    "transaction_validation",
    "transactions",
    "snapshot",
    "projections",
    "surface_audit",
    "seal_bundle",
    "readiness",
    "operations",
    "release",
    "closeout",
    "build_neg_cache_admin",
    "arch7_acceptance",
    "certification_service",
    "certification_observe",
    "certification_negative",
    "main_cli",
    "coord",
    "worker",
    "native_recovery_commands",
    "basis_generation",
    "arch2_coverage",
    "arch2_collector",
    "arch2_direct_coverage",
    "arch2_acceptance",
    "arch2_incremental_coverage",
    "arch2_replay_settlement",
    "archived_review_authority",
    "asset_semantics_v2",
    "asset_section9_native_r12",
    "performance_native_records",
    "performance_measurement_evidence",
    "performance_acceptance_r122",
    "project_state",
    "stamp_derived_stale",
    "certification_parent_inputs",
    "science_registration_inputs",
    "science_native_registration_r131",
    "owned_job_fault_contract",
    "owned_job_cold_custody",
    "owned_job_production_backend",
    "owned_job_production_protocol",
    "build_resources",
    "parent_delta_inputs",
    "parent_delta_graph",
    "parent_delta_evidence",
    "build_fingerprint",
    "build_terminal",
    "agent_bridge",
    "ancestor_kernel",
    "antigravity_stop_gate",
    "arch2_job_members",
    "asset_cumulative_context_r12",
    "asset_extension_context_r12",
    "asset_math_io",
    "asset_original_frontier_r12",
    "asset_prime_shear_original_r12",
    "asset_r0_selection_r12",
    "bounded_paid_input_batch_r122",
    "bounded_paid_input_batch_r126",
    "build_observation",
    "cert_scope",
    "coefficient_resource_failure_recovery_r131",
    "completion_check",
    "completion_claim_guard",
    "completion_evidence",
    "cumulative_kernel_r12",
    "desktop_window_observer_r125",
    "execution_mode",
    "failed_native_artifact_receipt_r12",
    "fresh_full_tree",
    "frontier_authority",
    "frontier_continuation",
    "full_build_guard_r12",
    "generation_recovery",
    "handoff_validate",
    "interrupted_generation_recovery",
    "late_native_execution_r12",
    "late_native_publication_r12",
    "lean_source_index",
    "lean_signature_audit",
    "lean_audit",
    "lean_inspector",
    "lean_resource_lock",
    "light_compute_r128",
    "main_relay",
    "main_turn_gate",
    "native_job_submission_r127",
    "native_supervisor_failure_recovery_r131",
    "ordinary_controller_loss_recovery",
    "ordinary_incomplete_resource_recovery",
    "owned_job_controller",
    "p02_formal_gate_r1212",
    "p02_four_parent_publication_r12121",
    "p02_four_parent_runner_r12121",
    "paid_batch_binding_r126",
    "performance_resource_scheduling_r122",
    "policy_update",
    "post_boot_failure_recovery",
    "prelaunch_native_recovery_r12",
    "prior_native_input_qualification_r123",
    "rebaseline_terminals",
    "receipt_reconstruction",
    "recovery_quarantine",
    "repair_p0_registry",
    "repair_selfaudit_registry",
    "research_continuity",
    "resume",
    "resume_readiness",
    "run_regression_matrix",
    "runtime_observation",
    "science_native_grant_r131",
    "scope_batch",
    "scope_contracts",
    "scoped_degree_two_library_parent_r12",
    "scoped_fixed_fiber_mathlib_r12",
    "scoped_four_parent_r12",
    "scoped_l4_cold_map_r123",
    "scoped_l4_read_snapshot_r122",
    "scoped_l4_resource_owner_r126",
    "scoped_leaf_producer_r12",
    "scoped_leaf_producer_r126",
    "scoped_legacy_m1_parent_r12",
    "scoped_legacy_r6_parent_r12",
    "scoped_legacy_regular_parent_r12",
    "scoped_marked_factor_library_r12",
    "scoped_mathlib_import_r12",
    "scoped_ordinary_record_inputs_r122",
    "scoped_original_marked_inputs_r12",
    "scoped_paid_windows_change_bindings_r12",
    "scoped_parent_setup_r12",
    "scoped_parent_union_r12",
    "scoped_publication_parent_inputs_r122",
    "scoped_publication_setup_read_r122",
    "scoped_resource_failure_recovery_r12",
    "scrub_tokens_n02",
    "stdin_query_runner_r12",
    "stop_gate_control",
    "theorem_tree",
    "theorem_tree_leaf",
    "theorem_tree_lineage",
    "truth_snapshot",
    "native_artifact_map",
    "native_paid_map",
    "scoped_paid_l4_context",
    "generation_recovery_policy",
)

RESPONSIBILITIES = {
    'binary_selection_evidence': 'read-only binary selection graph and original observations; recursive parent certificate acceptance remains upper',
    'build_scope_validation': 'actual bounded build admission and prior-certificate disposition; no launch or scheduler mutation',
    'extension_graph_evidence': 'read-only exact extension graph, original declaration and archive evidence; no recursive certificate acceptance',
    'lineage_evidence': 'strict original/current lineage evidence reading, native joins and current mathematical inputs; no certificate recursion or issuance',
    'native_grant_evidence': 'original task, lease, claim, Main grant and signed science identity predicates; no publication recursion or launch',
    'native_module_contract': 'pure exact direct-native module, argv, setup and original reader contracts; no asset or parent provenance',
    'science_ordinary_history_r131': 'read-only original ordinary B1 grant, task source permission, and immutable ownership history; no launch or ledger writes',
    'native_parent_catalog': 'Statically qualify current parent reader implementations and exact recorded input references; recursive provenance stays above',
    'native_publication_state': 'Own finite publication lifetime and guarded assembly through the static union owner; no provenance, native execution or acceptance',
    'native_subject_registry': 'strict read-only signed native source/command registration; no admission or asset acceptance',
    'native_task_evidence': 'original exact Worker source permission and pinned prior-native exclusion policy; no scheduling or publication',
    'ordinary_module_evidence': 'actual original ordinary/owned module evidence with exact Main/Worker/source joins; no direct-native recursive dispatch',
    'original_frontier_evidence': 'read-only original frontier graph and current input evidence; upper composition owns recursive certificate acceptance',
    'prime_shear_evidence': 'read-only original prime-shear and binary-square observations and exact provenance; no recursive certificate acceptance',
    'scoped_native_execution': 'Existing R12 execution unchanged; additionally owns 26 live R126 target/setup/input-map/grant/publication functions and isolated R126 state. No reverse import of R126 producer; no new subprocess execution entry.',
    'scoped_native_runtime': 'Exact versioned source catalogue and source/code identity checks; old V2/V3 and exact former-current V4 retained, V5 distinguishes full R126 tuple plus execution pin.',
    'direct_native_evidence': 'original direct-native waits, Main PASS, publication and hardlink facts; no current mathematical or owner acceptance',
    'native_data_contracts': 'pure typed native profile/schema and recorded-field contracts; no renderer/parser or scheduling',
    'bounded_inspection_source': 'fixed bounded-inspection source rendering with pure wire contract; no output parser',
    'metadata_source': 'fixed metadata source/query rendering and canonical bounded limits; no output parsing or acceptance',
    'negative_source_inputs': 'fixed negative source planning and exact typed inputs; no result parsing or acceptance',
    'bounded_inspection_contract': 'pure exact bounded wire canonicalization, digest, limits and shared errors; no parsers or execution',
    'archived_review_identity': 'read-only original registered reviewer/Main/lease/fence/ACK/slot predicates and bounded historical slot replay; no kernel or asset acceptance',
    'legacy_native_protocol': 'read-only immutable V2 wire grammar, recorded source generations and original grant; no executable producer loading',
    'legacy_native_evidence': 'Original native interval and raw evidence reader; selects an exact recorded V4/V5 vector before unchanged subject/native/wait/stream/resource joins.',
    'strict_evidence_io': 'actual strict historical reference/JSON/file primitives and existing DB connection mode; no route or settlement orchestration',
    'public_evidence_io': 'strict public two-field references, finite JSON and original semantic reader errors; no theorem or review acceptance',
    'protected_math_records': 'actual full-byte protected record readers and exact existing acceptance shapes; no proof replay or certificate issuance',
    'verified_read_window_context': 'the single actual L4 ContextVar and PID/thread/root/closed owner predicate; no handles, cache or execution authority',
    'asset_section9_history_r12': 'read-only authenticated original Section9 archive rows and owner-qualified typed/structural graph reconciliation',
    'asset_section9_owners_r12': 'read-only original physical OLean facet/ABI and theorem-value comparison over fixed authenticated owner inputs',
    'arch2_external_inputs': 'finite external compiler inputs, protected Main row contracts and exact V2 producer identity; no launch or acceptance',
    'arch2_external_production': 'actual admitted external compiler execution using the original native command recorder and input checks',
    'arch2_external_evidence': 'read-only original external command/output evidence and exact Main causal acceptance; no launch or native identity pin',
    'ancestor_query_contract': 'stdlib-only exact ancestor query grammar, versioned rendering and canonical bytes; no evidence acceptance',
    'self0_execution_contract': 'exact existing SELF0 selector and fixed sealed provider identity; no scheduling or proof authority',
    'build_task_scope': 'actual shared finite task shapes and read-only task-row scope; no dispatch or GO authority',
    'build_intent_policy': 'finite current and historical canonical build command and resource contracts; root-build refusal retained',
    'owned_build_authority': 'read-only current original grant, task, lease, ACK and input identity checks; no launch or ledger mutation',
    'build_recovery': 'Main-only original terminal and interrupted-build resource settlement orchestration; no compiler launch',
    'frontier_admission_io': 'strict read-only frontier admission receipts, scoped read snapshots and shared contract codec',
    'stop_gate_state': 'read-only explicit stop markers and pending operator journal predicates; no controller',
    'research_paths': 'shared exact research path and declared-scope guards; no governance or lifecycle',
    'frontier_planning': 'read-only high-level continuation composition over current task eligibility and signed frontier facts',
    'review_run_identity': 'shared read-only participant identity and original review execution window; no review acceptance',
    'negative_review_acceptance': 'read-only exact Main-admitted negative-control review and original participant binding',
    'math_review_intake': 'read-only mathematical review target freeze and task closeout from exact committed L4; no L2 qualification, verdict, producer or issuer',
    'planning_input_paths': 'private planning path/object memo; no ledger, scheduling or acceptance',
    'fresh_artifact': 'artifact/input bindings and original fresh-recipe evidence validation; no native execution; canonical path checks owned by planning_input_paths',
    'owned_native_inputs': 'immutable versioned ordinary input path vectors shared by producer and readers',
    'owned_native_records': 'original native record structures, canonical job identity and read-only ledger joins',
    'owned_job_evidence': 'read-only original resource custody, grant, ACK, waits and Job closure; no execution or mathematical credit',
    'owned_native_evidence': 'original immutable native interval and exact latest Main acceptance join; no current reuse or mathematical credit',
    'maintenance_journal': 'shared maintenance journal and exact policy-replacement codec; no Main controller or authority mutations',
    'architecture_milestones': 'stdlib-only architecture milestone measurements and evidence checks; no DB or scheduling',
    'build_evidence_io': 'stdlib-only bounded strict evidence codec and exclusive filesystem IO',
    'windows_file_identity': 'stdlib-only Windows original-object identity, retained handles and full hashing',
    'task_admission_identity': 'pure canonical maintenance admission identity and producer-consumer shape checks',
    'build_input_guards': 'shared recorded input contracts and native retained object guards; read-only authority consumption',
    'certification_stale_olean': 'bounded isolated source-revision experiment using the production artifact validator; no DB, compiler or acceptance',
    'stage_policy': 'Read committed stage authority and validate exact dispatch/admission task shapes and current certification/science inputs; no task claim or writer',
    'core': 'shared constants, pure helpers, atomic IO, paths',
    'projection_journal': 'Own exact file projection beforeimages, bound receipts, journal terminal transitions and restoration; task SQL remains in task_state',
    'build_request_queue': 'stdlib-only bounded immutable request publication, archive lookup and Main failure evidence',
    'build_request_protocol': 'immutable request codec and archive-aware reader; no submission or SQLite writes',
    'build_resource_native': 'native Windows resource primitives and current original-Popen retained-handle interval validation; no dispatch authority or changes to generic historical observation',
    'status_framing': 'pure status block/history framing',
    'snapshot_tables': 'pure Markdown table rendering and object identity comparison',
    'arch7_history': 'read-only complete V1/V2 engineering authority with frozen reference semantics',
    'measured_original_l4_r123': 'stdlib-only historical V1/V2 negative L4 capture reader; no execution or current authority',
    'program': 'pure versioned literature contracts and read-only task/evidence validation',
    'program_controller': 'Main command composition over existing tasks and transactions',
    'program_completion': 'read-only composition of current exact-target base acceptances',
    'basis_inventory': 'read-only trusted-base source and import inventory',
    'leaf_command_profile': 'pure canonical one-leaf explicit setup command recipe',
    'build_input_manifest': 'complete frozen input selection and authenticated actual import graph joins',
    'leaf_compilation_evidence': 'immutable staged source/output records and Main no-overwrite publication',
    'artifact_import_graph': 'bounded fixed header observation rendering and exact artifact import graph parsing',
    'artifact_header_inputs': 'fixed header data and pinned reader toolchain inputs; no mathematical certification',
    'bounded_metadata': 'fixed bounded elaborated type, axiom and declaration closure codec; no execution or acceptance',
    'certification_negative_inputs': 'fixed work-only negative fixtures and typed bounded reader inputs; never mathematical acceptance',
    'metadata_observer_inputs': 'typed published-leaf metadata data selection and pinned reader inputs; no parent L2',
    'certification_task_contract': 'pure R14 header and single-leaf task shapes; no authority or IO',
    'certification_scope': 'task-bound explicit frontend scope and current command checks; no scheduling authority',
    'basis_replay': 'read-only replay subject, planned command and original result validation; retired direct execution removed',
    'basis_environment': 'read-only binding of Main-observed environment evidence to Broker provenance',
    'basis_semantics': 'semantic dossier completeness and identity checks',
    'basis_evidence': 'scoped basis evidence validation, no proof execution',
    'basis_portfolio': 'read-only asset portfolio and successor packets',
    'architecture_policy': 'Own architecture task classification, proof-route predicates and candidate summaries; no Main command dispatch or task mutation',
    'build_neg_cache': 'standalone negative build-cache helper and frozen historical receipt labels',
    'build_reuse': 'strict current B2 module output provenance; conservative B1 import hint, no side effects',
    'build_runner': 'Execute only Broker-admitted native work through original Job, process, resource and command owners; no dispatch or terminal settlement',
    'db_meta': 'leaf SQLite meta primitives',
    'history_schema': 'immutable build-history SQLite schema and guards',
    'policy': 'policy parsing and capacity policy',
    'store': 'SQLite primitives and schema recovery',
    'build_records': 'Build record identity, immutable request provenance and current request-owner/fence binding; existing queue/cancel writes remain caller-transaction-owned; no native execution or mathematical qualification',
    'leases': 'Own lease/fence/lock records, harness slot reconciliation, authenticated spawn identity and immutable checkpoint adoption; no task command orchestration',
    'task_state': 'Own task plan SQL, claim row state, runtime-preserving updates, dependency state and transaction task beforeimages; no CLI or file projections',
    'worker_protocol': 'three lease-bound Worker message handlers',
    'builds': 'Main build broker and execution policy',
    'build_dispatch': 'Main-only transaction-bounded queue selection, grant and execution dispatch',
    'build_history': 'tracked historical ledger, read-only index and revalidation bridge',
    'build_history_revalidation': 'Main explicit revalidation planning and canonical request queueing; no ledger mutation',
    'literature': 'literature ledger and proof-route semantics',
    'tasks': 'Compose Main task claim/spawn/stale/control commands through task_state and leases; preserve current policy, proof and authority admission gates',
    'transaction_validation': 'Validate transaction records and expected current states through task_state and explicit evidence owners; no Main task command dependency',
    'transactions': 'Compose Main transaction validation, writer commit/rollback and recovery through task SQL and projection owners; preserve complete current L4 acceptance checks',
    'snapshot': 'generated operational views',
    'projections': 'Generate and reconcile state, policy and human_check projections and integrity receipts; preserve the Main process marker for policy regeneration; no task lifecycle, build execution or CLI wiring',
    'surface_audit': 'Main/Worker control-surface audits',
    'seal_bundle': 'immutable seal-bundle assembly and atomic promotion',
    'readiness': 'pure V5 receipt consumer',
    'operations': 'Compose Main operations, handoff/status decisions and architecture applications through actual policy, task state and projection owners',
    'release': 'release snapshot, ticket, FSM and rollback',
    'closeout': 'Main-owned reconciliation and V5 evidence sealing',
    'build_neg_cache_admin': 'Main-only exact-CAS OOM classification repair; no native execution or private CLI',
    'arch7_acceptance': 'Main-only current ARCH7 V2 issuance over independently readable history',
    'certification_service': 'Main shared immutable preparation and real native header authority issuance',
    'certification_observe': 'Main metadata preparation and actual native PASS joins; independent L3 and L4 remain unpaid',
    'certification_negative': 'Main fixed-regression preparation and actual native/refusal joins; no independent review or asset settlement',
    'main_cli': 'Parse and wire Main commands, enforce explicit startup policy and recovery guards, and dispatch to their actual owners',
    'coord': 'thin Main entrypoint',
    'worker': 'thin Worker entrypoint',
    'native_recovery_commands': 'Main-only late/failed native publication commands; original-fact readers stay below current qualification and transactional writers',
    'basis_generation': 'Generation protocol: exact artifact/query inputs, command records and original output validation',
    'arch2_coverage': 'Read-only complete original coverage and current declaration/dependency closure',
    'arch2_collector': 'Finite Broker-bound declaration collector and exact collection request derivation',
    'arch2_direct_coverage': 'Read-only direct coverage proof obligations and original external causal producer checks',
    'arch2_acceptance': 'Main finite ARCH2 acceptance composition; independent original evidence and current asset eligibility',
    'arch2_incremental_coverage': 'Main incremental coverage acceptance against actual original resource records and current asset portfolio',
    'arch2_replay_settlement': 'Full replay protocol: source-bound Broker operation, original evidence and Main-only settlement',
    'archived_review_authority': 'Read-only original reviewer/Main identity and current owned L4 read-window qualification',
    'asset_semantics_v2': 'Semantic certificate input and original review profile validation; separate from proof execution',
    'asset_section9_native_r12': 'Section 9 native evidence and current cumulative mathematical consumer composition',
    'performance_acceptance_r122': 'Main original-performance evidence acceptance with exact mathematical load and permissions',
    'project_state': 'Pure proof-state, executable-frontier and completion-certificate derivation',
    'stamp_derived_stale': 'Derived-view stale marker and scheduling eligibility predicate; no proof authority',
    'certification_parent_inputs': 'Main certified-parent input composition service: reconstruct original certificates/native witnesses and graph data for the existing Main input-authority transaction; no native or mathematical grant',
    'science_registration_inputs': 'Read-only original science registration: signed admission, original paid builds, historical/live owner facts and exact original/current implementation identities; no stage selection, scheduling or ledger writes',
    'science_native_registration_r131': 'Main science registration issuer: stage policy and canonical transaction/event writes around the shared read-only evidence owner; emits exact current V2 writer/reader identity',
    'owned_job_fault_contract': 'fixed controlled-fault source, owner and sampled-budget contracts; no process, grant or ledger authority',
    'owned_job_cold_custody': 'foreground original Main/runner handle custody and existing owner lifecycle hooks; observer has no Job or ledger authority',
    'owned_job_production_backend': 'original retained Windows Job and query/synchronize process-handle primitives; no scheduling or ledger mutation',
    'owned_job_production_protocol': 'bound private Main/runner channel and original-custody ACK/GO state machine; no parallel dispatcher',
    'build_resources': 'bounded resource sampling and receipt decoding under the original workload Job; fixed global reserves and scoped stops',
    'parent_delta_inputs': 'Bound parent selection and exact guarded source/artifact identities; no current-certificate or ledger authority',
    'parent_delta_graph': 'Strict pure incremental wire consumer and root-reachable graph composition; no file or ledger authority',
    'parent_delta_evidence': 'Read-only original incremental kernel evidence under the existing current certificate and producer validators',
    'build_fingerprint': 'Actual build content fingerprints and installed runtime/provider-origin validation; no launch, ledger mutation or terminal settlement',
    'build_terminal': 'Main retained terminal preparation, qualification and original-resource settlement; single preparation capability, no compiler launch',
    'agent_bridge': 'Normalize provider continuation events and evaluate completion claims from read-only frontier and goal state',
    'ancestor_kernel': 'Decode and authenticate finite kernel-ancestor declaration and expression evidence against actual input provenance',
    'antigravity_stop_gate': 'Translate provider stop events into continuation decisions with persisted hook observations',
    'arch2_job_members': 'Observe explicitly owned Windows Job members and launch identities without certifying complete recovery',
    'asset_cumulative_context_r12': 'Reconstruct cumulative mathematical context by joining genuine native and archived conditional-kernel evidence',
    'asset_extension_context_r12': 'Expose the historical extension-context API through existing extension-evidence and lineage owners',
    'asset_math_io': 'Authenticate current native module records and explicitly selected historical parents for mathematical context readers',
    'asset_original_frontier_r12': 'Expose the historical original-frontier API through its evidence and lineage owners',
    'asset_prime_shear_original_r12': 'Expose the historical prime-shear API through its evidence and lineage owners',
    'asset_r0_selection_r12': 'Expose the historical binary-selection API through its evidence and lineage owners',
    'bounded_paid_input_batch_r122': 'Own bounded held-native-input grants and file objects across named synchronous child reads',
    'bounded_paid_input_batch_r126': 'Own live-fenced held-native-input grants and their current Main authority checks',
    'build_observation': 'Bind explicitly selected Main build observations to original process identities and sidecar bytes',
    'cert_scope': 'Generate and verify the named certification source scope and import-closure coverage',
    'coefficient_resource_failure_recovery_r131': 'Settle one identified coefficient B2 resource-stop failure from original authority and current absence evidence',
    'completion_check': 'Main completion command and explicit repair writer over the shared read-only completion evidence',
    'completion_claim_guard': 'Recognize unquoted positive completion claims and distinguish scoped claims and negations',
    'completion_evidence': 'Read-only completion evidence and certificate decisions with exact source, receipt and project-state checks',
    'cumulative_kernel_r12': 'Verify conditional kernel evidence graphs and cutoff consistency without launching proof tools',
    'desktop_window_observer_r125': 'Observe bounded interactive-desktop behavior of two read-only Main controls and their original process identities',
    'execution_mode': 'Journal and reconcile Main execution-mode transitions with worker, native-resource and projection guards',
    'failed_native_artifact_receipt_r12': 'Adopt an already completed broker-refused artifact without creating a build or changing its terminal result',
    'fresh_full_tree': 'Describe and validate the frozen two-phase normal-Lake source tree and its exact derived commands and outputs',
    'frontier_authority': 'Derive and check explicitly authorized Main frontier continuations without changing mathematical contracts',
    'frontier_continuation': 'Read committed admissions and findings to derive eligible continuation and successor plans',
    'full_build_guard_r12': 'Expose build-admission and execution-composition APIs from their explicit owners',
    'generation_recovery': 'Live recovery validation and fingerprints over the immutable policy owner; historical source profiles remain exact.',
    'handoff_validate': 'Check handoff schema, worker identity, task ownership, write scope and mathematical-obligation deltas',
    'interrupted_generation_recovery': 'Capture original process handles and owned raw supervisor evidence for interrupted generation recovery',
    'late_native_execution_r12': 'Validate immutable original native-completion seals without publishing or launching anything',
    'late_native_publication_r12': 'Publish a separately authorized completed native artifact after source, resource and original-row checks',
    'lean_audit': 'Audit Lean declarations, assumptions, binder domains and exact semantic obligations through guarded inspection',
    'lean_inspector': 'Construct frozen-contract witnesses and bounded Lean environment observations with artifact and resource binding',
    'lean_resource_lock': 'Own the native Windows mutex, resource receipts and transition checks shared by execution and heavy verification',
    'light_compute_r128': 'Validate signed read-only diagnostic requests and persist their exact raw terminal observations',
    'main_relay': 'Resume short official Main command sequences from exact task, transaction and event identities',
    'main_turn_gate': 'Read current continuation and resume evidence to decide whether Main may yield the turn',
    'native_job_submission_r127': 'Observe an R126 sample and its current Main status without claiming a durable submission transport',
    'native_supervisor_failure_recovery_r131': 'Account for one sealed supervisor failure and prove current absence without granting native success',
    'ordinary_controller_loss_recovery': 'Release the exact original swept B2 resource only after recorded ancestry and ownership checks',
    'ordinary_incomplete_resource_recovery': 'Settle an ordinary B2 physical-reserve stop as failure from original runner transitions and repeated absence observations',
    'owned_job_controller': 'Own prospective named Windows Job membership, journal and lifetime without Broker or build-state mutation',
    'p02_formal_gate_r1212': 'Check source-level Stage B HAND task contracts, continuations and formal-debt completion requirements',
    'p02_four_parent_publication_r12121': 'Inspect the exact four-parent SELF0 publication inputs and derive its guarded native registration recipe',
    'p02_four_parent_runner_r12121': 'Compose the fixed SELF0 four-parent native execution and Main registration from explicit runtime and source owners',
    'paid_batch_binding_r126': 'Current R126 broker authority/channel; all existing definitions unchanged, one dead import removed.',
    'performance_resource_scheduling_r122': 'Enforce memory, commit, disk and resource-slot admission for native work and heavyweight Main L4 verification',
    'policy_update': 'Journal and recover Main updates of the two research-permission flags and their exact projections',
    'post_boot_failure_recovery': 'Reconcile one ordinary B2 resource failure against a new kernel epoch and current writer absence',
    'prelaunch_native_recovery_r12': 'Recover one original prelaunch failure from sealed observer inputs, current owner and safe idle state',
    'prior_native_input_qualification_r123': 'Check eligibility of two identified original V1 native publications for positive input-custody use',
    'rebaseline_terminals': 'Reassess historical terminal rows through the hardened declaration-audit gates',
    'receipt_reconstruction': 'Reconstruct theorem receipts and independently check source, artifact and certification membership freshness',
    'recovery_quarantine': 'Quarantine stale runtime snapshot rows through the canonical Main ledger connection',
    'repair_p0_registry': 'Apply the historical explicit theorem and literature registry repair mappings',
    'repair_selfaudit_registry': 'Apply the historical self-audit registry repair procedure through declaration-audit evidence',
    'research_continuity': 'Derive advisory document acknowledgments, formal-debt links and authorized engineering continuity observations',
    'resume': 'Maintain task-scoped resume journals and immutable checkpoint identities with exact path ownership',
    'resume_readiness': 'Read current stage, inflight owners and runtime state to produce a fail-closed next-session readiness result',
    'run_regression_matrix': 'Dispatch the historical five-layer regression matrix without providing production completion authority',
    'runtime_observation': 'Borrow original Popen handles to record process identity observations without granting build authorization',
    'science_native_grant_r131': 'Preserve compatibility names for the original science grant contract',
    'scope_batch': 'Select conservative task batches by symmetric read/write path overlap without authorizing claims',
    'scope_contracts': 'Construct and verify root, certification and layered-package source contracts',
    'scoped_degree_two_library_parent_r12': 'Authenticate the five selected LongExactSequence library inputs for one registered child',
    'scoped_fixed_fiber_mathlib_r12': 'Check the fixed-fiber parent-free native context and its paid Mathlib projection',
    'scoped_four_parent_r12': 'Assemble exactly four authenticated direct-import tables through the existing two-parent reader',
    'scoped_l4_cold_map_r123': 'Perform complete cold artifact reads when historical tokens cannot authenticate current files',
    'scoped_l4_read_snapshot_r122': 'Own bounded authenticated read windows and pure-evaluation planning handles; transaction lifetimes remain separate',
    'scoped_l4_resource_owner_r126': 'Keep current Main L4 paid maps bound to a live native transaction resource slot',
    'scoped_leaf_producer_r12': 'Validate and execute the selected non-module native leaf with explicit original-input and grant provenance',
    'scoped_leaf_producer_r126': 'R126 publication/currentness and paid-L4 read orchestration; actual execution/map/target/grant helpers delegate to the source-bound existing execution owner, sharing four ContextVar identities. No R126 process controller clones remain.',
    'scoped_legacy_m1_parent_r12': 'Authenticate the exact historical M1 parent selected by the two coefficient subjects',
    'scoped_legacy_r6_parent_r12': 'Authenticate the original R6 parent and its three exact single-import consumers',
    'scoped_legacy_regular_parent_r12': 'Authenticate the one original regular embedding used by the right-coordinate source',
    'scoped_marked_factor_library_r12': 'Authenticate the one additional Functoriality module of the original marked-factor setup',
    'scoped_mathlib_import_r12': 'Bind the one newly admitted explicit Mathlib import to its paid project parent',
    'scoped_ordinary_record_inputs_r122': 'Retain and authenticate successful original ordinary observations under one current native publication owner',
    'scoped_original_marked_inputs_r12': 'Authenticate the two original multiplier and lower-quotient native inputs and their import graph',
    'scoped_paid_windows_change_bindings_r12': 'Bind local NTFS content to verified CLOSE and change-journal evidence on its actual file handle',
    'scoped_parent_setup_r12': 'Expose the parent catalogue and recursive native-provenance API from their explicit owners',
    'scoped_parent_union_r12': 'Join authentic Lake import tables for exactly two or three paid local parents',
    'scoped_publication_parent_inputs_r122': 'Own live file and namespace proofs for explicitly scoped publication parent inputs',
    'scoped_publication_setup_read_r122': 'Hold and authenticate setup bytes for explicitly scoped historical-publication readers',
    'scoped_resource_failure_recovery_r12': 'Qualify a registered unpublished original B2 resource failure without changing its outcome',
    'scrub_tokens_n02': 'Locate embedded lease tokens and perform the explicitly invoked historical redaction and invalidation operation',
    'stdin_query_runner_r12': 'Supervise bounded stdin queries for the two validated resource-locked Lean callers',
    'stop_gate_control': 'Journal a specifically bound Main override of a historical stop state with exact scope and recovery guards',
    'theorem_tree': 'Parse bounded Lean observations and compute declaration/module dependency, affected-subtree and reuse relations',
    'theorem_tree_leaf': 'Authenticate actual single-module output observations without granting mathematical acceptance',
    'theorem_tree_lineage': 'Reconstruct current mathematical lineage and validate certificate ancestry over immutable historical production',
    'truth_snapshot': 'Render the read-only agent truth projection from the canonical program-completion state',
    'native_artifact_map': 'Actual artifact-map algorithms and distinct generation phase scopes; no upper producer or channel callbacks.',
    'native_paid_map': 'Shared protected paid-input map computation and native source, resource and object joins.',
    'scoped_paid_l4_context': 'Shared paid L4 map and borrowed-input lifetimes with explicit generation policy.',
    'generation_recovery_policy': 'Immutable recovery models, frozen policies and exact original input vectors; no live I/O.',
    "lean_source_index": "Lean declaration model and text index",
    "lean_signature_audit": "Lean premise, conclusion and circularity checks",
    "performance_native_records": "Bounded original native and resource evidence",
    "performance_measurement_evidence": "Historical performance measurement evidence",
}

ALLOWED_IMPORTS = {
    'binary_selection_evidence': {'asset_math_io', 'asset_section9_history_r12', 'asset_section9_owners_r12', 'basis_inventory', 'build_records', 'extension_graph_evidence', 'lineage_evidence', 'original_frontier_evidence', 'theorem_tree'},
    'build_scope_validation': {'basis_inventory', 'basis_portfolio', 'basis_replay', 'build_intent_policy', 'native_subject_registry', 'theorem_tree_lineage'},
    'extension_graph_evidence': {'asset_cumulative_context_r12', 'asset_math_io', 'asset_semantics_v2', 'basis_inventory', 'cumulative_kernel_r12', 'legacy_native_evidence', 'lineage_evidence', 'theorem_tree'},
    'lineage_evidence': {'ancestor_kernel', 'archived_review_authority', 'basis_generation', 'basis_inventory', 'bounded_inspection_contract', 'bounded_inspection_source', 'bounded_metadata', 'build_input_manifest', 'build_resource_native', 'certification_task_contract', 'fresh_artifact', 'fresh_full_tree', 'generation_recovery', 'generation_recovery_policy', 'legacy_native_evidence', 'metadata_observer_inputs', 'owned_native_evidence', 'parent_delta_evidence', 'protected_math_records', 'scoped_native_runtime', 'scoped_publication_setup_read_r122', 'strict_evidence_io', 'theorem_tree', 'verified_read_window_context', 'artifact_header_inputs'},
    'native_grant_evidence': {'build_records', 'build_request_protocol', 'fresh_artifact', 'late_native_execution_r12', 'lean_resource_lock', 'native_module_contract', 'native_subject_registry', 'native_task_evidence', 'strict_evidence_io', 'theorem_tree_leaf'},
    'native_module_contract': {'build_intent_policy', 'fresh_artifact', 'theorem_tree_leaf'},
    'science_ordinary_history_r131': {'build_neg_cache', 'build_records', 'frontier_authority', 'native_subject_registry', 'native_task_evidence', 'owned_native_records', 'scoped_native_runtime', 'stage_policy', 'theorem_tree_leaf'},
    'native_parent_catalog': {'basis_inventory', 'build_intent_policy', 'build_records', 'failed_native_artifact_receipt_r12', 'late_native_execution_r12', 'late_native_publication_r12', 'legacy_native_evidence', 'native_grant_evidence', 'native_module_contract', 'native_publication_state', 'native_subject_registry', 'performance_resource_scheduling_r122', 'science_ordinary_history_r131', 'scoped_degree_two_library_parent_r12', 'scoped_fixed_fiber_mathlib_r12', 'scoped_four_parent_r12', 'scoped_legacy_m1_parent_r12', 'scoped_legacy_r6_parent_r12', 'scoped_legacy_regular_parent_r12', 'scoped_marked_factor_library_r12', 'scoped_mathlib_import_r12', 'scoped_native_runtime', 'scoped_ordinary_record_inputs_r122', 'scoped_original_marked_inputs_r12', 'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'native_publication_state': {'native_module_contract', 'scoped_native_runtime', 'scoped_parent_union_r12', 'scoped_publication_parent_inputs_r122', 'scoped_publication_setup_read_r122', 'theorem_tree_leaf'},
    'native_subject_registry': {'build_intent_policy', 'late_native_execution_r12', 'science_registration_inputs', 'scoped_native_runtime', 'theorem_tree_leaf'},
    'native_task_evidence': {'basis_inventory', 'prior_native_input_qualification_r123', 'scoped_native_runtime', 'strict_evidence_io', 'theorem_tree_leaf'},
    'ordinary_module_evidence': {'basis_inventory', 'build_input_manifest', 'build_intent_policy', 'build_records', 'build_request_protocol', 'leaf_compilation_evidence', 'lean_resource_lock', 'legacy_native_evidence', 'metadata_observer_inputs', 'native_task_evidence', 'owned_native_records', 'strict_evidence_io', 'theorem_tree_leaf'},
    'original_frontier_evidence': {'asset_cumulative_context_r12', 'asset_math_io', 'asset_semantics_v2', 'basis_inventory', 'build_records', 'cumulative_kernel_r12', 'extension_graph_evidence', 'legacy_native_evidence', 'lineage_evidence', 'protected_math_records', 'theorem_tree'},
    'prime_shear_evidence': {'ancestor_kernel', 'asset_section9_history_r12', 'asset_section9_owners_r12', 'basis_inventory', 'binary_selection_evidence', 'build_records', 'extension_graph_evidence', 'lineage_evidence', 'original_frontier_evidence', 'theorem_tree'},
    'scoped_native_execution': {'bounded_paid_input_batch_r126', 'build_evidence_io', 'build_intent_policy', 'build_resource_native', 'build_scope_validation', 'native_artifact_map', 'native_grant_evidence', 'native_paid_map', 'native_parent_catalog', 'native_publication_state', 'science_native_grant_r131', 'scoped_leaf_producer_r12', 'scoped_native_runtime'},
    'scoped_native_runtime': set(),
    'direct_native_evidence': {'build_evidence_io', 'build_intent_policy', 'build_records', 'fresh_artifact', 'legacy_native_evidence', 'owned_native_records', 'theorem_tree_leaf'},
    'native_data_contracts': {'build_input_manifest', 'leaf_command_profile'},
    'bounded_inspection_source': {'bounded_inspection_contract'},
    'metadata_source': {'bounded_inspection_contract', 'build_input_manifest'},
    'negative_source_inputs': {'artifact_header_inputs', 'build_input_manifest', 'metadata_source', 'native_data_contracts'},
    'bounded_inspection_contract': set(),
    'archived_review_identity': {'public_evidence_io', 'review_run_identity'},
    'legacy_native_protocol': {'build_evidence_io', 'build_intent_policy', 'build_resources', 'owned_native_records', 'scoped_native_runtime', 'self0_execution_contract', 'theorem_tree_leaf'},
    'legacy_native_evidence': {'build_evidence_io', 'build_intent_policy', 'build_resources', 'legacy_native_protocol', 'owned_native_records', 'scoped_native_runtime', 'self0_execution_contract', 'theorem_tree_leaf'},
    'strict_evidence_io': set(),
    'public_evidence_io': {'basis_inventory'},
    'protected_math_records': {'basis_inventory', 'cumulative_kernel_r12', 'fresh_artifact', 'public_evidence_io', 'strict_evidence_io', 'verified_read_window_context'},
    'verified_read_window_context': set(),
    'asset_section9_history_r12': {'basis_inventory', 'cumulative_kernel_r12', 'protected_math_records'},
    'asset_section9_owners_r12': {'asset_section9_history_r12', 'protected_math_records', 'strict_evidence_io'},
    'arch2_external_inputs': {'basis_generation', 'basis_inventory', 'build_intent_policy'},
    'arch2_external_production': {'arch2_external_inputs', 'basis_generation', 'basis_inventory'},
    'arch2_external_evidence': {'arch2_external_inputs', 'basis_generation', 'basis_inventory'},
    'ancestor_query_contract': set(),
    'self0_execution_contract': {'scoped_native_runtime', 'theorem_tree_leaf'},
    'build_task_scope': {'build_input_manifest', 'certification_task_contract', 'core', 'leaf_command_profile', 'owned_job_fault_contract', 'store'},
    'build_intent_policy': {'basis_inventory', 'core', 'fresh_artifact', 'fresh_full_tree', 'generation_recovery', 'self0_execution_contract'},
    'owned_build_authority': {'build_evidence_io', 'build_input_guards', 'build_neg_cache', 'build_request_protocol', 'build_task_scope', 'core', 'frontier_authority', 'lean_resource_lock', 'metadata_observer_inputs', 'native_data_contracts', 'owned_job_production_protocol', 'owned_native_inputs', 'owned_native_records', 'store'},
    'build_recovery': {'build_evidence_io', 'build_fingerprint', 'build_intent_policy', 'build_neg_cache', 'build_observation', 'build_records', 'build_request_protocol', 'build_request_queue', 'build_resource_native', 'build_resources', 'build_terminal', 'core', 'fresh_artifact', 'fresh_full_tree', 'generation_recovery', 'interrupted_generation_recovery', 'lean_resource_lock', 'owned_native_records', 'policy', 'store'},
    'frontier_admission_io': {'core', 'task_admission_identity'},
    'stop_gate_state': {'maintenance_journal'},
    'research_paths': {'core'},
    'frontier_planning': {'frontier_admission_io', 'frontier_continuation', 'policy', 'tasks'},
    'review_run_identity': {'basis_inventory'},
    'negative_review_acceptance': {'build_input_manifest', 'certification_negative_inputs', 'certification_task_contract', 'frontier_admission_io', 'review_run_identity', 'task_admission_identity'},
    'math_review_intake': {'asset_semantics_v2', 'basis_inventory', 'certification_task_contract', 'db_meta', 'frontier_admission_io', 'protected_math_records', 'public_evidence_io', 'review_run_identity', 'strict_evidence_io', 'task_admission_identity'},
    'planning_input_paths': {'windows_file_identity'},
    'fresh_artifact': {'planning_input_paths'},
    'owned_native_inputs': {'artifact_header_inputs', 'build_input_manifest', 'build_resources', 'core', 'leaf_command_profile', 'metadata_observer_inputs', 'native_data_contracts', 'owned_job_fault_contract', 'theorem_tree_leaf'},
    'owned_native_records': {'arch2_job_members', 'build_evidence_io', 'build_intent_policy', 'build_resources', 'core', 'lean_resource_lock', 'owned_job_production_protocol'},
    'owned_job_evidence': {'build_evidence_io', 'build_input_guards', 'build_resources', 'metadata_observer_inputs', 'native_data_contracts', 'owned_job_cold_custody', 'owned_job_fault_contract', 'owned_job_production_protocol', 'owned_native_inputs', 'owned_native_records', 'store'},
    'owned_native_evidence': {'build_evidence_io', 'build_input_guards', 'build_input_manifest', 'build_resources', 'metadata_observer_inputs', 'native_data_contracts', 'owned_job_evidence', 'owned_job_production_protocol', 'owned_native_inputs', 'owned_native_records', 'store'},
    'maintenance_journal': {'build_resources', 'policy'},
    'architecture_milestones': set(),
    'build_evidence_io': set(),
    'windows_file_identity': set(),
    'task_admission_identity': set(),
    'build_input_guards': {'artifact_header_inputs', 'build_evidence_io', 'build_input_manifest', 'core', 'leaf_command_profile', 'lean_resource_lock', 'metadata_observer_inputs', 'native_data_contracts', 'negative_source_inputs', 'owned_job_production_protocol', 'owned_native_inputs', 'store', 'windows_file_identity'},
    'certification_stale_olean': {'build_input_manifest', 'leaf_compilation_evidence'},
    'stage_policy': {'arch7_history', 'build_input_manifest', 'build_task_scope', 'certification_task_contract', 'literature', 'maintenance_journal', 'owned_job_fault_contract', 'performance_acceptance_r122', 'store', 'task_admission_identity'},
    'core': set(),
    'projection_journal': {'core'},
    'build_request_queue': set(),
    'build_request_protocol': {'build_request_queue', 'core'},
    'build_resource_native': {"runtime_observation"},
    'status_framing': set(),
    'snapshot_tables': set(),
    'arch7_history': set(),
    'measured_original_l4_r123': set(),
    'program': {'build_reuse'},
    'program_controller': {'core', 'program', 'tasks', 'transactions'},
    'program_completion': {'basis_portfolio', 'completion_evidence', 'literature', 'program', 'program_controller'},
    'basis_inventory': {'bounded_inspection_source', 'build_resources', 'fresh_artifact', 'theorem_tree'},
    'leaf_command_profile': set(),
    'build_input_manifest': {'leaf_command_profile', 'planning_input_paths'},
    'leaf_compilation_evidence': {'build_input_manifest', 'leaf_command_profile'},
    'artifact_import_graph': set(),
    'artifact_header_inputs': {'artifact_import_graph', 'build_input_manifest', 'leaf_command_profile', 'native_data_contracts'},
    'bounded_metadata': {'build_input_manifest', 'metadata_source', 'theorem_tree'},
    'certification_negative_inputs': {'artifact_header_inputs', 'bounded_metadata', 'build_input_manifest', 'negative_source_inputs'},
    'metadata_observer_inputs': {'ancestor_query_contract', 'artifact_header_inputs', 'bounded_metadata', 'build_input_manifest', 'certification_negative_inputs', 'leaf_command_profile', 'leaf_compilation_evidence', 'metadata_source', 'native_data_contracts', 'negative_source_inputs', 'parent_delta_inputs'},
    'certification_task_contract': {'artifact_header_inputs', 'build_input_manifest', 'certification_negative_inputs', 'metadata_observer_inputs', 'native_data_contracts'},
    'certification_scope': {'build_input_manifest', 'build_task_scope', 'certification_task_contract', 'full_build_guard_r12', 'leaf_command_profile', 'p02_four_parent_runner_r12121', 'self0_execution_contract'},
    'basis_replay': {'arch2_external_evidence', 'arch2_external_inputs', 'arch2_external_production', 'arch2_replay_settlement', 'basis_generation', 'basis_inventory', 'fresh_artifact', 'fresh_full_tree', 'theorem_tree'},
    'basis_environment': {'basis_generation', 'basis_inventory', 'basis_replay', 'theorem_tree'},
    'basis_semantics': {'basis_inventory'},
    'basis_evidence': {'asset_semantics_v2', 'basis_environment', 'basis_inventory', 'basis_semantics'},
    'basis_portfolio': {'asset_semantics_v2', 'basis_evidence', 'basis_inventory', 'basis_replay', 'scoped_l4_read_snapshot_r122', 'theorem_tree_lineage'},
    'architecture_policy': {'core', 'policy', 'program'},
    'build_neg_cache': set(),
    'build_reuse': {'lean_resource_lock'},
    'build_runner': {'artifact_header_inputs', 'basis_replay', 'bounded_paid_input_batch_r126', 'build_evidence_io', 'build_input_guards', 'build_input_manifest', 'build_resources', 'build_task_scope', 'certification_scope', 'fresh_artifact', 'fresh_full_tree', 'full_build_guard_r12', 'generation_recovery', 'interrupted_generation_recovery', 'leaf_compilation_evidence', 'metadata_observer_inputs', 'native_data_contracts', 'owned_build_authority', 'owned_job_cold_custody', 'owned_job_fault_contract', 'owned_job_production_backend', 'owned_job_production_protocol', 'owned_native_inputs', 'owned_native_records', 'p02_four_parent_runner_r12121', 'paid_batch_binding_r126', 'science_native_grant_r131', 'scoped_leaf_producer_r126', 'scoped_native_execution', 'scoped_native_runtime', 'scoped_paid_windows_change_bindings_r12', 'self0_execution_contract', 'stage_policy', 'theorem_tree_leaf'},
    'db_meta': set(),
    'history_schema': set(),
    'policy': {'core', 'db_meta'},
    'store': {'build_neg_cache', 'core', 'db_meta', 'history_schema', 'policy'},
    'build_records': {'build_request_protocol', 'core', 'frontier_authority', 'owned_native_records', 'store'},
    'leases': {'core', 'policy', 'resume', 'store'},
    'task_state': {'core', 'leases', 'policy', 'program', 'store'},
    'worker_protocol': {'build_intent_policy', 'build_request_protocol', 'build_request_queue', 'build_task_scope', 'certification_scope', 'certification_task_contract', 'core', 'handoff_validate', 'leases', 'policy', 'store'},
    'builds': {'basis_replay', 'build_fingerprint', 'build_input_guards', 'build_intent_policy', 'build_neg_cache', 'build_records', 'build_request_protocol', 'build_request_queue', 'build_resource_native', 'build_resources', 'build_reuse', 'build_task_scope', 'build_terminal', 'certification_scope', 'core', 'frontier_authority', 'full_build_guard_r12', 'leaf_command_profile', 'leaf_compilation_evidence', 'lean_resource_lock', 'leases', 'native_data_contracts', 'owned_build_authority', 'owned_job_cold_custody', 'owned_job_evidence', 'owned_job_fault_contract', 'owned_native_records', 'p02_four_parent_runner_r12121', 'performance_resource_scheduling_r122', 'policy', 'self0_execution_contract', 'stage_policy', 'store', 'task_state', 'theorem_tree_leaf', 'worker_protocol'},
    'build_dispatch': {'build_fingerprint', 'build_intent_policy', 'build_observation', 'build_recovery', 'build_resources', 'build_runner', 'build_terminal', 'builds', 'owned_job_cold_custody', 'owned_job_fault_contract'},
    'build_history': {'builds', 'core', 'history_schema', 'store'},
    'build_history_revalidation': {'build_history', 'build_intent_policy', 'build_records', 'build_request_protocol', 'builds', 'core', 'store'},
    'literature': {'build_history', 'core', 'policy', 'program', 'store'},
    'tasks': {'architecture_milestones', 'architecture_policy', 'build_fingerprint', 'build_history', 'build_neg_cache', 'build_terminal', 'builds', 'core', 'execution_mode', 'frontier_continuation', 'gates', 'leases', 'literature', 'math_review_intake', 'p02_formal_gate_r1212', 'performance_acceptance_r122', 'policy', 'program', 'projection_journal', 'research_continuity', 'scope_batch', 'stage_policy', 'store', 'task_state', 'worker_protocol'},
    'transaction_validation': {'asset_semantics_v2', 'basis_evidence', 'basis_portfolio', 'certification_task_contract', 'core', 'frontier_authority', 'handoff_validate', 'literature', 'math_review_intake', 'p02_formal_gate_r1212', 'program', 'stage_policy', 'store', 'task_admission_identity', 'task_state'},
    'transactions': {'basis_evidence', 'basis_portfolio', 'build_fingerprint', 'build_resource_native', 'build_terminal', 'core', 'db_meta', 'frontier_authority', 'handoff_validate', 'leases', 'lineage_evidence', 'literature', 'p02_formal_gate_r1212', 'performance_resource_scheduling_r122', 'policy', 'program', 'projection_journal', 'recovery_quarantine', 'scoped_l4_cold_map_r123', 'scoped_l4_read_snapshot_r122', 'scoped_l4_resource_owner_r126', 'scoped_leaf_producer_r12', 'scoped_native_runtime', 'store', 'task_admission_identity', 'task_state', 'tasks', 'transaction_validation'},
    'snapshot': {'architecture_policy', 'builds', 'core', 'policy', 'program', 'snapshot_tables', 'status_framing', 'store', 'tasks'},
    'projections': {'architecture_policy', 'build_resource_native', 'core', 'leases', 'literature', 'policy', 'projection_journal', 'snapshot', 'store', 'task_state', 'transactions', 'readiness'},
    'surface_audit': {'build_dispatch', 'builds', 'operations', 'projections', 'release', 'tasks', 'transactions', 'worker_protocol'},
    'seal_bundle': {'build_history', 'core', 'projections'},
    'readiness': {'core'},
    'operations': {'architecture_policy', 'basis_portfolio', 'builds', 'core', 'leases', 'literature', 'policy', 'program', 'program_controller', 'projections', 'readiness', 'resume_readiness', 'stage_policy', 'store', 'task_state', 'tasks'},
    'release': {'core', 'literature', 'operations', 'policy', 'projections', 'readiness', 'snapshot', 'store', 'tasks', 'transactions'},
    'closeout': {'builds', 'core', 'literature', 'operations', 'policy', 'projections', 'readiness', 'release', 'seal_bundle', 'store', 'surface_audit', 'tasks', 'transactions', 'worker_protocol'},
    'build_neg_cache_admin': {'arch2_acceptance', 'arch2_replay_settlement', 'build_neg_cache', 'build_resources', 'build_terminal', 'builds', 'core'},
    'arch7_acceptance': {'ancestor_kernel', 'arch2_acceptance', 'arch2_replay_settlement', 'arch7_history', 'basis_generation', 'basis_inventory', 'basis_portfolio', 'core', 'theorem_tree_lineage'},
    'certification_service': {'artifact_header_inputs', 'artifact_import_graph', 'build_input_manifest', 'build_reuse', 'build_terminal', 'builds', 'certification_parent_inputs', 'certification_task_contract', 'core', 'full_build_guard_r12', 'literature', 'store'},
    'certification_observe': {'ancestor_kernel', 'ancestor_query_contract', 'bounded_metadata', 'build_input_manifest', 'build_reuse', 'build_terminal', 'builds', 'certification_service', 'certification_task_contract', 'core', 'leaf_compilation_evidence', 'lineage_evidence', 'metadata_observer_inputs', 'parent_delta_evidence', 'parent_delta_inputs', 'store', 'theorem_tree_lineage'},
    'certification_negative': {'build_input_manifest', 'build_request_queue', 'builds', 'certification_negative_inputs', 'certification_observe', 'certification_service', 'certification_stale_olean', 'certification_task_contract', 'core', 'negative_review_acceptance', 'store'},
    'main_cli': {'arch2_acceptance', 'arch2_incremental_coverage', 'arch7_acceptance', 'build_dispatch', 'build_history', 'build_history_revalidation', 'build_neg_cache_admin', 'build_records', 'build_task_scope', 'builds', 'certification_negative', 'closeout', 'coefficient_resource_failure_recovery_r131', 'completion_check', 'core', 'execution_mode', 'full_build_guard_r12', 'late_native_publication_r12', 'literature', 'native_recovery_commands', 'native_supervisor_failure_recovery_r131', 'operations', 'ordinary_controller_loss_recovery', 'ordinary_incomplete_resource_recovery', 'policy_update', 'post_boot_failure_recovery', 'prelaunch_native_recovery_r12', 'program', 'program_completion', 'program_controller', 'projections', 'release', 'stage_policy', 'stop_gate_control', 'tasks', 'transactions', 'worker_protocol', 'build_input_manifest', 'performance_acceptance_r122', 'performance_native_records', 'strict_evidence_io'},
    'coord': {'main_cli'},
    'worker': {'worker_protocol'},
    'native_recovery_commands': {'build_terminal', 'builds', 'core', 'failed_native_artifact_receipt_r12', 'late_native_execution_r12', 'late_native_publication_r12', 'lean_resource_lock', 'native_grant_evidence', 'scoped_leaf_producer_r12', 'store'},
    'basis_generation': {'basis_inventory', 'fresh_artifact', 'fresh_full_tree', 'generation_recovery', 'interrupted_generation_recovery', 'theorem_tree'},
    'arch2_coverage': {'basis_generation', 'basis_inventory', 'fresh_full_tree', 'generation_recovery'},
    'arch2_collector': {'arch2_coverage', 'arch2_external_evidence', 'arch2_external_inputs', 'basis_generation', 'basis_inventory', 'strict_evidence_io', 'theorem_tree'},
    'arch2_direct_coverage': {'arch2_collector', 'arch2_coverage', 'arch2_external_evidence', 'arch2_external_inputs', 'arch2_external_production'},
    'arch2_acceptance': {'arch2_coverage', 'arch2_direct_coverage', 'arch2_replay_settlement', 'asset_semantics_v2', 'basis_portfolio', 'core'},
    'arch2_incremental_coverage': {'arch2_acceptance', 'arch2_replay_settlement', 'asset_semantics_v2', 'basis_inventory', 'basis_portfolio', 'build_neg_cache', 'build_resources', 'build_terminal', 'builds', 'core', 'theorem_tree_lineage'},
    'arch2_replay_settlement': {'arch2_collector', 'basis_generation', 'basis_inventory', 'build_resources', 'core', 'execution_mode', 'lean_resource_lock', 'maintenance_journal', 'stop_gate_state', 'store', 'strict_evidence_io'},
    'archived_review_authority': {'ancestor_kernel', 'archived_review_identity', 'asset_semantics_v2', 'fresh_artifact', 'scoped_leaf_producer_r12', 'verified_read_window_context'},
    'asset_semantics_v2': {'archived_review_identity', 'basis_environment', 'basis_inventory', 'basis_semantics', 'public_evidence_io', 'review_run_identity'},
    'asset_section9_native_r12': {'ancestor_kernel', 'asset_math_io', 'asset_section9_history_r12', 'asset_section9_owners_r12', 'basis_inventory', 'cumulative_kernel_r12', 'lineage_evidence', 'original_frontier_evidence', 'theorem_tree'},
    "performance_acceptance_r122": {"core", "performance_measurement_evidence", "performance_native_records", "scoped_paid_windows_change_bindings_r12", "strict_evidence_io", 'build_input_manifest', 'planning_input_paths', 'scoped_native_runtime'},
    'project_state': set(),
    'stamp_derived_stale': set(),
    'certification_parent_inputs': {'ancestor_query_contract', 'artifact_import_graph', 'asset_semantics_v2', 'build_input_manifest', 'math_review_intake', 'metadata_observer_inputs', 'public_evidence_io', 'strict_evidence_io', 'theorem_tree_lineage'},
    'science_registration_inputs': {'basis_inventory', 'build_intent_policy', 'build_records', 'build_task_scope', 'core', 'scoped_native_runtime', 'task_admission_identity', 'theorem_tree_leaf'},
    'science_native_registration_r131': {'core', 'science_registration_inputs', 'scoped_native_runtime', 'stage_policy', 'store'},
    'owned_job_cold_custody': {'build_evidence_io', 'build_resource_native', 'owned_job_fault_contract', 'owned_job_production_backend', 'owned_job_production_protocol', 'owned_native_records', 'scoped_native_runtime'},
    'owned_job_production_backend': {'arch2_job_members', 'build_resource_native', 'owned_job_controller'},
    'owned_job_production_protocol': {'owned_job_fault_contract', 'owned_job_production_backend'},
    'build_resources': {'build_evidence_io', 'build_resource_native', 'core', 'lean_resource_lock', 'owned_job_fault_contract', 'owned_job_production_backend'},
    'parent_delta_inputs': {'ancestor_query_contract', 'build_input_manifest'},
    'parent_delta_graph': {'ancestor_kernel', 'ancestor_query_contract'},
    'parent_delta_evidence': {'ancestor_kernel', 'ancestor_query_contract', 'build_input_manifest', 'certification_task_contract', 'metadata_observer_inputs', 'parent_delta_graph', 'parent_delta_inputs', 'artifact_header_inputs'},
    'build_fingerprint': {'basis_replay', 'build_intent_policy', 'build_neg_cache', 'build_records', 'build_request_protocol', 'build_runner', 'build_task_scope', 'certification_scope', 'core', 'fresh_artifact', 'fresh_full_tree', 'full_build_guard_r12', 'generation_recovery', 'owned_job_production_protocol', 'p02_four_parent_runner_r12121', 'scoped_native_execution', 'self0_execution_contract'},
    'build_terminal': {'basis_replay', 'build_evidence_io', 'build_fingerprint', 'build_input_guards', 'build_input_manifest', 'build_intent_policy', 'build_neg_cache', 'build_records', 'build_resources', 'core', 'fresh_artifact', 'fresh_full_tree', 'generation_recovery', 'leaf_compilation_evidence', 'lean_resource_lock', 'legacy_native_evidence', 'native_data_contracts', 'native_publication_state', 'owned_job_evidence', 'owned_native_evidence', 'owned_native_records', 'p02_four_parent_runner_r12121', 'scoped_leaf_producer_r12', 'scoped_native_runtime', 'self0_execution_contract', 'store', 'theorem_tree_leaf'},
    'agent_bridge': {'completion_claim_guard', 'frontier_planning', 'program_completion', 'stop_gate_state'},
    'ancestor_kernel': {'ancestor_query_contract', 'build_input_manifest', 'legacy_native_evidence', 'owned_native_evidence'},
    'antigravity_stop_gate': {'agent_bridge', 'completion_evidence', 'frontier_planning', 'program_completion', 'stop_gate_state'},
    'arch2_job_members': set(),
    'asset_cumulative_context_r12': {'asset_math_io', 'asset_semantics_v2', 'basis_inventory', 'cumulative_kernel_r12', 'legacy_native_evidence', 'lineage_evidence', 'protected_math_records', 'theorem_tree'},
    'asset_extension_context_r12': {'extension_graph_evidence', 'theorem_tree_lineage'},
    'asset_math_io': {'basis_inventory', 'build_input_manifest', 'build_intent_policy', 'build_records', 'build_request_protocol', 'fresh_full_tree', 'leaf_compilation_evidence', 'lean_resource_lock', 'legacy_native_evidence', 'metadata_observer_inputs', 'native_task_evidence', 'owned_native_records', 'protected_math_records', 'scoped_leaf_producer_r12'},
    'asset_original_frontier_r12': {'original_frontier_evidence', 'theorem_tree_lineage'},
    'asset_prime_shear_original_r12': {'prime_shear_evidence', 'theorem_tree_lineage'},
    'asset_r0_selection_r12': {'binary_selection_evidence', 'theorem_tree_lineage'},
    'bounded_paid_input_batch_r122': {'build_intent_policy', 'legacy_native_protocol', 'native_artifact_map', 'native_grant_evidence', 'native_paid_map', 'owned_native_records', 'theorem_tree_leaf'},
    'bounded_paid_input_batch_r126': {'build_intent_policy', 'native_artifact_map', 'native_grant_evidence', 'native_paid_map', 'owned_native_records', 'theorem_tree_leaf'},
    'build_observation': {'runtime_observation', 'scoped_native_runtime'},
    'cert_scope': set(),
    'coefficient_resource_failure_recovery_r131': {'build_records', 'build_resource_native', 'build_resources', 'build_runner', 'build_terminal', 'core', 'frontier_authority', 'late_native_publication_r12', 'lean_resource_lock', 'ordinary_controller_loss_recovery', 'owned_native_records', 'science_native_registration_r131', 'science_registration_inputs', 'scoped_leaf_producer_r12', 'store'},
    'completion_check': {'completion_evidence'},
    'completion_claim_guard': set(),
    'completion_evidence': {'architecture_policy', 'lean_audit', 'project_state', 'receipt_reconstruction'},
    'cumulative_kernel_r12': set(),
    'desktop_window_observer_r125': {'build_resources'},
    'execution_mode': {'architecture_policy', 'build_resources', 'core', 'lean_resource_lock', 'policy', 'store'},
    'failed_native_artifact_receipt_r12': {'fresh_artifact', 'late_native_execution_r12', 'late_native_publication_r12', 'legacy_native_evidence', 'native_grant_evidence', 'native_module_contract', 'native_subject_registry', 'owned_native_records', 'scoped_native_runtime', 'theorem_tree_leaf'},
    'fresh_full_tree': {'fresh_artifact', 'generation_recovery_policy'},
    'frontier_authority': {'core', 'frontier_admission_io', 'maintenance_journal', 'policy', 'stop_gate_state', 'store', 'task_admission_identity'},
    'frontier_continuation': {'core', 'frontier_admission_io', 'frontier_authority', 'maintenance_journal', 'policy'},
    'full_build_guard_r12': {'build_scope_validation', 'scoped_native_execution'},
    'generation_recovery': {'fresh_artifact', 'fresh_full_tree', 'generation_recovery_policy', 'lean_resource_lock'},
    'handoff_validate': {'core'},
    'interrupted_generation_recovery': set(),
    'late_native_execution_r12': set(),
    'late_native_publication_r12': {'fresh_artifact', 'late_native_execution_r12', 'lean_resource_lock', 'native_grant_evidence', 'native_module_contract', 'native_subject_registry', 'owned_native_records', 'scoped_native_runtime', 'theorem_tree_leaf'},
    "lean_audit": {"full_build_guard_r12", "lean_inspector", "lean_resource_lock", "lean_signature_audit", "lean_source_index", "stdin_query_runner_r12"},
    "lean_inspector": {"full_build_guard_r12", "lean_resource_lock", "lean_source_index", "stdin_query_runner_r12"},
    'lean_resource_lock': set(),
    'light_compute_r128': set(),
    'main_relay': {'resume_readiness'},
    'main_turn_gate': {'research_continuity', 'resume_readiness'},
    'native_job_submission_r127': {'scoped_paid_windows_change_bindings_r12'},
    'native_supervisor_failure_recovery_r131': {'build_resource_native', 'build_runner', 'build_terminal', 'core', 'late_native_publication_r12', 'lean_resource_lock', 'native_subject_registry', 'ordinary_controller_loss_recovery', 'owned_native_records', 'scoped_leaf_producer_r12', 'store'},
    'ordinary_controller_loss_recovery': {'build_resource_native', 'build_resources', 'build_runner', 'core', 'lean_resource_lock', 'owned_native_records', 'store'},
    'ordinary_incomplete_resource_recovery': {'build_resource_native', 'build_resources', 'build_runner', 'build_terminal', 'core', 'lean_resource_lock', 'owned_native_records', 'scoped_resource_failure_recovery_r12', 'store'},
    'owned_job_controller': {'arch2_job_members', 'build_resource_native'},
    'p02_formal_gate_r1212': {'frontier_authority', 'research_paths', 'stage_policy'},
    'p02_four_parent_publication_r12121': {'asset_math_io', 'build_records', 'fresh_artifact', 'frontier_authority', 'owned_native_records', 'performance_resource_scheduling_r122', 'scoped_leaf_producer_r12', 'scoped_parent_setup_r12', 'stage_policy', 'theorem_tree_leaf'},
    'p02_four_parent_runner_r12121': {'asset_math_io', 'build_records', 'build_resources', 'build_scope_validation', 'core', 'fresh_artifact', 'frontier_authority', 'legacy_native_evidence', 'native_artifact_map', 'native_parent_catalog', 'owned_native_records', 'p02_four_parent_publication_r12121', 'performance_resource_scheduling_r122', 'scoped_four_parent_r12', 'scoped_leaf_producer_r12', 'scoped_native_execution', 'scoped_native_runtime', 'scoped_parent_setup_r12', 'stage_policy', 'store', 'theorem_tree_leaf'},
    'paid_batch_binding_r126': {'bounded_paid_input_batch_r126', 'build_records', 'legacy_native_protocol', 'native_grant_evidence', 'native_paid_map', 'owned_native_records', 'scoped_leaf_producer_r126', 'scoped_native_runtime', 'theorem_tree_leaf'},
    'performance_resource_scheduling_r122': {'build_resources', 'core', 'lean_resource_lock', 'stage_policy'},
    'policy_update': {'build_resource_native', 'build_resources', 'core', 'execution_mode', 'maintenance_journal', 'policy', 'projection_journal', 'projections', 'stage_policy', 'store'},
    'post_boot_failure_recovery': {'build_evidence_io', 'build_resource_native', 'core', 'frontier_authority', 'late_native_publication_r12', 'lean_resource_lock', 'native_grant_evidence', 'owned_native_records', 'science_registration_inputs', 'store'},
    'prelaunch_native_recovery_r12': {'build_records', 'build_resource_native', 'build_runner', 'core', 'late_native_publication_r12', 'lean_resource_lock', 'ordinary_controller_loss_recovery', 'owned_native_records', 'scoped_leaf_producer_r12', 'store'},
    'prior_native_input_qualification_r123': {'fresh_full_tree', 'theorem_tree_leaf'},
    'rebaseline_terminals': {'lean_audit'},
    'receipt_reconstruction': {'cert_scope', 'lean_audit', 'lean_inspector'},
    'recovery_quarantine': {'core', 'store'},
    'repair_p0_registry': set(),
    'repair_selfaudit_registry': {'lean_audit'},
    'research_continuity': {'frontier_continuation', 'literature', 'p02_formal_gate_r1212', 'research_paths'},
    'resume': set(),
    'resume_readiness': {'policy', 'research_continuity', 'stage_policy'},
    'run_regression_matrix': {'lean_inspector'},
    'runtime_observation': set(),
    'science_native_grant_r131': {'native_grant_evidence'},
    'scope_batch': set(),
    'scope_contracts': set(),
    'scoped_degree_two_library_parent_r12': {'native_module_contract', 'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'scoped_fixed_fiber_mathlib_r12': {'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'scoped_four_parent_r12': {'build_intent_policy', 'native_module_contract', 'native_publication_state', 'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'scoped_l4_cold_map_r123': {'core', 'native_artifact_map', 'native_paid_map', 'planning_input_paths', 'scoped_native_runtime', 'scoped_paid_l4_context'},
    'scoped_l4_read_snapshot_r122': {'ancestor_kernel', 'archived_review_authority', 'basis_inventory', 'bounded_paid_input_batch_r122', 'fresh_artifact', 'planning_input_paths', 'scoped_leaf_producer_r12', 'scoped_paid_windows_change_bindings_r12', 'verified_read_window_context'},
    'scoped_l4_resource_owner_r126': {'lean_resource_lock', 'native_artifact_map', 'native_paid_map', 'native_parent_catalog', 'native_publication_state', 'performance_resource_scheduling_r122', 'planning_input_paths', 'scoped_l4_cold_map_r123', 'scoped_native_runtime', 'scoped_paid_l4_context'},
    'scoped_leaf_producer_r12': {'bounded_paid_input_batch_r122', 'build_evidence_io', 'build_intent_policy', 'build_records', 'build_resources', 'core', 'direct_native_evidence', 'fresh_artifact', 'legacy_native_evidence', 'legacy_native_protocol', 'native_artifact_map', 'native_grant_evidence', 'native_module_contract', 'native_paid_map', 'native_parent_catalog', 'native_publication_state', 'native_subject_registry', 'native_task_evidence', 'ordinary_module_evidence', 'owned_native_records', 'performance_resource_scheduling_r122', 'scoped_native_runtime', 'scoped_paid_l4_context', 'strict_evidence_io', 'theorem_tree_leaf'},
    'scoped_leaf_producer_r126': {'build_resources', 'fresh_artifact', 'native_artifact_map', 'native_grant_evidence', 'native_parent_catalog', 'native_publication_state', 'performance_resource_scheduling_r122', 'scoped_leaf_producer_r12', 'scoped_native_execution', 'scoped_native_runtime', 'scoped_paid_l4_context', 'theorem_tree_leaf'},
    'scoped_legacy_m1_parent_r12': {'build_records', 'theorem_tree_leaf'},
    'scoped_legacy_r6_parent_r12': {'build_records', 'theorem_tree_leaf'},
    'scoped_legacy_regular_parent_r12': {'build_records', 'theorem_tree_leaf'},
    'scoped_marked_factor_library_r12': {'basis_inventory', 'build_records', 'fresh_artifact', 'native_grant_evidence', 'native_module_contract', 'owned_native_records', 'scoped_degree_two_library_parent_r12', 'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'scoped_mathlib_import_r12': {'theorem_tree_leaf'},
    'scoped_ordinary_record_inputs_r122': {'build_resources', 'fresh_artifact', 'fresh_full_tree', 'native_publication_state', 'performance_resource_scheduling_r122', 'scoped_native_runtime', 'scoped_paid_windows_change_bindings_r12', 'scoped_publication_setup_read_r122', 'theorem_tree_leaf'},
    'scoped_original_marked_inputs_r12': {'basis_inventory', 'build_records', 'native_publication_state', 'scoped_parent_union_r12', 'theorem_tree_leaf'},
    'scoped_paid_windows_change_bindings_r12': {'build_input_manifest', 'build_records', 'fresh_artifact', 'owned_native_records', 'planning_input_paths', 'theorem_tree_leaf'},
    'scoped_parent_setup_r12': {'native_parent_catalog', 'scoped_leaf_producer_r12'},
    'scoped_parent_union_r12': {'native_module_contract', 'theorem_tree_leaf'},
    'scoped_publication_parent_inputs_r122': {'scoped_native_runtime', 'scoped_publication_setup_read_r122', 'theorem_tree_leaf'},
    'scoped_publication_setup_read_r122': {'scoped_native_runtime', 'scoped_paid_windows_change_bindings_r12', 'theorem_tree_leaf'},
    'scoped_resource_failure_recovery_r12': {'build_records', 'scoped_leaf_producer_r12'},
    'scrub_tokens_n02': set(),
    'stdin_query_runner_r12': {'arch2_job_members', 'build_resources'},
    'stop_gate_control': {'core', 'execution_mode', 'frontier_continuation', 'maintenance_journal', 'policy', 'stop_gate_state', 'store'},
    'theorem_tree': {'bounded_inspection_contract', 'bounded_inspection_source'},
    'theorem_tree_leaf': {'build_request_queue', 'build_resources', 'fresh_full_tree'},
    'theorem_tree_lineage': {'archived_review_authority', 'asset_cumulative_context_r12', 'asset_math_io', 'asset_section9_history_r12', 'asset_section9_native_r12', 'asset_section9_owners_r12', 'asset_semantics_v2', 'basis_generation', 'basis_inventory', 'binary_selection_evidence', 'bounded_metadata', 'build_input_manifest', 'certification_task_contract', 'extension_graph_evidence', 'lineage_evidence', 'math_review_intake', 'metadata_observer_inputs', 'original_frontier_evidence', 'owned_native_evidence', 'parent_delta_evidence', 'parent_delta_inputs', 'prime_shear_evidence', 'protected_math_records', 'public_evidence_io', 'scoped_l4_read_snapshot_r122', 'strict_evidence_io', 'theorem_tree', 'verified_read_window_context'},
    'truth_snapshot': {'program_completion'},
    'native_artifact_map': {'fresh_artifact', 'native_module_contract', 'native_parent_catalog', 'scoped_native_runtime', 'scoped_paid_windows_change_bindings_r12', 'theorem_tree_leaf'},
    'native_paid_map': {'build_resource_native', 'fresh_artifact', 'native_artifact_map', 'native_grant_evidence', 'native_module_contract', 'native_parent_catalog', 'planning_input_paths', 'scoped_native_runtime', 'theorem_tree_leaf'},
    'scoped_paid_l4_context': {'bounded_paid_input_batch_r122', 'bounded_paid_input_batch_r126', 'fresh_artifact', 'native_artifact_map', 'native_grant_evidence', 'native_module_contract', 'native_paid_map', 'native_publication_state', 'performance_resource_scheduling_r122', 'science_native_grant_r131', 'scoped_native_runtime', 'theorem_tree_leaf'},
    'generation_recovery_policy': {'fresh_artifact'},
    "lean_signature_audit": {"lean_source_index"},
    "lean_source_index": set(),
    "performance_measurement_evidence": {"fresh_artifact", "native_subject_registry", "performance_native_records", "strict_evidence_io", "task_admission_identity", 'build_resource_native'},
    "performance_native_records": {"build_evidence_io", "fresh_artifact", "strict_evidence_io", "theorem_tree_leaf", 'build_input_manifest', 'build_resource_native', 'planning_input_paths', 'runtime_observation', 'scoped_native_runtime', 'policy'},
    "owned_job_fault_contract": set(),
}

FORBIDDEN_WORKER_IMPORTS = {
    "build_records",
    "program_controller",
    "program_completion",
    "coord",
    "main_cli",
    "release",
    "readiness",
    "closeout",
    "builds",
    "build_dispatch",
    "basis_replay",
    "tasks",
    "projections",
    "operations",
}

FUNCTION_SIZE_EXCEPTIONS = {
    "operations": {
        "cmd_doctor": "offline diagnostic aggregation across legacy receipts",
        "cmd_thaw_plan": "plan-only candidate projection and semantic audit",
    },
    "release": {
        "cmd_thunder_release": "release action dispatch and fail-closed preconditions",
        "release_fsm_run": "transactional release FSM with rollback receipts",
    },
    "tasks": {
        "cmd_status": "status aggregation across task, build, lease, and projection state",
    },
    "transactions": {
        "cmd_transaction": "transaction journal command and recovery projection",
    },
}

LOCAL_MODULES = set(MODULE_ORDER)

SIZE_BASELINE_REL = Path("docs") / "architecture" / "V5_FINAL_SEAL_BASELINE.json"

# A module above the recommended limit is a reviewed exception, never an
# automatic pass: each entry carries a hard ceiling plus the reason a split is
# not justified.  The seal baseline freezes the exception *names*, so a new
# oversized module fails closed instead of joining this table.
MODULE_SIZE_EXCEPTIONS = {
    "core": {
        "max_LOC": 1800,
        "responsibility": "shared constants, pure helpers, atomic IO, paths",
        "reason": "single zero-dependency leaf; splitting it would force every "
        "consumer to import several modules for the same primitives",
        "reduction": "domain-specific constants migrate to their owner when a "
        "move needs no new dependency",
    },
    "operations": {
        "max_LOC": 1780,
        "responsibility": "Main diagnostics, plan-only candidate audit, state export",
        "reason": "handler bodies are one command each; they are already separated "
        "from storage, policy and projection modules.  V6 adds "
        "policy-regenerate: the sole writer of the generated policy projection",
        "reduction": "none planned; growth requires a new command, not refactoring",
    },
    "builds": {
        "max_LOC": 2400,
        "responsibility": "Main build broker: intent, classification, queue, Lake execution",
        "reason": "one privilege boundary (who may start a build); splitting it would "
        "spread the admission decision across modules",
        "reduction": "none planned this seal",
    },
    "release": {
        "max_LOC": 1900,
        "responsibility": "release snapshot, ticket, FSM, rollback, synthetic rehearsal",
        "reason": "the FSM and its rollback receipts must stay in one transaction scope",
        "reduction": "none planned this seal",
    },
    "tasks": {
        "max_LOC": 2500,
        "responsibility": "task lifecycle, sync, recovery, refill, status",
        "reason": "lifecycle transitions share one state machine and its guards.  "
        "V6 adds the execution-mode claim gates (owner-role resolution, "
        "transition-pending, role compatibility) which guard the same "
        "claim/start/finish transitions and cannot leave this module "
        "without splitting the guard from the transition it protects",
        "reduction": "none planned this seal",
    },
}


def parse_module(path: Path) -> tuple[ast.Module | None, str | None]:
    try:
        return ast.parse(path.read_text(encoding="utf-8")), None
    except (OSError, SyntaxError) as exc:
        return None, f"{type(exc).__name__}:{exc}"


def _module_level_imports(nodes: list[ast.AST]) -> list[ast.AST]:
    """Return imports executed while the module itself is initialized.

    Function and class bodies are deliberately excluded: those imports are
    explicit call-boundary dependencies, not import-time composition edges.
    Control-flow wrappers such as ``try`` and ``if`` remain module-level.
    """
    result: list[ast.AST] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            result.append(node)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    for node in nodes:
        visit(node)
    return result


def _all_imports(tree: ast.Module) -> list[ast.AST]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ]


def _import_root(node: ast.AST) -> str:
    if isinstance(node, ast.Import):
        return node.names[0].name.split(".", 1)[0]
    if isinstance(node, ast.ImportFrom) and node.module:
        return node.module.split(".", 1)[0]
    return ""


def _coordinator_targets(node: ast.AST, local_modules: set[str]) -> set[str]:
    """Recognize flat, relative, and package-qualified sibling imports."""
    if isinstance(node, ast.Import):
        names = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        if node.module in {None, "coordinator", "tools.coordinator"}:
            names = [alias.name for alias in node.names]
        else:
            names = [node.module]
    else:
        return set()
    targets = set()
    for name in names:
        for prefix in ("tools.coordinator.", "coordinator."):
            if name.startswith(prefix):
                name = name[len(prefix):]
                break
        first = name.split(".", 1)[0]
        if first in local_modules:
            targets.add(first)
    return targets


def imports_from(tree: ast.Module, local_modules: set[str] | None = None) -> set[str]:
    known = LOCAL_MODULES if local_modules is None else local_modules
    result: set[str] = set()
    for node in _module_level_imports(tree.body):
        result.update(_coordinator_targets(node, known))
    return result


def deferred_imports_from(tree: ast.Module, local_modules: set[str] | None = None) -> set[str]:
    known = LOCAL_MODULES if local_modules is None else local_modules
    module_level = {id(node) for node in _module_level_imports(tree.body)}
    result: set[str] = set()
    for node in _all_imports(tree):
        if id(node) not in module_level:
            result.update(_coordinator_targets(node, known))
    return result


def has_global_namespace_injection(source: str) -> bool:
    return bool(re.search(r"\bglobals\s*\(\s*\)\s*\.\s*update\s*\(", source))


def has_core_star_import(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "core"
        and any(alias.name == "*" for alias in node.names)
        for node in _all_imports(tree)
    )


def has_dynamic_import(source: str) -> bool:
    # Preserve every original rejection, and also detect real module factories.
    if re.search(r"\bimportlib\b|\bimport_module\s*\(|\b__import__\s*\(", source):
        return True
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    modules, factories = set(), set()
    nodes = tuple(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "types")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "types":
            factories.update(a.asname or a.name for a in node.names if a.name == "ModuleType")

    def factory(expr):
        return (isinstance(expr, ast.Name) and expr.id in factories
                or isinstance(expr, ast.Attribute) and expr.attr == "ModuleType"
                and isinstance(expr.value, ast.Name) and expr.value.id in modules)

    changed = True
    while changed:
        before = (len(modules), len(factories))
        for node in nodes:
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            names = {x.id for x in targets if isinstance(x, ast.Name)}
            if isinstance(value, ast.Name) and value.id in modules:
                modules.update(names)
            if factory(value):
                factories.update(names)
        changed = before != (len(modules), len(factories))
    return any(isinstance(node, ast.Call) and factory(node.func) for node in nodes)


def imports_root(tree: ast.Module, root: str) -> bool:
    return any(_import_root(node) == root for node in _all_imports(tree))


def function_metrics(tree: ast.Module) -> tuple[int, int, list[str]]:
    symbols = 0
    largest = 0
    large_names: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            symbols += 1
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                loc = int(node.end_lineno or node.lineno) - int(node.lineno) + 1
                if loc > largest:
                    largest = loc
                if loc > 150:
                    large_names.append(f"{node.name}:{loc}")
    return symbols, largest, sorted(large_names)


def symbol_references(trees: Iterable[ast.Module]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tree in trees:
        for node in ast.walk(tree):
            name = ""
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                name = node.id
            elif isinstance(node, ast.Attribute):
                name = node.attr
            if name:
                counts[name] = counts.get(name, 0) + 1
    return counts


def unused_import_aliases(tree: ast.Module, references: dict[str, int]) -> list[str]:
    unused: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            aliases = node.names
            for alias in aliases:
                bound = alias.asname or alias.name.split(".", 1)[0]
                if references.get(bound, 0) == 0:
                    unused.append(f"{bound}@{node.lineno}")
        elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                if references.get(bound, 0) == 0:
                    unused.append(f"{bound}@{node.lineno}")
    return sorted(unused)


def undefined_global_names(source: str, filename: str) -> list[str]:
    """Find referenced globals that are neither defined, imported, nor built in.

    ``py_compile`` deliberately permits unresolved globals, so an import purge
    can otherwise turn a valid lifecycle path into a runtime ``NameError``.
    Python's symbol table already resolves nested locals/nonlocals for us; the
    remaining global references must bind in the module namespace.
    """
    try:
        table = symtable.symtable(source, filename, "exec")
    except SyntaxError:
        return []
    tree = ast.parse(source, filename=filename)
    module_definitions: set[str] = set()

    def bind_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            module_definitions.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                bind_target(item)

    def collect_binding(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            module_definitions.add(node.name)
            return
        if isinstance(node, ast.Lambda):
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                module_definitions.add(alias.asname or alias.name.split(".", 1)[0])
            return
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    module_definitions.add(alias.asname or alias.name)
            return
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bind_target(target)
        elif isinstance(node, ast.AnnAssign):
            bind_target(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            bind_target(node.target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    bind_target(item.optional_vars)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            module_definitions.add(str(node.name))
        elif isinstance(node, ast.NamedExpr):
            bind_target(node.target)
        for child in ast.iter_child_nodes(node):
            collect_binding(child)

    for statement in tree.body:
        collect_binding(statement)
    augmented_global_reads: set[str] = {
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
    }

    def direct_scope_nodes(nodes: list[ast.stmt]) -> Iterable[ast.AST]:
        for node in nodes:
            yield node
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                yield from direct_scope_nodes([child])  # type: ignore[list-item]

    for function in (
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        scope_nodes = list(direct_scope_nodes(function.body))
        declared_globals = {
            name
            for node in scope_nodes
            if isinstance(node, ast.Global)
            for name in node.names
        }
        augmented_global_reads.update(
            node.target.id
            for node in scope_nodes
            if isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id in declared_globals
        )
    allowed = set(dir(builtins)) | {
        "__name__", "__file__", "__package__", "__spec__", "__loader__",
        "__cached__", "__annotations__",
    }
    missing: set[str] = set()

    def visit(scope: symtable.SymbolTable) -> None:
        is_module = scope.get_type() == "module"
        for symbol in scope.get_symbols():
            if not symbol.is_referenced():
                continue
            if not is_module and not symbol.is_global():
                continue
            name = symbol.get_name()
            if name not in module_definitions and name not in allowed:
                missing.add(name)
        for child in scope.get_children():
            visit(child)

    visit(table)
    missing.update(
        name
        for name in augmented_global_reads
        if name not in module_definitions and name not in allowed
    )
    return sorted(missing)


def cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    """Return cyclic strongly-connected components using Tarjan's algorithm.

    A component with more than one node is a cycle.  A singleton is reported
    only when it contains a self-edge.  Reporting SCCs avoids both the old
    exponential path walk and its misleading duplicate/partial cycle lists.
    """
    index = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    components: list[list[str]] = []

    def visit(name: str) -> None:
        nonlocal index
        indices[name] = index
        lowlinks[name] = index
        index += 1
        stack.append(name)
        on_stack.add(name)
        for dep in sorted(graph.get(name, [])):
            if dep not in graph:
                continue
            if dep not in indices:
                visit(dep)
                lowlinks[name] = min(lowlinks[name], lowlinks[dep])
            elif dep in on_stack:
                lowlinks[name] = min(lowlinks[name], indices[dep])
        if lowlinks[name] != indices[name]:
            return
        component: list[str] = []
        while stack:
            item = stack.pop()
            on_stack.remove(item)
            component.append(item)
            if item == name:
                break
        component.sort()
        if len(component) > 1 or name in graph.get(name, []):
            components.append(component)

    for name in sorted(graph):
        if name not in indices:
            visit(name)
    return sorted(components)


COMMAND_SURFACE_FILES = {"main_cli.py", "worker_protocol.py"}


def offline_command_surface(root: Path) -> list[str]:
    """Find command registrations outside the Main and Worker parsers.

    A third registration surface is how a retired control plane comes back to
    life, so it is reported as evidence instead of being assumed absent.
    """
    found: list[str] = []
    for path in sorted((Path(root) / "tools").rglob("*.py")):
        if path.name.startswith("test_") or path.name in COMMAND_SURFACE_FILES:
            continue
        if "__pycache__" in path.parts:
            continue
        tree, _error = parse_module(path)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or getattr(node.func, "attr", "") != "add_parser":
                continue
            if not node.args or not isinstance(node.args[0], ast.Constant):
                continue
            found.append(f"{path.relative_to(root).as_posix()}:{node.args[0].value}")
    return found


def size_baseline(path: Path) -> dict[str, Any]:
    """Read the frozen seal baseline; an absent baseline fails the size gates."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def module_size_violations(
    records: dict[str, dict[str, Any]], baseline: dict[str, Any]
) -> list[str]:
    """Fail any over-limit module that is unregistered, unbounded, or newly excepted."""
    limit = 1500
    violations: list[str] = []
    for name, record in sorted(records.items()):
        lines = int(record["LOC"])
        entry = MODULE_SIZE_EXCEPTIONS.get(name)
        if lines <= limit:
            if entry is not None:
                violations.append(f"{name}:stale_exception_at_{lines}LOC")
            continue
        if entry is None:
            violations.append(f"{name}:over_limit_unregistered_at_{lines}LOC")
            continue
        if lines > int(entry["max_LOC"]):
            violations.append(f"{name}:above_ceiling_{lines}>{entry['max_LOC']}")
        if not str(entry.get("reason") or "").strip():
            violations.append(f"{name}:exception_without_reason")
        if not str(entry.get("responsibility") or "").strip():
            violations.append(f"{name}:exception_without_responsibility")
    frozen = set((baseline.get("code") or {}).get("module_size_exception_names") or [])
    if not frozen:
        return sorted(violations + ["baseline:module_exception_names_absent"])
    added = sorted(set(MODULE_SIZE_EXCEPTIONS) - frozen)
    if added:
        violations.append("new_module_exception:" + ",".join(added))
    if len(MODULE_SIZE_EXCEPTIONS) > len(frozen):
        violations.append(f"exception_count_{len(MODULE_SIZE_EXCEPTIONS)}_>{len(frozen)}")
    return sorted(violations)


def function_size_violations(
    gaps: dict[str, list[str]], unknown: dict[str, list[str]], baseline: dict[str, Any]
) -> list[str]:
    """Fail unregistered oversized functions and any growth of the exception ledger."""
    violations: list[str] = []
    for name, items in sorted(gaps.items()):
        violations.append(f"{name}:unregistered_" + ",".join(sorted(items)))
    for name, items in sorted(unknown.items()):
        violations.append(f"{name}:stale_exception_" + ",".join(sorted(items)))
    frozen = {
        str(module): sorted(entries)
        for module, entries in ((baseline.get("code") or {}).get("function_size_exceptions") or {}).items()
    }
    if not frozen:
        return sorted(violations + ["baseline:function_exception_ledger_absent"])
    current = {name: sorted(entries) for name, entries in FUNCTION_SIZE_EXCEPTIONS.items()}
    for name, entries in sorted(current.items()):
        extra = sorted(set(entries) - set(frozen.get(name, [])))
        if extra:
            violations.append(f"{name}:new_function_exception_" + ",".join(extra))
    if sum(len(v) for v in current.values()) > sum(len(v) for v in frozen.values()):
        violations.append("function_exception_count_grew")
    return violations


def main_cli_has_domain_sql(source: str) -> bool:
    return bool(re.search(
        r"\b(?:SELECT\s+[A-Za-z_*]|INSERT\s+INTO\b|UPDATE\s+[A-Za-z_]\w*\s+SET\b|"
        r"DELETE\s+FROM\b|CREATE\s+TABLE\b)", source, re.I
    ))


def readiness_is_pure(tree: ast.Module) -> tuple[bool, list[str]]:
    errors: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = node.module if isinstance(node, ast.ImportFrom) else ""
            names = {alias.name.split(".", 1)[0] for alias in node.names}
            if module in {"store", "coord", "closeout", "release"} or names & {"subprocess"}:
                errors.append(f"forbidden_import:{module or sorted(names)}")
        if isinstance(node, ast.Call):
            called = ""
            if isinstance(node.func, ast.Name):
                called = node.func.id
            elif isinstance(node.func, ast.Attribute):
                called = node.func.attr
            if re.search(r"(?:write|insert|delete|settle|resolve_impact|subprocess)", called, re.I):
                errors.append(f"write_like_call:{called}")
    return not errors, sorted(set(errors))


def _replace_report_bytes(path: Path, raw: bytes) -> None:
    """Publish one generated report object after its complete write."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=path.name + ".", suffix=".tmp", delete=False
        ) as stream:
            pending = Path(stream.name)
            stream.write(raw)
        pending.replace(path)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def _write_modularity_report(root: Path, report: dict[str, Any]) -> None:
    """Keep the decision receipt bounded and bind the complete diagnostic data."""
    raw = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    relative = Path("docs/history/architecture/modularity-objects") / (digest + ".json")
    summary = {
        name: value for name, value in report.items()
        if isinstance(value, (str, bool, int, float, type(None)))
    }
    source = Path(__file__).resolve()
    summary.update(
        schema_version="COORDINATOR_MODULARITY_SUMMARY_V2",
        full_report_schema=report["schema_version"],
        checks=report["checks"],
        module_size_exceptions=report["module_size_exceptions"],
        function_size_exceptions=report["function_size_exceptions"],
        producer={"path": str(source), "sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
        full_report={"path": relative.as_posix(), "bytes": len(raw), "sha256": digest},
    )
    receipt = (json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(receipt) >= 30000:
        raise ValueError("COORDINATOR_MODULARITY_RECEIPT_TOO_LARGE")
    detail = root / relative
    if detail.exists():
        if detail.read_bytes() != raw:
            raise ValueError("COORDINATOR_MODULARITY_OBJECT_MISMATCH")
    else:
        _replace_report_bytes(detail, raw)
    _replace_report_bytes(
        root / "docs/architecture/COORDINATOR_MODULARITY_REPORT.json", receipt
    )


def check(root: Path, *, write_report: bool = True) -> dict[str, Any]:
    root = Path(root).resolve()
    coordinator_dir = root / "tools" / "coordinator"
    records: dict[str, dict[str, Any]] = {}
    graph: dict[str, list[str]] = {}
    deferred_graph: dict[str, list[str]] = {}
    effective_graph: dict[str, list[str]] = {}
    parse_errors: list[str] = []

    discovered = {
        path.stem for path in coordinator_dir.glob("*.py")
        if path.is_file() and not path.name.startswith("test_")
    }
    declared = set(MODULE_ORDER)
    local_modules = discovered | declared
    unregistered_modules = sorted(discovered - declared)
    registry_gaps = {
        name: [field for field, registry in (
            ("MODULE_ORDER", declared), ("ALLOWED_IMPORTS", ALLOWED_IMPORTS),
            ("RESPONSIBILITIES", RESPONSIBILITIES)) if name not in registry]
        for name in sorted(discovered)
        if name not in declared or name not in ALLOWED_IMPORTS or name not in RESPONSIBILITIES
    }
    # Every actual production module enters the graph and size gates, even
    # before its architecture registration has been reviewed. Unregistered
    # modules fail closed; they are never implicitly granted import edges.
    module_names = (*MODULE_ORDER, *sorted(discovered - declared))
    for name in module_names:
        path = coordinator_dir / f"{name}.py"
        if not path.is_file():
            parse_errors.append(f"{name}:MISSING_MODULE_FILE")
            continue
        tree, error = parse_module(path)
        if tree is None:
            parse_errors.append(f"{name}:{error}")
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        symbols, largest, large_names = function_metrics(tree)
        deps = sorted(imports_from(tree, local_modules))
        deferred = sorted(deferred_imports_from(tree, local_modules))
        graph[name] = deps
        deferred_graph[name] = deferred
        effective_graph[name] = sorted(set(deps) | set(deferred))
        records[name] = {
            "module": name,
            "path": path.relative_to(root).as_posix(),
            "LOC": len(source.splitlines()),
            "top_level_symbols": symbols,
            "largest_function_LOC": largest,
            "large_functions_over_150_LOC": large_names,
            "imports": deps,
            "deferred_imports": deferred,
            "imported_by": [],
            "responsibility": RESPONSIBILITIES.get(name, "coordinator module"),
        }

    for name, deps in effective_graph.items():
        for dep in deps:
            if dep in records:
                records[dep]["imported_by"].append(name)
    for record in records.values():
        record["imported_by"] = sorted(set(record["imported_by"]))

    coord_lines = int(records.get("coord", {}).get("LOC", -1))
    worker_lines = int(records.get("worker", {}).get("LOC", -1))
    worker_protocol_deps = set(graph.get("worker_protocol", []))
    worker_entry_deps = set(graph.get("worker", []))
    readiness_path = coordinator_dir / "readiness.py"
    readiness_tree, _ = parse_module(readiness_path)
    readiness_pure, readiness_errors = readiness_is_pure(readiness_tree) if readiness_tree else (False, ["missing_or_unparseable"])
    module_graph_cycles = cycles(graph)
    deferred_graph_cycles = cycles(deferred_graph)
    graph_cycles = cycles(effective_graph)
    directional_violations = {
        name: sorted(set(deps) - ALLOWED_IMPORTS.get(name, set()))
        for name, deps in effective_graph.items()
        if set(deps) - ALLOWED_IMPORTS.get(name, set())
    }
    deferred_edges = {
        name: deps for name, deps in deferred_graph.items() if deps
    }
    active_sources = {
        path.name: path.read_text(encoding="utf-8", errors="replace")
        for path in coordinator_dir.glob("*.py")
        if path.is_file() and path.stem in discovered
    }
    parsed_trees = {
        name: parse_module(coordinator_dir / f"{name}.py")[0]
        for name in records
        if (coordinator_dir / f"{name}.py").is_file()
    }
    reference_trees = [tree for tree in parsed_trees.values() if tree is not None]
    for path in (sorted((root / "tools").glob("check_*.py"))
                 + sorted(coordinator_dir.glob("test_*.py"))
                 + [root / "tools" / "trusted_base.py"]):
        tree, _error = parse_module(path)
        if tree is not None:
            reference_trees.append(tree)
    references = symbol_references(reference_trees)
    unreferenced_functions: dict[str, list[str]] = {}
    unused_imports: dict[str, list[str]] = {}
    undefined_globals: dict[str, list[str]] = {}
    for name, tree in parsed_trees.items():
        if tree is None:
            continue
        dead = [
            f"{node.name}@{node.lineno}"
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name != "main"
            and references.get(node.name, 0) == 0
        ]
        if dead:
            unreferenced_functions[name] = sorted(dead)
        module_unused = unused_import_aliases(tree, references)
        if module_unused:
            unused_imports[name] = module_unused
        missing_names = undefined_global_names(
            active_sources[f"{name}.py"], str(coordinator_dir / f"{name}.py")
        )
        if missing_names:
            undefined_globals[name] = missing_names
    runtime_registry_absent = not (coordinator_dir / "runtime_registry.py").is_file()
    runtime_registry_references_zero = not any(
        "runtime_registry" in source for source in active_sources.values()
    )
    global_namespace_injection_zero = not any(
        has_global_namespace_injection(source) for source in active_sources.values()
    )
    core_star_imports_zero = not any(
        tree is not None and has_core_star_import(tree)
        for tree in parsed_trees.values()
    )
    dynamic_coordinator_imports_zero = not any(
        has_dynamic_import(source) for source in active_sources.values()
    )
    closeout_tree = parsed_trees.get("closeout")
    snapshot_tree = parsed_trees.get("snapshot")
    release_tree = parsed_trees.get("release")
    core_tree = parsed_trees.get("core")
    coord_tree = parsed_trees.get("coord")
    closeout_imports_coord_absent = (
        closeout_tree is not None and not imports_root(closeout_tree, "coord")
    )
    snapshot_imports_coord_absent = (
        snapshot_tree is not None and not imports_root(snapshot_tree, "coord")
    )
    release_imports_closeout_absent = (
        release_tree is not None and not imports_root(release_tree, "closeout")
    )
    closeout_imports_main_cli_absent = (
        closeout_tree is not None and not imports_root(closeout_tree, "main_cli")
    )
    core_local_imports_absent = (
        core_tree is not None and not effective_graph.get("core", [])
    )
    coord_source = active_sources.get("coord.py", "")
    coord_thin_entrypoint = bool(
        coord_tree is not None
        and effective_graph.get("coord", []) == ["main_cli"]
        and coord_lines <= 20
        and "from main_cli import main" in coord_source
        and not any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            for node in coord_tree.body
        )
    )
    size_exception_gaps: dict[str, list[str]] = {}
    size_exception_unknown: dict[str, list[str]] = {}
    for record in records.values():
        large_names = {
            str(item).split(":", 1)[0]
            for item in record["large_functions_over_150_LOC"]
        }
        registered = set(FUNCTION_SIZE_EXCEPTIONS.get(record["module"], {}))
        if large_names - registered:
            size_exception_gaps[record["module"]] = sorted(large_names - registered)
        if registered - large_names:
            size_exception_unknown[record["module"]] = sorted(registered - large_names)
    baseline = size_baseline(root / SIZE_BASELINE_REL)
    module_violations = module_size_violations(records, baseline)
    function_violations = function_size_violations(
        size_exception_gaps, size_exception_unknown, baseline
    )
    extra_surface = offline_command_surface(root)
    hidden_surface = [item for item in extra_surface if item.startswith("tools/coordinator/")]
    top_level_edges = sum(len(deps) for deps in graph.values())
    deferred_edge_total = sum(len(deps) for deps in deferred_graph.values())
    combined_edges = sum(len(deps) for deps in effective_graph.values())
    report: dict[str, Any] = {
        "schema_version": "COORDINATOR_MODULARITY_REPORT_V1",
        "root": str(root),
        "modules": [records[name] for name in sorted(records)],
        "module_count": len(records),
        "discovered_module_count": len(discovered),
        "registered_module_count": len(discovered & declared),
        "unregistered_modules": unregistered_modules,
        "module_registry_gaps": registry_gaps,
        "total_coordinator_LOC": sum(int(record["LOC"]) for record in records.values()),
        "coord_LOC": coord_lines,
        "worker_LOC": worker_lines,
        "coord_LOC_limit": 200,
        "worker_LOC_limit": 200,
        "function_recommended_limit": 150,
        "function_size_exceptions": FUNCTION_SIZE_EXCEPTIONS,
        "module_recommended_limit": 1500,
        "module_size_exceptions": MODULE_SIZE_EXCEPTIONS,
        "module_size_violations": module_violations,
        "function_size_violations": function_violations,
        "size_baseline_present": bool(baseline),
        "function_size_exception_gaps": size_exception_gaps,
        "function_size_exception_unknown": size_exception_unknown,
        "import_graph": {name: graph[name] for name in sorted(graph)},
        "module_level_import_cycles": module_graph_cycles,
        "import_cycles": graph_cycles,
        "deferred_import_graph": {
            name: deferred_graph[name] for name in sorted(deferred_graph)
        },
        "deferred_import_cycles": deferred_graph_cycles,
        "deferred_import_edges": deferred_edges,
        "effective_import_graph": {
            name: effective_graph[name] for name in sorted(effective_graph)
        },
        "directional_import_violations": directional_violations,
        "unreferenced_top_level_functions": unreferenced_functions,
        "unused_import_aliases": unused_imports,
        "undefined_global_names": undefined_globals,
        "parse_errors": parse_errors,
        "checks": {
            "all_production_modules_registered": not registry_gaps,
            "coord_le_200": 0 <= coord_lines <= 200,
            "worker_le_200": 0 <= worker_lines <= 200,
            "worker_imports_coord_absent": "coord" not in worker_entry_deps,
            "worker_protocol_imports_main_absent": not (worker_protocol_deps & FORBIDDEN_WORKER_IMPORTS),
            "import_cycles_zero": not graph_cycles and not parse_errors,
            "deferred_imports_zero": not deferred_edges,
            "directional_imports_valid": not directional_violations,
            "dead_code_surface_zero": (
                not unreferenced_functions and not unused_imports and not undefined_globals
            ),
            "coord_is_thin_entrypoint": coord_thin_entrypoint,
            "core_local_imports_absent": core_local_imports_absent,
            "runtime_registry_absent": runtime_registry_absent,
            "runtime_registry_references_zero": runtime_registry_references_zero,
            "global_namespace_injection_zero": global_namespace_injection_zero,
            "core_star_imports_zero": core_star_imports_zero,
            "dynamic_coordinator_imports_zero": dynamic_coordinator_imports_zero,
            "closeout_imports_coord_absent": closeout_imports_coord_absent,
            "snapshot_imports_coord_absent": snapshot_imports_coord_absent,
            "release_imports_closeout_absent": release_imports_closeout_absent,
            "closeout_imports_main_cli_absent": closeout_imports_main_cli_absent,
            "main_cli_contains_no_domain_sql": not main_cli_has_domain_sql(
                (coordinator_dir / "main_cli.py").read_text(encoding="utf-8", errors="replace")
            ) if (coordinator_dir / "main_cli.py").is_file() else False,
            "readiness_pure": readiness_pure,
            "function_size_exception_registry_complete": not size_exception_gaps and not size_exception_unknown,
            "module_size_gate": not module_violations,
            "function_size_gate": not function_violations,
            "no_hidden_command_surface": not hidden_surface,
            "modularity_boundaries": (
                0 <= coord_lines <= 200
                and 0 <= worker_lines <= 200
                and not module_violations
                and not function_violations
                and not hidden_surface
                and "coord" not in worker_entry_deps
                and not (worker_protocol_deps & FORBIDDEN_WORKER_IMPORTS)
                and not graph_cycles
                and not deferred_edges
                and not directional_violations
                and not unreferenced_functions
                and not unused_imports
                and not undefined_globals
                and not parse_errors
                and not registry_gaps
                and runtime_registry_absent
                and runtime_registry_references_zero
                and global_namespace_injection_zero
                and core_star_imports_zero
                and dynamic_coordinator_imports_zero
                and closeout_imports_coord_absent
                and snapshot_imports_coord_absent
                and release_imports_closeout_absent
                and closeout_imports_main_cli_absent
                and core_local_imports_absent
                and coord_thin_entrypoint
            ),
        },
        "readiness_purity_errors": readiness_errors,
        "strict_status": "PASS",
    }
    if not all(report["checks"].values()):
        report["strict_status"] = "FAIL"
    report["UNREGISTERED_MODULE_COUNT"] = len(unregistered_modules)
    report["COORDINATOR_IMPORT_CYCLES"] = len(graph_cycles)
    report["FULL_DEPENDENCY_SCC_COUNT"] = len(graph_cycles)
    report["TOP_LEVEL_IMPORT_EDGES"] = top_level_edges
    report["DEFERRED_IMPORT_EDGE_TOTAL"] = deferred_edge_total
    report["FULL_IMPORT_EDGES"] = combined_edges
    report["COORDINATOR_DEFERRED_INTERNAL_IMPORTS"] = deferred_edge_total
    report["ADMIN_OFFLINE_COMMAND_COUNT"] = len(extra_surface)
    report["HIDDEN_COMMAND_SURFACE_COUNT"] = len(hidden_surface)
    report["HIDDEN_COMMAND_SURFACE"] = hidden_surface[:10]
    worker_tree = parsed_trees.get("worker_protocol")
    report["WORKER_COMMAND_COUNT"] = sum(
        1
        for node in (ast.walk(worker_tree) if worker_tree is not None else [])
        if isinstance(node, ast.Call)
        and getattr(node.func, "attr", "") == "add_parser"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    )
    report["MODULE_SIZE_GATE"] = "PASS" if not module_violations else "FAIL"
    report["MODULE_SIZE_EXCEPTION_COUNT"] = len(MODULE_SIZE_EXCEPTIONS)
    report["FUNCTION_SIZE_GATE"] = "PASS" if not function_violations else "FAIL"
    report["FUNCTION_SIZE_EXCEPTION_COUNT"] = sum(
        len(entries) for entries in FUNCTION_SIZE_EXCEPTIONS.values()
    )
    report["WORKER_IMPORTS_MAIN_CONTROL"] = int(bool(worker_protocol_deps & FORBIDDEN_WORKER_IMPORTS) or "coord" in worker_entry_deps)
    report["MODULARITY_BOUNDARIES"] = "PASS" if report["checks"]["modularity_boundaries"] else "FAIL"
    if write_report:
        _write_modularity_report(root, report)
    return report


def compact_report(report: dict[str, Any]) -> str:
    """Render the stable V2 scalar and named-SCC measurement codec."""
    metrics = {
        key: report[key] for key in (
            "FULL_DEPENDENCY_SCC_COUNT", "COORDINATOR_DEFERRED_INTERNAL_IMPORTS",
            "UNREGISTERED_MODULE_COUNT", "HIDDEN_COMMAND_SURFACE_COUNT",
            "WORKER_IMPORTS_MAIN_CONTROL", "MODULE_SIZE_GATE", "FUNCTION_SIZE_GATE",
            "MODULARITY_BOUNDARIES",
        )
    }
    full = report["import_cycles"]
    deferred = report["deferred_import_cycles"]
    names = sorted({name for component in full for name in component})
    indices = {name: index for index, name in enumerate(names)}
    partition = {
        "modules": names,
        "full": sorted(sorted(indices[name] for name in part) for part in full),
        "deferred": sorted(sorted(indices[name] for name in part) for part in deferred),
    }
    metrics.update(
        SCC_PARTITION=json.dumps(partition, sort_keys=True, separators=(",", ":")),
        CYCLIC_MODULE_TOTAL=sum(map(len, full)),
        LARGEST_SCC_SIZE=max(map(len, full), default=0),
        CYCLIC_RELATION_PAIRS=sum(len(part) ** 2 for part in full),
        DEFERRED_CYCLIC_RELATION_PAIRS=sum(len(part) ** 2 for part in deferred),
        DEFERRED_IMPORT_CYCLES=len(deferred),
        DIRECTIONAL_IMPORT_VIOLATIONS=len(report["directional_import_violations"]),
        UNREFERENCED_TOP_LEVEL_FUNCTIONS=sum(map(len, report["unreferenced_top_level_functions"].values())),
        UNUSED_IMPORT_ALIASES=sum(map(len, report["unused_import_aliases"].values())),
        UNDEFINED_GLOBAL_NAMES=sum(map(len, report["undefined_global_names"].values())),
        PARSE_ERROR_COUNT=len(report["parse_errors"]),
        COORDINATOR_MODULARITY_REPORT=report["strict_status"],
    )
    for out, key in {
        "RUNTIME_REGISTRY_ABSENT": "runtime_registry_absent",
        "GLOBAL_NAMESPACE_INJECTION": "global_namespace_injection_zero",
        "CORE_STAR_IMPORTS": "core_star_imports_zero",
        "DYNAMIC_COORDINATOR_IMPORTS": "dynamic_coordinator_imports_zero",
        "CLOSEOUT_IMPORTS_COORD": "closeout_imports_coord_absent",
        "SNAPSHOT_IMPORTS_COORD": "snapshot_imports_coord_absent",
    }.items():
        metrics[out] = "PASS" if report["checks"][key] else "FAIL"
    return "\n".join(
        str(key) + "=" + str(value) for key, value in sorted(metrics.items())
    ) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description='check coordinator V5 module boundaries and size metrics')
    parser.add_argument('--root', default='.')
    parser.add_argument('--no-write', action='store_true')
    args = parser.parse_args()
    report = check(Path(args.root), write_report=not args.no_write)
    print(compact_report(report), end='')
    print(f"PRODUCTION_MODULE_COUNT={report['discovered_module_count']}")
    print(f"REGISTERED_MODULE_COUNT={report['registered_module_count']}")
    for name in report['unregistered_modules'][:10]:
        print('UNREGISTERED_MODULE=' + name)
    print(f"COORDINATOR_IMPORT_CYCLES={report['COORDINATOR_IMPORT_CYCLES']}")
    print(f"TOP_LEVEL_IMPORT_EDGES={report['TOP_LEVEL_IMPORT_EDGES']}")
    print(f"DEFERRED_IMPORT_EDGES={report['DEFERRED_IMPORT_EDGE_TOTAL']}")
    print(f"FULL_IMPORT_EDGES={report['FULL_IMPORT_EDGES']}")
    print(f"MODULE_SIZE_EXCEPTION_COUNT={report['MODULE_SIZE_EXCEPTION_COUNT']}")
    print(f"FUNCTION_SIZE_EXCEPTION_COUNT={report['FUNCTION_SIZE_EXCEPTION_COUNT']}")
    print(f"WORKER_COMMAND_COUNT={report['WORKER_COMMAND_COUNT']}")
    print(f"ADMIN_OFFLINE_COMMAND_COUNT={report['ADMIN_OFFLINE_COMMAND_COUNT']}")
    for item in report['HIDDEN_COMMAND_SURFACE']:
        print('HIDDEN_COMMAND_SURFACE=' + item)
    for violation in report['module_size_violations'][:10]:
        print('MODULE_SIZE_VIOLATION=' + violation)
    for violation in report['function_size_violations'][:10]:
        print('FUNCTION_SIZE_VIOLATION=' + violation)
    failed_checks = sorted((name for name, passed in report['checks'].items() if not passed))
    if failed_checks:
        print('FAILED_CHECK_TOTAL=' + str(len(failed_checks)))
        for name in failed_checks[:10]:
            print('FAILED_CHECK=' + name)
    return 0 if report['strict_status'] == 'PASS' else 1


if __name__ == "__main__":
    raise SystemExit(main())
