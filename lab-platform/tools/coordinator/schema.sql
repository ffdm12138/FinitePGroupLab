-- Coordinator MACHINE STATE (雷霆 6.2). Not a git source of truth.
-- Applied by coord.py on connect (IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY,
  parent_id TEXT NOT NULL DEFAULT '',
  lane TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'READY',
  priority INTEGER NOT NULL DEFAULT 5,
  route_key TEXT NOT NULL DEFAULT '',
  depends_on TEXT NOT NULL DEFAULT '[]',
  blocker TEXT NOT NULL DEFAULT '',
  reopen_token TEXT NOT NULL DEFAULT '',
  read_set TEXT NOT NULL DEFAULT '[]',
  write_set TEXT NOT NULL DEFAULT '[]',
  deliverable TEXT NOT NULL DEFAULT '',
  acceptance TEXT NOT NULL DEFAULT '',
  owner_run_id TEXT NOT NULL DEFAULT '',
  claimed_at TEXT NOT NULL DEFAULT '',
  heartbeat TEXT NOT NULL DEFAULT '',
  build_class TEXT NOT NULL DEFAULT 'B1',
  promotion_candidate TEXT NOT NULL DEFAULT 'NO',
  next_on_success TEXT NOT NULL DEFAULT '',
  next_on_failure TEXT NOT NULL DEFAULT '',
  session_label TEXT NOT NULL DEFAULT '',
  requires_proof_route INTEGER NOT NULL DEFAULT -1,
  owner_role TEXT NOT NULL DEFAULT '',
  value_basis TEXT NOT NULL DEFAULT '',
  value_ref TEXT NOT NULL DEFAULT '',
  jsonl_raw TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS leases (
  path TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  exclusive INTEGER NOT NULL DEFAULT 1,
  acquired_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builds (
  build_id TEXT PRIMARY KEY,
  class TEXT NOT NULL,
  cost INTEGER NOT NULL,
  state TEXT NOT NULL,
  target_key TEXT NOT NULL,
  cmd TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  tokens INTEGER NOT NULL DEFAULT 0,
  exclusive INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT '',
  join_of TEXT NOT NULL DEFAULT '',
  pid INTEGER,
  exit_code INTEGER,
  dispatch_value TEXT NOT NULL DEFAULT '',
  weight TEXT NOT NULL DEFAULT 'LIGHT',
  content_key TEXT NOT NULL DEFAULT '',
  content_fingerprint TEXT NOT NULL DEFAULT '',
  plane TEXT NOT NULL DEFAULT 'BUILD',
  command_origin TEXT NOT NULL DEFAULT 'MAIN_CANONICAL_BUILDER',
  build_kind TEXT NOT NULL DEFAULT '',
  validated_target TEXT NOT NULL DEFAULT '',
  command_template_version TEXT NOT NULL DEFAULT '',
  source_request_id TEXT NOT NULL DEFAULT '',
  source_request_sha256 TEXT NOT NULL DEFAULT '',
  source_fingerprint TEXT NOT NULL DEFAULT '',
  request_path TEXT NOT NULL DEFAULT '',
  worker_id TEXT NOT NULL DEFAULT '',
  lease_id TEXT NOT NULL DEFAULT '',
  expected_artifact TEXT NOT NULL DEFAULT '',
  provenance_status TEXT NOT NULL DEFAULT '',
  resource_class TEXT NOT NULL DEFAULT '',
  policy_version TEXT NOT NULL DEFAULT '',
  scheduling_policy TEXT NOT NULL DEFAULT '',
  intent_key TEXT NOT NULL DEFAULT '',
  historical_predecessor_id TEXT NOT NULL DEFAULT '',
  revalidation_reason TEXT NOT NULL DEFAULT '',
  trigger_type TEXT NOT NULL DEFAULT '',
  checkpoint_ref TEXT NOT NULL DEFAULT '',
  admission_status TEXT NOT NULL DEFAULT 'ACCEPTED',
  refusal_reason TEXT NOT NULL DEFAULT ''
);

-- Canonical history lives in docs/history/builds/*.jsonl.  These tables are
-- immutable query projections; triggers are installed by history_schema.py.
CREATE TABLE IF NOT EXISTS historical_builds (
  build_id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  content_fingerprint TEXT NOT NULL DEFAULT '',
  join_of TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '',
  migration_batch_id TEXT NOT NULL,
  original_row_sha256 TEXT NOT NULL,
  migrated_row_sha256 TEXT NOT NULL,
  record_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS historical_build_events (
  event_id INTEGER PRIMARY KEY,
  build_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  ts TEXT NOT NULL,
  migration_batch_id TEXT NOT NULL,
  original_row_sha256 TEXT NOT NULL,
  migrated_row_sha256 TEXT NOT NULL,
  record_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS historical_build_migrations (
  migration_batch_id TEXT PRIMARY KEY,
  migrated_at TEXT NOT NULL,
  source_schema_version TEXT NOT NULL,
  source_database_sha256 TEXT NOT NULL,
  build_count INTEGER NOT NULL,
  event_count INTEGER NOT NULL,
  manifest_sha256 TEXT NOT NULL
);

-- A worker lease is distinct from a write-path lease.  The raw bearer token
-- is never persisted; only its SHA-256 digest is stored here.
-- fencing_generation: B03 takeover fence; a newer attempt raises the task
-- fence and permanently invalidates older leases/handoffs.
CREATE TABLE IF NOT EXISTS worker_leases (
  lease_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  worker_id TEXT NOT NULL,
  lease_token_sha256 TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'ACTIVE',
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_heartbeat TEXT NOT NULL DEFAULT '',
  invalidated_at TEXT NOT NULL DEFAULT '',
  invalidation_reason TEXT NOT NULL DEFAULT '',
  fencing_generation INTEGER NOT NULL DEFAULT 0,
  attempt_id TEXT NOT NULL DEFAULT '',
  progress_watermark TEXT NOT NULL DEFAULT '',
  independent_renewals INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_worker_leases_task ON worker_leases(task_id, state);
CREATE INDEX IF NOT EXISTS idx_worker_leases_run ON worker_leases(run_id, state);

-- Per-task takeover fence (B03).  Main-only writer; workers observe via lease.
CREATE TABLE IF NOT EXISTS task_fencing (
  task_id TEXT PRIMARY KEY,
  fencing_generation INTEGER NOT NULL DEFAULT 0,
  current_attempt_id TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT ''
);

-- Main-only idempotency/provenance ledger for immutable worker build requests.
CREATE TABLE IF NOT EXISTS build_request_ingestions (
  request_id TEXT PRIMARY KEY,
  request_sha256 TEXT NOT NULL,
  request_path TEXT NOT NULL,
  build_id TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'INGESTED'
);
CREATE INDEX IF NOT EXISTS idx_build_request_ingestions_build ON build_request_ingestions(build_id);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Append-only agent/coordinator event log. Snapshot compactifies into Markdown views.
-- Optional per-run mirror: .coord/events/{run_id}.jsonl (gitignored; not a second DB).
CREATE TABLE IF NOT EXISTS events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event_type TEXT NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  build_id TEXT NOT NULL DEFAULT '',
  agent TEXT NOT NULL DEFAULT '',
  object_id TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '{}'
);

-- Watch tags: jsonl `watch: ["MetaCyc.Aut"]` and/or sqlite seeds. Do not rewrite AutM2 cards.
CREATE TABLE IF NOT EXISTS watches (
  watch_id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_run_id TEXT NOT NULL DEFAULT '',
  owner_task_id TEXT NOT NULL DEFAULT '',
  tag TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Inbox rows created when OBJECT_UPSERT / TASK_DONE / BUILD_PASS tags hit a watch.
CREATE TABLE IF NOT EXISTS inbox (
  inbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  owner_run_id TEXT NOT NULL DEFAULT '',
  owner_task_id TEXT NOT NULL DEFAULT '',
  event_id INTEGER NOT NULL,
  event_type TEXT NOT NULL DEFAULT '',
  tag TEXT NOT NULL DEFAULT '',
  acked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);
CREATE INDEX IF NOT EXISTS idx_tasks_run ON tasks(owner_run_id);
CREATE INDEX IF NOT EXISTS idx_builds_state ON builds(state);
CREATE INDEX IF NOT EXISTS idx_builds_tkey ON builds(target_key, state);
CREATE INDEX IF NOT EXISTS idx_leases_task ON leases(task_id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_watches_owner_tag
  ON watches(owner_run_id, owner_task_id, tag);
CREATE INDEX IF NOT EXISTS idx_inbox_owner_run ON inbox(owner_run_id, acked);
CREATE INDEX IF NOT EXISTS idx_inbox_owner_task ON inbox(owner_task_id, acked);
CREATE UNIQUE INDEX IF NOT EXISTS idx_inbox_event_owner
  ON inbox(event_id, owner_run_id, owner_task_id, tag);

-- Stable literature-scout admission.  The first admission is persistent:
-- priority changes cannot rotate the two identities allowed for an UNKNOWN
-- claim.  Rows are historical until the claim leaves UNKNOWN.
CREATE TABLE IF NOT EXISTS literature_scout_admissions (
  claim_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  admitted_at TEXT NOT NULL,
  PRIMARY KEY (claim_id, task_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_lit_scout_admission_task
  ON literature_scout_admissions(claim_id, task_id);
CREATE INDEX IF NOT EXISTS idx_lit_scout_admission_claim
  ON literature_scout_admissions(claim_id, admitted_at, task_id);

-- Layer ③: global worker slot leases (primary occupancy fact). HELD count ≤ MAX_ACTIVE_WORKERS.
CREATE TABLE IF NOT EXISTS agent_slots (
  slot_id TEXT PRIMARY KEY,
  holder TEXT NOT NULL DEFAULT '',
  parent_slot_id TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'worker',
  task_id TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'HELD',
  claimed_at TEXT NOT NULL DEFAULT '',
  heartbeat TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_slots_state ON agent_slots(state);

-- M06: identity-level spawn binding (task + attempt + host actor).
CREATE TABLE IF NOT EXISTS spawn_outbox (
  outbox_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  slot_id TEXT NOT NULL,
  host_actor_id TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'PENDING',
  created_at TEXT NOT NULL,
  acked_at TEXT NOT NULL DEFAULT '',
  ack_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_spawn_outbox_task ON spawn_outbox(task_id, state);

-- SOURCE→CORE promotion FSM. coord.py promote refuses unless all six are true.
CREATE TABLE IF NOT EXISTS object_gates (
  object_id TEXT PRIMARY KEY,
  source_check INTEGER NOT NULL DEFAULT 0,
  semantic_check INTEGER NOT NULL DEFAULT 0,
  counterexample_check INTEGER NOT NULL DEFAULT 0,
  kernel INTEGER NOT NULL DEFAULT 0,
  dependency_closed INTEGER NOT NULL DEFAULT 0,
  provenance INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT ''
);
