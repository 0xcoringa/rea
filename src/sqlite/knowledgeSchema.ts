import type { DatabaseSync } from "node:sqlite";

export const CURRENT_KNOWLEDGE_SCHEMA_VERSION = 1;

const SCHEMA_V1_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at_utc TEXT NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  schema_version INTEGER NOT NULL,
  project_id TEXT NOT NULL,
  created_at_monotonic_ms INTEGER NOT NULL,
  created_at_utc TEXT NOT NULL,
  primary_target_sha256 TEXT NULL,
  rea_package_version TEXT NOT NULL,
  notes TEXT NULL,
  graph_revision INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  started_at_utc TEXT NOT NULL,
  closed_at_utc TEXT NULL,
  adapter TEXT NOT NULL,
  target_sha256 TEXT NULL,
  provider_id TEXT NULL,
  provider_version TEXT NULL,
  profile_digest TEXT NULL,
  owner_pid INTEGER NOT NULL,
  owner_process_start_token TEXT NOT NULL,
  lease_heartbeat_utc TEXT NOT NULL,
  lease_ttl_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'closed', 'interrupted'))
);

CREATE TABLE IF NOT EXISTS modules (
  module_sha256 TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  name TEXT NOT NULL,
  format TEXT NOT NULL,
  architecture TEXT NOT NULL,
  declared_image_base TEXT NOT NULL,
  size_of_image INTEGER NOT NULL,
  sections_json TEXT NULL,
  first_seen_session_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS module_instances (
  instance_id TEXT PRIMARY KEY,
  module_sha256 TEXT NOT NULL REFERENCES modules(module_sha256),
  session_id TEXT NOT NULL REFERENCES sessions(session_id),
  pid INTEGER NOT NULL,
  base_address TEXT NOT NULL,
  mapped_size INTEGER NOT NULL,
  load_sequence INTEGER NULL,
  loaded_at_monotonic_ms INTEGER NULL,
  unloaded_at_monotonic_ms INTEGER NULL,
  lifecycle_state TEXT NOT NULL,
  hash_status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_records (
  evidence_id TEXT PRIMARY KEY,
  evidence_format INTEGER NOT NULL,
  session_id TEXT NOT NULL,
  subject_kind TEXT NOT NULL,
  target_sha256 TEXT NULL,
  module_sha256 TEXT NULL,
  provider_id TEXT NOT NULL,
  predicate_type TEXT NOT NULL,
  operation TEXT NOT NULL,
  confidence TEXT NOT NULL,
  authority TEXT NOT NULL,
  epistemic_tier TEXT NOT NULL,
  scope_digest TEXT NULL,
  canonical_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_links (
  source_evidence_id TEXT NOT NULL,
  target_evidence_id TEXT NOT NULL,
  link_role TEXT NOT NULL,
  PRIMARY KEY (source_evidence_id, target_evidence_id, link_role)
);

CREATE TABLE IF NOT EXISTS unknown_revisions (
  unknown_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  previous_revision_digest TEXT NULL,
  revision_digest TEXT NOT NULL,
  scope_digest TEXT NULL,
  status TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  PRIMARY KEY (unknown_id, revision)
);

CREATE TABLE IF NOT EXISTS unknown_heads (
  unknown_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL,
  revision_digest TEXT NOT NULL,
  scope_digest TEXT NULL,
  status TEXT NOT NULL,
  canonical_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS unknown_resolution_bindings (
  unknown_id TEXT PRIMARY KEY REFERENCES unknown_heads(unknown_id),
  revision INTEGER NOT NULL,
  valid INTEGER NOT NULL,
  verification_mode TEXT NOT NULL,
  semantic_binding_status TEXT NOT NULL,
  computational_truth_verified INTEGER NOT NULL,
  predicate_kind TEXT NULL,
  bound_evidence_ids_json TEXT NOT NULL,
  bound_entities_json TEXT NOT NULL,
  rationale TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypotheses (
  hypothesis_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL,
  previous_revision_digest TEXT NULL,
  revision_digest TEXT NOT NULL,
  target_sha256 TEXT NOT NULL,
  module_sha256 TEXT NULL,
  statement TEXT NOT NULL,
  status TEXT NOT NULL,
  epistemic_tier TEXT NOT NULL CHECK (epistemic_tier = 'hypothesis'),
  canonical_json TEXT NOT NULL,
  session_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypothesis_revisions (
  hypothesis_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  previous_revision_digest TEXT NULL,
  revision_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  changed_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  session_id TEXT NOT NULL,
  recorded_at_utc TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  PRIMARY KEY (hypothesis_id, revision)
);

CREATE TABLE IF NOT EXISTS experiments (
  experiment_id TEXT PRIMARY KEY,
  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
  session_id TEXT NOT NULL,
  probe_kind TEXT NOT NULL,
  operation TEXT NOT NULL,
  status TEXT NOT NULL,
  contradiction_detected INTEGER NOT NULL,
  canonical_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS portable_annotations (
  annotation_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL,
  previous_revision_digest TEXT NULL,
  revision_digest TEXT NOT NULL,
  module_sha256 TEXT NOT NULL,
  rva TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  epistemic_tier TEXT NOT NULL CHECK (epistemic_tier = 'analyst_annotation'),
  canonical_json TEXT NOT NULL,
  session_id TEXT NOT NULL,
  updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS portable_annotation_revisions (
  annotation_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  previous_revision_digest TEXT NULL,
  revision_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT NOT NULL,
  session_id TEXT NOT NULL,
  recorded_at_utc TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  PRIMARY KEY (annotation_id, revision)
);

CREATE TABLE IF NOT EXISTS graph_nodes (
  node_id TEXT PRIMARY KEY,
  node_type TEXT NOT NULL,
  module_sha256 TEXT NULL,
  rva_or_offset TEXT NULL,
  label TEXT NOT NULL,
  epistemic_tier TEXT NOT NULL,
  canonical_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_edges (
  edge_id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL,
  target_node_id TEXT NOT NULL,
  edge_type TEXT NOT NULL,
  epistemic_tier TEXT NOT NULL,
  confidence TEXT NOT NULL,
  weight_or_count INTEGER NOT NULL,
  session_id TEXT NOT NULL,
  canonical_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS static_projection_cache (
  module_sha256 TEXT NOT NULL,
  provider_id TEXT NOT NULL,
  provider_version TEXT NOT NULL,
  engine_version TEXT NOT NULL,
  profile_digest TEXT NOT NULL,
  operation TEXT NOT NULL,
  parameters_digest TEXT NOT NULL,
  result_format_version INTEGER NOT NULL,
  evidence_id TEXT NOT NULL,
  result_json TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  PRIMARY KEY (
    module_sha256,
    provider_id,
    provider_version,
    engine_version,
    profile_digest,
    operation,
    parameters_digest,
    result_format_version
  )
);

CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status, lease_heartbeat_utc);
CREATE INDEX IF NOT EXISTS idx_module_instances_lookup ON module_instances(session_id, pid, base_address);
CREATE INDEX IF NOT EXISTS idx_module_instances_module ON module_instances(module_sha256);
CREATE INDEX IF NOT EXISTS idx_evidence_target ON evidence_records(target_sha256);
CREATE INDEX IF NOT EXISTS idx_evidence_module ON evidence_records(module_sha256);
CREATE INDEX IF NOT EXISTS idx_evidence_op ON evidence_records(operation, epistemic_tier);
CREATE INDEX IF NOT EXISTS idx_unknown_heads_scope ON unknown_heads(scope_digest, status);
CREATE INDEX IF NOT EXISTS idx_hypotheses_target ON hypotheses(target_sha256, module_sha256, status);
CREATE INDEX IF NOT EXISTS idx_experiments_hypothesis ON experiments(hypothesis_id, session_id);
CREATE INDEX IF NOT EXISTS idx_annotations_coord ON portable_annotations(module_sha256, rva, kind);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_filter ON graph_nodes(module_sha256, node_type, epistemic_tier);
CREATE INDEX IF NOT EXISTS idx_graph_edges_source ON graph_edges(source_node_id, edge_type, epistemic_tier);
CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target_node_id, edge_type, epistemic_tier);
`;

const REQUIRED_V1_TABLES = [
  "schema_migrations",
  "project_meta",
  "sessions",
  "modules",
  "module_instances",
  "evidence_records",
  "evidence_links",
  "unknown_revisions",
  "unknown_heads",
  "unknown_resolution_bindings",
  "hypotheses",
  "hypothesis_revisions",
  "experiments",
  "portable_annotations",
  "portable_annotation_revisions",
  "graph_nodes",
  "graph_edges",
  "static_projection_cache",
] as const;

export type SchemaMigrationErrorKind =
  | "unsupported_future_schema"
  | "corrupted_schema";

export class KnowledgeSchemaError extends Error {
  readonly _tag = "KnowledgeSchemaError";
  constructor(
    readonly kind: SchemaMigrationErrorKind,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "KnowledgeSchemaError";
  }
}

const readUserVersion = (db: DatabaseSync): number => {
  const row = db.prepare("PRAGMA user_version").get() as
    | { readonly user_version?: unknown }
    | undefined;
  return typeof row?.user_version === "number" ? row.user_version : 0;
};

const verifySchemaIntegrity = (db: DatabaseSync): void => {
  const check = db.prepare("PRAGMA quick_check").get() as
    | { readonly quick_check?: unknown }
    | undefined;
  if (check?.quick_check !== "ok")
    throw new KnowledgeSchemaError(
      "corrupted_schema",
      `SQLite quick_check failed: ${String(check?.quick_check ?? "unknown")}`,
    );
  const existingRows = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
    .all() as { readonly name: string }[];
  const existing = new Set(existingRows.map((row) => row.name));
  for (const table of REQUIRED_V1_TABLES)
    if (!existing.has(table))
      throw new KnowledgeSchemaError(
        "corrupted_schema",
        `Required knowledge table '${table}' is missing at schema version ${String(CURRENT_KNOWLEDGE_SCHEMA_VERSION)}`,
      );
};

/** Apply forward schema migrations atomically and verify structural integrity. */
export const ensureKnowledgeSchema = (
  db: DatabaseSync,
  nowUtc: string,
): number => {
  const version = readUserVersion(db);
  if (version > CURRENT_KNOWLEDGE_SCHEMA_VERSION)
    throw new KnowledgeSchemaError(
      "unsupported_future_schema",
      `Database schema version ${String(version)} is newer than supported version ${String(CURRENT_KNOWLEDGE_SCHEMA_VERSION)}`,
    );

  if (version === 0) {
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(SCHEMA_V1_SQL);
      db.prepare(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at_utc, description) VALUES (?, ?, ?)",
      ).run(1, nowUtc, "Initial Knowledge Engine schema v1");
      db.exec(
        `PRAGMA user_version = ${String(CURRENT_KNOWLEDGE_SCHEMA_VERSION)}`,
      );
      db.exec("COMMIT");
    } catch (cause: unknown) {
      db.exec("ROLLBACK");
      throw cause;
    }
  }

  verifySchemaIntegrity(db);
  const metaColumns = db
    .prepare("PRAGMA table_info(project_meta)")
    .all() as unknown as readonly { readonly name: string }[];
  if (!metaColumns.some((c) => c.name === "graph_revision")) {
    db.exec(
      "ALTER TABLE project_meta ADD COLUMN graph_revision INTEGER NOT NULL DEFAULT 0",
    );
  }
  return CURRENT_KNOWLEDGE_SCHEMA_VERSION;
};
