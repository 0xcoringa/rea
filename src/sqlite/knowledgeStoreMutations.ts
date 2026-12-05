import type { DatabaseSync } from "node:sqlite";
import { digestCanonicalValue } from "../domain/canonicalDigest.js";
import type {
  AnalysisError,
  AnalysisErrorOptions,
} from "../domain/analysisErrorBase.js";
import { AnalysisOutputError } from "../domain/analysisErrorCore.js";
import {
  experimentRunSchema,
  type ExperimentRun,
} from "../domain/knowledge/experiment.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationKind,
} from "../domain/knowledge/portableAnnotation.js";
import {
  sessionRecordSchema,
  type SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { err, ok, type Result } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  CURRENT_KNOWLEDGE_SCHEMA_VERSION,
  ensureKnowledgeSchema,
  KnowledgeSchemaError,
} from "./knowledgeSchema.js";
import { projectExperimentToGraphWithWriter } from "./knowledgeExperimentGraph.js";
import {
  projectModuleInstanceToGraph,
  projectModuleToGraph,
  writeGraphProjectionInTx,
} from "./knowledgeGraphProjection.js";
import { requireSqliteModule } from "./sqliteCapability.js";

export interface OpenSqliteProjectOptions {
  readonly dbPath: string;
  readonly projectId: string;
  readonly reaPackageVersion: string;
  readonly primaryTargetSha256?: string | null;
  readonly nowUtc?: string;
  readonly busyTimeoutMs?: number;
  readonly sqliteLoader?: () => Promise<unknown>;
}

export const sqliteDialect = (operation: string) => ({
  providerId: "sqlite",
  operation,
  unclassified: (cause: unknown, details: AnalysisErrorOptions) =>
    new ProviderAdapterError("sqlite", operation, {
      ...details,
      cause,
      userMessage: `SQLite knowledge store operation '${operation}' failed: ${errorMessage(cause)}`,
    }),
});

export const openSqliteKnowledgeDatabase = async (
  options: OpenSqliteProjectOptions,
): Promise<Result<DatabaseSync, AnalysisError>> => {
  const sqlite = await requireSqliteModule(
    "open_investigation_project",
    options.sqliteLoader === undefined
      ? undefined
      : { loader: options.sqliteLoader },
  );
  if (!sqlite.ok) return sqlite;

  let db: DatabaseSync | undefined;
  try {
    db = new sqlite.value.DatabaseSync(options.dbPath);
    initializeKnowledgeDatabase(db, options);
    return ok(db);
  } catch (cause: unknown) {
    try {
      db?.close();
    } catch {
      // Preserve original open/migration failure.
    }
    if (cause instanceof KnowledgeSchemaError)
      return err(
        new AnalysisOutputError("open_investigation_project", cause.message, {
          cause,
        }),
      );
    return err(
      classifyProviderFailure(
        cause,
        sqliteDialect("open_investigation_project"),
      ),
    );
  }
};

export const initializeKnowledgeDatabase = (
  db: DatabaseSync,
  options: {
    readonly projectId: string;
    readonly reaPackageVersion: string;
    readonly primaryTargetSha256?: string | null;
    readonly nowUtc?: string;
    readonly busyTimeoutMs?: number;
  },
): void => {
  const timeout = options.busyTimeoutMs ?? 5000;
  db.exec(`PRAGMA busy_timeout = ${String(timeout)};`);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = NORMAL;");
  db.exec("PRAGMA foreign_keys = ON;");

  const nowUtc = options.nowUtc ?? new Date().toISOString();
  ensureKnowledgeSchema(db, nowUtc);
  db.prepare(
    `INSERT OR IGNORE INTO project_meta (
      id, schema_version, project_id, created_at_monotonic_ms, created_at_utc,
      primary_target_sha256, rea_package_version, notes
    ) VALUES (1, ?, ?, ?, ?, ?, ?, NULL)`,
  ).run(
    CURRENT_KNOWLEDGE_SCHEMA_VERSION,
    options.projectId,
    0,
    nowUtc,
    options.primaryTargetSha256 ?? null,
    options.reaPackageVersion,
  );
};

export const startSessionInDb = (
  db: DatabaseSync,
  session: SessionRecord,
): SessionRecord => {
  const validated = sessionRecordSchema.parse(session);
  db.prepare(
    `INSERT INTO sessions (
      session_id, started_at_utc, closed_at_utc, adapter, target_sha256,
      provider_id, provider_version, profile_digest, owner_pid,
      owner_process_start_token, lease_heartbeat_utc, lease_ttl_ms, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    validated.session_id,
    validated.started_at_utc,
    validated.closed_at_utc,
    validated.adapter,
    validated.target_sha256,
    validated.provider_id,
    validated.provider_version,
    validated.profile_digest,
    validated.owner_pid,
    validated.owner_process_start_token,
    validated.lease_heartbeat_utc,
    validated.lease_ttl_ms,
    validated.status,
  );
  return validated;
};

export const upsertModuleInTx = (
  db: DatabaseSync,
  module: ModuleIdentity,
  firstSeenSessionId: string,
): void => {
  db.prepare(
    `INSERT INTO modules (
      module_sha256, role, name, format, architecture, declared_image_base,
      size_of_image, sections_json, first_seen_session_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(module_sha256) DO UPDATE SET
      sections_json = COALESCE(excluded.sections_json, modules.sections_json)`,
  ).run(
    module.module_sha256,
    module.role,
    module.name,
    module.format,
    module.architecture,
    module.declared_image_base,
    module.size_of_image,
    module.sections === undefined ? null : JSON.stringify(module.sections),
    firstSeenSessionId,
  );
  projectModuleToGraph(db, module);
};

export const recordModuleInstanceInTx = (
  db: DatabaseSync,
  instance: ModuleInstance,
): void => {
  db.prepare(
    `INSERT INTO module_instances (
      instance_id, module_sha256, session_id, pid, base_address, mapped_size,
      load_sequence, loaded_at_monotonic_ms, unloaded_at_monotonic_ms,
      lifecycle_state, hash_status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(instance_id) DO UPDATE SET
      unloaded_at_monotonic_ms = excluded.unloaded_at_monotonic_ms,
      lifecycle_state = excluded.lifecycle_state`,
  ).run(
    instance.instance_id,
    instance.module_sha256,
    instance.session_id,
    instance.pid,
    instance.base_address,
    instance.mapped_size,
    instance.load_sequence,
    instance.loaded_at_monotonic_ms,
    instance.unloaded_at_monotonic_ms,
    instance.lifecycle_state,
    instance.hash_status,
  );
  projectModuleInstanceToGraph(db, instance);
};

export const saveExperimentInDb = (
  db: DatabaseSync,
  experiment: ExperimentRun,
): void => {
  const validated = experimentRunSchema.parse(experiment);
  if (validated.status === "planned") {
    const existingRow = db
      .prepare("SELECT canonical_json FROM experiments WHERE experiment_id = ?")
      .get(validated.experiment_id) as
      | { readonly canonical_json: string }
      | undefined;
    if (existingRow !== undefined) {
      const existing = experimentRunSchema.parse(
        JSON.parse(existingRow.canonical_json),
      );
      if (existing.status !== "planned") {
        throw new Error(
          `canonical_state_conflict: cannot overwrite experiment '${validated.experiment_id}' in status '${existing.status}' with planned experiment`,
        );
      }
      if (
        digestCanonicalValue(existing, "ExperimentRun") !==
        digestCanonicalValue(validated, "ExperimentRun")
      ) {
        throw new Error(
          `canonical_state_conflict: planned experiment '${validated.experiment_id}' has divergent canonical content`,
        );
      }
    }
  }
  db.prepare(
    `INSERT INTO experiments (
      experiment_id, hypothesis_id, session_id, probe_kind, operation,
      status, contradiction_detected, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(experiment_id) DO UPDATE SET
      status = excluded.status,
      contradiction_detected = excluded.contradiction_detected,
      canonical_json = excluded.canonical_json`,
  ).run(
    validated.experiment_id,
    validated.hypothesis_id,
    validated.session_id,
    validated.probe_kind,
    validated.operation,
    validated.status,
    validated.contradiction_detected ? 1 : 0,
    JSON.stringify(validated),
  );
  projectExperimentToGraphWithWriter(db, validated, writeGraphProjectionInTx);
};

export const listPortableAnnotationsFromDb = (
  db: DatabaseSync,
  filters: {
    readonly module_sha256: string;
    readonly rva?: string;
    readonly kind?: PortableAnnotationKind;
  },
): readonly PortableAnnotation[] => {
  const clauses = ["module_sha256 = ?"];
  const params: string[] = [filters.module_sha256];
  if (filters.rva !== undefined) {
    clauses.push("rva = ?");
    params.push(filters.rva);
  }
  if (filters.kind !== undefined) {
    clauses.push("kind = ?");
    params.push(filters.kind);
  }
  const rows = db
    .prepare(
      `SELECT canonical_json FROM portable_annotations WHERE ${clauses.join(" AND ")} ORDER BY rva ASC`,
    )
    .all(...params) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) => JSON.parse(r.canonical_json) as PortableAnnotation);
};
