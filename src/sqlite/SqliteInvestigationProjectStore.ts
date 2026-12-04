import type { DatabaseSync } from "node:sqlite";
import {
  AnalysisError,
  type AnalysisErrorOptions,
} from "../domain/analysisErrorBase.js";
import {
  AnalysisInputError,
  AnalysisOutputError,
} from "../domain/analysisErrorCore.js";
import { parseEvidence, type Evidence } from "../domain/evidence.js";
import {
  parseEvidenceBundle,
  type EvidenceBundle,
} from "../domain/evidenceBundle.js";
import type { ExperimentRun } from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
} from "../domain/knowledge/hypothesis.js";
import type {
  KnowledgeGraphEdge,
  KnowledgeGraphNode,
  KnowledgeGraphPage,
  KnowledgeGraphQuery,
} from "../domain/knowledge/knowledgeGraph.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationKind,
  PortableAnnotationRevision,
} from "../domain/knowledge/portableAnnotation.js";
import {
  parseProjectArchive,
  type ProjectMeta,
  type ReaInvestigationProjectArchive,
  type SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import type { SemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";
import type { StaticProjectionCacheKey } from "../domain/knowledge/staticProjectionCacheKey.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import {
  residualUnknownSchema,
  type ResidualUnknown,
} from "../domain/residualUnknown.js";
import { err, ok, type Result } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";
import type {
  InvestigationProjectStorePort,
  ReconcileStaleSessionsResult,
  StaticProjectionCacheEntry,
} from "../ports/InvestigationProjectStorePort.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  buildEvidenceBundleFromDb,
  exportProjectArchiveFromDb,
  importProjectArchiveInTx,
  writeEvidenceInTx,
  writeUnknownInTx,
} from "./knowledgeArchiveTransfer.js";
import {
  rebuildGraphProjectionFromCanonical,
  writeGraphProjectionInTx,
} from "./knowledgeGraphProjection.js";
import { KnowledgeSchemaError } from "./knowledgeSchema.js";
import {
  initializeKnowledgeDatabase,
  listPortableAnnotationsFromDb,
  recordModuleInstanceInTx,
  saveExperimentInDb,
  startSessionInDb,
  upsertModuleInTx,
} from "./knowledgeStoreMutations.js";
import {
  getStaticProjectionCacheFromDb,
  getUnknownBindingFromDb,
  importEvidenceBundleInTx,
  listKnownModuleSha256sFromDb,
  listModuleInstancesFromDb,
  putStaticProjectionCacheInDb,
  queryGraphFromDb,
  readProjectMetaFromDb,
  reconcileStaleSessionsInTx,
  saveHypothesisRevisionInTx,
  savePortableAnnotationRevisionInTx,
  toSessionRow,
} from "./knowledgeStoreQueries.js";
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

const sqliteDialect = (operation: string) => ({
  providerId: "sqlite",
  operation,
  unclassified: (cause: unknown, details: AnalysisErrorOptions) =>
    new ProviderAdapterError("sqlite", operation, {
      ...details,
      cause,
      userMessage: `SQLite knowledge store operation '${operation}' failed: ${errorMessage(cause)}`,
    }),
});

/**
 * Durable SQLite WAL implementation of `InvestigationProjectStorePort`.
 * Canonical specialized tables remain the source of truth while `graph_nodes`
 * and `graph_edges` are updated synchronously inside the same transaction.
 */
export class SqliteInvestigationProjectStore implements InvestigationProjectStorePort {
  #closed = false;

  constructor(private readonly db: DatabaseSync) {}

  static async open(
    options: OpenSqliteProjectOptions,
  ): Promise<Result<SqliteInvestigationProjectStore, AnalysisError>> {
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
      return ok(new SqliteInvestigationProjectStore(db));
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
  }

  #guardOpen<T>(operation: string, fn: () => T): Result<T, AnalysisError> {
    if (this.#closed)
      return err(
        classifyProviderFailure(
          new Error("SqliteInvestigationProjectStore is already closed"),
          sqliteDialect(operation),
        ),
      );
    try {
      return ok(fn());
    } catch (cause: unknown) {
      return err(classifyProviderFailure(cause, sqliteDialect(operation)));
    }
  }

  #inTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const value = fn();
      this.db.exec("COMMIT");
      return value;
    } catch (cause: unknown) {
      this.db.exec("ROLLBACK");
      throw cause;
    }
  }

  projectMeta(): Result<ProjectMeta, AnalysisError> {
    return this.#guardOpen("project_meta", () =>
      readProjectMetaFromDb(this.db),
    );
  }

  close(): Result<void, AnalysisError> {
    if (this.#closed) return ok(undefined);
    try {
      this.db.close();
      this.#closed = true;
      return ok(undefined);
    } catch (cause: unknown) {
      return err(
        classifyProviderFailure(
          cause,
          sqliteDialect("close_investigation_project"),
        ),
      );
    }
  }

  startSession(session: SessionRecord): Result<SessionRecord, AnalysisError> {
    return this.#guardOpen("start_session", () =>
      startSessionInDb(this.db, session),
    );
  }

  heartbeatSession(
    sessionId: string,
    heartbeatUtc: string,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("heartbeat_session", () => {
      const info = this.db
        .prepare(
          "UPDATE sessions SET lease_heartbeat_utc = ? WHERE session_id = ? AND status = 'active'",
        )
        .run(heartbeatUtc, sessionId);
      if (info.changes === 0)
        throw new Error(
          `Active session '${sessionId}' not found for heartbeat`,
        );
    });
  }

  closeSession(
    sessionId: string,
    closedAtUtc: string,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("close_session", () => {
      this.db
        .prepare(
          "UPDATE sessions SET status = 'closed', closed_at_utc = ?, lease_heartbeat_utc = ? WHERE session_id = ?",
        )
        .run(closedAtUtc, closedAtUtc, sessionId);
    });
  }

  reconcileStaleSessions(
    isOwnerProcessAlive: (session: SessionRecord) => boolean,
    nowUtc: string,
  ): Result<ReconcileStaleSessionsResult, AnalysisError> {
    return this.#guardOpen("reconcile_stale_sessions", () =>
      this.#inTransaction(() =>
        reconcileStaleSessionsInTx(this.db, isOwnerProcessAlive, nowUtc),
      ),
    );
  }

  listSessions(): Result<readonly SessionRecord[], AnalysisError> {
    return this.#guardOpen("list_sessions", () => {
      const rows = this.db
        .prepare("SELECT * FROM sessions ORDER BY started_at_utc ASC")
        .all() as readonly Record<string, unknown>[];
      return rows.map(toSessionRow);
    });
  }

  upsertModule(
    module: ModuleIdentity,
    firstSeenSessionId: string,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("upsert_module", () =>
      this.#inTransaction(() =>
        upsertModuleInTx(this.db, module, firstSeenSessionId),
      ),
    );
  }

  listKnownModuleSha256s(): Result<ReadonlySet<string>, AnalysisError> {
    return this.#guardOpen("list_known_module_sha256s", () =>
      listKnownModuleSha256sFromDb(this.db),
    );
  }

  recordModuleInstance(instance: ModuleInstance): Result<void, AnalysisError> {
    return this.#guardOpen("record_module_instance", () =>
      this.#inTransaction(() => recordModuleInstanceInTx(this.db, instance)),
    );
  }

  listModuleInstances(filters?: {
    readonly session_id?: string;
    readonly module_sha256?: string;
    readonly pid?: number;
  }): Result<readonly ModuleInstance[], AnalysisError> {
    return this.#guardOpen("list_module_instances", () =>
      listModuleInstancesFromDb(this.db, filters),
    );
  }

  recordEvidence(
    evidence: Evidence,
    sessionId: string,
    moduleSha256?: string | null,
  ): Result<"added" | "duplicate", AnalysisError> {
    return this.#guardOpen("record_evidence", () =>
      this.#inTransaction(() =>
        writeEvidenceInTx(this.db, evidence, sessionId, moduleSha256 ?? null),
      ),
    );
  }

  getEvidence(evidenceId: string): Result<Evidence | undefined, AnalysisError> {
    return this.#guardOpen("get_evidence", () => {
      const row = this.db
        .prepare(
          "SELECT canonical_json FROM evidence_records WHERE evidence_id = ?",
        )
        .get(evidenceId) as { readonly canonical_json: string } | undefined;
      return row === undefined
        ? undefined
        : parseEvidence(JSON.parse(row.canonical_json));
    });
  }

  appendUnknownRevision(
    unknown: ResidualUnknown,
    binding?: SemanticUnknownBinding,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("append_unknown_revision", () =>
      this.#inTransaction(() => writeUnknownInTx(this.db, unknown, binding)),
    );
  }

  getUnknownHead(
    unknownId: string,
  ): Result<ResidualUnknown | undefined, AnalysisError> {
    return this.#guardOpen("get_unknown_head", () => {
      const row = this.db
        .prepare(
          "SELECT canonical_json FROM unknown_heads WHERE unknown_id = ?",
        )
        .get(unknownId) as { readonly canonical_json: string } | undefined;
      return row === undefined
        ? undefined
        : residualUnknownSchema.parse(JSON.parse(row.canonical_json));
    });
  }

  getUnknownBinding(
    unknownId: string,
  ): Result<SemanticUnknownBinding | undefined, AnalysisError> {
    return this.#guardOpen("get_unknown_binding", () =>
      getUnknownBindingFromDb(this.db, unknownId),
    );
  }

  saveHypothesisRevision(
    hypothesis: Hypothesis,
    revision: HypothesisRevision,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("save_hypothesis_revision", () =>
      this.#inTransaction(() =>
        saveHypothesisRevisionInTx(this.db, hypothesis, revision),
      ),
    );
  }

  getHypothesis(
    hypothesisId: string,
  ): Result<Hypothesis | undefined, AnalysisError> {
    return this.#guardOpen("get_hypothesis", () => {
      const row = this.db
        .prepare(
          "SELECT canonical_json FROM hypotheses WHERE hypothesis_id = ?",
        )
        .get(hypothesisId) as { readonly canonical_json: string } | undefined;
      return row === undefined
        ? undefined
        : (JSON.parse(row.canonical_json) as Hypothesis);
    });
  }

  listHypothesisRevisions(
    hypothesisId: string,
  ): Result<readonly HypothesisRevision[], AnalysisError> {
    return this.#guardOpen("list_hypothesis_revisions", () => {
      const rows = this.db
        .prepare(
          "SELECT canonical_json FROM hypothesis_revisions WHERE hypothesis_id = ? ORDER BY revision ASC",
        )
        .all(hypothesisId) as unknown as readonly {
        readonly canonical_json: string;
      }[];
      return rows.map(
        (r) => JSON.parse(r.canonical_json) as HypothesisRevision,
      );
    });
  }

  saveExperiment(experiment: ExperimentRun): Result<void, AnalysisError> {
    return this.#guardOpen("save_experiment", () =>
      saveExperimentInDb(this.db, experiment),
    );
  }

  savePortableAnnotationRevision(
    annotation: PortableAnnotation,
    revision: PortableAnnotationRevision,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("save_portable_annotation_revision", () =>
      this.#inTransaction(() =>
        savePortableAnnotationRevisionInTx(this.db, annotation, revision),
      ),
    );
  }

  listPortableAnnotations(filters: {
    readonly module_sha256: string;
    readonly rva?: string;
    readonly kind?: PortableAnnotationKind;
  }): Result<readonly PortableAnnotation[], AnalysisError> {
    return this.#guardOpen("list_portable_annotations", () =>
      listPortableAnnotationsFromDb(this.db, filters),
    );
  }

  listPortableAnnotationRevisions(
    annotationId: string,
  ): Result<readonly PortableAnnotationRevision[], AnalysisError> {
    return this.#guardOpen("list_portable_annotation_revisions", () => {
      const rows = this.db
        .prepare(
          "SELECT canonical_json FROM portable_annotation_revisions WHERE annotation_id = ? ORDER BY revision ASC",
        )
        .all(annotationId) as unknown as readonly {
        readonly canonical_json: string;
      }[];
      return rows.map(
        (r) => JSON.parse(r.canonical_json) as PortableAnnotationRevision,
      );
    });
  }

  upsertGraphProjection(projection: {
    readonly nodes: readonly KnowledgeGraphNode[];
    readonly edges: readonly KnowledgeGraphEdge[];
  }): Result<void, AnalysisError> {
    return this.#guardOpen("upsert_graph_projection", () =>
      this.#inTransaction(() =>
        writeGraphProjectionInTx(this.db, projection.nodes, projection.edges),
      ),
    );
  }

  rebuildGraphProjection(): Result<void, AnalysisError> {
    return this.#guardOpen("rebuild_graph_projection", () =>
      this.#inTransaction(() => rebuildGraphProjectionFromCanonical(this.db)),
    );
  }

  queryGraph(
    query: KnowledgeGraphQuery = {},
  ): Result<KnowledgeGraphPage, AnalysisError> {
    return this.#guardOpen("query_graph", () =>
      queryGraphFromDb(this.db, query),
    );
  }

  getStaticProjectionCache(
    key: StaticProjectionCacheKey,
  ): Result<StaticProjectionCacheEntry | undefined, AnalysisError> {
    return this.#guardOpen("get_static_projection_cache", () =>
      getStaticProjectionCacheFromDb(this.db, key),
    );
  }

  putStaticProjectionCache(
    entry: StaticProjectionCacheEntry,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("put_static_projection_cache", () =>
      putStaticProjectionCacheInDb(this.db, entry),
    );
  }

  exportEvidenceBundle(): Result<EvidenceBundle, AnalysisError> {
    return this.#guardOpen("export_evidence_bundle", () =>
      buildEvidenceBundleFromDb(this.db),
    );
  }

  importEvidenceBundle(
    bundle: EvidenceBundle,
    sessionId: string,
  ): Result<
    { readonly records_added: number; readonly unknowns_added: number },
    AnalysisError
  > {
    return this.#guardOpen("import_evidence_bundle", () => {
      const validated = parseEvidenceBundle(bundle);
      return this.#inTransaction(() =>
        importEvidenceBundleInTx(this.db, validated, sessionId),
      );
    });
  }

  exportProjectArchive(
    exportedAtUtc: string,
  ): Result<ReaInvestigationProjectArchive, AnalysisError> {
    return this.#guardOpen("export_project_archive", () => {
      const meta = this.projectMeta();
      if (!meta.ok) throw meta.error;
      const sessions = this.listSessions();
      if (!sessions.ok) throw sessions.error;
      const instances = this.listModuleInstances();
      if (!instances.ok) throw instances.error;
      return exportProjectArchiveFromDb(this.db, {
        meta: meta.value,
        sessions: sessions.value,
        instances: [...instances.value],
        exportedAtUtc,
      });
    });
  }

  importProjectArchive(
    archive: ReaInvestigationProjectArchive,
  ): Result<void, AnalysisError> {
    const verified = parseProjectArchive(archive);
    if (!verified.ok)
      return err(
        new AnalysisInputError("import_project_archive", undefined, [
          {
            path: ["archive"],
            reason: "invalid_value",
            message: `Project archive validation failed: ${verified.error}`,
          },
        ]),
      );

    return this.#guardOpen("import_project_archive", () =>
      this.#inTransaction(() =>
        importProjectArchiveInTx(this.db, verified.value),
      ),
    );
  }
}
