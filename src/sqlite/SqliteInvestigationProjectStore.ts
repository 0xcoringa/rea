import type { DatabaseSync } from "node:sqlite";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import type { Evidence } from "../domain/evidence.js";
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
import type { ResidualUnknown } from "../domain/residualUnknown.js";
import { err, ok, type Result } from "../domain/result.js";
import type {
  InvestigationProjectStorePort,
  ReconcileStaleSessionsResult,
  StaticProjectionCacheEntry,
} from "../ports/InvestigationProjectStorePort.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  savePlannedExperimentWithHypothesisInTx,
  type AuxiliaryHypothesisInput,
} from "./knowledgeExperimentRecovery.js";
import {
  exportProjectArchiveFromDb,
  importProjectArchiveInTx,
  writeEvidenceInTx,
  writeUnknownInTx,
} from "./knowledgeArchiveTransfer.js";
import {
  rebuildGraphProjectionFromCanonical,
  writeGraphProjectionInTx,
} from "./knowledgeGraphProjection.js";
import {
  listPortableAnnotationsFromDb,
  openSqliteKnowledgeDatabase,
  recordModuleInstanceInTx,
  saveExperimentInDb,
  sqliteDialect,
  startSessionInDb,
  upsertModuleInTx,
  type OpenSqliteProjectOptions,
} from "./knowledgeStoreMutations.js";
import {
  getEvidenceFromDb,
  getExperimentFromDb,
  getHypothesisFromDb,
  getUnknownHeadFromDb,
  listEvidenceFromDb,
  listExperimentsFromDb,
  listHypothesesFromDb,
  listHypothesisRevisionsFromDb,
  listModulesFromDb,
  listPortableAnnotationRevisionsFromDb,
  listUnknownsFromDb,
} from "./knowledgeIntelligenceQueries.js";
import {
  buildEvidenceBundleFromDb,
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
export type { OpenSqliteProjectOptions };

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
    const opened = await openSqliteKnowledgeDatabase(options);
    return opened.ok
      ? ok(new SqliteInvestigationProjectStore(opened.value))
      : opened;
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
  listModules(
    filters?: Parameters<InvestigationProjectStorePort["listModules"]>[0],
  ): Result<readonly ModuleIdentity[], AnalysisError> {
    return this.#guardOpen("list_modules", () =>
      listModulesFromDb(this.db, filters),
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
    return this.#guardOpen("get_evidence", () =>
      getEvidenceFromDb(this.db, evidenceId),
    );
  }

  listEvidence(
    filters?: Parameters<InvestigationProjectStorePort["listEvidence"]>[0],
  ): Result<readonly Evidence[], AnalysisError> {
    return this.#guardOpen("list_evidence", () =>
      listEvidenceFromDb(this.db, filters),
    );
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
    return this.#guardOpen("get_unknown_head", () =>
      getUnknownHeadFromDb(this.db, unknownId),
    );
  }

  listUnknowns(
    filters?: Parameters<InvestigationProjectStorePort["listUnknowns"]>[0],
  ): Result<readonly ResidualUnknown[], AnalysisError> {
    return this.#guardOpen("list_unknowns", () =>
      listUnknownsFromDb(this.db, filters),
    );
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
    return this.#guardOpen("get_hypothesis", () =>
      getHypothesisFromDb(this.db, hypothesisId),
    );
  }

  listHypotheses(
    filters?: Parameters<InvestigationProjectStorePort["listHypotheses"]>[0],
  ): Result<readonly Hypothesis[], AnalysisError> {
    return this.#guardOpen("list_hypotheses", () =>
      listHypothesesFromDb(this.db, filters),
    );
  }

  listHypothesisRevisions(
    hypothesisId: string,
  ): Result<readonly HypothesisRevision[], AnalysisError> {
    return this.#guardOpen("list_hypothesis_revisions", () =>
      listHypothesisRevisionsFromDb(this.db, hypothesisId),
    );
  }

  saveExperiment(experiment: ExperimentRun): Result<void, AnalysisError> {
    return this.#guardOpen("save_experiment", () =>
      this.#inTransaction(() => saveExperimentInDb(this.db, experiment)),
    );
  }
  savePlannedExperimentWithHypothesis(
    experiment: ExperimentRun,
    auxiliaryHypothesis?: AuxiliaryHypothesisInput,
  ): Result<void, AnalysisError> {
    return this.#guardOpen("save_planned_experiment_with_hypothesis", () =>
      this.#inTransaction(() =>
        savePlannedExperimentWithHypothesisInTx(
          this.db,
          experiment,
          auxiliaryHypothesis,
        ),
      ),
    );
  }
  getExperiment(
    experimentId: string,
  ): Result<ExperimentRun | undefined, AnalysisError> {
    return this.#guardOpen("get_experiment", () =>
      getExperimentFromDb(this.db, experimentId),
    );
  }
  listExperiments(
    filters?: Parameters<InvestigationProjectStorePort["listExperiments"]>[0],
  ): Result<readonly ExperimentRun[], AnalysisError> {
    return this.#guardOpen("list_experiments", () =>
      listExperimentsFromDb(this.db, filters),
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
    return this.#guardOpen("list_portable_annotation_revisions", () =>
      listPortableAnnotationRevisionsFromDb(this.db, annotationId),
    );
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
