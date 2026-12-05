import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type { Evidence } from "../domain/evidence.js";
import type { EvidenceBundle } from "../domain/evidenceBundle.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type {
  ExperimentProbeKind,
  ExperimentRun,
  ExperimentStatus,
} from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
  HypothesisStatus,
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
import type {
  ProjectMeta,
  ReaInvestigationProjectArchive,
  SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import type { SemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";
import type { StaticProjectionCacheKey } from "../domain/knowledge/staticProjectionCacheKey.js";
import type {
  ResidualUnknown,
  UnknownStatus,
} from "../domain/residualUnknown.js";
import type { Result } from "../domain/result.js";

export interface ReconcileStaleSessionsResult {
  readonly reconciled_session_ids: readonly string[];
  readonly active_session_ids: readonly string[];
}

export interface StaticProjectionCacheEntry {
  readonly key: StaticProjectionCacheKey;
  readonly evidence_id: string;
  readonly result: JsonValue;
  readonly created_at_utc: string;
}

/**
 * Pure persistence boundary for the REA Next Knowledge Engine.
 * Concrete storage engines (such as SQLite WAL) live outside `domain/` and `ports/`
 * and guarantee transactional consistency between canonical tables and graph projections.
 */
export interface InvestigationProjectStorePort {
  projectMeta(): Result<ProjectMeta, AnalysisError>;
  close(): Result<void, AnalysisError>;

  // Session ownership & concurrency-safe lifecycle
  startSession(session: SessionRecord): Result<SessionRecord, AnalysisError>;
  heartbeatSession(
    sessionId: string,
    heartbeatUtc: string,
  ): Result<void, AnalysisError>;
  closeSession(
    sessionId: string,
    closedAtUtc: string,
  ): Result<void, AnalysisError>;
  reconcileStaleSessions(
    isOwnerProcessAlive: (session: SessionRecord) => boolean,
    nowUtc: string,
  ): Result<ReconcileStaleSessionsResult, AnalysisError>;
  listSessions(): Result<readonly SessionRecord[], AnalysisError>;

  // Modules & runtime ASLR load instances
  upsertModule(
    module: ModuleIdentity,
    firstSeenSessionId: string,
  ): Result<void, AnalysisError>;
  listModules(filters?: {
    readonly module_sha256?: string;
  }): Result<readonly ModuleIdentity[], AnalysisError>;
  listKnownModuleSha256s?(): Result<ReadonlySet<string>, AnalysisError>;
  recordModuleInstance(instance: ModuleInstance): Result<void, AnalysisError>;
  listModuleInstances(filters?: {
    readonly session_id?: string;
    readonly module_sha256?: string;
    readonly pid?: number;
  }): Result<readonly ModuleInstance[], AnalysisError>;

  // Canonical Evidence, ResidualUnknowns, and semantic resolution bindings
  recordEvidence(
    evidence: Evidence,
    sessionId: string,
    moduleSha256?: string | null,
  ): Result<"added" | "duplicate", AnalysisError>;
  getEvidence(evidenceId: string): Result<Evidence | undefined, AnalysisError>;
  listEvidence(filters?: {
    readonly module_sha256?: string;
    readonly session_id?: string;
    readonly operation?: string;
  }): Result<readonly Evidence[], AnalysisError>;
  appendUnknownRevision(
    unknown: ResidualUnknown,
    binding?: SemanticUnknownBinding,
  ): Result<void, AnalysisError>;
  getUnknownHead(
    unknownId: string,
  ): Result<ResidualUnknown | undefined, AnalysisError>;
  listUnknowns(filters?: {
    readonly status?: UnknownStatus;
    readonly scope_digest?: string;
  }): Result<readonly ResidualUnknown[], AnalysisError>;
  getUnknownBinding(
    unknownId: string,
  ): Result<SemanticUnknownBinding | undefined, AnalysisError>;

  // Hypotheses, revisions, and experiments
  saveHypothesisRevision(
    hypothesis: Hypothesis,
    revision: HypothesisRevision,
  ): Result<void, AnalysisError>;
  getHypothesis(
    hypothesisId: string,
  ): Result<Hypothesis | undefined, AnalysisError>;
  listHypotheses(filters?: {
    readonly target_sha256?: string;
    readonly module_sha256?: string;
    readonly status?: HypothesisStatus;
  }): Result<readonly Hypothesis[], AnalysisError>;
  listHypothesisRevisions(
    hypothesisId: string,
  ): Result<readonly HypothesisRevision[], AnalysisError>;
  saveExperiment(experiment: ExperimentRun): Result<void, AnalysisError>;
  savePlannedExperimentWithHypothesis?(
    experiment: ExperimentRun,
    auxiliaryHypothesis?: {
      readonly hypothesis: Hypothesis;
      readonly revision: HypothesisRevision;
    },
  ): Result<void, AnalysisError>;
  getExperiment(
    experimentId: string,
  ): Result<ExperimentRun | undefined, AnalysisError>;
  listExperiments(filters?: {
    readonly hypothesis_id?: string;
    readonly status?: ExperimentStatus;
    readonly probe_kind?: ExperimentProbeKind;
    readonly session_id?: string;
  }): Result<readonly ExperimentRun[], AnalysisError>;

  // Portable annotations (Ghidra Windows P0 read-only safe)
  savePortableAnnotationRevision(
    annotation: PortableAnnotation,
    revision: PortableAnnotationRevision,
  ): Result<void, AnalysisError>;
  listPortableAnnotations(filters: {
    readonly module_sha256: string;
    readonly rva?: string;
    readonly kind?: PortableAnnotationKind;
  }): Result<readonly PortableAnnotation[], AnalysisError>;
  listPortableAnnotationRevisions(
    annotationId: string,
  ): Result<readonly PortableAnnotationRevision[], AnalysisError>;

  // Transactional graph projection queries & static cache
  upsertGraphProjection(projection: {
    readonly nodes: readonly KnowledgeGraphNode[];
    readonly edges: readonly KnowledgeGraphEdge[];
  }): Result<void, AnalysisError>;
  queryGraph(
    query?: KnowledgeGraphQuery,
  ): Result<KnowledgeGraphPage, AnalysisError>;
  getStaticProjectionCache(
    key: StaticProjectionCacheKey,
  ): Result<StaticProjectionCacheEntry | undefined, AnalysisError>;
  putStaticProjectionCache(
    entry: StaticProjectionCacheEntry,
  ): Result<void, AnalysisError>;

  // Export & import (EvidenceBundle v2 + full versioned project archive)
  exportEvidenceBundle(): Result<EvidenceBundle, AnalysisError>;
  importEvidenceBundle(
    bundle: EvidenceBundle,
    sessionId: string,
  ): Result<
    { readonly records_added: number; readonly unknowns_added: number },
    AnalysisError
  >;
  exportProjectArchive(
    exportedAtUtc: string,
  ): Result<ReaInvestigationProjectArchive, AnalysisError>;
  importProjectArchive(
    archive: ReaInvestigationProjectArchive,
  ): Result<void, AnalysisError>;
}
