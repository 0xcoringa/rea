import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisCapabilityUnavailableError } from "../../domain/analysisErrorCore.js";
import type { BinaryTarget } from "../../domain/binaryTargetTypes.js";
import type { Evidence } from "../../domain/evidence.js";
import type {
  KnowledgeGraphPage,
  KnowledgeGraphQuery,
} from "../../domain/knowledge/knowledgeGraph.js";
import type { ModuleInstance } from "../../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationKind,
} from "../../domain/knowledge/portableAnnotation.js";
import type {
  ProjectMeta,
  ReaInvestigationProjectArchive,
  SessionRecord,
} from "../../domain/knowledge/projectArchive.js";
import { err, ok, type Result } from "../../domain/result.js";
import type {
  AnalysisExecution,
  ProviderIdentity,
} from "../../ports/AnalysisProvider.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import { readCurrentProcessStartToken } from "../../process/SessionOwnerIdentity.js";
import type { SessionProviderRoute } from "../binary/SessionProviderRouter.js";
import {
  buildOpenStoreInput,
  buildSessionRecord,
  noProjectOpenError,
  reconcileStoreSessions,
  type OpenKnowledgeProjectOptions,
} from "./sessionKnowledgeHelpers.js";
export type { OpenKnowledgeProjectOptions };
import {
  correlateModuleObservations,
  type CorrelateModuleObservationsPage,
  type CorrelateModuleObservationsQuery,
} from "./StaticDynamicCorrelationService.js";
import {
  extractObservedModuleIdentity,
  extractObservedModuleInstances,
} from "./extractObservedKnowledge.js";
import type { AnalysisProfileCommitment } from "../../domain/analysisProfile.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import type { StaticProjectionCacheKey } from "../../domain/knowledge/staticProjectionCacheKey.js";
import {
  annotateModuleLocation,
  type AnnotateModuleLocationInput,
} from "./PortableAnnotationService.js";
import {
  queryKnowledgeGraphWithBudget,
  type BudgetedKnowledgeGraphPage,
  type GraphQueryCursor,
} from "./KnowledgeGraphQueryService.js";
import {
  IntelligenceEngineService,
  type IncrementalEvidenceEvaluation,
  type InvestigationAssessment,
} from "../intelligence/IntelligenceEngineService.js";
import type { PeMetadataIngestionPort } from "../../ports/knowledge/PeMetadataIngestionPort.js";
import type {
  DynamicObservationPersistOutcome,
  DynamicObservationRecordInput,
} from "../../ports/knowledge/DynamicObservationSink.js";
import { persistDynamicObservationToStore } from "./dynamicObservationBridge.js";
import type {
  ReasoningModelContextLimits,
  ReasoningModelPort,
} from "../../ports/ReasoningModelPort.js";
import { errorMessage } from "../../kernel/errorMessage.js";
import {
  buildStaticCacheKey,
  lookupStaticProjectionCache,
  recordStaticProjectionCache,
  type StaticCacheLookupHit,
} from "./StaticProjectionCacheService.js";

export type KnowledgeProjectStoreFactory = (options: {
  readonly dbPath: string;
  readonly projectId: string;
  readonly reaPackageVersion: string;
  readonly primaryTargetSha256?: string | null;
  readonly nowUtc?: string;
  readonly busyTimeoutMs?: number;
}) => Promise<Result<InvestigationProjectStorePort, AnalysisError>>;

export interface BinarySessionKnowledgeConfig {
  readonly storeFactory: KnowledgeProjectStoreFactory;
  readonly defaultAdapter?: "cli" | "mcp";
  readonly reaPackageVersion?: string;
  readonly intelligenceEngine?: IntelligenceEngineService;
  readonly reasoningModel?: ReasoningModelPort;
  readonly autoEvaluateIncremental?: boolean;
  readonly peMetadataIngestion?: PeMetadataIngestionPort;
}

/**
 * Application-layer coordinator between `BinarySession` and `InvestigationProjectStorePort`.
 * Preserves epistemic boundaries: only observed/derived tool evidence is recorded,
 * and persistence failures are surfaced explicitly while retaining the in-memory result.
 */
export class SessionKnowledgeBridge {
  #store: InvestigationProjectStorePort | undefined;
  #sessionId: string | undefined;
  #targetSha256: string | undefined;
  #adapter: "cli" | "mcp";
  readonly #storeFactory: KnowledgeProjectStoreFactory | undefined;
  readonly #reaPackageVersion: string;
  readonly #intelligenceEngine: IntelligenceEngineService;
  readonly #reasoningModel: ReasoningModelPort | undefined;
  readonly #autoEvaluateIncremental: boolean;
  readonly #peMetadataIngestion: PeMetadataIngestionPort | undefined;
  readonly #dynamicLoadSequences = new Map<string, number>();
  readonly #intelligenceWarnings: string[] = [];
  #lastIncrementalEvaluation: IncrementalEvidenceEvaluation | undefined;
  #lastAssessment: InvestigationAssessment | undefined;

  constructor(config?: BinarySessionKnowledgeConfig) {
    this.#storeFactory = config?.storeFactory;
    this.#adapter = config?.defaultAdapter ?? "mcp";
    this.#reaPackageVersion = config?.reaPackageVersion ?? "7.0.0";
    this.#intelligenceEngine =
      config?.intelligenceEngine ?? new IntelligenceEngineService();
    this.#reasoningModel = config?.reasoningModel;
    this.#autoEvaluateIncremental = config?.autoEvaluateIncremental ?? true;
    this.#peMetadataIngestion = config?.peMetadataIngestion;
  }

  get isOpen(): boolean {
    return this.#store !== undefined && this.#sessionId !== undefined;
  }

  get activeSessionId(): string | undefined {
    return this.#sessionId;
  }

  get storeForAnalysis(): InvestigationProjectStorePort | undefined {
    return this.#store;
  }

  async openProject(
    options: OpenKnowledgeProjectOptions,
    target?: BinaryTarget,
    route?: SessionProviderRoute,
  ): Promise<Result<{ readonly session: SessionRecord }, AnalysisError>> {
    if (this.#storeFactory === undefined)
      return err(
        new AnalysisCapabilityUnavailableError(
          "knowledge-engine",
          "open_knowledge_project",
          "No knowledge project store factory is configured for this session.",
        ),
      );
    if (this.#store !== undefined) {
      const closed = this.closeProject(options.nowUtc);
      if (!closed.ok) return closed;
    }

    const nowUtc = options.nowUtc ?? new Date().toISOString();
    const opened = await this.#storeFactory(
      buildOpenStoreInput(options, this.#reaPackageVersion, nowUtc, target),
    );
    if (!opened.ok) return opened;

    const store = opened.value;
    const reconciled = await reconcileStoreSessions(store, nowUtc);
    if (!reconciled.ok) {
      store.close();
      return reconciled;
    }

    this.#adapter = options.adapter ?? this.#adapter;
    const startToken = await readCurrentProcessStartToken();
    const sessionRecord = buildSessionRecord({
      nowUtc,
      adapter: this.#adapter,
      startToken,
      options,
      ...(target === undefined ? {} : { target }),
      ...(route === undefined ? {} : { route }),
    });

    const started = store.startSession(sessionRecord);
    if (!started.ok) {
      store.close();
      return started;
    }

    this.#store = store;
    this.#sessionId = started.value.session_id;
    this.#targetSha256 = sessionRecord.target_sha256 ?? undefined;
    return ok({ session: started.value });
  }

  /**
   * Idempotently ingest observed PE layout, imports, and exports for a PE target,
   * recovering only missing operations when prior ingestion was partial.
   */
  async ingestObservedPeMetadata(
    target: BinaryTarget,
    signal?: AbortSignal,
  ): Promise<void> {
    if (
      this.#store === undefined ||
      this.#sessionId === undefined ||
      this.#peMetadataIngestion === undefined ||
      target.format !== "pe" ||
      signal?.aborted === true
    )
      return;
    const store = this.#store;
    const sessionId = this.#sessionId;

    const mods = store.listModules({ module_sha256: target.sha256 });
    const hasModule = mods.ok && mods.value.length > 0;
    const imports = store.listEvidence({
      module_sha256: target.sha256,
      operation: "inspect_pe_imports",
    });
    const hasImports = imports.ok && imports.value.length > 0;
    const exportsList = store.listEvidence({
      module_sha256: target.sha256,
      operation: "inspect_native_exports",
    });
    const hasExports = exportsList.ok && exportsList.value.length > 0;

    if (hasModule && hasImports && hasExports) return;

    const outcome = await this.#peMetadataIngestion.ingestPeMetadata({
      target,
      includeModuleIdentity: !hasModule,
      includeImports: !hasImports,
      includeExports: !hasExports,
      ...(signal === undefined ? {} : { signal }),
    });
    for (const warning of outcome.warnings) {
      this.#intelligenceWarnings.push(warning);
    }
    if (
      outcome.moduleIdentity !== undefined &&
      outcome.moduleIdentity.module_sha256 === target.sha256
    ) {
      const modRes = store.upsertModule(outcome.moduleIdentity, sessionId);
      if (!modRes.ok) {
        this.#intelligenceWarnings.push(
          `PE module persistence failed: ${modRes.error.message}`,
        );
      }
    }
    for (const ev of outcome.evidence) {
      const evSha =
        ev.subject.identity.kind === "file"
          ? ev.subject.identity.sha256
          : undefined;
      if (evSha !== target.sha256) continue;
      const evRes = store.recordEvidence(ev, sessionId, target.sha256);
      if (!evRes.ok) {
        this.#intelligenceWarnings.push(
          `PE evidence '${ev.operation}' persistence failed: ${evRes.error.message}`,
        );
        continue;
      }
      if (evRes.value === "added" && this.#autoEvaluateIncremental) {
        this.#runIncrementalEvaluation(store, ev, target.sha256, sessionId);
      }
    }
  }

  recordDynamicObservation(
    input: DynamicObservationRecordInput,
  ): Result<DynamicObservationPersistOutcome, AnalysisError> {
    if (this.#store === undefined || this.#sessionId === undefined) {
      return ok({
        persisted: false,
        evidenceId: input.evidence.evidence_id,
        assignedModuleSha256: null,
        persistedModuleInstances: 0,
        skippedModuleInstances: input.modules?.length ?? 0,
        warnings: ["No knowledge project is open on this session."],
      });
    }
    const store = this.#store;
    const sessionId = this.#sessionId;
    const res = persistDynamicObservationToStore({
      store,
      knowledgeSessionId: sessionId,
      input,
      loadSequences: this.#dynamicLoadSequences,
      onAddedEvidence: (ev, modSha) => {
        if (this.#autoEvaluateIncremental && modSha !== null) {
          this.#runIncrementalEvaluation(store, ev, modSha, sessionId);
        }
      },
    });
    if (res.ok) {
      for (const w of res.value.warnings) {
        this.#intelligenceWarnings.push(w);
      }
    }
    return res;
  }

  recordRetainedObservation(input: {
    readonly evidence: Evidence;
    readonly target: BinaryTarget;
    readonly execution?: AnalysisExecution;
  }): Result<
    {
      readonly persisted: boolean;
      readonly disposition?: "added" | "duplicate";
      readonly evaluatedEvidenceIds?: readonly string[];
    },
    AnalysisError
  > {
    if (this.#store === undefined || this.#sessionId === undefined)
      return ok({ persisted: false });
    const store = this.#store;
    const sessionId = this.#sessionId;

    const addedSources: Evidence[] = [];
    for (const src of input.execution?.sourceEvidence ?? []) {
      const srcRes = store.recordEvidence(src, sessionId, input.target.sha256);
      if (!srcRes.ok) {
        srcRes.error.retainPartialObservation(input.evidence);
        return srcRes;
      }
      if (srcRes.value === "added") addedSources.push(src);
    }

    const evRes = store.recordEvidence(
      input.evidence,
      sessionId,
      input.target.sha256,
    );
    if (!evRes.ok) {
      evRes.error.retainPartialObservation(input.evidence);
      return evRes;
    }

    if (input.execution !== undefined) {
      const mod = extractObservedModuleIdentity(
        input.execution.result,
        input.target,
      );
      if (mod !== undefined) {
        const modRes = store.upsertModule(mod, sessionId);
        if (!modRes.ok) {
          modRes.error.retainPartialObservation(input.evidence);
          return modRes;
        }
      }
      const instances = extractObservedModuleInstances(
        input.execution.result,
        sessionId,
        input.target,
      );
      for (const inst of instances) {
        const instRes = store.recordModuleInstance(inst);
        if (!instRes.ok) {
          instRes.error.retainPartialObservation(input.evidence);
          return instRes;
        }
      }
    }

    const evaluatedIds: string[] = [];
    if (this.#autoEvaluateIncremental) {
      for (const src of addedSources) {
        this.#runIncrementalEvaluation(
          store,
          src,
          input.target.sha256,
          sessionId,
        );
        evaluatedIds.push(src.evidence_id);
      }
      if (evRes.value === "added") {
        this.#runIncrementalEvaluation(
          store,
          input.evidence,
          input.target.sha256,
          sessionId,
        );
        evaluatedIds.push(input.evidence.evidence_id);
      }
    }

    return ok({
      persisted: true,
      disposition: evRes.value,
      ...(evaluatedIds.length > 0
        ? { evaluatedEvidenceIds: evaluatedIds }
        : {}),
    });
  }

  get intelligenceWarnings(): readonly string[] {
    return this.#intelligenceWarnings;
  }

  get lastIncrementalEvaluation(): IncrementalEvidenceEvaluation | undefined {
    return this.#lastIncrementalEvaluation;
  }

  get lastAssessment(): InvestigationAssessment | undefined {
    return this.#lastAssessment;
  }

  async assessInvestigation(
    options: {
      readonly targetSha256?: string;
      readonly nowUtc?: string;
      readonly persistHypothesisRevisions?: boolean;
      readonly persistSynthesizedHypotheses?: boolean;
      readonly persistPlannedExperiments?: boolean;
      readonly reasoningModel?: ReasoningModelPort;
      readonly reasoningLimits?: ReasoningModelContextLimits;
      readonly signal?: AbortSignal;
    } = {},
  ): Promise<Result<InvestigationAssessment, AnalysisError>> {
    if (this.#store === undefined || this.#sessionId === undefined) {
      return err(noProjectOpenError("assess_investigation"));
    }
    const targetSha256 = options.targetSha256 ?? this.#targetSha256;
    if (targetSha256 === undefined) {
      return err(noProjectOpenError("assess_investigation"));
    }
    const model = options.reasoningModel ?? this.#reasoningModel;
    const res = await this.#intelligenceEngine.assessInvestigation({
      store: this.#store,
      targetSha256,
      sessionId: this.#sessionId,
      recordedAtUtc: options.nowUtc ?? new Date().toISOString(),
      persistHypothesisRevisions: options.persistHypothesisRevisions === true,
      persistSynthesizedHypotheses:
        options.persistSynthesizedHypotheses === true,
      persistPlannedExperiments: options.persistPlannedExperiments === true,
      ...(model === undefined ? {} : { reasoningModel: model }),
      ...(options.reasoningLimits === undefined
        ? {}
        : { reasoningLimits: options.reasoningLimits }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    if (res.ok) {
      this.#lastAssessment = res.value;
      this.#intelligenceWarnings.push(...res.value.warnings);
    } else {
      this.#intelligenceWarnings.push(
        `assessInvestigation failed: ${res.error.message}`,
      );
    }
    return res;
  }

  #runIncrementalEvaluation(
    store: InvestigationProjectStorePort,
    evidence: Evidence,
    targetSha256: string,
    sessionId: string,
  ): void {
    try {
      const evalRes = this.#intelligenceEngine.evaluateEvidenceIncrementally({
        store,
        evidence,
        targetSha256,
        sessionId,
        persistRevisions: true,
      });
      if (evalRes.ok) {
        this.#lastIncrementalEvaluation = evalRes.value;
      } else {
        this.#intelligenceWarnings.push(
          `Incremental intelligence evaluation failed for '${evidence.evidence_id}': ${evalRes.error.message}`,
        );
      }
    } catch (error) {
      this.#intelligenceWarnings.push(
        `Incremental intelligence evaluation threw for '${evidence.evidence_id}': ${errorMessage(error)}`,
      );
    }
  }

  closeProject(nowUtc = new Date().toISOString()): Result<void, AnalysisError> {
    if (this.#store === undefined) return ok(undefined);
    const store = this.#store;
    const sessionId = this.#sessionId;
    this.#store = undefined;
    this.#sessionId = undefined;
    this.#targetSha256 = undefined;

    if (sessionId !== undefined) {
      const closedSession = store.closeSession(sessionId, nowUtc);
      if (!closedSession.ok) {
        store.close();
        return closedSession;
      }
    }
    return store.close();
  }

  projectMeta(): Result<ProjectMeta, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("project_meta"));
    return this.#store.projectMeta();
  }

  listSessions(): Result<readonly SessionRecord[], AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("list_sessions"));
    return this.#store.listSessions();
  }

  listModuleInstances(filters?: {
    readonly session_id?: string;
    readonly module_sha256?: string;
    readonly pid?: number;
  }): Result<readonly ModuleInstance[], AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("list_module_instances"));
    return this.#store.listModuleInstances(filters);
  }

  getEvidence(evidenceId: string): Result<Evidence | undefined, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("get_evidence"));
    return this.#store.getEvidence(evidenceId);
  }

  listPortableAnnotations(filters: {
    readonly module_sha256: string;
    readonly rva?: string;
    readonly kind?: PortableAnnotationKind;
  }): Result<readonly PortableAnnotation[], AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("list_portable_annotations"));
    return this.#store.listPortableAnnotations(filters);
  }

  queryGraph(
    query?: KnowledgeGraphQuery,
  ): Result<KnowledgeGraphPage, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("query_graph"));
    return this.#store.queryGraph(query);
  }

  exportProjectArchive(
    exportedAtUtc = new Date().toISOString(),
  ): Result<ReaInvestigationProjectArchive, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("export_project_archive"));
    return this.#store.exportProjectArchive(exportedAtUtc);
  }

  importProjectArchive(
    archive: ReaInvestigationProjectArchive,
  ): Result<void, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("import_project_archive"));
    return this.#store.importProjectArchive(archive);
  }

  annotateLocation(
    input: Omit<AnnotateModuleLocationInput, "session_id">,
  ): Result<PortableAnnotation, AnalysisError> {
    if (this.#store === undefined || this.#sessionId === undefined)
      return err(noProjectOpenError("annotate_module_location"));
    return annotateModuleLocation(this.#store, {
      ...input,
      session_id: this.#sessionId,
    });
  }

  queryGraphBudgeted(
    query: KnowledgeGraphQuery = {},
    options: {
      readonly detail?: "summary" | "complete";
      readonly budgetBytes?: number;
      readonly cursor?: GraphQueryCursor;
    } = {},
  ): Result<BudgetedKnowledgeGraphPage, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("query_investigation_graph"));
    return queryKnowledgeGraphWithBudget(this.#store, query, options);
  }

  correlateModuleObservations(
    query: CorrelateModuleObservationsQuery,
  ): Result<CorrelateModuleObservationsPage, AnalysisError> {
    if (this.#store === undefined)
      return err(noProjectOpenError("correlate_module_observations"));
    return correlateModuleObservations(this.#store, query);
  }

  buildStaticCacheKey(input: {
    readonly target: BinaryTarget;
    readonly provider: ProviderIdentity;
    readonly profile: AnalysisProfileCommitment;
    readonly operation: string;
    readonly parameters: Readonly<Record<string, JsonValue>>;
  }): StaticProjectionCacheKey {
    return buildStaticCacheKey({
      module_sha256: input.target.sha256,
      provider_id: input.provider.id,
      provider_version: input.provider.version ?? "unknown",
      engine_version: input.provider.version ?? "unknown",
      profile_digest: input.profile.digest,
      operation: input.operation,
      parameters: input.parameters,
    });
  }

  lookupStaticCache(
    key: StaticProjectionCacheKey,
  ): Result<StaticCacheLookupHit | undefined, AnalysisError> {
    if (this.#store === undefined) return ok(undefined);
    return lookupStaticProjectionCache(this.#store, key);
  }

  recordStaticCache(
    key: StaticProjectionCacheKey,
    evidence: Evidence,
    execution: AnalysisExecution,
  ): Result<boolean, AnalysisError> {
    if (this.#store === undefined) return ok(false);
    return recordStaticProjectionCache(this.#store, {
      key,
      evidence,
      execution,
    });
  }
}
