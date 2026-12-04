import { randomUUID } from "node:crypto";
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
import {
  createSessionOwnerLivenessChecker,
  readCurrentProcessStartToken,
} from "../../process/SessionOwnerIdentity.js";
import type { SessionProviderRoute } from "../binary/SessionProviderRouter.js";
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
  buildStaticCacheKey,
  lookupStaticProjectionCache,
  recordStaticProjectionCache,
  type StaticCacheLookupHit,
} from "./StaticProjectionCacheService.js";

export interface OpenKnowledgeProjectOptions {
  readonly dbPath: string;
  readonly projectId?: string;
  readonly reaPackageVersion?: string;
  readonly adapter?: "cli" | "mcp";
  readonly primaryTargetSha256?: string | null;
  readonly nowUtc?: string;
  readonly busyTimeoutMs?: number;
  readonly leaseTtlMs?: number;
}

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
}

const noProjectOpenError = (operation: string): AnalysisError =>
  new AnalysisCapabilityUnavailableError(
    "knowledge-engine",
    operation,
    "No persistent knowledge project is currently open.",
  );

const buildSessionRecord = (input: {
  readonly nowUtc: string;
  readonly adapter: "cli" | "mcp";
  readonly startToken: string;
  readonly options: OpenKnowledgeProjectOptions;
  readonly target?: BinaryTarget;
  readonly route?: SessionProviderRoute;
}): SessionRecord => ({
  session_id: `sess-${randomUUID()}`,
  started_at_utc: input.nowUtc,
  closed_at_utc: null,
  adapter: input.adapter,
  target_sha256:
    input.target?.sha256 ?? input.options.primaryTargetSha256 ?? null,
  provider_id:
    input.route?.binding?.identity.id ?? input.route?.identity.id ?? null,
  provider_version:
    input.route?.binding?.identity.version ??
    input.route?.identity.version ??
    null,
  profile_digest: input.route?.profile?.digest ?? null,
  owner_pid: process.pid,
  owner_process_start_token: input.startToken,
  lease_heartbeat_utc: input.nowUtc,
  lease_ttl_ms: input.options.leaseTtlMs ?? 30_000,
  status: "active",
});

const reconcileStoreSessions = async (
  store: InvestigationProjectStorePort,
  nowUtc: string,
): Promise<Result<void, AnalysisError>> => {
  const existing = store.listSessions();
  if (!existing.ok) return ok(undefined);
  const isAlive = await createSessionOwnerLivenessChecker(existing.value);
  const reconciled = store.reconcileStaleSessions(isAlive, nowUtc);
  return reconciled.ok ? ok(undefined) : reconciled;
};

/**
 * Application-layer coordinator between `BinarySession` and `InvestigationProjectStorePort`.
 * Preserves epistemic boundaries: only observed/derived tool evidence is recorded,
 * and persistence failures are surfaced explicitly while retaining the in-memory result.
 */
export class SessionKnowledgeBridge {
  #store: InvestigationProjectStorePort | undefined;
  #sessionId: string | undefined;
  #adapter: "cli" | "mcp";
  readonly #storeFactory: KnowledgeProjectStoreFactory | undefined;
  readonly #reaPackageVersion: string;

  constructor(config?: BinarySessionKnowledgeConfig) {
    this.#storeFactory = config?.storeFactory;
    this.#adapter = config?.defaultAdapter ?? "mcp";
    this.#reaPackageVersion = config?.reaPackageVersion ?? "7.0.0";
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
    const opened = await this.#storeFactory({
      dbPath: options.dbPath,
      projectId:
        options.projectId ??
        `proj-${target?.sha256.slice(0, 12) ?? randomUUID()}`,
      reaPackageVersion: options.reaPackageVersion ?? this.#reaPackageVersion,
      primaryTargetSha256:
        options.primaryTargetSha256 ?? target?.sha256 ?? null,
      nowUtc,
      ...(options.busyTimeoutMs === undefined
        ? {}
        : { busyTimeoutMs: options.busyTimeoutMs }),
    });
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
    return ok({ session: started.value });
  }

  recordRetainedObservation(input: {
    readonly evidence: Evidence;
    readonly target: BinaryTarget;
    readonly execution?: AnalysisExecution;
  }): Result<
    {
      readonly persisted: boolean;
      readonly disposition?: "added" | "duplicate";
    },
    AnalysisError
  > {
    if (this.#store === undefined || this.#sessionId === undefined)
      return ok({ persisted: false });
    const store = this.#store;
    const sessionId = this.#sessionId;

    for (const src of input.execution?.sourceEvidence ?? []) {
      const srcRes = store.recordEvidence(src, sessionId, input.target.sha256);
      if (!srcRes.ok) {
        srcRes.error.retainPartialObservation(input.evidence);
        return srcRes;
      }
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

    return ok({ persisted: true, disposition: evRes.value });
  }

  closeProject(nowUtc = new Date().toISOString()): Result<void, AnalysisError> {
    if (this.#store === undefined) return ok(undefined);
    const store = this.#store;
    const sessionId = this.#sessionId;
    this.#store = undefined;
    this.#sessionId = undefined;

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
