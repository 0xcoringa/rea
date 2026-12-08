import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import type { KnowledgeGraphQuery } from "../../domain/knowledge/knowledgeGraph.js";
import type {
  PortableAnnotation,
  PortableAnnotationKind,
} from "../../domain/knowledge/portableAnnotation.js";
import type { ReaInvestigationProjectArchive } from "../../domain/knowledge/projectArchive.js";
import { err, ok, type Result } from "../../domain/result.js";
import type {
  BudgetedKnowledgeGraphPage,
  GraphQueryCursor,
} from "./KnowledgeGraphQueryService.js";
import type {
  CorrelateModuleObservationsPage,
  CorrelateModuleObservationsQuery,
} from "./StaticDynamicCorrelationService.js";
import type { AnnotateModuleLocationInput } from "./PortableAnnotationService.js";
import type {
  ReasoningModelContextLimits,
  ReasoningModelPort,
} from "../../ports/ReasoningModelPort.js";
import type { DynamicObservationSink } from "../../ports/knowledge/DynamicObservationSink.js";
import type {
  IntelligenceEngineService,
  InvestigationAssessment,
} from "../intelligence/IntelligenceEngineService.js";
import { SessionCapabilityRegistry } from "./SessionCapabilityRegistry.js";
import {
  SessionKnowledgeBridge,
  type KnowledgeProjectStoreFactory,
  type OpenKnowledgeProjectOptions,
} from "./SessionKnowledgeBridge.js";

/**
 * Multi-client coordinator for MCP/CLI servers sharing a single Node process.
 * Each connection gets a server-assigned `mcp_client_id`, a 256-bit
 * `session_capability_token` kept strictly in server memory, and its own
 * isolated `SessionKnowledgeBridge` / SQLite WAL handle.
 */
export class KnowledgeClientSessionManager {
  readonly #capabilities = new SessionCapabilityRegistry();
  readonly #bridges = new WeakMap<object, SessionKnowledgeBridge>();
  readonly #storeFactory: KnowledgeProjectStoreFactory;
  readonly #adapter: "cli" | "mcp";
  readonly #intelligenceEngine: IntelligenceEngineService | undefined;
  readonly #reasoningModel: ReasoningModelPort | undefined;

  constructor(
    storeFactory: KnowledgeProjectStoreFactory,
    adapter: "cli" | "mcp" = "mcp",
    options?: {
      readonly intelligenceEngine?: IntelligenceEngineService;
      readonly reasoningModel?: ReasoningModelPort;
    },
  ) {
    this.#storeFactory = storeFactory;
    this.#adapter = adapter;
    this.#intelligenceEngine = options?.intelligenceEngine;
    this.#reasoningModel = options?.reasoningModel;
  }

  async openForConnection(
    connectionRef: object,
    options: OpenKnowledgeProjectOptions,
  ): Promise<
    Result<
      {
        readonly mcp_client_id: string;
        readonly session_id: string;
        readonly project_id: string;
      },
      AnalysisError
    >
  > {
    const existing = this.#bridges.get(connectionRef);
    if (existing !== undefined && existing.isOpen) {
      const prevId = existing.activeSessionId;
      existing.closeProject(options.nowUtc);
      if (prevId !== undefined) this.#capabilities.revokeSession(prevId);
    }

    const bridge = new SessionKnowledgeBridge({
      storeFactory: this.#storeFactory,
      defaultAdapter: this.#adapter,
      ...(this.#intelligenceEngine === undefined
        ? {}
        : { intelligenceEngine: this.#intelligenceEngine }),
      ...(this.#reasoningModel === undefined
        ? {}
        : { reasoningModel: this.#reasoningModel }),
    });
    const opened = await bridge.openProject({
      ...options,
      adapter: options.adapter ?? this.#adapter,
    });
    if (!opened.ok) return opened;

    const meta = bridge.projectMeta();
    if (!meta.ok) {
      bridge.closeProject(options.nowUtc);
      return meta;
    }

    const issued = this.#capabilities.issue(
      connectionRef,
      opened.value.session.session_id,
      options.nowUtc,
    );
    this.#bridges.set(connectionRef, bridge);
    return ok({
      mcp_client_id: issued.mcp_client_id,
      session_id: issued.session_id,
      project_id: meta.value.project_id,
    });
  }

  /**
   * Close a session owned by `connectionRef`.
   * Cross-client attempts (`sessionId` owned by another connection) fail closed.
   */
  closeForConnection(
    connectionRef: object,
    sessionId?: string,
    overrideToken?: string,
    nowUtc?: string,
  ): Result<{ readonly closed_session_id: string }, AnalysisError> {
    const bridge = this.#bridges.get(connectionRef);
    const targetSessionId = sessionId ?? bridge?.activeSessionId;
    if (
      bridge === undefined ||
      !bridge.isOpen ||
      targetSessionId === undefined
    ) {
      return err(
        new AnalysisInputError("close_investigation_project", undefined, [
          {
            path: ["session_id"],
            reason: "invalid_value",
            message: "No active knowledge session is open for this connection.",
          },
        ]),
      );
    }
    const token =
      overrideToken !== undefined
        ? overrideToken
        : this.#capabilities.internalTokenForConnection(
            connectionRef,
            targetSessionId,
          );
    const auth = this.#capabilities.authorize({
      operation: "close_investigation_project",
      connectionRef,
      sessionId: targetSessionId,
      presentedToken: token,
    });
    if (!auth.ok) return auth;

    this.#capabilities.revokeSession(targetSessionId);
    const closed = bridge.closeProject(nowUtc);
    if (!closed.ok) return closed;
    this.#bridges.delete(connectionRef);
    return ok({ closed_session_id: targetSessionId });
  }

  /** Clean up only `connectionRef`'s sessions/tokens on client disconnect. */
  disconnectConnection(connectionRef: object, nowUtc?: string): void {
    this.#capabilities.revokeConnection(connectionRef);
    const bridge = this.#bridges.get(connectionRef);
    if (bridge !== undefined) {
      bridge.closeProject(nowUtc);
      this.#bridges.delete(connectionRef);
    }
  }

  /** Expose capability validation for tests/internal session guards without leaking tokens. */
  authorizeConnectionSession(input: {
    readonly operation: string;
    readonly connectionRef: object;
    readonly sessionId: string;
    readonly overrideToken?: string;
  }): Result<void, AnalysisError> {
    const token =
      input.overrideToken !== undefined
        ? input.overrideToken
        : this.#capabilities.internalTokenForConnection(
            input.connectionRef,
            input.sessionId,
          );
    const auth = this.#capabilities.authorize({
      operation: input.operation,
      connectionRef: input.connectionRef,
      sessionId: input.sessionId,
      presentedToken: token,
    });
    return auth.ok ? ok(undefined) : auth;
  }

  /** Internal helper for unit/boundary tests checking raw token handling without exposing in responses. */
  internalTokenForTesting(
    connectionRef: object,
    sessionId: string,
  ): string | undefined {
    return this.#capabilities.internalTokenForConnection(
      connectionRef,
      sessionId,
    );
  }

  #requireAuthorizedBridge(
    connectionRef: object,
    operation: string,
    sessionId?: string,
  ): Result<SessionKnowledgeBridge, AnalysisError> {
    const bridge = this.#bridges.get(connectionRef);
    const activeId = sessionId ?? bridge?.activeSessionId;
    if (bridge === undefined || !bridge.isOpen || activeId === undefined) {
      return err(
        new AnalysisInputError(operation, undefined, [
          {
            path: ["session_id"],
            reason: "invalid_value",
            message: "No active knowledge project is open for this client.",
          },
        ]),
      );
    }
    const token = this.#capabilities.internalTokenForConnection(
      connectionRef,
      activeId,
    );
    const auth = this.#capabilities.authorize({
      operation,
      connectionRef,
      sessionId: activeId,
      presentedToken: token,
    });
    if (!auth.ok) return auth;
    return ok(bridge);
  }

  annotateForConnection(
    connectionRef: object,
    input: Omit<AnnotateModuleLocationInput, "session_id">,
    sessionId?: string,
  ): Result<PortableAnnotation, AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "annotate_module_location",
      sessionId,
    );
    if (!bridge.ok) return bridge;
    return bridge.value.annotateLocation(input);
  }

  listAnnotationsForConnection(
    connectionRef: object,
    filters: {
      readonly module_sha256: string;
      readonly rva?: string;
      readonly kind?: PortableAnnotationKind;
    },
  ): Result<readonly PortableAnnotation[], AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "list_portable_annotations",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.listPortableAnnotations(filters);
  }

  queryGraphForConnection(
    connectionRef: object,
    query: KnowledgeGraphQuery = {},
    options: {
      readonly detail?: "summary" | "complete";
      readonly budgetBytes?: number;
      readonly cursor?: GraphQueryCursor;
    } = {},
  ): Result<BudgetedKnowledgeGraphPage, AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "query_investigation_graph",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.queryGraphBudgeted(query, options);
  }

  correlateModuleObservationsForConnection(
    connectionRef: object,
    query: CorrelateModuleObservationsQuery,
  ): Result<CorrelateModuleObservationsPage, AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "correlate_module_observations",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.correlateModuleObservations(query);
  }

  exportArchiveForConnection(
    connectionRef: object,
    exportedAtUtc?: string,
  ): Result<ReaInvestigationProjectArchive, AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "export_investigation_project",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.exportProjectArchive(exportedAtUtc);
  }

  importArchiveForConnection(
    connectionRef: object,
    archive: ReaInvestigationProjectArchive,
  ): Result<void, AnalysisError> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "import_investigation_project",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.importProjectArchive(archive);
  }

  async assessForConnection(
    connectionRef: object,
    options: {
      readonly targetSha256: string;
      readonly nowUtc?: string;
      readonly persistHypothesisRevisions?: boolean;
      readonly persistSynthesizedHypotheses?: boolean;
      readonly persistPlannedExperiments?: boolean;
      readonly reasoningModel?: ReasoningModelPort;
      readonly reasoningLimits?: ReasoningModelContextLimits;
      readonly signal?: AbortSignal;
    },
  ): Promise<Result<InvestigationAssessment, AnalysisError>> {
    const bridge = this.#requireAuthorizedBridge(
      connectionRef,
      "assess_investigation",
    );
    if (!bridge.ok) return bridge;
    return bridge.value.assessInvestigation(options);
  }

  /**
   * Return an opt-in `DynamicObservationSink` strictly scoped to `connectionRef`.
   * Returns `undefined` when no project is open on this connection (never falls
   * back to another client's project).
   */
  sinkForConnection(connectionRef: object): DynamicObservationSink | undefined {
    const bridge = this.#bridges.get(connectionRef);
    if (bridge === undefined || !bridge.isOpen) return undefined;
    return {
      recordDynamicObservation: async (input) => {
        const current = this.#bridges.get(connectionRef);
        if (current !== bridge || !current.isOpen) {
          return ok({
            persisted: false,
            evidenceId: input.evidence.evidence_id,
            assignedModuleSha256: null,
            persistedModuleInstances: 0,
            skippedModuleInstances: input.modules?.length ?? 0,
            warnings: [
              "Knowledge project for this connection was closed before observation persistence.",
            ],
          });
        }
        return current.recordDynamicObservation(input);
      },
    };
  }
}
