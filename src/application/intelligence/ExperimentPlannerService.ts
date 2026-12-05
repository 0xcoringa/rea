import type { z } from "zod";
import { FRIDA_TOOL_CONTRACTS } from "../../contracts/fridaToolContracts.js";
import { OFFICIAL_TOOL_CONTRACTS } from "../../contracts/officialToolContracts.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import {
  createExperimentRun,
  type ExperimentEvaluationCriteria,
  type ExperimentProbeKind,
  type ExperimentRun,
} from "../../domain/knowledge/experiment.js";
import {
  createHypothesis,
  type Hypothesis,
  type HypothesisRevision,
  type StructuredPredicate,
} from "../../domain/knowledge/hypothesis.js";
import {
  createKnowledgeGap,
  type KnowledgeGap,
} from "../../domain/intelligence/knowledgeGap.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

const buildToolInputSchemaMap = (): ReadonlyMap<string, z.ZodType> => {
  const map = new Map<string, z.ZodType>();
  for (const contract of OFFICIAL_TOOL_CONTRACTS) {
    map.set(contract.name, contract.inputSchema);
  }
  for (const contract of FRIDA_TOOL_CONTRACTS) {
    map.set(contract.name, contract.inputSchema);
  }
  return map;
};

const TOOL_INPUT_SCHEMAS = buildToolInputSchemaMap();

export interface ExperimentDraftInput {
  readonly targetSha256: string;
  readonly moduleSha256: string | null;
  readonly sessionId: string;
  readonly recordedAtUtc: string;
  readonly probeKind: ExperimentProbeKind;
  readonly operation: string;
  readonly parameters: Readonly<Record<string, JsonValue>>;
  readonly rationale: string;
  readonly linkedUnknownIds: readonly string[];
  readonly hypothesisId?: string;
  readonly auxiliaryPredicates?: readonly StructuredPredicate[];
  readonly evaluationCriteria: ExperimentEvaluationCriteria;
}

export interface ExperimentPlanResult {
  readonly planned_experiments: readonly ExperimentRun[];
  readonly auxiliary_hypotheses: readonly {
    readonly hypothesis: Hypothesis;
    readonly revision: HypothesisRevision;
  }[];
  readonly diagnostic_gaps: readonly KnowledgeGap[];
  readonly warnings: readonly string[];
  readonly persisted: boolean;
}

/**
 * Deterministic experiment planner that validates `operation` and `parameters`
 * against real Zod contracts in `src/contracts/` without executing any tools.
 */
export class ExperimentPlannerService {
  readonly #schemas: ReadonlyMap<string, z.ZodType>;

  constructor(schemas: ReadonlyMap<string, z.ZodType> = TOOL_INPUT_SCHEMAS) {
    this.#schemas = schemas;
  }

  validateOperationParameters(
    operation: string,
    parameters: Readonly<Record<string, JsonValue>>,
  ):
    | {
        readonly ok: true;
        readonly normalizedParameters: Record<string, JsonValue>;
      }
    | { readonly ok: false; readonly reason: string } {
    const schema = this.#schemas.get(operation);
    if (schema === undefined) {
      return {
        ok: false,
        reason: `Unknown tool operation '${operation}' (no Zod contract registered)`,
      };
    }
    const parsed = schema.safeParse(parameters);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      return {
        ok: false,
        reason: `Invalid parameters for '${operation}': ${firstIssue?.message ?? parsed.error.message}`,
      };
    }
    return {
      ok: true,
      normalizedParameters: parsed.data as Record<string, JsonValue>,
    };
  }

  planFromDrafts(input: {
    readonly drafts: readonly ExperimentDraftInput[];
    readonly existingHypothesisIds?: ReadonlySet<string>;
    readonly store?: InvestigationProjectStorePort;
    readonly persistPlannedExperiments?: boolean;
  }): ExperimentPlanResult {
    const persist = input.persistPlannedExperiments === true;
    const planned: ExperimentRun[] = [];
    const auxiliary: {
      readonly hypothesis: Hypothesis;
      readonly revision: HypothesisRevision;
    }[] = [];
    const diagnosticGaps: KnowledgeGap[] = [];
    const warnings: string[] = [];

    for (const draft of input.drafts) {
      const outcome = this.#processSingleDraft({
        draft,
        ...(input.existingHypothesisIds === undefined
          ? {}
          : { existingHypothesisIds: input.existingHypothesisIds }),
        ...(input.store === undefined ? {} : { store: input.store }),
        persist,
      });
      if (outcome.warning !== undefined) warnings.push(outcome.warning);
      if (outcome.diagnosticGap !== undefined) {
        diagnosticGaps.push(outcome.diagnosticGap);
      }
      if (outcome.experiment !== undefined) {
        planned.push(outcome.experiment);
        if (outcome.auxiliary !== undefined) auxiliary.push(outcome.auxiliary);
      }
    }

    return {
      planned_experiments: planned,
      auxiliary_hypotheses: auxiliary,
      diagnostic_gaps: diagnosticGaps,
      warnings,
      persisted: persist && warnings.length === 0,
    };
  }

  #processSingleDraft(input: {
    readonly draft: ExperimentDraftInput;
    readonly existingHypothesisIds?: ReadonlySet<string>;
    readonly store?: InvestigationProjectStorePort;
    readonly persist: boolean;
  }): {
    readonly experiment?: ExperimentRun;
    readonly auxiliary?: {
      readonly hypothesis: Hypothesis;
      readonly revision: HypothesisRevision;
    };
    readonly diagnosticGap?: KnowledgeGap;
    readonly warning?: string;
  } {
    const { draft } = input;
    const validation = this.validateOperationParameters(
      draft.operation,
      draft.parameters,
    );
    if (!validation.ok) {
      return {
        warning: validation.reason,
        diagnosticGap: createKnowledgeGap({
          target_sha256: draft.targetSha256,
          module_sha256: draft.moduleSha256,
          rva_or_coordinate: null,
          gap_kind: "untested_hypothesis",
          severity: "medium",
          summary: `Rejected invalid experiment draft '${draft.operation}': ${validation.reason}`,
          linked_unknown_ids: draft.linkedUnknownIds,
          linked_hypothesis_ids:
            draft.hypothesisId === undefined ? [] : [draft.hypothesisId],
          recommended_probe_kinds: [draft.probeKind],
        }),
      };
    }

    let auxEntry:
      | {
          readonly hypothesis: Hypothesis;
          readonly revision: HypothesisRevision;
        }
      | undefined;
    let hypothesisId = draft.hypothesisId;
    if (
      hypothesisId === undefined ||
      (input.existingHypothesisIds !== undefined &&
        !input.existingHypothesisIds.has(hypothesisId))
    ) {
      auxEntry = this.#buildAuxiliaryHypothesis(draft);
      hypothesisId = auxEntry.hypothesis.hypothesis_id;
    }

    const experiment = createExperimentRun({
      hypothesis_id: hypothesisId,
      session_id: draft.sessionId,
      probe_kind: draft.probeKind,
      operation: draft.operation,
      parameters: validation.normalizedParameters,
      status: "planned",
      plan_metadata: {
        rationale: draft.rationale,
        target_sha256: draft.targetSha256,
        module_sha256: draft.moduleSha256,
        hypothesis_id: hypothesisId,
        linked_unknown_ids: [...draft.linkedUnknownIds],
        evaluation_criteria: draft.evaluationCriteria,
      },
    });

    if (input.persist) {
      if (input.store === undefined) {
        return {
          warning: `Cannot persist planned experiment '${experiment.experiment_id}': store not provided`,
        };
      }
      const persistRes = this.#persistAtomically(
        input.store,
        experiment,
        auxEntry,
      );
      if (!persistRes.ok) {
        return { warning: persistRes.reason };
      }
    }

    return {
      experiment,
      ...(auxEntry === undefined ? {} : { auxiliary: auxEntry }),
    };
  }

  planFromGapsAndHypotheses(input: {
    readonly targetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly gaps: readonly KnowledgeGap[];
    readonly hypotheses: readonly Hypothesis[];
    readonly unknowns: readonly ResidualUnknown[];
    readonly store?: InvestigationProjectStorePort;
    readonly persistPlannedExperiments?: boolean;
  }): ExperimentPlanResult {
    const drafts: ExperimentDraftInput[] = [];
    const existingHypIds = new Set(
      input.hypotheses.map((h) => h.hypothesis_id),
    );
    const unkById = new Map(input.unknowns.map((u) => [u.unknown_id, u]));

    for (const gap of input.gaps) {
      if (gap.gap_kind === "missing_pseudocode") {
        const linkedHypId = gap.linked_hypothesis_ids[0];
        drafts.push({
          targetSha256: input.targetSha256,
          moduleSha256: gap.module_sha256,
          sessionId: input.sessionId,
          recordedAtUtc: input.recordedAtUtc,
          probeKind: "static_ghidra",
          operation: "list_procedures",
          parameters: { detail: "summary" },
          rationale: gap.summary,
          linkedUnknownIds: gap.linked_unknown_ids,
          ...(linkedHypId === undefined ? {} : { hypothesisId: linkedHypId }),
          evaluationCriteria: {
            supports_when: "Procedures listed and target pseudocode recovered",
            contradicts_when:
              "Target procedure absent from module symbol table",
            inconclusive_when: "Provider returned partial or truncated listing",
          },
        });
      } else if (
        gap.gap_kind === "unresolved_unknown" &&
        gap.linked_unknown_ids.length > 0
      ) {
        const unk = unkById.get(gap.linked_unknown_ids[0] ?? "");
        if (unk?.domain === "runtime") {
          const linkedHypId = gap.linked_hypothesis_ids[0];
          drafts.push({
            targetSha256: input.targetSha256,
            moduleSha256: gap.module_sha256,
            sessionId: input.sessionId,
            recordedAtUtc: input.recordedAtUtc,
            probeKind: "dynamic_frida",
            operation: "list_frida_processes",
            parameters: { device_id: "local" },
            rationale: gap.summary,
            linkedUnknownIds: gap.linked_unknown_ids,
            ...(linkedHypId === undefined ? {} : { hypothesisId: linkedHypId }),
            evaluationCriteria: {
              supports_when: "Runtime target process observed and attached",
              contradicts_when: "Target process absent under controlled replay",
              inconclusive_when: "Frida device unreachable or timed out",
            },
          });
        }
      }
    }

    return this.planFromDrafts({
      drafts,
      existingHypothesisIds: existingHypIds,
      ...(input.store === undefined ? {} : { store: input.store }),
      ...(input.persistPlannedExperiments === undefined
        ? {}
        : { persistPlannedExperiments: input.persistPlannedExperiments }),
    });
  }

  #buildAuxiliaryHypothesis(draft: ExperimentDraftInput): {
    readonly hypothesis: Hypothesis;
    readonly revision: HypothesisRevision;
  } {
    const preds: readonly StructuredPredicate[] =
      draft.auxiliaryPredicates && draft.auxiliaryPredicates.length > 0
        ? draft.auxiliaryPredicates
        : [
            {
              kind: "scope_match",
              target_sha256: draft.targetSha256,
              ...(draft.moduleSha256 === null
                ? {}
                : { module_sha256: draft.moduleSha256 }),
            },
          ];
    return createHypothesis({
      target_sha256: draft.targetSha256,
      module_sha256: draft.moduleSha256,
      statement: `Auxiliary hypothesis for planned probe '${draft.operation}': ${draft.rationale}`,
      structured_predicates: preds,
      linked_unknown_ids: draft.linkedUnknownIds,
      session_id: draft.sessionId,
      recorded_at_utc: draft.recordedAtUtc,
    });
  }

  #persistAtomically(
    store: InvestigationProjectStorePort,
    experiment: ExperimentRun,
    auxiliary?: {
      readonly hypothesis: Hypothesis;
      readonly revision: HypothesisRevision;
    },
  ): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    if (store.savePlannedExperimentWithHypothesis !== undefined) {
      const res = store.savePlannedExperimentWithHypothesis(
        experiment,
        auxiliary,
      );
      if (!res.ok) {
        return { ok: false, reason: res.error.message };
      }
      return { ok: true };
    }
    // Fallback for minimal test stubs that do not implement atomic recovery
    if (auxiliary !== undefined) {
      const hypRes = store.saveHypothesisRevision(
        auxiliary.hypothesis,
        auxiliary.revision,
      );
      if (!hypRes.ok) return { ok: false, reason: hypRes.error.message };
    }
    const expRes = store.saveExperiment(experiment);
    if (!expRes.ok) return { ok: false, reason: expRes.error.message };
    return { ok: true };
  }
}
