import type { Evidence } from "../../domain/evidence.js";
import type { ContradictionFinding } from "../../domain/intelligence/contradictionFinding.js";
import type { KnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import {
  createHypothesis,
  structuredPredicateSchema,
  type Hypothesis,
  type HypothesisRevision,
} from "../../domain/knowledge/hypothesis.js";
import type { ModuleIdentity } from "../../domain/knowledge/moduleCoordinates.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { errorMessage } from "../../kernel/errorMessage.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import {
  DEFAULT_REASONING_MODEL_LIMITS,
  type ProposedExperimentDraft,
  type ProposedHypothesisDraft,
  type ReasoningModelContext,
  type ReasoningModelContextLimits,
  type ReasoningModelPort,
  type ReasoningModelSuggestionBatch,
} from "../../ports/ReasoningModelPort.js";
import {
  ExperimentPlannerService,
  type ExperimentDraftInput,
} from "./ExperimentPlannerService.js";
import {
  summarizeEvidenceForReasoning,
  type AdvisoryPrioritizationNote,
  type ValidatedReasoningOutput,
} from "./types.js";

export type { AdvisoryPrioritizationNote, ValidatedReasoningOutput };

export class ReasoningModelValidator {
  readonly #planner: ExperimentPlannerService;

  constructor(
    planner: ExperimentPlannerService = new ExperimentPlannerService(),
  ) {
    this.#planner = planner;
  }

  buildBoundedContext(input: {
    readonly projectId: string;
    readonly targetSha256: string;
    readonly modules: readonly ModuleIdentity[];
    readonly unknowns: readonly ResidualUnknown[];
    readonly hypotheses: readonly Hypothesis[];
    readonly gaps: readonly KnowledgeGap[];
    readonly contradictions: readonly ContradictionFinding[];
    readonly evidence: readonly Evidence[];
    readonly limits?: ReasoningModelContextLimits;
  }): ReasoningModelContext {
    const limits = input.limits ?? DEFAULT_REASONING_MODEL_LIMITS;
    let modules = input.modules.slice(0, limits.max_modules);
    let unknowns = input.unknowns.slice(0, limits.max_unknowns);
    let hypotheses = input.hypotheses.slice(0, limits.max_hypotheses);
    let gaps = input.gaps.slice(0, limits.max_gaps);
    let contradictions = input.contradictions.slice(
      0,
      limits.max_contradictions,
    );
    let evidenceSummaries = input.evidence
      .slice(0, limits.max_evidence_summaries)
      .map((e) =>
        summarizeEvidenceForReasoning(e, limits.max_summary_chars_per_evidence),
      );

    let truncated =
      modules.length < input.modules.length ||
      unknowns.length < input.unknowns.length ||
      hypotheses.length < input.hypotheses.length ||
      gaps.length < input.gaps.length ||
      contradictions.length < input.contradictions.length ||
      evidenceSummaries.length < input.evidence.length;

    const build = (): ReasoningModelContext => ({
      project_id: input.projectId,
      target_sha256: input.targetSha256,
      context_truncated: truncated,
      modules,
      unknowns,
      hypotheses,
      gaps,
      contradictions,
      evidence_summaries: evidenceSummaries,
    });

    while (
      Buffer.byteLength(JSON.stringify(build()), "utf8") >
      limits.max_context_bytes
    ) {
      truncated = true;
      if (evidenceSummaries.length > 0)
        evidenceSummaries = evidenceSummaries.slice(
          0,
          Math.floor(evidenceSummaries.length / 2),
        );
      else if (hypotheses.length > 0)
        hypotheses = hypotheses.slice(0, Math.floor(hypotheses.length / 2));
      else if (gaps.length > 0)
        gaps = gaps.slice(0, Math.floor(gaps.length / 2));
      else if (unknowns.length > 0)
        unknowns = unknowns.slice(0, Math.floor(unknowns.length / 2));
      else if (contradictions.length > 0)
        contradictions = contradictions.slice(
          0,
          Math.floor(contradictions.length / 2),
        );
      else if (modules.length > 0)
        modules = modules.slice(0, Math.floor(modules.length / 2));
      else break;
    }

    return build();
  }

  validateBatch(input: {
    readonly batch: ReasoningModelSuggestionBatch;
    readonly activeTargetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownEvidenceIds: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
    readonly knownHypothesisIds: ReadonlySet<string>;
    readonly knownItemIds: ReadonlySet<string>;
    readonly limits?: ReasoningModelContextLimits;
    readonly store?: InvestigationProjectStorePort;
    readonly persist?: boolean;
  }): ValidatedReasoningOutput {
    const limits = input.limits ?? DEFAULT_REASONING_MODEL_LIMITS;
    const warnings: string[] = [];

    const byteLen = Buffer.byteLength(JSON.stringify(input.batch), "utf8");
    if (byteLen > limits.max_output_bytes) {
      return {
        accepted_hypotheses: [],
        accepted_experiments: [],
        advisory_notes: [],
        warnings: [
          `ReasoningModel output (${String(byteLen)} bytes) exceeded max_output_bytes (${String(limits.max_output_bytes)}); falling back to deterministic output`,
        ],
        used_fallback: true,
      };
    }

    const { acceptedHypotheses, validHypothesisIds } =
      this.#collectValidHypotheses({
        drafts: input.batch.proposed_hypotheses,
        limit: limits.max_proposed_hypotheses,
        activeTargetSha256: input.activeTargetSha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        knownModuleSha256s: input.knownModuleSha256s,
        knownEvidenceIds: input.knownEvidenceIds,
        knownUnknownIds: input.knownUnknownIds,
        knownHypothesisIds: input.knownHypothesisIds,
        warnings,
      });

    const plannerDrafts = this.#collectValidExperiments({
      drafts: input.batch.proposed_experiments,
      limit: limits.max_proposed_experiments,
      activeTargetSha256: input.activeTargetSha256,
      sessionId: input.sessionId,
      recordedAtUtc: input.recordedAtUtc,
      knownModuleSha256s: input.knownModuleSha256s,
      knownUnknownIds: input.knownUnknownIds,
      validHypothesisIds,
      warnings,
    });

    const planResult = this.#planner.planFromDrafts({
      drafts: plannerDrafts,
      existingHypothesisIds: validHypothesisIds,
      ...(input.store === undefined ? {} : { store: input.store }),
      ...(input.persist === undefined
        ? {}
        : { persistPlannedExperiments: input.persist }),
    });
    warnings.push(...planResult.warnings);

    const advisoryNotes: AdvisoryPrioritizationNote[] = [];
    for (const note of input.batch.prioritization_notes) {
      if (input.knownItemIds.has(note.item_id)) {
        advisoryNotes.push({
          item_id: note.item_id,
          rationale: note.rationale,
        });
      } else {
        warnings.push(
          `Rejected advisory prioritization note for unknown item '${note.item_id}'`,
        );
      }
    }

    return {
      accepted_hypotheses: acceptedHypotheses,
      accepted_experiments: planResult.planned_experiments,
      advisory_notes: advisoryNotes,
      warnings,
      used_fallback: false,
    };
  }

  #collectValidHypotheses(input: {
    readonly drafts: readonly ProposedHypothesisDraft[];
    readonly limit: number;
    readonly activeTargetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownEvidenceIds: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
    readonly knownHypothesisIds: ReadonlySet<string>;
    readonly warnings: string[];
  }) {
    const acceptedHypotheses: {
      readonly hypothesis: Hypothesis;
      readonly revision: HypothesisRevision;
    }[] = [];
    const validHypothesisIds = new Set(input.knownHypothesisIds);
    const hypDrafts = input.drafts.slice(0, input.limit);
    if (input.drafts.length > hypDrafts.length) {
      input.warnings.push(
        `Truncated proposed_hypotheses to max_proposed_hypotheses=${String(input.limit)}`,
      );
    }
    for (const draft of hypDrafts) {
      const checked = this.#validateHypothesisDraft({
        draft,
        activeTargetSha256: input.activeTargetSha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        knownModuleSha256s: input.knownModuleSha256s,
        knownEvidenceIds: input.knownEvidenceIds,
        knownUnknownIds: input.knownUnknownIds,
      });
      if (!checked.ok) {
        input.warnings.push(checked.reason);
        continue;
      }
      acceptedHypotheses.push(checked.entry);
      validHypothesisIds.add(checked.entry.hypothesis.hypothesis_id);
    }
    return { acceptedHypotheses, validHypothesisIds };
  }

  #collectValidExperiments(input: {
    readonly drafts: readonly ProposedExperimentDraft[];
    readonly limit: number;
    readonly activeTargetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
    readonly validHypothesisIds: ReadonlySet<string>;
    readonly warnings: string[];
  }): ExperimentDraftInput[] {
    const expDrafts = input.drafts.slice(0, input.limit);
    if (input.drafts.length > expDrafts.length) {
      input.warnings.push(
        `Truncated proposed_experiments to max_proposed_experiments=${String(input.limit)}`,
      );
    }
    const plannerDrafts: ExperimentDraftInput[] = [];
    for (const draft of expDrafts) {
      const checked = this.#validateExperimentDraft({
        draft,
        activeTargetSha256: input.activeTargetSha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        knownModuleSha256s: input.knownModuleSha256s,
        knownUnknownIds: input.knownUnknownIds,
        validHypothesisIds: input.validHypothesisIds,
      });
      if (!checked.ok) {
        input.warnings.push(checked.reason);
        continue;
      }
      plannerDrafts.push(checked.plannerDraft);
    }
    return plannerDrafts;
  }

  async invokeAndValidate(input: {
    readonly reasoningModel?: ReasoningModelPort;
    readonly context: ReasoningModelContext;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownEvidenceIds: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
    readonly knownHypothesisIds: ReadonlySet<string>;
    readonly knownItemIds: ReadonlySet<string>;
    readonly limits?: ReasoningModelContextLimits;
    readonly store?: InvestigationProjectStorePort;
    readonly persist?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<ValidatedReasoningOutput> {
    if (input.reasoningModel === undefined) {
      return {
        accepted_hypotheses: [],
        accepted_experiments: [],
        advisory_notes: [],
        warnings: [],
        used_fallback: false,
      };
    }

    try {
      const res = await input.reasoningModel.propose(input.context, {
        ...(input.limits === undefined ? {} : { limits: input.limits }),
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      });
      if (!res.ok) {
        return {
          accepted_hypotheses: [],
          accepted_experiments: [],
          advisory_notes: [],
          warnings: [
            `ReasoningModel '${input.reasoningModel.modelId}' failed: ${res.error.message}`,
          ],
          used_fallback: true,
        };
      }
      return this.validateBatch({
        batch: res.value,
        activeTargetSha256: input.context.target_sha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        knownModuleSha256s: input.knownModuleSha256s,
        knownEvidenceIds: input.knownEvidenceIds,
        knownUnknownIds: input.knownUnknownIds,
        knownHypothesisIds: input.knownHypothesisIds,
        knownItemIds: input.knownItemIds,
        ...(input.limits === undefined ? {} : { limits: input.limits }),
        ...(input.store === undefined ? {} : { store: input.store }),
        ...(input.persist === undefined ? {} : { persist: input.persist }),
      });
    } catch (error) {
      return {
        accepted_hypotheses: [],
        accepted_experiments: [],
        advisory_notes: [],
        warnings: [
          `ReasoningModel threw unexpected error: ${errorMessage(error)}`,
        ],
        used_fallback: true,
      };
    }
  }

  #validateHypothesisDraft(input: {
    readonly draft: ProposedHypothesisDraft;
    readonly activeTargetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownEvidenceIds: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
  }):
    | {
        readonly ok: true;
        readonly entry: {
          readonly hypothesis: Hypothesis;
          readonly revision: HypothesisRevision;
        };
      }
    | { readonly ok: false; readonly reason: string } {
    const { draft } = input;
    if (draft.target_sha256 !== input.activeTargetSha256) {
      return {
        ok: false,
        reason: `Rejected model hypothesis for foreign target_sha256 '${draft.target_sha256}'`,
      };
    }
    if (
      draft.module_sha256 !== null &&
      !input.knownModuleSha256s.has(draft.module_sha256)
    ) {
      return {
        ok: false,
        reason: `Rejected model hypothesis for unknown module_sha256 '${draft.module_sha256}'`,
      };
    }
    if (draft.structured_predicates.length === 0) {
      return {
        ok: false,
        reason: "Rejected model hypothesis with empty structured_predicates",
      };
    }
    for (const pred of draft.structured_predicates) {
      const parsed = structuredPredicateSchema.safeParse(pred);
      if (!parsed.success) {
        return {
          ok: false,
          reason: `Rejected model hypothesis with invalid predicate: ${parsed.error.message}`,
        };
      }
      if (
        "module_sha256" in parsed.data &&
        parsed.data.module_sha256 !== undefined &&
        !input.knownModuleSha256s.has(parsed.data.module_sha256)
      ) {
        return {
          ok: false,
          reason: `Rejected model hypothesis referencing unknown predicate module '${parsed.data.module_sha256}'`,
        };
      }
    }
    for (const evId of draft.supporting_evidence_ids) {
      if (!input.knownEvidenceIds.has(evId)) {
        return {
          ok: false,
          reason: `Rejected model hypothesis referencing unknown evidence '${evId}'`,
        };
      }
    }
    for (const unkId of draft.linked_unknown_ids) {
      if (!input.knownUnknownIds.has(unkId)) {
        return {
          ok: false,
          reason: `Rejected model hypothesis referencing unknown ResidualUnknown '${unkId}'`,
        };
      }
    }
    // Always enforce status='proposed' (createHypothesis) — never grant factual tier
    const entry = createHypothesis({
      target_sha256: draft.target_sha256,
      module_sha256: draft.module_sha256,
      statement: draft.statement,
      structured_predicates: draft.structured_predicates,
      linked_unknown_ids: draft.linked_unknown_ids,
      session_id: input.sessionId,
      recorded_at_utc: input.recordedAtUtc,
    });
    return { ok: true, entry };
  }

  #validateExperimentDraft(input: {
    readonly draft: ProposedExperimentDraft;
    readonly activeTargetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly knownModuleSha256s: ReadonlySet<string>;
    readonly knownUnknownIds: ReadonlySet<string>;
    readonly validHypothesisIds: ReadonlySet<string>;
  }):
    | { readonly ok: true; readonly plannerDraft: ExperimentDraftInput }
    | { readonly ok: false; readonly reason: string } {
    const { draft } = input;
    const meta = draft.plan_metadata;
    if (meta.target_sha256 !== input.activeTargetSha256) {
      return {
        ok: false,
        reason: `Rejected model experiment for foreign target_sha256 '${meta.target_sha256}'`,
      };
    }
    if (
      meta.module_sha256 !== null &&
      !input.knownModuleSha256s.has(meta.module_sha256)
    ) {
      return {
        ok: false,
        reason: `Rejected model experiment for unknown module_sha256 '${meta.module_sha256}'`,
      };
    }
    if (!input.validHypothesisIds.has(meta.hypothesis_id)) {
      return {
        ok: false,
        reason: `Rejected model experiment referencing unknown hypothesis '${meta.hypothesis_id}'`,
      };
    }
    for (const unkId of meta.linked_unknown_ids) {
      if (!input.knownUnknownIds.has(unkId)) {
        return {
          ok: false,
          reason: `Rejected model experiment referencing unknown ResidualUnknown '${unkId}'`,
        };
      }
    }
    return {
      ok: true,
      plannerDraft: {
        targetSha256: meta.target_sha256,
        moduleSha256: meta.module_sha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        probeKind: draft.probe_kind,
        operation: draft.operation,
        parameters: draft.parameters,
        rationale: meta.rationale,
        linkedUnknownIds: meta.linked_unknown_ids,
        hypothesisId: meta.hypothesis_id,
        evaluationCriteria: meta.evaluation_criteria,
      },
    };
  }
}
