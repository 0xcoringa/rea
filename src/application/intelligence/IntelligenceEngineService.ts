import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import { digestCanonicalValue } from "../../domain/canonicalDigest.js";
import type { Evidence } from "../../domain/evidence.js";
import type { ContradictionFinding } from "../../domain/intelligence/contradictionFinding.js";
import type { InvestigationPriorityItem } from "../../domain/intelligence/investigationPriority.js";
import type { KnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import type { ExperimentRun } from "../../domain/knowledge/experiment.js";
import type { Hypothesis } from "../../domain/knowledge/hypothesis.js";
import { err, ok, type Result } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import type {
  ReasoningModelContextLimits,
  ReasoningModelPort,
} from "../../ports/ReasoningModelPort.js";
import { ContradictionDetectorService } from "./ContradictionDetectorService.js";
import { EvidenceHypothesisLinker } from "./EvidenceHypothesisLinker.js";
import { ExperimentPlannerService } from "./ExperimentPlannerService.js";
import { HypothesisSynthesisService } from "./HypothesisSynthesisService.js";
import { InvestigationPrioritizer } from "./InvestigationPrioritizer.js";
import { KnowledgeGapAnalyzer } from "./KnowledgeGapAnalyzer.js";
import {
  ReasoningModelValidator,
  type AdvisoryPrioritizationNote,
} from "./ReasoningModelValidator.js";
import type { LinkerEvaluationBatch } from "./types.js";

export interface InvestigationAssessment {
  readonly target_sha256: string;
  readonly hypotheses: readonly Hypothesis[];
  readonly linker_batch: LinkerEvaluationBatch;
  readonly contradictions: readonly ContradictionFinding[];
  readonly knowledge_gaps: readonly KnowledgeGap[];
  readonly planned_experiments: readonly ExperimentRun[];
  readonly prioritized_items: readonly InvestigationPriorityItem[];
  readonly advisory_notes: readonly AdvisoryPrioritizationNote[];
  readonly unpersisted_hypothesis_ids: readonly string[];
  readonly warnings: readonly string[];
  readonly used_reasoning_fallback: boolean;
}

export interface IncrementalEvidenceEvaluation {
  readonly evidence_id: string;
  readonly linker_batch: LinkerEvaluationBatch;
  readonly contradictions: readonly ContradictionFinding[];
  readonly knowledge_gaps: readonly KnowledgeGap[];
  readonly prioritized_items: readonly InvestigationPriorityItem[];
}

export class IntelligenceEngineService {
  readonly #linker: EvidenceHypothesisLinker;
  readonly #contradictionDetector: ContradictionDetectorService;
  readonly #gapAnalyzer: KnowledgeGapAnalyzer;
  readonly #synthesizer: HypothesisSynthesisService;
  readonly #planner: ExperimentPlannerService;
  readonly #prioritizer: InvestigationPrioritizer;
  readonly #validator: ReasoningModelValidator;

  constructor(deps?: {
    readonly linker?: EvidenceHypothesisLinker;
    readonly contradictionDetector?: ContradictionDetectorService;
    readonly gapAnalyzer?: KnowledgeGapAnalyzer;
    readonly synthesizer?: HypothesisSynthesisService;
    readonly planner?: ExperimentPlannerService;
    readonly prioritizer?: InvestigationPrioritizer;
    readonly validator?: ReasoningModelValidator;
  }) {
    this.#linker = deps?.linker ?? new EvidenceHypothesisLinker();
    this.#contradictionDetector =
      deps?.contradictionDetector ?? new ContradictionDetectorService();
    this.#gapAnalyzer = deps?.gapAnalyzer ?? new KnowledgeGapAnalyzer();
    this.#synthesizer = deps?.synthesizer ?? new HypothesisSynthesisService();
    this.#planner = deps?.planner ?? new ExperimentPlannerService();
    this.#prioritizer = deps?.prioritizer ?? new InvestigationPrioritizer();
    this.#validator =
      deps?.validator ?? new ReasoningModelValidator(this.#planner);
  }

  async assessInvestigation(input: {
    readonly store: InvestigationProjectStorePort;
    readonly targetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly persistHypothesisRevisions?: boolean;
    readonly persistSynthesizedHypotheses?: boolean;
    readonly persistPlannedExperiments?: boolean;
    readonly reasoningModel?: ReasoningModelPort;
    readonly reasoningLimits?: ReasoningModelContextLimits;
    readonly signal?: AbortSignal;
  }): Promise<Result<InvestigationAssessment, AnalysisError>> {
    // (1) Read authoritative state from store
    const metaRes = input.store.projectMeta();
    if (!metaRes.ok) return metaRes;
    const modRes = input.store.listModules();
    if (!modRes.ok) return modRes;
    const instRes = input.store.listModuleInstances();
    if (!instRes.ok) return instRes;
    const evRes = input.store.listEvidence();
    if (!evRes.ok) return evRes;
    const unkRes = input.store.listUnknowns();
    if (!unkRes.ok) return unkRes;
    const hypRes = input.store.listHypotheses();
    if (!hypRes.ok) return hypRes;

    const core = this.#runCoreAssessmentCycle({
      targetSha256: input.targetSha256,
      sessionId: input.sessionId,
      recordedAtUtc: input.recordedAtUtc,
      modules: modRes.value,
      instances: instRes.value,
      evidence: evRes.value,
      unknowns: unkRes.value,
      existingHypotheses: hypRes.value,
      store: input.store,
      persistHypothesisRevisions: input.persistHypothesisRevisions === true,
      persistSynthesizedHypotheses: input.persistSynthesizedHypotheses === true,
    });

    // (6) Deterministic planning + optional fail-closed reasoning model
    return ok(
      await this.#planModelAndPrioritize({
        projectId: metaRes.value.project_id,
        targetSha256: input.targetSha256,
        sessionId: input.sessionId,
        recordedAtUtc: input.recordedAtUtc,
        modules: modRes.value,
        evidence: evRes.value,
        unknowns: unkRes.value,
        allHypotheses: core.allHypotheses,
        finalLinkerBatch: core.finalLinkerBatch,
        finalContradictions: core.finalContradictions,
        finalGaps: core.finalGaps,
        unpersistedHypothesisIds: core.unpersistedHypothesisIds,
        warnings: core.warnings,
        store: input.store,
        persistPlannedExperiments: input.persistPlannedExperiments === true,
        ...(input.reasoningModel === undefined
          ? {}
          : { reasoningModel: input.reasoningModel }),
        ...(input.reasoningLimits === undefined
          ? {}
          : { reasoningLimits: input.reasoningLimits }),
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      }),
    );
  }

  #runCoreAssessmentCycle(input: {
    readonly targetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly modules: readonly import("../../domain/knowledge/moduleCoordinates.js").ModuleIdentity[];
    readonly instances: readonly import("../../domain/knowledge/moduleCoordinates.js").ModuleInstance[];
    readonly evidence: readonly Evidence[];
    readonly unknowns: readonly import("../../domain/residualUnknown.js").ResidualUnknown[];
    readonly existingHypotheses: readonly Hypothesis[];
    readonly store: InvestigationProjectStorePort;
    readonly persistHypothesisRevisions: boolean;
    readonly persistSynthesizedHypotheses: boolean;
  }) {
    const warnings: string[] = [];
    const initial = this.#evaluateSnapshot(
      input.existingHypotheses.map((hypothesis) => ({
        hypothesis,
        persisted: true,
      })),
      input,
    );

    // (5) Synthesize new hypotheses and evaluate them immediately in the same cycle
    const synthRes = this.#synthesizer.synthesize({
      targetSha256: input.targetSha256,
      sessionId: input.sessionId,
      nowUtc: input.recordedAtUtc,
      unknowns: input.unknowns,
      gaps: initial.gaps,
      existingHypotheses: input.existingHypotheses,
      store: input.store,
      persistSynthesizedHypotheses: input.persistSynthesizedHypotheses,
    });
    warnings.push(...synthRes.warnings);

    const existingIdSet = new Set(
      input.existingHypotheses.map((h) => h.hypothesis_id),
    );
    const newlySynthesized = synthRes.hypotheses.filter(
      (entry) => !existingIdSet.has(entry.hypothesis.hypothesis_id),
    );
    const finalSnap = this.#evaluateSnapshot(
      [
        ...input.existingHypotheses.map((hypothesis) => ({
          hypothesis,
          persisted: true,
        })),
        ...newlySynthesized,
      ],
      input,
    );

    return {
      allHypotheses: finalSnap.hypotheses,
      finalLinkerBatch: finalSnap.linkerBatch,
      finalContradictions: finalSnap.contradictions,
      finalGaps: finalSnap.gaps,
      unpersistedHypothesisIds: synthRes.unpersisted_hypothesis_ids,
      warnings,
    };
  }

  #evaluateSnapshot(
    hypothesesInput: readonly {
      readonly hypothesis: Hypothesis;
      readonly persisted: boolean;
    }[],
    input: {
      readonly targetSha256: string;
      readonly sessionId: string;
      readonly modules: readonly import("../../domain/knowledge/moduleCoordinates.js").ModuleIdentity[];
      readonly instances: readonly import("../../domain/knowledge/moduleCoordinates.js").ModuleInstance[];
      readonly evidence: readonly Evidence[];
      readonly unknowns: readonly import("../../domain/residualUnknown.js").ResidualUnknown[];
      readonly store: InvestigationProjectStorePort;
      readonly persistHypothesisRevisions: boolean;
    },
  ) {
    const linkerBatch = this.#linker.linkAll({
      hypotheses: hypothesesInput,
      evidence: input.evidence,
      sessionId: input.sessionId,
      store: input.store,
      persistRevisions: input.persistHypothesisRevisions,
    });
    const contradictions = this.#contradictionDetector.detect({
      targetSha256: input.targetSha256,
      linkerBatch,
      modules: input.modules,
      instances: input.instances,
      evidence: input.evidence,
      unknowns: input.unknowns,
    });
    const hypotheses = linkerBatch.evaluations.map((e) => e.hypothesis);
    const gaps = this.#gapAnalyzer.analyze({
      targetSha256: input.targetSha256,
      modules: input.modules,
      instances: input.instances,
      evidence: input.evidence,
      unknowns: input.unknowns,
      hypotheses,
      diagnosticGaps: contradictions.diagnostic_gaps,
    });
    return {
      linkerBatch,
      contradictions: contradictions.contradictions,
      hypotheses,
      gaps,
    };
  }

  async #planModelAndPrioritize(input: {
    readonly projectId: string;
    readonly targetSha256: string;
    readonly sessionId: string;
    readonly recordedAtUtc: string;
    readonly modules: readonly import("../../domain/knowledge/moduleCoordinates.js").ModuleIdentity[];
    readonly evidence: readonly Evidence[];
    readonly unknowns: readonly import("../../domain/residualUnknown.js").ResidualUnknown[];
    readonly allHypotheses: readonly Hypothesis[];
    readonly finalLinkerBatch: LinkerEvaluationBatch;
    readonly finalContradictions: readonly ContradictionFinding[];
    readonly finalGaps: readonly KnowledgeGap[];
    readonly unpersistedHypothesisIds: readonly string[];
    readonly warnings: string[];
    readonly store: InvestigationProjectStorePort;
    readonly persistPlannedExperiments: boolean;
    readonly reasoningModel?: ReasoningModelPort;
    readonly reasoningLimits?: ReasoningModelContextLimits;
    readonly signal?: AbortSignal;
  }): Promise<InvestigationAssessment> {
    const planRes = this.#planner.planFromGapsAndHypotheses({
      targetSha256: input.targetSha256,
      sessionId: input.sessionId,
      recordedAtUtc: input.recordedAtUtc,
      gaps: input.finalGaps,
      hypotheses: input.allHypotheses,
      unknowns: input.unknowns,
      store: input.store,
      persistPlannedExperiments: input.persistPlannedExperiments,
    });
    input.warnings.push(...planRes.warnings);

    const context = this.#validator.buildBoundedContext({
      projectId: input.projectId,
      targetSha256: input.targetSha256,
      modules: input.modules,
      unknowns: input.unknowns,
      hypotheses: input.allHypotheses,
      gaps: input.finalGaps,
      contradictions: input.finalContradictions,
      evidence: input.evidence,
      ...(input.reasoningLimits === undefined
        ? {}
        : { limits: input.reasoningLimits }),
    });

    const modelRes = await this.#validator.invokeAndValidate({
      ...(input.reasoningModel === undefined
        ? {}
        : { reasoningModel: input.reasoningModel }),
      context,
      sessionId: input.sessionId,
      recordedAtUtc: input.recordedAtUtc,
      knownModuleSha256s: new Set(input.modules.map((m) => m.module_sha256)),
      knownEvidenceIds: new Set(input.evidence.map((e) => e.evidence_id)),
      knownUnknownIds: new Set(input.unknowns.map((u) => u.unknown_id)),
      knownHypothesisIds: new Set(
        input.allHypotheses.map((h) => h.hypothesis_id),
      ),
      knownItemIds: new Set<string>([
        ...input.finalContradictions.map((c) => c.contradiction_id),
        ...input.unknowns.map((u) => u.unknown_id),
        ...input.finalGaps.map((g) => g.gap_id),
        ...input.allHypotheses.map((h) => h.hypothesis_id),
      ]),
      ...(input.reasoningLimits === undefined
        ? {}
        : { limits: input.reasoningLimits }),
      store: input.store,
      persist: input.persistPlannedExperiments,
      ...(input.signal === undefined ? {} : { signal: input.signal }),
    });
    input.warnings.push(...modelRes.warnings);

    const combinedHypotheses = [
      ...input.allHypotheses,
      ...modelRes.accepted_hypotheses.map((h) => h.hypothesis),
    ];
    const combinedExperiments = [
      ...planRes.planned_experiments,
      ...modelRes.accepted_experiments,
    ];

    // (7) Deterministic prioritization
    const prioritizedItems = this.#prioritizer.prioritize({
      contradictions: input.finalContradictions,
      unknowns: input.unknowns,
      gaps: input.finalGaps,
      hypotheses: combinedHypotheses,
      plannedExperiments: combinedExperiments,
    });

    return {
      target_sha256: input.targetSha256,
      hypotheses: combinedHypotheses,
      linker_batch: input.finalLinkerBatch,
      contradictions: input.finalContradictions,
      knowledge_gaps: input.finalGaps,
      planned_experiments: combinedExperiments,
      prioritized_items: prioritizedItems,
      advisory_notes: modelRes.advisory_notes,
      unpersisted_hypothesis_ids: input.unpersistedHypothesisIds,
      warnings: input.warnings,
      used_reasoning_fallback: modelRes.used_fallback,
    };
  }

  evaluateEvidenceIncrementally(input: {
    readonly store: InvestigationProjectStorePort;
    readonly evidence: Evidence;
    readonly targetSha256: string;
    readonly sessionId: string;
    readonly persistRevisions?: boolean;
  }): Result<IncrementalEvidenceEvaluation, AnalysisError> {
    // Mandatory canonical verification via store.getEvidence
    const getEvRes = input.store.getEvidence(input.evidence.evidence_id);
    if (!getEvRes.ok) return getEvRes;
    if (getEvRes.value === undefined) {
      return err(
        new AnalysisInputError(
          `Cannot evaluate non-persisted evidence '${input.evidence.evidence_id}' incrementally`,
          {
            remediationAction:
              "Persist evidence via store.recordEvidence before incremental evaluation.",
          },
        ),
      );
    }
    const persistedDigest = digestCanonicalValue(getEvRes.value, "Evidence");
    const inputDigest = digestCanonicalValue(input.evidence, "Evidence");
    if (persistedDigest !== inputDigest) {
      return err(
        new AnalysisInputError(
          `Canonical digest mismatch for evidence '${input.evidence.evidence_id}' against persisted store`,
          {
            remediationAction:
              "Reload canonical evidence from store.getEvidence before evaluating.",
          },
        ),
      );
    }

    const modRes = input.store.listModules();
    if (!modRes.ok) return modRes;
    const instRes = input.store.listModuleInstances();
    if (!instRes.ok) return instRes;
    const hypRes = input.store.listHypotheses();
    if (!hypRes.ok) return hypRes;
    const unkRes = input.store.listUnknowns();
    if (!unkRes.ok) return unkRes;

    const canonicalEvidence = [getEvRes.value];
    const linkerBatch = this.#linker.linkAll({
      hypotheses: hypRes.value.map((hypothesis) => ({
        hypothesis,
        persisted: true,
      })),
      evidence: canonicalEvidence,
      sessionId: input.sessionId,
      store: input.store,
      persistRevisions: input.persistRevisions ?? true,
    });

    const contradictions = this.#contradictionDetector.detect({
      targetSha256: input.targetSha256,
      linkerBatch,
      modules: modRes.value,
      instances: instRes.value,
      evidence: canonicalEvidence,
      unknowns: unkRes.value,
    });

    const updatedHypotheses = linkerBatch.evaluations.map((e) => e.hypothesis);
    const gaps = this.#gapAnalyzer.analyze({
      targetSha256: input.targetSha256,
      modules: modRes.value,
      instances: instRes.value,
      evidence: canonicalEvidence,
      unknowns: unkRes.value,
      hypotheses: updatedHypotheses,
      diagnosticGaps: contradictions.diagnostic_gaps,
    });

    const prioritizedItems = this.#prioritizer.prioritize({
      contradictions: contradictions.contradictions,
      unknowns: unkRes.value,
      gaps,
      hypotheses: updatedHypotheses,
      plannedExperiments: [],
    });

    return ok({
      evidence_id: getEvRes.value.evidence_id,
      linker_batch: linkerBatch,
      contradictions: contradictions.contradictions,
      knowledge_gaps: gaps,
      prioritized_items: prioritizedItems,
    });
  }
}
