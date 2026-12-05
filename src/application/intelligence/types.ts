import type { z } from "zod";
import { ellipsisExcerpt } from "../../domain/excerpt.js";
import type { Evidence } from "../../domain/evidence.js";
import type { ContradictionFinding } from "../../domain/intelligence/contradictionFinding.js";
import type { InvestigationPriorityItem } from "../../domain/intelligence/investigationPriority.js";
import type { KnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import type { PredicateOutcomeKind } from "../../domain/intelligence/predicateEvaluation.js";
import type { ExperimentRun } from "../../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
  StructuredPredicate,
} from "../../domain/knowledge/hypothesis.js";
import { evidenceTargetSha256 } from "../../domain/knowledge/semanticUnknownBinding.js";
import type { EvidenceSummaryForReasoning } from "../../ports/ReasoningModelPort.js";

export type ToolInputSchemaRegistry = Readonly<Record<string, z.ZodTypeAny>>;

export interface EvidenceEvaluationOutcome {
  readonly evidence_id: string;
  readonly hypothesis_id: string;
  readonly kind: PredicateOutcomeKind;
  readonly reason: string;
  readonly matched_entities: readonly string[];
  readonly predicate_outcomes: readonly {
    readonly predicate: StructuredPredicate;
    readonly kind: PredicateOutcomeKind;
    readonly reason: string;
  }[];
}

export interface HypothesisLinkEvaluation {
  readonly hypothesis: Hypothesis;
  readonly persisted: boolean;
  readonly updated: boolean;
  readonly outcomes: readonly EvidenceEvaluationOutcome[];
}

export interface LinkerEvaluationBatch {
  readonly evaluations: readonly HypothesisLinkEvaluation[];
  readonly updated_hypothesis_ids: readonly string[];
  readonly warnings: readonly string[];
}

export interface IncrementalEvaluationResult {
  readonly status: "ok" | "partial_failure";
  readonly evaluated_hypothesis_ids: readonly string[];
  readonly updated_hypothesis_ids: readonly string[];
  readonly pending_reassessment: boolean;
  readonly warnings: readonly string[];
}

export interface IntelligenceAssessmentReport {
  readonly target_sha256: string;
  readonly hypotheses: readonly Hypothesis[];
  readonly unpersisted_hypothesis_ids: readonly string[];
  readonly gaps: readonly KnowledgeGap[];
  readonly contradictions: readonly ContradictionFinding[];
  readonly suggested_experiments: readonly ExperimentRun[];
  readonly priority_queue: readonly InvestigationPriorityItem[];
  readonly advisory_notes: readonly {
    readonly item_id: string;
    readonly rationale: string;
  }[];
  readonly reasoning_fallback_used: boolean;
  readonly warnings: readonly string[];
}

export interface EvidenceAssessmentCandidate {
  readonly evidence: Evidence;
  readonly persisted: boolean;
}

export interface AdvisoryPrioritizationNote {
  readonly item_id: string;
  readonly rationale: string;
}

export interface ValidatedReasoningOutput {
  readonly accepted_hypotheses: readonly {
    readonly hypothesis: Hypothesis;
    readonly revision: HypothesisRevision;
  }[];
  readonly accepted_experiments: readonly ExperimentRun[];
  readonly advisory_notes: readonly AdvisoryPrioritizationNote[];
  readonly warnings: readonly string[];
  readonly used_fallback: boolean;
}

export const summarizeEvidenceForReasoning = (
  ev: Evidence,
  maxChars: number,
): EvidenceSummaryForReasoning => {
  const raw = JSON.stringify(ev.normalized_result ?? ev.raw_result ?? null);
  return {
    evidence_id: ev.evidence_id,
    operation: ev.operation,
    confidence: ev.confidence,
    target_sha256: evidenceTargetSha256(ev) ?? null,
    summary: ellipsisExcerpt(raw, maxChars),
  };
};
