import { ellipsisExcerpt } from "../../domain/excerpt.js";
import type { Evidence } from "../../domain/evidence.js";
import type { PredicateOutcomeKind } from "../../domain/intelligence/predicateEvaluation.js";
import type { ExperimentRun } from "../../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
  StructuredPredicate,
} from "../../domain/knowledge/hypothesis.js";
import { evidenceTargetSha256 } from "../../domain/knowledge/semanticUnknownBinding.js";
import type { EvidenceSummaryForReasoning } from "../../ports/ReasoningModelPort.js";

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
