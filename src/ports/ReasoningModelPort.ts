import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type { ContradictionFinding } from "../domain/intelligence/contradictionFinding.js";
import type { KnowledgeGap } from "../domain/intelligence/knowledgeGap.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type {
  ExperimentProbeKind,
  ExperimentPlanMetadata,
} from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  StructuredPredicate,
} from "../domain/knowledge/hypothesis.js";
import type { ModuleIdentity } from "../domain/knowledge/moduleCoordinates.js";
import type { ResidualUnknown } from "../domain/residualUnknown.js";
import type { Result } from "../domain/result.js";

export interface ReasoningModelContextLimits {
  readonly max_modules: number;
  readonly max_unknowns: number;
  readonly max_hypotheses: number;
  readonly max_gaps: number;
  readonly max_contradictions: number;
  readonly max_evidence_summaries: number;
  readonly max_summary_chars_per_evidence: number;
  readonly max_context_bytes: number;
  readonly max_output_bytes: number;
  readonly max_proposed_hypotheses: number;
  readonly max_proposed_experiments: number;
}

export const DEFAULT_REASONING_MODEL_LIMITS: ReasoningModelContextLimits = {
  max_modules: 32,
  max_unknowns: 50,
  max_hypotheses: 50,
  max_gaps: 50,
  max_contradictions: 30,
  max_evidence_summaries: 100,
  max_summary_chars_per_evidence: 512,
  max_context_bytes: 65_536,
  max_output_bytes: 32_768,
  max_proposed_hypotheses: 20,
  max_proposed_experiments: 20,
};

export interface EvidenceSummaryForReasoning {
  readonly evidence_id: string;
  readonly operation: string;
  readonly confidence: "observed" | "derived" | "inferred";
  readonly target_sha256: string | null;
  readonly summary: string;
}

export interface ReasoningModelContext {
  readonly project_id: string;
  readonly target_sha256: string;
  readonly context_truncated: boolean;
  readonly modules: readonly ModuleIdentity[];
  readonly unknowns: readonly ResidualUnknown[];
  readonly hypotheses: readonly Hypothesis[];
  readonly gaps: readonly KnowledgeGap[];
  readonly contradictions: readonly ContradictionFinding[];
  readonly evidence_summaries: readonly EvidenceSummaryForReasoning[];
}

export interface ProposedHypothesisDraft {
  readonly target_sha256: string;
  readonly module_sha256: string | null;
  readonly statement: string;
  readonly structured_predicates: readonly StructuredPredicate[];
  readonly supporting_evidence_ids: readonly string[];
  readonly linked_unknown_ids: readonly string[];
  readonly rationale: string;
}

export interface ProposedExperimentDraft {
  readonly probe_kind: ExperimentProbeKind;
  readonly operation: string;
  readonly parameters: Readonly<Record<string, JsonValue>>;
  readonly plan_metadata: ExperimentPlanMetadata;
}

export interface ReasoningModelSuggestionBatch {
  readonly model_id: string;
  readonly model_version: string;
  readonly proposed_hypotheses: readonly ProposedHypothesisDraft[];
  readonly proposed_experiments: readonly ProposedExperimentDraft[];
  /** Advisory notes only; never alter deterministic priority_score or tie-breaking. */
  readonly prioritization_notes: readonly {
    readonly item_id: string;
    readonly rationale: string;
  }[];
}

/**
 * Optional reasoning model port. The Intelligence Engine must remain fully
 * deterministic when no port is bound, and validate all model suggestions
 * fail-closed without ever granting epistemic fact authority.
 */
export interface ReasoningModelPort {
  readonly modelId: string;
  readonly modelVersion: string;
  propose(
    context: ReasoningModelContext,
    options?: {
      readonly limits?: ReasoningModelContextLimits;
      readonly signal?: AbortSignal;
    },
  ): Promise<Result<ReasoningModelSuggestionBatch, AnalysisError>>;
}
