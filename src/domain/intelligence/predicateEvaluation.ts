import { isRecord } from "../../kernel/isRecord.js";
import type { Evidence } from "../evidence.js";
import {
  epistemicTierForEvidence,
  isComputationallyVerifiableTier,
} from "../knowledge/epistemicTier.js";
import type { StructuredPredicate } from "../knowledge/hypothesis.js";
import {
  evidenceTargetSha256,
  matchesModuleSha,
  matchesSinglePredicate,
} from "../knowledge/semanticUnknownBinding.js";

export type PredicateOutcomeKind =
  | "support"
  | "contradiction"
  | "not_applicable"
  | "inconclusive";

export interface PredicateEvaluationResult {
  readonly kind: PredicateOutcomeKind;
  readonly reason: string;
  readonly matched_entity?: string;
}

const DECOMPILE_OR_DISASM_OPERATIONS = new Set([
  "procedure_pseudo_code",
  "procedure_assembly",
  "analyze_function",
]);

const STRUCTURAL_ABSENCE_REASONS = new Set(["not_code", "non_function"]);

const OPERATIONAL_FAILURE_TOKENS = [
  "timeout",
  "timed out",
  "unavailable",
  "instrumentation_error",
  "environment_mismatch",
  "aborted",
  "cancelled",
];

const extractExplicitModuleSha = (evidence: Evidence): string | undefined => {
  if (
    isRecord(evidence.normalized_result) &&
    typeof evidence.normalized_result.module_sha256 === "string"
  ) {
    return evidence.normalized_result.module_sha256;
  }
  return evidenceTargetSha256(evidence);
};

const hasOperationalFailure = (evidence: Evidence): boolean => {
  if (
    isRecord(evidence.normalized_result) &&
    (typeof evidence.normalized_result.error === "string" ||
      evidence.normalized_result.operational_failure === true)
  )
    return true;
  return evidence.limitations.some((lim) => {
    const lower = lim.toLowerCase();
    return OPERATIONAL_FAILURE_TOKENS.some((tok) => lower.includes(tok));
  });
};

const refuteDifferentialCheck = (
  predicate: Extract<
    StructuredPredicate,
    { kind: "differential_check_passed" }
  >,
  evidence: Evidence,
): string | undefined => {
  if (evidence.authority !== "controlled-replay") return undefined;
  if (
    predicate.target_operation !== undefined &&
    evidence.operation !== predicate.target_operation
  )
    return undefined;
  if (
    isRecord(evidence.normalized_result) &&
    evidence.normalized_result.passed === false
  ) {
    return `Differential check '${evidence.operation}' positively observed passed=false`;
  }
  return undefined;
};

const refuteDecompileOrDisasm = (
  predicate: Extract<
    StructuredPredicate,
    { kind: "function_decompiled_or_disassembled" }
  >,
  evidence: Evidence,
  expectedModuleSha: string | undefined,
): string | undefined => {
  if (!DECOMPILE_OR_DISASM_OPERATIONS.has(evidence.operation)) return undefined;
  if (!matchesModuleSha(evidence, expectedModuleSha)) return undefined;
  if (
    !JSON.stringify(evidence.parameters).includes(predicate.target_coordinate)
  )
    return undefined;
  if (!isRecord(evidence.normalized_result)) return undefined;
  const absence = evidence.normalized_result.pseudocodeAbsence;
  const reason = isRecord(absence) ? absence.reason : undefined;
  if (
    (typeof reason === "string" && STRUCTURAL_ABSENCE_REASONS.has(reason)) ||
    evidence.normalized_result.not_code === true
  ) {
    return `Coordinate '${predicate.target_coordinate}' positively declared non-code/non-function`;
  }
  return undefined;
};

const refuteExcludedCoordinate = (
  predicate: Extract<
    StructuredPredicate,
    { kind: "address_or_rva_observed" | "runtime_call_observed" }
  >,
  evidence: Evidence,
  expectedModuleSha: string | undefined,
): string | undefined => {
  if (evidence.relationship_coverage?.status !== "complete") return undefined;
  if (evidence.limitations.length > 0) return undefined;
  if (!matchesModuleSha(evidence, expectedModuleSha)) return undefined;
  const coord =
    predicate.kind === "runtime_call_observed"
      ? predicate.rva
      : (predicate.rva ??
        predicate.address ??
        (predicate.file_offset === undefined
          ? undefined
          : String(predicate.file_offset)));
  if (coord === undefined || !isRecord(evidence.normalized_result))
    return undefined;
  const isExcluded =
    evidence.normalized_result.unreachable === true ||
    evidence.normalized_result.excluded === true;
  if (isExcluded && JSON.stringify(evidence.parameters).includes(coord)) {
    return `Complete analysis positively excluded coordinate '${coord}'`;
  }
  return undefined;
};

const checkPositiveRefutation = (
  predicate: StructuredPredicate,
  evidence: Evidence,
  expectedModuleSha: string | undefined,
): string | undefined => {
  if (hasOperationalFailure(evidence)) return undefined;
  if (predicate.kind === "differential_check_passed")
    return refuteDifferentialCheck(predicate, evidence);
  if (predicate.kind === "function_decompiled_or_disassembled")
    return refuteDecompileOrDisasm(predicate, evidence, expectedModuleSha);
  if (
    predicate.kind === "address_or_rva_observed" ||
    predicate.kind === "runtime_call_observed"
  ) {
    return refuteExcludedCoordinate(predicate, evidence, expectedModuleSha);
  }
  return undefined;
};

const checkScopeMismatch = (input: {
  readonly predicate: StructuredPredicate;
  readonly evidence: Evidence;
  readonly expectedTargetSha: string;
  readonly expectedModuleSha: string | undefined;
  readonly evTargetSha: string | undefined;
  readonly evModuleSha: string | undefined;
}): PredicateEvaluationResult | undefined => {
  const {
    predicate,
    evidence,
    expectedTargetSha,
    expectedModuleSha,
    evTargetSha,
    evModuleSha,
  } = input;
  if (evTargetSha !== undefined && evTargetSha !== expectedTargetSha) {
    return {
      kind: "not_applicable",
      reason: `scope_mismatch: evidence target '${evTargetSha}' differs from '${expectedTargetSha}'`,
    };
  }
  if (
    expectedModuleSha !== undefined &&
    evModuleSha !== undefined &&
    evModuleSha !== expectedModuleSha
  ) {
    return {
      kind: "not_applicable",
      reason: `scope_mismatch: evidence module '${evModuleSha}' differs from '${expectedModuleSha}'`,
    };
  }
  if (
    predicate.kind === "differential_check_passed" &&
    predicate.target_operation !== undefined &&
    evidence.operation !== predicate.target_operation
  ) {
    return {
      kind: "not_applicable",
      reason: `scope_mismatch: operation '${evidence.operation}' differs from '${predicate.target_operation}'`,
    };
  }
  return undefined;
};

const checkIdentityAndEpistemicTier = (
  evidence: Evidence,
  expectedModuleSha: string | undefined,
  evTargetSha: string | undefined,
  evModuleSha: string | undefined,
): PredicateEvaluationResult | undefined => {
  if (evTargetSha === undefined) {
    return {
      kind: "inconclusive",
      reason: "insufficient_identity: evidence lacks verifiable target_sha256",
    };
  }
  if (expectedModuleSha !== undefined && evModuleSha === undefined) {
    return {
      kind: "inconclusive",
      reason: "insufficient_identity: evidence lacks module_sha256",
    };
  }
  if (
    evidence.predicate_type === "rea.residual-unknown-mutation" ||
    !isComputationallyVerifiableTier(epistemicTierForEvidence(evidence))
  ) {
    return {
      kind: "inconclusive",
      reason: `epistemic_tier '${epistemicTierForEvidence(evidence)}' is not computationally verifiable`,
    };
  }
  return undefined;
};

/**
 * Pure single authority for evaluating an `Evidence` against a `StructuredPredicate`.
 * Strict precedence:
 * 1) target/module/scope mismatch -> `not_applicable`
 * 2) missing required identity -> `inconclusive`
 * 3) non-factual epistemic tier (`inference`) -> `inconclusive`
 * 4) admissible positive refutation (BEFORE support) -> `contradiction`
 * 5) positive support match -> `support`
 * 6) default fallback (missing match / partial coverage / operational error) -> `inconclusive`
 */
export const evaluatePredicateAgainstEvidence = (input: {
  readonly predicate: StructuredPredicate;
  readonly evidence: Evidence;
  readonly hypothesisTargetSha256: string;
  readonly hypothesisModuleSha256: string | null;
}): PredicateEvaluationResult => {
  const {
    predicate,
    evidence,
    hypothesisTargetSha256,
    hypothesisModuleSha256,
  } = input;
  const evTargetSha = evidenceTargetSha256(evidence);
  const expectedTargetSha =
    predicate.kind === "scope_match"
      ? predicate.target_sha256
      : hypothesisTargetSha256;
  const expectedModuleSha =
    ("module_sha256" in predicate ? predicate.module_sha256 : undefined) ??
    hypothesisModuleSha256 ??
    undefined;
  const evModuleSha = extractExplicitModuleSha(evidence);

  const mismatch = checkScopeMismatch({
    predicate,
    evidence,
    expectedTargetSha,
    expectedModuleSha,
    evTargetSha,
    evModuleSha,
  });
  if (mismatch !== undefined) return mismatch;

  const gate = checkIdentityAndEpistemicTier(
    evidence,
    expectedModuleSha,
    evTargetSha,
    evModuleSha,
  );
  if (gate !== undefined) return gate;

  const refutation = checkPositiveRefutation(
    predicate,
    evidence,
    expectedModuleSha,
  );
  if (refutation !== undefined)
    return { kind: "contradiction", reason: refutation };

  const matched = matchesSinglePredicate(predicate, evidence);
  if (matched !== undefined) {
    return {
      kind: "support",
      reason: `Predicate '${predicate.kind}' satisfied by evidence '${evidence.evidence_id}'`,
      matched_entity: matched,
    };
  }

  return {
    kind: "inconclusive",
    reason: hasOperationalFailure(evidence)
      ? "operational_failure: inconclusive result does not refute predicate"
      : `no_match: evidence '${evidence.evidence_id}' neither supports nor positively refutes '${predicate.kind}'`,
  };
};
