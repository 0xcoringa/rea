import { z } from "zod";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { experimentRunSchema } from "../knowledge/experiment.js";
import { compareUnicodeCodePoints } from "../unicodeCodePointOrder.js";
import {
  INTELLIGENCE_SEVERITIES,
  type IntelligenceSeverity,
} from "./knowledgeGap.js";

export const PRIORITY_ITEM_KINDS = [
  "contradiction",
  "unknown",
  "knowledge_gap",
  "hypothesis",
] as const;

export type PriorityItemKind = (typeof PRIORITY_ITEM_KINDS)[number];

export const PRIORITY_BANDS = ["critical", "high", "medium", "low"] as const;
export type PriorityBand = (typeof PRIORITY_BANDS)[number];

export const PRIORITY_FACTOR_NAMES = [
  "severity",
  "contradiction_present",
  "blocking_dependency_count",
  "coverage_or_experiment_gap",
  "has_executable_probe",
] as const;

export type PriorityFactorName = (typeof PRIORITY_FACTOR_NAMES)[number];

export const priorityFactorDetailSchema = z.strictObject({
  factor: z.enum(PRIORITY_FACTOR_NAMES),
  weight: z.int().nonnegative(),
  applied_points: z.int().nonnegative(),
  detail: z.string().min(1),
});

export type PriorityFactorDetail = z.infer<typeof priorityFactorDetailSchema>;

export const investigationPriorityItemSchema = z.strictObject({
  item_kind: z.enum(PRIORITY_ITEM_KINDS),
  item_id: z.string().min(1),
  severity: z.enum(INTELLIGENCE_SEVERITIES),
  priority_score: z.int().min(0).max(100),
  priority_band: z.enum(PRIORITY_BANDS),
  factors: z.array(priorityFactorDetailSchema),
  not_applicable_factors: z.array(z.enum(PRIORITY_FACTOR_NAMES)),
  missing_factors: z.array(z.enum(PRIORITY_FACTOR_NAMES)),
  recommended_experiments: z.array(experimentRunSchema),
  provenance: z.strictObject({
    evidence_ids: z.array(prefixedDigestSchema("ev")),
    unknown_ids: z.array(prefixedDigestSchema("unk")),
    hypothesis_ids: z.array(prefixedDigestSchema("hyp")),
    module_sha256: digestSchema.nullable(),
  }),
});

export type InvestigationPriorityItem = z.infer<
  typeof investigationPriorityItemSchema
>;

export const SEVERITY_SCORE_WEIGHTS: Readonly<
  Record<IntelligenceSeverity, number>
> = {
  critical: 35,
  high: 25,
  medium: 15,
  low: 5,
};

const SEVERITY_RANK: Readonly<Record<IntelligenceSeverity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const ITEM_KIND_PRECEDENCE: Readonly<Record<PriorityItemKind, number>> = {
  contradiction: 4,
  unknown: 3,
  knowledge_gap: 2,
  hypothesis: 1,
};

export interface ComputePriorityInput {
  readonly item_kind: PriorityItemKind;
  readonly item_id: string;
  readonly severity: IntelligenceSeverity;
  readonly contradiction_present: boolean | "missing";
  /**
   * Distinct `ResidualUnknown` IDs in open/investigating/blocked states depending
   * on the item's associated unknown(s). Pass `"not_applicable"` when the item
   * has no associated unknown, or `"missing"` when dependency data is unavailable.
   */
  readonly blocking_dependent_unknown_ids:
    | readonly string[]
    | "not_applicable"
    | "missing";
  readonly coverage_or_experiment_gap: boolean | "missing";
  readonly has_executable_probe: boolean | "missing";
  readonly recommended_experiments?: readonly z.infer<
    typeof experimentRunSchema
  >[];
  readonly provenance: {
    readonly evidence_ids?: readonly string[];
    readonly unknown_ids?: readonly string[];
    readonly hypothesis_ids?: readonly string[];
    readonly module_sha256?: string | null;
  };
}

const bandForScore = (score: number): PriorityBand => {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 35) return "medium";
  return "low";
};

const uniqueSorted = (values: readonly string[]): string[] =>
  Array.from(new Set(values)).sort(compareUnicodeCodePoints);

/**
 * Deterministic 0..100 priority score with explicit separation between evaluated
 * zero-point factors, `not_applicable_factors`, and `missing_factors`.
 */
export const computeInvestigationPriority = (
  input: ComputePriorityInput,
): InvestigationPriorityItem => {
  const factors: PriorityFactorDetail[] = [];
  const notApplicable: PriorityFactorName[] = [];
  const missing: PriorityFactorName[] = [];

  const sevPoints = SEVERITY_SCORE_WEIGHTS[input.severity];
  factors.push({
    factor: "severity",
    weight: 35,
    applied_points: sevPoints,
    detail: `Base severity '${input.severity}'`,
  });

  if (input.contradiction_present === "missing") {
    missing.push("contradiction_present");
  } else {
    factors.push({
      factor: "contradiction_present",
      weight: 25,
      applied_points: input.contradiction_present ? 25 : 0,
      detail: input.contradiction_present
        ? "Active contradiction linked"
        : "No active contradiction",
    });
  }

  if (input.blocking_dependent_unknown_ids === "not_applicable") {
    notApplicable.push("blocking_dependency_count");
  } else if (input.blocking_dependent_unknown_ids === "missing") {
    missing.push("blocking_dependency_count");
  } else {
    const distinctCount = new Set(input.blocking_dependent_unknown_ids).size;
    const depPoints = Math.min(3, distinctCount) * 5;
    factors.push({
      factor: "blocking_dependency_count",
      weight: 15,
      applied_points: depPoints,
      detail: `${String(distinctCount)} distinct blocking dependent unknown(s)`,
    });
  }

  if (input.coverage_or_experiment_gap === "missing") {
    missing.push("coverage_or_experiment_gap");
  } else {
    factors.push({
      factor: "coverage_or_experiment_gap",
      weight: 15,
      applied_points: input.coverage_or_experiment_gap ? 15 : 0,
      detail: input.coverage_or_experiment_gap
        ? "Unresolved coverage or hypothesis gap persists"
        : "Coverage and resolution complete",
    });
  }

  if (input.has_executable_probe === "missing") {
    missing.push("has_executable_probe");
  } else {
    factors.push({
      factor: "has_executable_probe",
      weight: 10,
      applied_points: input.has_executable_probe ? 10 : 0,
      detail: input.has_executable_probe
        ? "Validated planned experiment probe available"
        : "No planned experiment probe",
    });
  }

  const rawScore = factors.reduce((sum, f) => sum + f.applied_points, 0);
  const priorityScore = Math.min(100, Math.max(0, Math.round(rawScore)));

  return investigationPriorityItemSchema.parse({
    item_kind: input.item_kind,
    item_id: input.item_id,
    severity: input.severity,
    priority_score: priorityScore,
    priority_band: bandForScore(priorityScore),
    factors,
    not_applicable_factors: notApplicable,
    missing_factors: missing,
    recommended_experiments: [...(input.recommended_experiments ?? [])],
    provenance: {
      evidence_ids: uniqueSorted(input.provenance.evidence_ids ?? []),
      unknown_ids: uniqueSorted(input.provenance.unknown_ids ?? []),
      hypothesis_ids: uniqueSorted(input.provenance.hypothesis_ids ?? []),
      module_sha256: input.provenance.module_sha256 ?? null,
    },
  });
};

/** Deterministic tie-breaker: score desc -> severity desc -> kind precedence -> Unicode code point asc. */
export const comparePriorityItems = (
  left: InvestigationPriorityItem,
  right: InvestigationPriorityItem,
): number => {
  if (left.priority_score !== right.priority_score)
    return right.priority_score - left.priority_score;
  const sevDiff = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
  if (sevDiff !== 0) return sevDiff;
  const kindDiff =
    ITEM_KIND_PRECEDENCE[right.item_kind] -
    ITEM_KIND_PRECEDENCE[left.item_kind];
  if (kindDiff !== 0) return kindDiff;
  return compareUnicodeCodePoints(left.item_id, right.item_id);
};
