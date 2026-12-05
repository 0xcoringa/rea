import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { compareUnicodeCodePoints } from "../unicodeCodePointOrder.js";
import {
  INTELLIGENCE_SEVERITIES,
  type IntelligenceSeverity,
} from "./knowledgeGap.js";

/**
 * Closed set of computational contradiction classes.
 * Scope/build mismatches are `not_applicable` (`KnowledgeGap` if blocking), never contradictions.
 */
export const CONTRADICTION_KINDS = [
  "static_vs_dynamic",
  "evidence_vs_hypothesis_predicate",
  "competing_hypotheses",
  "unknown_relation_conflict",
] as const;

export type ContradictionKind = (typeof CONTRADICTION_KINDS)[number];

const uniqueSorted = (values: readonly string[]): string[] =>
  Array.from(new Set(values)).sort(compareUnicodeCodePoints);

export const contradictionFindingSchema = z.strictObject({
  contradiction_id: prefixedDigestSchema("ctr"),
  target_sha256: digestSchema,
  module_sha256: digestSchema.nullable(),
  contradiction_kind: z.enum(CONTRADICTION_KINDS),
  severity: z.enum(INTELLIGENCE_SEVERITIES),
  claim_or_hypothesis_id: z.string().min(1).nullable(),
  supporting_evidence_ids: z.array(prefixedDigestSchema("ev")).min(1),
  contradicting_evidence_ids: z.array(prefixedDigestSchema("ev")).min(1),
  rationale: z.string().trim().min(1),
});

export type ContradictionFinding = z.infer<typeof contradictionFindingSchema>;

export interface CreateContradictionFindingInput {
  readonly target_sha256: string;
  readonly module_sha256?: string | null;
  readonly contradiction_kind: ContradictionKind;
  readonly severity: IntelligenceSeverity;
  readonly claim_or_hypothesis_id?: string | null;
  readonly supporting_evidence_ids: readonly string[];
  readonly contradicting_evidence_ids: readonly string[];
  readonly rationale: string;
}

/**
 * Construct a deterministic `ContradictionFinding` preserving both sides of
 * conflicting evidence. Wall-clock timestamps are excluded from identity.
 */
export const createContradictionFinding = (
  input: CreateContradictionFindingInput,
): ContradictionFinding => {
  const moduleSha = input.module_sha256 ?? null;
  const claimOrHyp = input.claim_or_hypothesis_id ?? null;
  const supporting = uniqueSorted(input.supporting_evidence_ids);
  const contradicting = uniqueSorted(input.contradicting_evidence_ids);

  const contradictionId = `ctr_${digestCanonicalValue(
    {
      target_sha256: input.target_sha256,
      module_sha256: moduleSha,
      contradiction_kind: input.contradiction_kind,
      claim_or_hypothesis_id: claimOrHyp,
      supporting_evidence_ids_sorted: supporting,
      contradicting_evidence_ids_sorted: contradicting,
    },
    "ContradictionFinding",
  )}`;

  return contradictionFindingSchema.parse({
    contradiction_id: contradictionId,
    target_sha256: input.target_sha256,
    module_sha256: moduleSha,
    contradiction_kind: input.contradiction_kind,
    severity: input.severity,
    claim_or_hypothesis_id: claimOrHyp,
    supporting_evidence_ids: supporting,
    contradicting_evidence_ids: contradicting,
    rationale: input.rationale.trim(),
  });
};
