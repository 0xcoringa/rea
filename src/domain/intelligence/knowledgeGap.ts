import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { EXPERIMENT_PROBE_KINDS } from "../knowledge/experiment.js";
import { compareUnicodeCodePoints } from "../unicodeCodePointOrder.js";

export const KNOWLEDGE_GAP_KINDS = [
  "unresolved_unknown",
  "partial_relationship_coverage",
  "missing_pseudocode",
  "unmapped_runtime_module",
  "untested_hypothesis",
  "stale_build_coverage",
] as const;

export type KnowledgeGapKind = (typeof KNOWLEDGE_GAP_KINDS)[number];

export const INTELLIGENCE_SEVERITIES = [
  "low",
  "medium",
  "high",
  "critical",
] as const;

export type IntelligenceSeverity = (typeof INTELLIGENCE_SEVERITIES)[number];

const uniqueSorted = (values: readonly string[]): string[] =>
  Array.from(new Set(values)).sort(compareUnicodeCodePoints);

export const knowledgeGapSchema = z.strictObject({
  gap_id: prefixedDigestSchema("gap"),
  target_sha256: digestSchema,
  module_sha256: digestSchema.nullable(),
  rva_or_coordinate: z.string().min(1).nullable(),
  gap_kind: z.enum(KNOWLEDGE_GAP_KINDS),
  severity: z.enum(INTELLIGENCE_SEVERITIES),
  summary: z.string().trim().min(1),
  provenance_evidence_ids: z.array(prefixedDigestSchema("ev")),
  linked_unknown_ids: z.array(prefixedDigestSchema("unk")),
  linked_hypothesis_ids: z.array(prefixedDigestSchema("hyp")),
  recommended_probe_kinds: z.array(z.enum(EXPERIMENT_PROBE_KINDS)),
});

export type KnowledgeGap = z.infer<typeof knowledgeGapSchema>;

export interface CreateKnowledgeGapInput {
  readonly target_sha256: string;
  readonly module_sha256?: string | null;
  readonly rva_or_coordinate?: string | null;
  readonly gap_kind: KnowledgeGapKind;
  readonly severity: IntelligenceSeverity;
  readonly summary: string;
  readonly provenance_evidence_ids?: readonly string[];
  readonly linked_unknown_ids?: readonly string[];
  readonly linked_hypothesis_ids?: readonly string[];
  readonly recommended_probe_kinds?: readonly (typeof EXPERIMENT_PROBE_KINDS)[number][];
}

/**
 * Construct a deterministic `KnowledgeGap` projection whose `gap_id` binds
 * source target/module/coordinate, kind, provenance, unknowns, and hypotheses
 * so distinct hypothesis gaps never collide.
 */
export const createKnowledgeGap = (
  input: CreateKnowledgeGapInput,
): KnowledgeGap => {
  const moduleSha = input.module_sha256 ?? null;
  const rvaOrCoord = input.rva_or_coordinate ?? null;
  const provenanceIds = uniqueSorted(input.provenance_evidence_ids ?? []);
  const unknownIds = uniqueSorted(input.linked_unknown_ids ?? []);
  const hypothesisIds = uniqueSorted(input.linked_hypothesis_ids ?? []);
  const probeKinds = uniqueSorted(input.recommended_probe_kinds ?? []);

  const gapId = `gap_${digestCanonicalValue(
    {
      target_sha256: input.target_sha256,
      module_sha256: moduleSha,
      rva_or_coordinate: rvaOrCoord,
      gap_kind: input.gap_kind,
      provenance_evidence_ids_sorted: provenanceIds,
      linked_unknown_ids_sorted: unknownIds,
      linked_hypothesis_ids_sorted: hypothesisIds,
    },
    "KnowledgeGap",
  )}`;

  return knowledgeGapSchema.parse({
    gap_id: gapId,
    target_sha256: input.target_sha256,
    module_sha256: moduleSha,
    rva_or_coordinate: rvaOrCoord,
    gap_kind: input.gap_kind,
    severity: input.severity,
    summary: input.summary.trim(),
    provenance_evidence_ids: provenanceIds,
    linked_unknown_ids: unknownIds,
    linked_hypothesis_ids: hypothesisIds,
    recommended_probe_kinds: probeKinds,
  });
};
