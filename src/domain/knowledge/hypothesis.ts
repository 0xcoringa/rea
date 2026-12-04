import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { canonicalHexAddressSchema } from "./moduleCoordinates.js";

export const HYPOTHESIS_STATUSES = [
  "proposed",
  "testing",
  "supported",
  "contradicted",
  "retired",
  "superseded",
] as const;

export type HypothesisStatus = (typeof HYPOTHESIS_STATUSES)[number];

export const HYPOTHESIS_CHANGED_BY = [
  "agent",
  "analyst",
  "contradiction_detector",
] as const;

export type HypothesisChangedBy = (typeof HYPOTHESIS_CHANGED_BY)[number];

const evidenceIdSchema = prefixedDigestSchema("ev");
const unknownIdSchema = prefixedDigestSchema("unk");
const hypothesisIdSchema = prefixedDigestSchema("hyp");

/**
 * Closed grammar of structured predicates evaluable deterministically by the
 * Knowledge Engine. Any claim outside this grammar stays unverified computationally.
 */
export const structuredPredicateSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("scope_match"),
    target_sha256: digestSchema,
    module_sha256: digestSchema.exactOptional(),
  }),
  z.strictObject({
    kind: z.literal("address_or_rva_observed"),
    module_sha256: digestSchema.exactOptional(),
    rva: canonicalHexAddressSchema.exactOptional(),
    address: canonicalHexAddressSchema.exactOptional(),
    file_offset: z.int().nonnegative().exactOptional(),
  }),
  z.strictObject({
    kind: z.literal("function_decompiled_or_disassembled"),
    module_sha256: digestSchema.exactOptional(),
    target_coordinate: z.string().min(1),
  }),
  z.strictObject({
    kind: z.literal("symbol_or_import_observed"),
    symbol: z.string().min(1),
    module_sha256: digestSchema.exactOptional(),
  }),
  z.strictObject({
    kind: z.literal("runtime_call_observed"),
    module_sha256: digestSchema,
    rva: canonicalHexAddressSchema,
  }),
  z.strictObject({
    kind: z.literal("memory_or_io_effect_observed"),
    effect_kind: z.enum(["memory", "file", "network"]),
    summary_token: z.string().min(1),
  }),
  z.strictObject({
    kind: z.literal("differential_check_passed"),
    target_operation: z.string().min(1).exactOptional(),
  }),
]);

export type StructuredPredicate = z.infer<typeof structuredPredicateSchema>;

const stableHypothesisId = (
  targetSha256: string,
  moduleSha256: string | null,
  statement: string,
): string =>
  `hyp_${digestCanonicalValue(
    {
      target_sha256: targetSha256,
      module_sha256: moduleSha256,
      statement: statement.replace(/\s+/gu, " ").trim(),
    },
    "HypothesisIdentity",
  )}`;

const hypothesisObjectSchema = z.strictObject({
  hypothesis_id: hypothesisIdSchema,
  revision: z.int().min(1),
  previous_revision_digest: digestSchema.nullable(),
  revision_digest: digestSchema,
  target_sha256: digestSchema,
  module_sha256: digestSchema.nullable(),
  statement: z.string().trim().min(1),
  status: z.enum(HYPOTHESIS_STATUSES),
  epistemic_tier: z.literal("hypothesis"),
  structured_predicates: z.array(structuredPredicateSchema),
  supporting_evidence_ids: z.array(evidenceIdSchema),
  contradicting_evidence_ids: z.array(evidenceIdSchema),
  linked_unknown_ids: z.array(unknownIdSchema),
  session_id: z.string().min(1),
});

export const hypothesisSchema = hypothesisObjectSchema.superRefine(
  (value, context) => {
    if (
      value.hypothesis_id !==
      stableHypothesisId(
        value.target_sha256,
        value.module_sha256,
        value.statement,
      )
    )
      context.addIssue({
        code: "custom",
        path: ["hypothesis_id"],
        message: "Hypothesis ID does not match its immutable identity",
      });
    if ((value.revision === 1) !== (value.previous_revision_digest === null))
      context.addIssue({
        code: "custom",
        path: ["previous_revision_digest"],
        message: "Only revision 1 may omit previous_revision_digest",
      });
    if (
      value.status === "contradicted" &&
      value.contradicting_evidence_ids.length === 0
    )
      context.addIssue({
        code: "custom",
        path: ["contradicting_evidence_ids"],
        message: "Contradicted hypothesis requires contradicting_evidence_ids",
      });
    const contradicting = new Set(value.contradicting_evidence_ids);
    if (value.supporting_evidence_ids.some((id) => contradicting.has(id)))
      context.addIssue({
        code: "custom",
        message: "Evidence cannot simultaneously support and contradict",
      });
  },
);

export type Hypothesis = z.infer<typeof hypothesisSchema>;

export const hypothesisRevisionSchema = z.strictObject({
  hypothesis_id: hypothesisIdSchema,
  revision: z.int().min(1),
  previous_revision_digest: digestSchema.nullable(),
  revision_digest: digestSchema,
  status: z.enum(HYPOTHESIS_STATUSES),
  changed_by: z.enum(HYPOTHESIS_CHANGED_BY),
  reason: z.string().trim().min(1),
  mutation_evidence_ids: z.array(evidenceIdSchema),
  session_id: z.string().min(1),
  recorded_at_utc: z.string().min(1),
  snapshot: hypothesisSchema,
});

export type HypothesisRevision = z.infer<typeof hypothesisRevisionSchema>;

const computeHypothesisRevisionDigest = (
  fields: Omit<Hypothesis, "revision_digest">,
): string => digestCanonicalValue(fields, "HypothesisRevision");

/** Create initial revision (revision 1) of a falsifiable Hypothesis. */
export const createHypothesis = (input: {
  readonly target_sha256: string;
  readonly module_sha256?: string | null;
  readonly statement: string;
  readonly structured_predicates?: readonly StructuredPredicate[];
  readonly supporting_evidence_ids?: readonly string[];
  readonly linked_unknown_ids?: readonly string[];
  readonly session_id: string;
  readonly changed_by?: HypothesisChangedBy;
  readonly reason?: string;
  readonly recorded_at_utc: string;
}): {
  readonly hypothesis: Hypothesis;
  readonly revision: HypothesisRevision;
} => {
  const moduleSha = input.module_sha256 ?? null;
  const statement = input.statement.trim();
  const baseFields: Omit<Hypothesis, "revision_digest"> = {
    hypothesis_id: stableHypothesisId(
      input.target_sha256,
      moduleSha,
      statement,
    ),
    revision: 1,
    previous_revision_digest: null,
    target_sha256: input.target_sha256,
    module_sha256: moduleSha,
    statement,
    status: "proposed",
    epistemic_tier: "hypothesis",
    structured_predicates: [...(input.structured_predicates ?? [])],
    supporting_evidence_ids: [...(input.supporting_evidence_ids ?? [])],
    contradicting_evidence_ids: [],
    linked_unknown_ids: [...(input.linked_unknown_ids ?? [])],
    session_id: input.session_id,
  };
  const hypothesis = hypothesisSchema.parse({
    ...baseFields,
    revision_digest: computeHypothesisRevisionDigest(baseFields),
  });
  const revision = hypothesisRevisionSchema.parse({
    hypothesis_id: hypothesis.hypothesis_id,
    revision: hypothesis.revision,
    previous_revision_digest: hypothesis.previous_revision_digest,
    revision_digest: hypothesis.revision_digest,
    status: hypothesis.status,
    changed_by: input.changed_by ?? "agent",
    reason: input.reason ?? "Initial hypothesis registration",
    mutation_evidence_ids: hypothesis.supporting_evidence_ids,
    session_id: input.session_id,
    recorded_at_utc: input.recorded_at_utc,
    snapshot: hypothesis,
  });
  return { hypothesis, revision };
};

/** Advance a Hypothesis to a new immutable revision while preserving history. */
export const updateHypothesis = (
  current: Hypothesis,
  input: {
    readonly status?: HypothesisStatus;
    readonly add_supporting_evidence_ids?: readonly string[];
    readonly add_contradicting_evidence_ids?: readonly string[];
    readonly add_linked_unknown_ids?: readonly string[];
    readonly structured_predicates?: readonly StructuredPredicate[];
    readonly session_id: string;
    readonly changed_by: HypothesisChangedBy;
    readonly reason: string;
    readonly mutation_evidence_ids?: readonly string[];
    readonly recorded_at_utc: string;
  },
): {
  readonly hypothesis: Hypothesis;
  readonly revision: HypothesisRevision;
} => {
  const supporting = Array.from(
    new Set([
      ...current.supporting_evidence_ids,
      ...(input.add_supporting_evidence_ids ?? []),
    ]),
  );
  const contradicting = Array.from(
    new Set([
      ...current.contradicting_evidence_ids,
      ...(input.add_contradicting_evidence_ids ?? []),
    ]),
  );
  const linkedUnknowns = Array.from(
    new Set([
      ...current.linked_unknown_ids,
      ...(input.add_linked_unknown_ids ?? []),
    ]),
  );
  const baseFields: Omit<Hypothesis, "revision_digest"> = {
    hypothesis_id: current.hypothesis_id,
    revision: current.revision + 1,
    previous_revision_digest: current.revision_digest,
    target_sha256: current.target_sha256,
    module_sha256: current.module_sha256,
    statement: current.statement,
    status: input.status ?? current.status,
    epistemic_tier: "hypothesis",
    structured_predicates: [
      ...(input.structured_predicates ?? current.structured_predicates),
    ],
    supporting_evidence_ids: supporting,
    contradicting_evidence_ids: contradicting,
    linked_unknown_ids: linkedUnknowns,
    session_id: input.session_id,
  };
  const hypothesis = hypothesisSchema.parse({
    ...baseFields,
    revision_digest: computeHypothesisRevisionDigest(baseFields),
  });
  const revision = hypothesisRevisionSchema.parse({
    hypothesis_id: hypothesis.hypothesis_id,
    revision: hypothesis.revision,
    previous_revision_digest: hypothesis.previous_revision_digest,
    revision_digest: hypothesis.revision_digest,
    status: hypothesis.status,
    changed_by: input.changed_by,
    reason: input.reason,
    mutation_evidence_ids: [...(input.mutation_evidence_ids ?? [])],
    session_id: input.session_id,
    recorded_at_utc: input.recorded_at_utc,
    snapshot: hypothesis,
  });
  return { hypothesis, revision };
};
