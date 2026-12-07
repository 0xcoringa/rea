import { z } from "zod";
import { prefixedDigestSchema } from "../digests.js";
import type { Evidence } from "../evidence.js";
import { isRecord } from "../../kernel/isRecord.js";
import type { ResidualUnknown } from "../residualUnknown.js";
import {
  epistemicTierForEvidence,
  isComputationallyVerifiableTier,
} from "./epistemicTier.js";
import {
  structuredPredicateSchema,
  type StructuredPredicate,
} from "./hypothesis.js";
import { normalizeHexAddress } from "./moduleCoordinates.js";

export const VERIFICATION_MODES = [
  "predicate_verified",
  "analyst_attested_with_evidence",
] as const;

export const SEMANTIC_BINDING_STATUSES = [
  "verified_match",
  "attested_unverified_predicate",
  "unsupported_predicate",
  "scope_mismatch",
  "entity_mismatch",
  "predicate_failed",
  "unassessed",
] as const;

export const semanticUnknownBindingSchema = z.strictObject({
  unknown_id: prefixedDigestSchema("unk"),
  revision: z.int().min(1),
  valid: z.boolean(),
  verification_mode: z.enum(VERIFICATION_MODES),
  semantic_binding_status: z.enum(SEMANTIC_BINDING_STATUSES),
  computational_truth_verified: z.boolean(),
  predicate_kind: z.string().min(1).nullable(),
  bound_evidence_ids: z.array(prefixedDigestSchema("ev")),
  bound_entities: z.array(z.string().min(1)),
  rationale: z.string().min(1),
});

export type SemanticUnknownBinding = z.infer<
  typeof semanticUnknownBindingSchema
>;

export interface UnknownPredicateInput {
  readonly kind: string;
  readonly [key: string]: unknown;
}

export interface EvaluateSemanticUnknownInput {
  readonly unknown: ResidualUnknown;
  readonly evidenceById: Pick<ReadonlyMap<string, Evidence>, "get">;
  readonly predicate?: UnknownPredicateInput;
  readonly projectModuleSha256s?: ReadonlySet<string>;
  readonly analystAttestation?: {
    readonly rationale: string;
    readonly evidence_ids: readonly string[];
  };
}

export const evidenceTargetSha256 = (
  evidence: Evidence,
): string | undefined => {
  if (evidence.subject.identity.kind === "file")
    return evidence.subject.identity.sha256;
  if (
    evidence.subject.identity.kind === "session" &&
    evidence.subject.identity.target.kind === "file"
  )
    return evidence.subject.identity.target.sha256;
  return undefined;
};

export const evidenceMatchesScope = (
  unknown: ResidualUnknown,
  evidence: Evidence,
  projectModuleSha256s?: ReadonlySet<string>,
): boolean => {
  if (unknown.scope_digest === null) return true;
  const targetSha = evidenceTargetSha256(evidence);
  if (targetSha === undefined) return false;
  if (targetSha === unknown.scope_digest) return true;
  return projectModuleSha256s?.has(targetSha) === true;
};

export const isQualifyingFactualEvidence = (
  unknown: ResidualUnknown,
  evidence: Evidence,
): boolean => {
  if (evidence.predicate_type === "rea.residual-unknown-mutation") return false;
  if (!isComputationallyVerifiableTier(epistemicTierForEvidence(evidence)))
    return false;
  if (
    unknown.required_authority !== null &&
    evidence.authority !== unknown.required_authority
  )
    return false;
  const rank = { inferred: 1, derived: 2, observed: 3 } as const;
  return rank[evidence.confidence] >= rank[unknown.required_confidence];
};

export const recordContainsCoordinate = (
  evidence: Evidence,
  expected: {
    readonly address?: string;
    readonly rva?: string;
    readonly file_offset?: number;
  },
): boolean => {
  const normExpectedAddr =
    expected.address === undefined
      ? undefined
      : normalizeHexAddress(expected.address);
  const normExpectedRva =
    expected.rva === undefined ? undefined : normalizeHexAddress(expected.rva);
  return evidence.locations.some((loc) => {
    if (loc.kind === "address") {
      const got = normalizeHexAddress(loc.address);
      if (!got.ok) return false;
      return (
        (normExpectedAddr?.ok === true &&
          got.value === normExpectedAddr.value) ||
        (normExpectedRva?.ok === true && got.value === normExpectedRva.value)
      );
    }
    if (loc.kind === "file-offset" && expected.file_offset !== undefined)
      return loc.offset === expected.file_offset;
    return false;
  });
};

const DECOMPILE_OR_DISASM_OPERATIONS = new Set([
  "procedure_pseudo_code",
  "procedure_assembly",
  "analyze_function",
]);

export const matchesModuleSha = (
  evidence: Evidence,
  expectedModuleSha256: string | undefined,
): boolean => {
  if (expectedModuleSha256 === undefined) return true;
  if (evidenceTargetSha256(evidence) === expectedModuleSha256) return true;
  if (
    isRecord(evidence.normalized_result) &&
    evidence.normalized_result.module_sha256 === expectedModuleSha256
  )
    return true;
  return false;
};

const isNonEmptyNormalizedResult = (
  value: Evidence["normalized_result"],
): boolean =>
  typeof value === "string"
    ? value.trim().length > 0
    : isRecord(value) && Object.keys(value).length > 0;

type PredicateMatcher<K extends StructuredPredicate["kind"]> = (
  predicate: Extract<StructuredPredicate, { readonly kind: K }>,
  evidence: Evidence,
) => string | undefined;

const PREDICATE_MATCHERS: {
  readonly [K in StructuredPredicate["kind"]]: PredicateMatcher<K>;
} = {
  scope_match: (predicate, evidence) =>
    evidenceTargetSha256(evidence) === predicate.target_sha256 &&
    matchesModuleSha(evidence, predicate.module_sha256)
      ? predicate.target_sha256
      : undefined,
  address_or_rva_observed: (predicate, evidence) => {
    const matched =
      matchesModuleSha(evidence, predicate.module_sha256) &&
      recordContainsCoordinate(evidence, {
        ...(predicate.address === undefined
          ? {}
          : { address: predicate.address }),
        ...(predicate.rva === undefined ? {} : { rva: predicate.rva }),
        ...(predicate.file_offset === undefined
          ? {}
          : { file_offset: predicate.file_offset }),
      });
    return matched
      ? (predicate.rva ??
          predicate.address ??
          String(predicate.file_offset ?? ""))
      : undefined;
  },
  function_decompiled_or_disassembled: (predicate, evidence) => {
    const matched =
      matchesModuleSha(evidence, predicate.module_sha256) &&
      DECOMPILE_OR_DISASM_OPERATIONS.has(evidence.operation) &&
      isNonEmptyNormalizedResult(evidence.normalized_result) &&
      JSON.stringify(evidence.parameters).includes(predicate.target_coordinate);
    return matched ? predicate.target_coordinate : undefined;
  },
  symbol_or_import_observed: (predicate, evidence) =>
    matchesModuleSha(evidence, predicate.module_sha256) &&
    JSON.stringify(evidence.normalized_result).includes(predicate.symbol)
      ? predicate.symbol
      : undefined,
  runtime_call_observed: (predicate, evidence) =>
    (evidence.authority === "controlled-replay" ||
      evidence.authority === "external-service") &&
    matchesModuleSha(evidence, predicate.module_sha256) &&
    recordContainsCoordinate(evidence, { rva: predicate.rva })
      ? `${predicate.module_sha256}:${predicate.rva}`
      : undefined,
  memory_or_io_effect_observed: (predicate, evidence) =>
    isRecord(evidence.normalized_result) &&
    JSON.stringify(evidence.normalized_result).includes(predicate.summary_token)
      ? `${predicate.effect_kind}:${predicate.summary_token}`
      : undefined,
  differential_check_passed: (predicate, evidence) =>
    evidence.authority === "controlled-replay" &&
    (predicate.target_operation === undefined ||
      evidence.operation === predicate.target_operation) &&
    isRecord(evidence.normalized_result) &&
    evidence.normalized_result.passed === true
      ? evidence.operation
      : undefined,
};

export const matchesSinglePredicate = <K extends StructuredPredicate["kind"]>(
  predicate: Extract<StructuredPredicate, { readonly kind: K }>,
  evidence: Evidence,
): string | undefined =>
  PREDICATE_MATCHERS[predicate.kind](predicate, evidence);

const evaluateSupportedPredicate = (
  predicate: StructuredPredicate,
  unknown: ResidualUnknown,
  qualifyingRecords: readonly Evidence[],
  projectModuleSha256s?: ReadonlySet<string>,
): {
  readonly matched: boolean;
  readonly matchedIds: string[];
  readonly entities: string[];
} => {
  const matchedIds: string[] = [];
  const entities: string[] = [];

  for (const evidence of qualifyingRecords) {
    if (!evidenceMatchesScope(unknown, evidence, projectModuleSha256s))
      continue;
    const entity = matchesSinglePredicate(predicate, evidence);
    if (entity !== undefined) {
      matchedIds.push(evidence.evidence_id);
      if (entity.length > 0) entities.push(entity);
    }
  }

  return {
    matched: matchedIds.length > 0,
    matchedIds,
    entities: Array.from(new Set(entities)),
  };
};

const buildBinding = (
  unknown: ResidualUnknown,
  fields: Omit<SemanticUnknownBinding, "unknown_id" | "revision">,
): SemanticUnknownBinding =>
  semanticUnknownBindingSchema.parse({
    unknown_id: unknown.unknown_id,
    revision: unknown.revision,
    ...fields,
  });

const evaluateAttestationFallback = (
  unknown: ResidualUnknown,
  scopeCompatibleRecords: readonly Evidence[],
  predicate: UnknownPredicateInput | undefined,
  hasAnalystAttestation: boolean,
): SemanticUnknownBinding => {
  if (predicate !== undefined)
    return buildBinding(unknown, {
      valid: scopeCompatibleRecords.length > 0 && unknown.status === "resolved",
      verification_mode: "analyst_attested_with_evidence",
      semantic_binding_status: "unsupported_predicate",
      computational_truth_verified: false,
      predicate_kind: predicate.kind,
      bound_evidence_ids: scopeCompatibleRecords.map((e) => e.evidence_id),
      bound_entities: [],
      rationale: `Predicate kind '${predicate.kind}' is outside the supported deterministic grammar and remains unverified computationally.`,
    });

  const disposition = unknown.resolution?.disposition;
  const isNonTruthDisposition =
    unknown.status === "resolved" &&
    (disposition === "out-of-scope" || disposition === "withdrawn");
  const hasAttestation =
    scopeCompatibleRecords.length > 0 &&
    (unknown.status === "resolved" || hasAnalystAttestation);
  const valid = hasAttestation || isNonTruthDisposition;
  return buildBinding(unknown, {
    valid,
    verification_mode: "analyst_attested_with_evidence",
    semantic_binding_status: valid
      ? "attested_unverified_predicate"
      : "unassessed",
    computational_truth_verified: false,
    predicate_kind: null,
    bound_evidence_ids: scopeCompatibleRecords.map((e) => e.evidence_id),
    bound_entities: [],
    rationale: hasAttestation
      ? "Analyst attestation with scope-compatible evidence; no structured predicate evaluated (computational_truth_verified remains false)."
      : isNonTruthDisposition
        ? `Unknown resolved with disposition '${disposition}'; computational truth remains unverified.`
        : "No structured predicate or compatible attestation evidence supplied.",
  });
};

/**
 * Deterministically evaluate whether an Unknown's resolution is backed by
 * compatible factual Evidence under a supported structured predicate, or only
 * by manual analyst attestation (which NEVER promotes `computational_truth_verified`).
 */
export const evaluateSemanticUnknownBinding = (
  input: EvaluateSemanticUnknownInput,
): SemanticUnknownBinding => {
  const { unknown, evidenceById, predicate, projectModuleSha256s } = input;
  const candidateIds =
    unknown.resolution?.evidence_ids ??
    input.analystAttestation?.evidence_ids ??
    [];
  const resolvedRecords = candidateIds
    .map((id) => evidenceById.get(id))
    .filter((item): item is Evidence => item !== undefined);

  if (unknown.contradicting_evidence_ids.length > 0)
    return buildBinding(unknown, {
      valid: false,
      verification_mode:
        predicate !== undefined
          ? "predicate_verified"
          : "analyst_attested_with_evidence",
      semantic_binding_status: "predicate_failed",
      computational_truth_verified: false,
      predicate_kind: predicate?.kind ?? null,
      bound_evidence_ids: [],
      bound_entities: [],
      rationale:
        "Unknown has active contradicting evidence and cannot be verified.",
    });

  const scopeCompatibleRecords = resolvedRecords.filter((evidence) =>
    evidenceMatchesScope(unknown, evidence, projectModuleSha256s),
  );
  if (
    unknown.scope_digest !== null &&
    resolvedRecords.length > 0 &&
    scopeCompatibleRecords.length === 0
  )
    return buildBinding(unknown, {
      valid: false,
      verification_mode:
        predicate !== undefined
          ? "predicate_verified"
          : "analyst_attested_with_evidence",
      semantic_binding_status: "scope_mismatch",
      computational_truth_verified: false,
      predicate_kind: predicate?.kind ?? null,
      bound_evidence_ids: [],
      bound_entities: [],
      rationale:
        "Cited evidence belongs to a different target scope than the Unknown.",
    });

  const parsedPredicate =
    predicate === undefined
      ? undefined
      : structuredPredicateSchema.safeParse(predicate);
  if (parsedPredicate === undefined || !parsedPredicate.success)
    return evaluateAttestationFallback(
      unknown,
      scopeCompatibleRecords,
      predicate,
      input.analystAttestation !== undefined,
    );

  const qualifying = scopeCompatibleRecords.filter((evidence) =>
    isQualifyingFactualEvidence(unknown, evidence),
  );
  const evaluated = evaluateSupportedPredicate(
    parsedPredicate.data,
    unknown,
    qualifying,
    projectModuleSha256s,
  );
  if (!evaluated.matched)
    return buildBinding(unknown, {
      valid: false,
      verification_mode: "predicate_verified",
      semantic_binding_status:
        qualifying.length === 0 ? "predicate_failed" : "entity_mismatch",
      computational_truth_verified: false,
      predicate_kind: parsedPredicate.data.kind,
      bound_evidence_ids: [],
      bound_entities: [],
      rationale:
        "No qualifying observed/derived evidence satisfied the structured predicate.",
    });

  return buildBinding(unknown, {
    valid: unknown.status === "resolved",
    verification_mode: "predicate_verified",
    semantic_binding_status: "verified_match",
    computational_truth_verified: unknown.status === "resolved",
    predicate_kind: parsedPredicate.data.kind,
    bound_evidence_ids: evaluated.matchedIds,
    bound_entities: evaluated.entities,
    rationale: `Structured predicate '${parsedPredicate.data.kind}' verified against ${String(evaluated.matchedIds.length)} qualifying evidence record(s).`,
  });
};
