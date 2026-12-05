import type { Evidence } from "../../domain/evidence.js";
import type { StaticCoordinateInput } from "../../domain/intelligence/peCoordinateNormalization.js";
import type { StructuredPredicate } from "../../domain/knowledge/hypothesis.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { isRecord } from "../../kernel/isRecord.js";

export const MUTUALLY_EXCLUSIVE_PREDICATES = new Set<
  StructuredPredicate["kind"]
>([
  "differential_check_passed",
  "function_decompiled_or_disassembled",
  "address_or_rva_observed",
  "runtime_call_observed",
]);

export const predicateIdentityKey = (
  predicate: StructuredPredicate,
): string | undefined => {
  switch (predicate.kind) {
    case "differential_check_passed":
      return predicate.target_operation === undefined
        ? undefined
        : `op:${predicate.target_operation}`;
    case "function_decompiled_or_disassembled":
      return predicate.module_sha256 === undefined
        ? undefined
        : `fn:${predicate.module_sha256}:${predicate.target_coordinate}`;
    case "address_or_rva_observed":
      if (predicate.module_sha256 === undefined || predicate.rva === undefined)
        return undefined;
      return `rva:${predicate.module_sha256}:${predicate.rva}`;
    case "runtime_call_observed":
      return `rva:${predicate.module_sha256}:${predicate.rva}`;
    default:
      return undefined;
  }
};

export const areUnknownScopesCompatible = (input: {
  readonly a: ResidualUnknown;
  readonly b: ResidualUnknown;
  readonly targetA: string;
  readonly targetB: string;
  readonly predicateKind: StructuredPredicate["kind"];
}): boolean => {
  if (input.targetA !== input.targetB) return false;
  if (input.a.scope_digest !== null && input.b.scope_digest !== null) {
    return input.a.scope_digest === input.b.scope_digest;
  }
  if (input.a.scope_digest !== null || input.b.scope_digest !== null) {
    // Global (null) and specific scope_digest are NEVER equivalent
    return false;
  }
  // Both null -> only compatible if predicate admits global target scope
  return input.predicateKind === "differential_check_passed";
};

export const extractStaticCoordinateFromEvidence = (
  evidence: Evidence,
): StaticCoordinateInput | undefined => {
  for (const loc of evidence.locations) {
    if (loc.kind === "address") return { kind: "rva", rva: loc.address };
    if (loc.kind === "file-offset")
      return { kind: "file_offset", file_offset: loc.offset };
  }
  return undefined;
};

export const extractDynamicVaFromEvidence = (
  evidence: Evidence,
): string | undefined => {
  if (
    isRecord(evidence.normalized_result) &&
    typeof evidence.normalized_result.dynamic_va === "string"
  ) {
    return evidence.normalized_result.dynamic_va;
  }
  for (const loc of evidence.locations) {
    if (loc.kind === "address") return loc.address;
  }
  return undefined;
};
