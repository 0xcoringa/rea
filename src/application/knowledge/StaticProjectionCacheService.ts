import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisOutputError } from "../../domain/analysisErrorCore.js";
import { digestCanonicalValue } from "../../domain/canonicalDigest.js";
import type { Evidence } from "../../domain/evidence.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import {
  createStaticProjectionCacheKey,
  type StaticProjectionCacheKey,
} from "../../domain/knowledge/staticProjectionCacheKey.js";
import { err, ok, type Result } from "../../domain/result.js";
import type { AnalysisExecution } from "../../ports/AnalysisProvider.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

/**
 * Only deterministic, read-only static operations bound to `module_sha256 + profile_digest`
 * are eligible. Process-dependent dynamic operations (Frida, debuggers, captures, health,
 * and mutations) are strictly excluded.
 */
export const CACHEABLE_STATIC_OPERATIONS: ReadonlySet<string> = new Set([
  "binary_overview",
  "inspect_binary_layout",
  "list_procedures",
  "list_strings",
  "inspect_native_load_image",
  "procedure_assembly",
  "procedure_pseudo_code",
  "analyze_function",
  "resolve_containing_procedure",
  "procedure_callers",
  "procedure_callees",
  "xrefs",
  "inspect_pe_imports",
  "inspect_native_exports",
  "inspect_pe_resources",
  "inspect_pe_load_config",
  "inspect_pe_certificates",
  "inspect_pe_unwind_ranges",
  "inspect_pe_overlay",
  "inspect_binary_hardening",
  "inspect_dwarf_units",
]);

export const isStaticOperationCacheable = (operation: string): boolean =>
  CACHEABLE_STATIC_OPERATIONS.has(operation);

export interface StaticCacheLookupHit {
  readonly execution: AnalysisExecution;
  readonly evidence: Evidence;
  readonly cache_hit: true;
  readonly cached_from_evidence_id: string;
}

export const buildStaticCacheKey = (input: {
  readonly module_sha256: string;
  readonly provider_id: string;
  readonly provider_version: string;
  readonly engine_version: string | null;
  readonly profile_digest: string;
  readonly operation: string;
  readonly parameters: Readonly<Record<string, JsonValue>>;
  readonly result_format_version?: number;
}): StaticProjectionCacheKey =>
  createStaticProjectionCacheKey({
    ...input,
    result_format_version: input.result_format_version ?? 1,
  });

/**
 * Look up a persisted static projection and verify both original `Evidence` existence
 * and payload consistency before reconstructing the original `AnalysisExecution`.
 */
export const lookupStaticProjectionCache = (
  store: InvestigationProjectStorePort,
  key: StaticProjectionCacheKey,
): Result<StaticCacheLookupHit | undefined, AnalysisError> => {
  if (!isStaticOperationCacheable(key.operation)) return ok(undefined);

  const cached = store.getStaticProjectionCache(key);
  if (!cached.ok) return cached;
  if (cached.value === undefined) return ok(undefined);

  const entry = cached.value;
  const evRes = store.getEvidence(entry.evidence_id);
  if (!evRes.ok) return evRes;
  if (evRes.value === undefined) {
    return err(
      new AnalysisOutputError(
        key.operation,
        `Static cache integrity failure: referenced Evidence '${entry.evidence_id}' is missing.`,
      ),
    );
  }

  const evidence = evRes.value;
  if (
    evidence.normalized_result !== null &&
    digestCanonicalValue(entry.result, "StaticCachePayload") !==
      digestCanonicalValue(evidence.normalized_result, "StaticCachePayload")
  ) {
    return err(
      new AnalysisOutputError(
        key.operation,
        `Static cache integrity failure: cached payload for '${entry.evidence_id}' does not match stored Evidence.`,
      ),
    );
  }

  const execution: AnalysisExecution = {
    provider: evidence.provider as AnalysisExecution["provider"],
    rawResult: entry.result,
    result: entry.result,
    limitations: evidence.limitations,
    ...(evidence.relationship_coverage === null
      ? {}
      : { relationshipCoverage: evidence.relationship_coverage }),
    locations: evidence.locations,
    evidenceId: entry.evidence_id,
    ...(evidence.analysis_profile === null ||
    evidence.analysis_profile === undefined
      ? {}
      : { analysisProfile: evidence.analysis_profile }),
  };

  return ok({
    execution,
    evidence,
    cache_hit: true,
    cached_from_evidence_id: entry.evidence_id,
  });
};

export const recordStaticProjectionCache = (
  store: InvestigationProjectStorePort,
  input: {
    readonly key: StaticProjectionCacheKey;
    readonly evidence: Evidence;
    readonly execution: AnalysisExecution;
    readonly nowUtc?: string;
  },
): Result<boolean, AnalysisError> => {
  if (
    !isStaticOperationCacheable(input.key.operation) ||
    input.execution.cachePolicy === "live"
  ) {
    return ok(false);
  }
  const putRes = store.putStaticProjectionCache({
    key: input.key,
    evidence_id: input.evidence.evidence_id,
    result: input.execution.result,
    created_at_utc: input.nowUtc ?? new Date().toISOString(),
  });
  return putRes.ok ? ok(true) : putRes;
};
