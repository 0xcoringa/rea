import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema } from "../digests.js";
import type { JsonValue } from "../jsonValue.js";

/**
 * Complete validity key for persisted static provider projections.
 * Any change in module bytes, provider/engine version, profile, operation,
 * parameters, or output schema version invalidates stale cached entries.
 */
export const staticProjectionCacheKeySchema = z.strictObject({
  module_sha256: digestSchema,
  provider_id: z.string().min(1),
  provider_version: z.string().min(1),
  engine_version: z.string().min(1).nullable(),
  profile_digest: digestSchema,
  operation: z.string().min(1),
  parameters_digest: digestSchema,
  result_format_version: z.int().positive(),
});

export type StaticProjectionCacheKey = z.infer<
  typeof staticProjectionCacheKeySchema
>;

/** Compute the canonical parameter digest for static projection caching. */
export const computeStaticProjectionParametersDigest = (
  parameters: Readonly<Record<string, JsonValue>>,
): string => digestCanonicalValue(parameters, "StaticProjectionParameters");

/** Build and validate a full 8-field static projection cache key. */
export const createStaticProjectionCacheKey = (input: {
  readonly module_sha256: string;
  readonly provider_id: string;
  readonly provider_version: string;
  readonly engine_version: string | null;
  readonly profile_digest: string;
  readonly operation: string;
  readonly parameters: Readonly<Record<string, JsonValue>>;
  readonly result_format_version: number;
}): StaticProjectionCacheKey =>
  staticProjectionCacheKeySchema.parse({
    module_sha256: input.module_sha256,
    provider_id: input.provider_id,
    provider_version: input.provider_version,
    engine_version: input.engine_version,
    profile_digest: input.profile_digest,
    operation: input.operation,
    parameters_digest: computeStaticProjectionParametersDigest(
      input.parameters,
    ),
    result_format_version: input.result_format_version,
  });

/** Deterministic composite digest used as a single lookup/index token if needed. */
export const staticProjectionCacheKeyDigest = (
  key: StaticProjectionCacheKey,
): string =>
  digestCanonicalValue(
    staticProjectionCacheKeySchema.parse(key),
    "StaticProjectionCacheKey",
  );
