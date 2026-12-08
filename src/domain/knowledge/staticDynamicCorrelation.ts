import { z } from "zod";
import { isRecord } from "../../kernel/isRecord.js";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import type { Evidence } from "../evidence.js";
import { compareUnicodeCodePoints } from "../unicodeCodePointOrder.js";
import {
  canonicalHexAddressSchema,
  normalizeHexAddress,
  rvaToFileOffset,
  rvaToStaticVa,
  runtimeVaToRva,
  type ModuleIdentity,
  type ModuleInstance,
} from "./moduleCoordinates.js";

export const CORRELATION_STATUSES = [
  "confirmed",
  "probable",
  "ambiguous",
  "unresolved",
] as const;

export type CorrelationStatus = (typeof CORRELATION_STATUSES)[number];

export const correlationStatusSchema = z.enum(CORRELATION_STATUSES);

export const CORRELATION_STATUS_RANK: Readonly<
  Record<CorrelationStatus, number>
> = {
  confirmed: 1,
  probable: 2,
  ambiguous: 3,
  unresolved: 4,
};

export const CORRELATION_EPISTEMIC_TIERS = [
  "derived_fact",
  "hypothesis",
  "unknown",
] as const;

export type CorrelationEpistemicTier =
  (typeof CORRELATION_EPISTEMIC_TIERS)[number];

export const correlationEpistemicTierSchema = z.enum(
  CORRELATION_EPISTEMIC_TIERS,
);

export const FILE_OFFSET_STATUSES = [
  "mapped",
  "no_file_backing",
  "outside_sections",
  "not_applicable",
] as const;

export type FileOffsetStatus = (typeof FILE_OFFSET_STATUSES)[number];

export const DYNAMIC_MODULE_IDENTITY_STATUSES = [
  "verified_loaded_module",
  "disk_file_verified_only",
  "declared_unverified",
  "unknown",
] as const;

export type DynamicModuleIdentityStatus =
  (typeof DYNAMIC_MODULE_IDENTITY_STATUSES)[number];

export const dynamicProvenanceModuleSchema = z.strictObject({
  name: z.string().min(1).exactOptional(),
  path: z.string().min(1).exactOptional(),
  base_address: canonicalHexAddressSchema,
  mapped_size: z.int().positive(),
  identity_status: z.enum(DYNAMIC_MODULE_IDENTITY_STATUSES),
  verified_module_sha256: digestSchema.exactOptional(),
  disk_file_sha256: digestSchema.exactOptional(),
  declared_sha256: digestSchema.exactOptional(),
});

export type DynamicProvenanceModule = z.infer<
  typeof dynamicProvenanceModuleSchema
>;

export const dynamicProvenanceSchema = z.strictObject({
  provider_id: z.string().min(1),
  provider_session_id: z.string().min(1),
  pid: z.int().positive().exactOptional(),
  is_partial: z.boolean().exactOptional(),
  captured_at_utc: z.string().min(1).exactOptional(),
  modules: z.array(dynamicProvenanceModuleSchema),
});

export type DynamicProvenance = z.infer<typeof dynamicProvenanceSchema>;

export const normalizedCoordinateMatchSchema = z.strictObject({
  module_sha256: digestSchema.nullable(),
  instance_id: prefixedDigestSchema("modinst").nullable(),
  base_address: canonicalHexAddressSchema.nullable(),
  raw_va: canonicalHexAddressSchema.nullable(),
  rva: canonicalHexAddressSchema.nullable(),
  static_va: canonicalHexAddressSchema.nullable(),
  file_offset: canonicalHexAddressSchema.nullable(),
  file_offset_status: z.enum(FILE_OFFSET_STATUSES),
});

export type NormalizedCoordinateMatch = z.infer<
  typeof normalizedCoordinateMatchSchema
>;

export const staticDynamicCorrelationSchema = z.strictObject({
  correlation_id: prefixedDigestSchema("corr"),
  status: correlationStatusSchema,
  epistemic_tier: correlationEpistemicTierSchema,
  reason_code: z.string().min(1),
  explanation: z.string().min(1),
  session_id: z.string().min(1).nullable(),
  pid: z.int().positive().nullable(),
  coordinate: normalizedCoordinateMatchSchema,
  provenance_evidence_ids: z.array(prefixedDigestSchema("ev")).min(1),
  candidate_instance_ids: z.array(prefixedDigestSchema("modinst")),
  candidate_module_sha256s: z.array(digestSchema),
});

export type StaticDynamicCorrelation = z.infer<
  typeof staticDynamicCorrelationSchema
>;

export const correlationObservationInputSchema = z.strictObject({
  evidence_id: prefixedDigestSchema("ev"),
  operation: z.string().min(1),
  provider_id: z.string().min(1),
  session_id: z.string().min(1).nullable(),
  pid: z.int().positive().nullable(),
  instance_id: prefixedDigestSchema("modinst").nullable().exactOptional(),
  raw_va: canonicalHexAddressSchema.nullable(),
  observed_at_monotonic_ms: z.int().nonnegative().nullable().exactOptional(),
  dynamic_provenance: dynamicProvenanceSchema.nullable().exactOptional(),
});

export type CorrelationObservationInput = z.infer<
  typeof correlationObservationInputSchema
>;

const SHA256_LOWER = /^[a-f0-9]{64}$/u;
const ADDRESS_FIELD_KEYS = [
  "address",
  "va",
  "pc",
  "ip",
  "target_address",
] as const;

const parsePositiveInt = (value: unknown): number | null =>
  typeof value === "number" && Number.isInteger(value) && value > 0
    ? value
    : null;

const parseNonNegativeInt = (value: unknown): number | null =>
  typeof value === "number" && Number.isInteger(value) && value >= 0
    ? value
    : null;

const parseDynamicProvenanceModule = (
  raw: unknown,
): DynamicProvenanceModule | null => {
  if (!isRecord(raw) || typeof raw.base_address !== "string") return null;
  const baseNorm = normalizeHexAddress(raw.base_address);
  if (!baseNorm.ok) return null;
  const parsed = dynamicProvenanceModuleSchema.safeParse({
    ...raw,
    base_address: baseNorm.value,
  });
  return parsed.success ? parsed.data : null;
};

/**
 * Parse `raw_result.dynamic_provenance` if present and valid.
 * Malformed or partial provenance never throws and never promotes trust.
 */
export const parseDynamicProvenance = (
  rawResult: unknown,
): DynamicProvenance | null => {
  if (!isRecord(rawResult) || !isRecord(rawResult.dynamic_provenance)) {
    return null;
  }
  const dp = rawResult.dynamic_provenance;
  if (!Array.isArray(dp.modules)) return null;
  const parsedModules: DynamicProvenanceModule[] = [];
  for (const entry of dp.modules) {
    const parsedMod = parseDynamicProvenanceModule(entry);
    if (parsedMod === null) return null;
    parsedModules.push(parsedMod);
  }
  const parsed = dynamicProvenanceSchema.safeParse({
    ...dp,
    modules: parsedModules,
  });
  return parsed.success ? parsed.data : null;
};

const extractStructuredAddresses = (evidence: Evidence): readonly string[] => {
  const out: string[] = [];
  const seen = new Set<string>();
  const pushAddress = (raw: unknown): void => {
    if (typeof raw !== "string" && typeof raw !== "bigint") return;
    const norm = normalizeHexAddress(raw);
    if (!norm.ok || seen.has(norm.value)) return;
    seen.add(norm.value);
    out.push(norm.value);
  };

  for (const loc of evidence.locations) {
    if (loc.kind === "address") {
      pushAddress(loc.address);
    }
  }
  if (out.length > 0) return out;

  for (const source of [evidence.normalized_result, evidence.raw_result]) {
    if (!isRecord(source)) continue;
    for (const key of ADDRESS_FIELD_KEYS) {
      pushAddress(source[key]);
    }
  }
  return out;
};

const extractExplicitInstanceId = (evidence: Evidence): string | null => {
  for (const source of [evidence.normalized_result, evidence.raw_result]) {
    if (!isRecord(source)) continue;
    if (
      typeof source.instance_id === "string" &&
      /^modinst_[a-f0-9]{64}$/u.test(source.instance_id)
    ) {
      return source.instance_id;
    }
  }
  return null;
};

const extractObservedAtMonotonicMs = (evidence: Evidence): number | null => {
  for (const source of [evidence.normalized_result, evidence.raw_result]) {
    if (!isRecord(source)) continue;
    const direct = parseNonNegativeInt(source.observed_at_monotonic_ms);
    if (direct !== null) return direct;
    if (isRecord(source.dynamic_provenance)) {
      const nested = parseNonNegativeInt(
        source.dynamic_provenance.observed_at_monotonic_ms,
      );
      if (nested !== null) return nested;
    }
  }
  return null;
};

/**
 * Extract normalized correlation observations from a canonical Evidence record
 * without inventing identity or inferring from module names.
 */
export const extractDynamicCorrelationObservations = (
  evidence: Evidence,
  sessionId: string | null,
): readonly CorrelationObservationInput[] => {
  const dynamicProvenance = parseDynamicProvenance(evidence.raw_result);
  const pidFromNorm = isRecord(evidence.normalized_result)
    ? parsePositiveInt(evidence.normalized_result.pid)
    : null;
  const pid = dynamicProvenance?.pid ?? pidFromNorm;
  const instanceId = extractExplicitInstanceId(evidence);
  const observedAtMs = extractObservedAtMonotonicMs(evidence);
  const addresses = extractStructuredAddresses(evidence);

  if (addresses.length === 0) {
    return [
      {
        evidence_id: evidence.evidence_id,
        operation: evidence.operation,
        provider_id: evidence.provider.id,
        session_id: sessionId,
        pid,
        instance_id: instanceId,
        raw_va: null,
        observed_at_monotonic_ms: observedAtMs,
        dynamic_provenance: dynamicProvenance,
      },
    ];
  }

  return addresses.map((rawVa) => ({
    evidence_id: evidence.evidence_id,
    operation: evidence.operation,
    provider_id: evidence.provider.id,
    session_id: sessionId,
    pid,
    instance_id: instanceId,
    raw_va: rawVa,
    observed_at_monotonic_ms: observedAtMs,
    dynamic_provenance: dynamicProvenance,
  }));
};

const buildCorrelationId = (material: {
  readonly evidence_id: string;
  readonly session_id: string | null;
  readonly instance_id: string | null;
  readonly module_sha256: string | null;
  readonly raw_va: string | null;
  readonly rva: string | null;
  readonly status: CorrelationStatus;
  readonly reason_code: string;
}): string =>
  `corr_${digestCanonicalValue(material, "StaticDynamicCorrelation")}`;

const isInstanceTemporallyCompatible = (
  instance: ModuleInstance,
  observedAtMs: number | null | undefined,
): boolean => {
  if (observedAtMs === null || observedAtMs === undefined) {
    return true;
  }
  if (
    instance.loaded_at_monotonic_ms !== null &&
    observedAtMs < instance.loaded_at_monotonic_ms
  ) {
    return false;
  }
  if (
    instance.unloaded_at_monotonic_ms !== null &&
    observedAtMs >= instance.unloaded_at_monotonic_ms
  ) {
    return false;
  }
  return true;
};

const collectUniqueSha256s = (
  modules: readonly DynamicProvenanceModule[],
): readonly string[] => {
  const out = new Set<string>();
  for (const mod of modules) {
    const sha =
      mod.verified_module_sha256 ?? mod.disk_file_sha256 ?? mod.declared_sha256;
    if (sha !== undefined && SHA256_LOWER.test(sha)) {
      out.add(sha);
    }
  }
  return [...out].sort();
};

const createCorrelationResult = (input: {
  readonly evidence_id: string;
  readonly status: CorrelationStatus;
  readonly epistemic_tier: CorrelationEpistemicTier;
  readonly reason_code: string;
  readonly explanation: string;
  readonly session_id: string | null;
  readonly pid: number | null;
  readonly coordinate: NormalizedCoordinateMatch;
  readonly candidate_instance_ids?: readonly string[];
  readonly candidate_module_sha256s?: readonly string[];
}): StaticDynamicCorrelation => {
  const correlation_id = buildCorrelationId({
    evidence_id: input.evidence_id,
    session_id: input.session_id,
    instance_id: input.coordinate.instance_id,
    module_sha256: input.coordinate.module_sha256,
    raw_va: input.coordinate.raw_va,
    rva: input.coordinate.rva,
    status: input.status,
    reason_code: input.reason_code,
  });
  return staticDynamicCorrelationSchema.parse({
    correlation_id,
    status: input.status,
    epistemic_tier: input.epistemic_tier,
    reason_code: input.reason_code,
    explanation: input.explanation,
    session_id: input.session_id,
    pid: input.pid,
    coordinate: input.coordinate,
    provenance_evidence_ids: [input.evidence_id],
    candidate_instance_ids: [...(input.candidate_instance_ids ?? [])].sort(),
    candidate_module_sha256s: [
      ...(input.candidate_module_sha256s ?? []),
    ].sort(),
  });
};

const emptyCoordinate = (rawVa: string | null): NormalizedCoordinateMatch => ({
  module_sha256: null,
  instance_id: null,
  base_address: null,
  raw_va: rawVa,
  rva: null,
  static_va: null,
  file_offset: null,
  file_offset_status: "not_applicable",
});

const resolveOptionalFileOffset = (
  rva: string,
  staticModule: ModuleIdentity,
): {
  readonly file_offset: string | null;
  readonly file_offset_status: FileOffsetStatus;
} => {
  if (
    staticModule.sections === undefined ||
    staticModule.sections.length === 0
  ) {
    return {
      file_offset: null,
      file_offset_status: "outside_sections",
    };
  }
  const mappedRes = rvaToFileOffset(rva, staticModule.sections);
  if (!mappedRes.ok) {
    return {
      file_offset: null,
      file_offset_status: "not_applicable",
    };
  }
  const mapped = mappedRes.value;
  if (mapped.status === "mapped") {
    return {
      file_offset: `0x${mapped.file_offset.toString(16)}`,
      file_offset_status: "mapped",
    };
  }
  return {
    file_offset: null,
    file_offset_status: mapped.reason,
  };
};

const provenanceModuleRva = (rawVa: string, mod: DynamicProvenanceModule) =>
  runtimeVaToRva(rawVa, {
    base_address: mod.base_address,
    mapped_size: mod.mapped_size,
    module_sha256:
      mod.verified_module_sha256 ??
      mod.disk_file_sha256 ??
      mod.declared_sha256 ??
      "",
    instance_id: "",
  });

const findEligibleInstancesForVerifiedProvenance = (options: {
  readonly instances: readonly ModuleInstance[];
  readonly sessionId: string;
  readonly pid: number;
  readonly moduleSha256: string;
  readonly provenanceBaseAddress: string;
  readonly rawVa: string;
  readonly explicitInstanceId: string | null | undefined;
  readonly observedAtMs: number | null | undefined;
}): readonly ModuleInstance[] => {
  const {
    instances,
    sessionId,
    pid,
    moduleSha256,
    provenanceBaseAddress,
    rawVa,
    explicitInstanceId,
    observedAtMs,
  } = options;
  return instances.filter((inst) => {
    if (inst.session_id !== sessionId || inst.pid !== pid) return false;
    if (inst.module_sha256 !== moduleSha256) return false;
    if (
      explicitInstanceId !== undefined &&
      explicitInstanceId !== null &&
      inst.instance_id !== explicitInstanceId
    ) {
      return false;
    }
    if (inst.base_address !== provenanceBaseAddress) return false;
    if (inst.hash_status !== "computed") return false;
    if (!runtimeVaToRva(rawVa, inst).ok) {
      return false;
    }
    return isInstanceTemporallyCompatible(inst, observedAtMs);
  });
};

/**
 * Deterministically correlate one dynamic observation against static ModuleIdentities
 * and runtime ModuleInstances while enforcing strict epistemic rules.
 */
export const correlateObservation = (input: {
  readonly observation: CorrelationObservationInput;
  readonly modulesBySha: ReadonlyMap<string, ModuleIdentity>;
  readonly instances: readonly ModuleInstance[];
}): StaticDynamicCorrelation => {
  const { observation, modulesBySha, instances } = input;
  const rawVa = observation.raw_va;

  if (rawVa === null) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "missing_runtime_address",
      explanation:
        "Observation does not carry a valid runtime virtual address to normalize.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(null),
    });
  }

  const provenanceModules = observation.dynamic_provenance?.modules ?? [];
  if (provenanceModules.length === 0) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "missing_load_provenance",
      explanation:
        "Observation has no reported dynamic_provenance modules; cannot verify loaded module identity.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
    });
  }

  const matchingProvenance = provenanceModules.filter(
    (mod) => provenanceModuleRva(rawVa, mod).ok,
  );

  if (matchingProvenance.length === 0) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "va_outside_provenance_modules",
      explanation:
        "Observed runtime VA does not fall within any reported dynamic_provenance module interval.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_module_sha256s: collectUniqueSha256s(provenanceModules),
    });
  }

  if (matchingProvenance.length > 1) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "ambiguous",
      epistemic_tier: "unknown",
      reason_code: "overlapping_provenance_modules",
      explanation:
        "Observed runtime VA falls within multiple overlapping dynamic_provenance module intervals.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_module_sha256s: collectUniqueSha256s(matchingProvenance),
    });
  }

  const matchedProv = matchingProvenance[0];
  if (matchedProv === undefined) {
    throw new Error("Unexpected missing provenance match");
  }

  const rvaRes = provenanceModuleRva(rawVa, matchedProv);
  const derivedRva = rvaRes.ok ? rvaRes.value.rva : null;

  if (
    matchedProv.identity_status !== "verified_loaded_module" ||
    matchedProv.verified_module_sha256 === undefined
  ) {
    const unverifiedSha =
      matchedProv.identity_status === "disk_file_verified_only"
        ? matchedProv.disk_file_sha256
        : matchedProv.identity_status === "declared_unverified"
          ? matchedProv.declared_sha256
          : undefined;
    const knownStatic =
      unverifiedSha !== undefined ? modulesBySha.get(unverifiedSha) : undefined;

    if (knownStatic !== undefined && derivedRva !== null) {
      const staticVaRes = rvaToStaticVa(
        derivedRva,
        knownStatic.declared_image_base,
      );
      const fileOffsetInfo = resolveOptionalFileOffset(derivedRva, knownStatic);
      return createCorrelationResult({
        evidence_id: observation.evidence_id,
        status: "probable",
        epistemic_tier: "hypothesis",
        reason_code:
          matchedProv.identity_status === "disk_file_verified_only"
            ? "disk_sha_without_load_proof"
            : "declared_sha_without_load_proof",
        explanation:
          "Address falls inside a module with matching on-disk/declared SHA-256, but in-memory load correspondence is unverified.",
        session_id: observation.session_id,
        pid: observation.pid,
        coordinate: {
          module_sha256: knownStatic.module_sha256,
          instance_id: null,
          base_address: matchedProv.base_address,
          raw_va: rawVa,
          rva: derivedRva,
          static_va: staticVaRes.ok ? staticVaRes.value : null,
          file_offset: fileOffsetInfo.file_offset,
          file_offset_status: fileOffsetInfo.file_offset_status,
        },
        candidate_module_sha256s: [knownStatic.module_sha256],
      });
    }

    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "unverified_module_identity",
      explanation:
        "Module containing runtime VA lacks verified load correspondence and matching static ModuleIdentity.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: {
        module_sha256: null,
        instance_id: null,
        base_address: matchedProv.base_address,
        raw_va: rawVa,
        rva: derivedRva,
        static_va: null,
        file_offset: null,
        file_offset_status: "not_applicable",
      },
      candidate_module_sha256s:
        unverifiedSha !== undefined ? [unverifiedSha] : [],
    });
  }

  const verifiedSha = matchedProv.verified_module_sha256;
  if (observation.session_id === null || observation.pid === null) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "missing_session_or_pid",
      explanation:
        "Verified provenance entry cannot be bound to a ModuleInstance without session_id and positive pid.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_module_sha256s: [verifiedSha],
    });
  }

  const eligibleInstances = findEligibleInstancesForVerifiedProvenance({
    instances,
    sessionId: observation.session_id,
    pid: observation.pid,
    moduleSha256: verifiedSha,
    provenanceBaseAddress: matchedProv.base_address,
    rawVa,
    explicitInstanceId: observation.instance_id,
    observedAtMs: observation.observed_at_monotonic_ms,
  });

  if (eligibleInstances.length > 1) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "ambiguous",
      epistemic_tier: "unknown",
      reason_code: "ambiguous_module_instances",
      explanation:
        "Multiple eligible ModuleInstances match the same session, PID, base_address, and runtime VA.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_instance_ids: eligibleInstances.map((i) => i.instance_id),
      candidate_module_sha256s: [verifiedSha],
    });
  }

  if (eligibleInstances.length === 0) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "no_eligible_module_instance",
      explanation:
        "Verified provenance module has no eligible computed ModuleInstance matching session, PID, lifecycle, and address bounds.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_module_sha256s: [verifiedSha],
    });
  }

  const instance = eligibleInstances[0];
  if (instance === undefined) {
    throw new Error("Unexpected missing eligible instance");
  }

  const staticModule = modulesBySha.get(instance.module_sha256);
  if (staticModule === undefined) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "missing_static_module",
      explanation:
        "Eligible ModuleInstance exists, but no corresponding static ModuleIdentity is recorded.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: {
        module_sha256: instance.module_sha256,
        instance_id: instance.instance_id,
        base_address: instance.base_address,
        raw_va: rawVa,
        rva: derivedRva,
        static_va: null,
        file_offset: null,
        file_offset_status: "not_applicable",
      },
      candidate_instance_ids: [instance.instance_id],
      candidate_module_sha256s: [instance.module_sha256],
    });
  }

  const instanceRvaRes = runtimeVaToRva(rawVa, instance);
  if (!instanceRvaRes.ok) {
    return createCorrelationResult({
      evidence_id: observation.evidence_id,
      status: "unresolved",
      epistemic_tier: "unknown",
      reason_code: "va_out_of_instance_bounds",
      explanation:
        "Observed runtime VA lies outside the eligible ModuleInstance bounds.",
      session_id: observation.session_id,
      pid: observation.pid,
      coordinate: emptyCoordinate(rawVa),
      candidate_instance_ids: [instance.instance_id],
      candidate_module_sha256s: [instance.module_sha256],
    });
  }

  const staticVaRes = rvaToStaticVa(
    instanceRvaRes.value.rva,
    staticModule.declared_image_base,
  );
  const fileOffsetInfo = resolveOptionalFileOffset(
    instanceRvaRes.value.rva,
    staticModule,
  );

  return createCorrelationResult({
    evidence_id: observation.evidence_id,
    status: "confirmed",
    epistemic_tier: "derived_fact",
    reason_code: "verified_instance_rva",
    explanation:
      "Observed runtime VA falls inside a verified loaded module entry, bound to a unique eligible ModuleInstance and static ModuleIdentity.",
    session_id: observation.session_id,
    pid: observation.pid,
    coordinate: {
      module_sha256: staticModule.module_sha256,
      instance_id: instance.instance_id,
      base_address: instance.base_address,
      raw_va: rawVa,
      rva: instanceRvaRes.value.rva,
      static_va: staticVaRes.ok ? staticVaRes.value : null,
      file_offset: fileOffsetInfo.file_offset,
      file_offset_status: fileOffsetInfo.file_offset_status,
    },
    candidate_instance_ids: [instance.instance_id],
    candidate_module_sha256s: [staticModule.module_sha256],
  });
};

export const compareCorrelations = (
  a: StaticDynamicCorrelation,
  b: StaticDynamicCorrelation,
): number => {
  const rankDiff =
    CORRELATION_STATUS_RANK[a.status] - CORRELATION_STATUS_RANK[b.status];
  if (rankDiff !== 0) return rankDiff;
  const modCmp = compareUnicodeCodePoints(
    a.coordinate.module_sha256 ?? "",
    b.coordinate.module_sha256 ?? "",
  );
  if (modCmp !== 0) return modCmp;
  const rvaCmp = compareUnicodeCodePoints(
    a.coordinate.rva ?? "",
    b.coordinate.rva ?? "",
  );
  if (rvaCmp !== 0) return rvaCmp;
  const sessCmp = compareUnicodeCodePoints(
    a.session_id ?? "",
    b.session_id ?? "",
  );
  if (sessCmp !== 0) return sessCmp;
  const instCmp = compareUnicodeCodePoints(
    a.coordinate.instance_id ?? "",
    b.coordinate.instance_id ?? "",
  );
  if (instCmp !== 0) return instCmp;
  return compareUnicodeCodePoints(a.correlation_id, b.correlation_id);
};

/**
 * Correlate a batch of dynamic observations against static modules and runtime instances,
 * returning deterministically sorted, deduplicated correlations.
 */
export const correlateObservations = (input: {
  readonly observations: readonly CorrelationObservationInput[];
  readonly modules: readonly ModuleIdentity[];
  readonly instances: readonly ModuleInstance[];
}): readonly StaticDynamicCorrelation[] => {
  const modulesBySha = new Map<string, ModuleIdentity>();
  for (const mod of input.modules) {
    modulesBySha.set(mod.module_sha256, mod);
  }
  const byId = new Map<string, StaticDynamicCorrelation>();
  for (const observation of input.observations) {
    const corr = correlateObservation({
      observation,
      modulesBySha,
      instances: input.instances,
    });
    if (!byId.has(corr.correlation_id)) {
      byId.set(corr.correlation_id, corr);
    }
  }
  return [...byId.values()].sort(compareCorrelations);
};
