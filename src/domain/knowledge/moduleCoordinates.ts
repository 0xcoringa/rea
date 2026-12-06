import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { err, ok, type Result } from "../result.js";

export const MODULE_ROLES = [
  "main_executable",
  "dll",
  "driver",
  "unknown",
] as const;

export type ModuleRole = (typeof MODULE_ROLES)[number];

export const MODULE_INSTANCE_STATES = [
  "loaded",
  "unloaded",
  "session_ended",
  "unknown",
] as const;

export type ModuleInstanceState = (typeof MODULE_INSTANCE_STATES)[number];

export const MODULE_HASH_STATUSES = [
  "computed",
  "unreadable",
  "in_memory_only",
] as const;

export type ModuleHashStatus = (typeof MODULE_HASH_STATUSES)[number];

/** Canonical lowercase `0x...` hex address parsed via BigInt to preserve 64-bit precision. */
export const canonicalHexAddressSchema = z
  .string()
  .regex(/^0x[0-9a-f]+$/u, "Expected canonical lowercase 0x hex address");

/** Parse and normalize any `0x`-prefixed or hex address into canonical lowercase `0x...`. */
export const normalizeHexAddress = (
  value: string | bigint,
): Result<string, "invalid_hex_address"> => {
  if (typeof value === "bigint")
    return value < 0n
      ? err("invalid_hex_address")
      : ok(`0x${value.toString(16)}`);
  const trimmed = value.trim();
  if (!/^0x[0-9a-fA-F]+$/u.test(trimmed)) return err("invalid_hex_address");
  return ok(`0x${BigInt(trimmed).toString(16)}`);
};

export const peSectionMappingSchema = z.strictObject({
  name: z.string(),
  virtual_address: canonicalHexAddressSchema,
  virtual_size: z.int().nonnegative(),
  pointer_to_raw_data: z.int().nonnegative(),
  size_of_raw_data: z.int().nonnegative(),
});

export type PeSectionMapping = z.infer<typeof peSectionMappingSchema>;

/** Static artifact identity of an executable or DLL (`module_sha256` primary identity). */
export const moduleIdentitySchema = z.strictObject({
  module_sha256: digestSchema,
  role: z.enum(MODULE_ROLES),
  name: z.string().min(1),
  format: z.string().min(1),
  architecture: z.string().min(1),
  declared_image_base: canonicalHexAddressSchema,
  size_of_image: z.int().positive(),
  sections: z.array(peSectionMappingSchema).exactOptional(),
});

export type ModuleIdentity = z.infer<typeof moduleIdentitySchema>;

/** Runtime load occurrence of a module inside one process and session (ASLR-aware). */
export const moduleInstanceSchema = z.strictObject({
  instance_id: prefixedDigestSchema("modinst"),
  module_sha256: digestSchema,
  session_id: z.string().min(1),
  pid: z.int().positive(),
  base_address: canonicalHexAddressSchema,
  mapped_size: z.int().positive(),
  load_sequence: z.int().nonnegative().nullable(),
  loaded_at_monotonic_ms: z.int().nonnegative().nullable(),
  unloaded_at_monotonic_ms: z.int().nonnegative().nullable(),
  lifecycle_state: z.enum(MODULE_INSTANCE_STATES),
  hash_status: z.enum(MODULE_HASH_STATUSES),
});

export type ModuleInstance = z.infer<typeof moduleInstanceSchema>;

export interface CreateModuleInstanceInput {
  readonly module_sha256: string;
  readonly session_id: string;
  readonly provider_session_id?: string;
  readonly pid: number;
  readonly base_address: string;
  readonly mapped_size: number;
  readonly load_sequence?: number | null;
  readonly loaded_at_monotonic_ms?: number | null;
  readonly unloaded_at_monotonic_ms?: number | null;
  readonly lifecycle_state?: ModuleInstanceState;
  readonly hash_status?: ModuleHashStatus;
}

/** Construct a validated runtime module load instance with deterministic identity. */
export const createModuleInstance = (
  input: CreateModuleInstanceInput,
): Result<
  ModuleInstance,
  "invalid_hex_address" | "invalid_module_instance"
> => {
  const normalizedBase = normalizeHexAddress(input.base_address);
  if (!normalizedBase.ok) return normalizedBase;
  const loadSequence = input.load_sequence ?? null;
  const identityMaterial = {
    module_sha256: input.module_sha256,
    session_id: input.session_id,
    ...(input.provider_session_id === undefined
      ? {}
      : { provider_session_id: input.provider_session_id }),
    pid: input.pid,
    base_address: normalizedBase.value,
    load_sequence: loadSequence,
  };
  const candidate = {
    instance_id: `modinst_${digestCanonicalValue(identityMaterial, "ModuleInstance")}`,
    module_sha256: input.module_sha256,
    session_id: input.session_id,
    pid: input.pid,
    base_address: normalizedBase.value,
    mapped_size: input.mapped_size,
    load_sequence: loadSequence,
    loaded_at_monotonic_ms: input.loaded_at_monotonic_ms ?? null,
    unloaded_at_monotonic_ms: input.unloaded_at_monotonic_ms ?? null,
    lifecycle_state: input.lifecycle_state ?? "loaded",
    hash_status: input.hash_status ?? "computed",
  };
  const parsed = moduleInstanceSchema.safeParse(candidate);
  return parsed.success ? ok(parsed.data) : err("invalid_module_instance");
};

/**
 * Convert a runtime virtual address observed inside `instance` into an
 * ASLR-invariant RVA (`runtime_va - instance.base_address`).
 */
export const runtimeVaToRva = (
  runtimeVa: string,
  instance: Pick<
    ModuleInstance,
    "instance_id" | "module_sha256" | "base_address" | "mapped_size"
  >,
): Result<
  {
    readonly rva: string;
    readonly rva_offset: bigint;
    readonly module_sha256: string;
    readonly instance_id: string;
  },
  "invalid_hex_address" | "out_of_module_bounds"
> => {
  const parsedVa = normalizeHexAddress(runtimeVa);
  if (!parsedVa.ok) return parsedVa;
  const va = BigInt(parsedVa.value);
  const base = BigInt(instance.base_address);
  const size = BigInt(instance.mapped_size);
  if (va < base || va >= base + size) return err("out_of_module_bounds");
  const offset = va - base;
  return ok({
    rva: `0x${offset.toString(16)}`,
    rva_offset: offset,
    module_sha256: instance.module_sha256,
    instance_id: instance.instance_id,
  });
};

/** Convert an ASLR-invariant RVA into a static VA using `declared_image_base`. */
export const rvaToStaticVa = (
  rva: string,
  declaredImageBase: string,
): Result<string, "invalid_hex_address"> => {
  const parsedRva = normalizeHexAddress(rva);
  if (!parsedRva.ok) return parsedRva;
  const parsedBase = normalizeHexAddress(declaredImageBase);
  if (!parsedBase.ok) return parsedBase;
  return ok(
    `0x${(BigInt(parsedBase.value) + BigInt(parsedRva.value)).toString(16)}`,
  );
};

export type FileOffsetMapping =
  | {
      readonly status: "mapped";
      readonly file_offset: number;
      readonly section_name: string;
    }
  | {
      readonly status: "unmapped";
      readonly reason: "no_file_backing" | "outside_sections";
    };

/**
 * Resolve an RVA to a physical file offset using PE section headers.
 * Virtual-only regions (`.bss` / padding beyond `size_of_raw_data`) stay `unmapped`.
 */
export const rvaToFileOffset = (
  rva: string,
  sections: readonly PeSectionMapping[],
): Result<FileOffsetMapping, "invalid_hex_address"> => {
  const parsedRva = normalizeHexAddress(rva);
  if (!parsedRva.ok) return parsedRva;
  const rvaValue = BigInt(parsedRva.value);
  for (const section of sections) {
    const start = BigInt(section.virtual_address);
    const virtualEnd = start + BigInt(section.virtual_size);
    const rawSpan = BigInt(section.size_of_raw_data);
    const rawEnd = start + rawSpan;
    if (rvaValue >= start && rvaValue < rawEnd) {
      const fileOffset =
        BigInt(section.pointer_to_raw_data) + (rvaValue - start);
      return ok({
        status: "mapped",
        file_offset: Number(fileOffset),
        section_name: section.name,
      });
    }
    if (rvaValue >= start && rvaValue < virtualEnd)
      return ok({ status: "unmapped", reason: "no_file_backing" });
  }
  return ok({ status: "unmapped", reason: "outside_sections" });
};
