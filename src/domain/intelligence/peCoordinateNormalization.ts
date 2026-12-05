import {
  normalizeHexAddress,
  type ModuleIdentity,
  type ModuleInstance,
  type PeSectionMapping,
} from "../knowledge/moduleCoordinates.js";
import { err, ok, type Result } from "../result.js";

export type CoordinateNormalizationFailureReason =
  | "module_sha256_mismatch"
  | "invalid_address"
  | "outside_mapped_image"
  | "sections_missing"
  | "invalid_section_mapping"
  | "file_offset_unmapped"
  | "ambiguous_section_mapping"
  | "integer_overflow";

export interface CoordinateNormalizationFailure {
  readonly reason: CoordinateNormalizationFailureReason;
  readonly detail: string;
  readonly emit_knowledge_gap: true;
}

const MAX_U64 = 0xffff_ffff_ffff_ffffn;

const parseHexBigInt = (hex: string): bigint | undefined => {
  const normalized = normalizeHexAddress(hex);
  if (!normalized.ok) return undefined;
  return BigInt(normalized.value);
};

/**
 * Convert a dynamic runtime VA into a canonical module-relative RVA using a
 * validated `ModuleInstance` load base and mapped size, checking bounds and overflow.
 */
export const normalizeDynamicVaToRva = (
  dynamicVa: string,
  instance: Pick<ModuleInstance, "base_address" | "mapped_size">,
): Result<string, CoordinateNormalizationFailure> => {
  const va = parseHexBigInt(dynamicVa);
  const base = parseHexBigInt(instance.base_address);
  if (va === undefined || base === undefined) {
    return err({
      reason: "invalid_address",
      detail: `Invalid hex address in dynamic VA '${dynamicVa}' or base '${instance.base_address}'.`,
      emit_knowledge_gap: true,
    });
  }
  const mappedSize = BigInt(instance.mapped_size);
  if (mappedSize <= 0n || base + mappedSize > MAX_U64) {
    return err({
      reason: "integer_overflow",
      detail:
        "ModuleInstance base_address + mapped_size exceeds 64-bit bounds.",
      emit_knowledge_gap: true,
    });
  }
  if (va < base || va >= base + mappedSize) {
    return err({
      reason: "outside_mapped_image",
      detail: `Dynamic VA ${dynamicVa} is outside [${instance.base_address}, +0x${mappedSize.toString(16)}).`,
      emit_knowledge_gap: true,
    });
  }
  const rva = va - base;
  return ok(`0x${rva.toString(16)}`);
};

const sectionContainsFileOffset = (
  section: PeSectionMapping,
  fileOffset: bigint,
): Result<string | undefined, CoordinateNormalizationFailure> => {
  const rawStart = BigInt(section.pointer_to_raw_data);
  const rawSize = BigInt(section.size_of_raw_data);
  const vAddr = parseHexBigInt(section.virtual_address);
  const vSize = BigInt(section.virtual_size);
  if (vAddr === undefined || rawStart < 0n || rawSize < 0n || vSize < 0n) {
    return err({
      reason: "invalid_section_mapping",
      detail: `Invalid PE section metadata in '${section.name}'.`,
      emit_knowledge_gap: true,
    });
  }
  if (rawStart + rawSize > MAX_U64 || vAddr + vSize > MAX_U64) {
    return err({
      reason: "integer_overflow",
      detail: `PE section '${section.name}' overflows 64-bit bounds.`,
      emit_knowledge_gap: true,
    });
  }
  if (
    rawSize === 0n ||
    fileOffset < rawStart ||
    fileOffset >= rawStart + rawSize
  ) {
    return ok(undefined);
  }
  const offsetInSection = fileOffset - rawStart;
  if (vSize > 0n && offsetInSection >= vSize) {
    return ok(undefined);
  }
  const rva = vAddr + offsetInSection;
  if (rva > MAX_U64) {
    return err({
      reason: "integer_overflow",
      detail: `Computed RVA in section '${section.name}' overflows 64-bit bounds.`,
      emit_knowledge_gap: true,
    });
  }
  return ok(`0x${rva.toString(16)}`);
};

/**
 * Convert a static PE `file_offset` into a canonical RVA via validated PE section
 * mappings (`ModuleIdentity.sections`). Never compares raw file offsets directly with RVAs.
 */
export const normalizeFileOffsetToRva = (
  fileOffset: number,
  module: Pick<ModuleIdentity, "sections" | "size_of_image">,
): Result<string, CoordinateNormalizationFailure> => {
  if (!Number.isSafeInteger(fileOffset) || fileOffset < 0) {
    return err({
      reason: "invalid_address",
      detail: `Invalid negative or non-integer file_offset '${String(fileOffset)}'.`,
      emit_knowledge_gap: true,
    });
  }
  if (module.sections === undefined || module.sections.length === 0) {
    return err({
      reason: "sections_missing",
      detail: "PE section table is unavailable to convert file_offset to RVA.",
      emit_knowledge_gap: true,
    });
  }
  const offset = BigInt(fileOffset);
  const matches: string[] = [];
  for (const section of module.sections) {
    const mapped = sectionContainsFileOffset(section, offset);
    if (!mapped.ok) return mapped;
    if (mapped.value !== undefined) matches.push(mapped.value);
  }
  if (matches.length === 0) {
    return err({
      reason: "file_offset_unmapped",
      detail: `file_offset 0x${offset.toString(16)} does not fall inside any PE section.`,
      emit_knowledge_gap: true,
    });
  }
  if (new Set(matches).size > 1) {
    return err({
      reason: "ambiguous_section_mapping",
      detail: `file_offset 0x${offset.toString(16)} maps ambiguously across overlapping PE sections.`,
      emit_knowledge_gap: true,
    });
  }
  const rva = matches[0]!;
  const rvaNum = BigInt(rva);
  if (rvaNum >= BigInt(module.size_of_image)) {
    return err({
      reason: "outside_mapped_image",
      detail: `Mapped RVA ${rva} exceeds module size_of_image.`,
      emit_knowledge_gap: true,
    });
  }
  return ok(rva);
};

export type StaticCoordinateInput =
  | { readonly kind: "rva"; readonly rva: string }
  | { readonly kind: "file_offset"; readonly file_offset: number };

/**
 * Compare a static coordinate (RVA or file_offset) against a dynamic VA only after
 * converting both to canonical RVAs on matching `module_sha256`.
 */
export const compareStaticAndDynamicCoordinates = (input: {
  readonly module: Pick<
    ModuleIdentity,
    "module_sha256" | "sections" | "size_of_image"
  >;
  readonly instance: Pick<
    ModuleInstance,
    "module_sha256" | "base_address" | "mapped_size"
  >;
  readonly staticCoordinate: StaticCoordinateInput;
  readonly dynamicVa: string;
}): Result<
  {
    readonly match: boolean;
    readonly static_rva: string;
    readonly dynamic_rva: string;
  },
  CoordinateNormalizationFailure
> => {
  if (input.module.module_sha256 !== input.instance.module_sha256) {
    return err({
      reason: "module_sha256_mismatch",
      detail: `Module SHA-256 mismatch: '${input.module.module_sha256}' vs '${input.instance.module_sha256}'.`,
      emit_knowledge_gap: true,
    });
  }
  const dynamicRva = normalizeDynamicVaToRva(input.dynamicVa, input.instance);
  if (!dynamicRva.ok) return dynamicRva;

  let staticRva: string;
  if (input.staticCoordinate.kind === "rva") {
    const normalized = normalizeHexAddress(input.staticCoordinate.rva);
    if (!normalized.ok) {
      return err({
        reason: "invalid_address",
        detail: `Invalid static RVA '${input.staticCoordinate.rva}'.`,
        emit_knowledge_gap: true,
      });
    }
    staticRva = normalized.value;
  } else {
    const converted = normalizeFileOffsetToRva(
      input.staticCoordinate.file_offset,
      input.module,
    );
    if (!converted.ok) return converted;
    staticRva = converted.value;
  }

  return ok({
    match: staticRva === dynamicRva.value,
    static_rva: staticRva,
    dynamic_rva: dynamicRva.value,
  });
};
