import { basename } from "node:path";
import type { BinaryTarget } from "../../domain/binaryTargetTypes.js";
import {
  createModuleInstance,
  normalizeHexAddress,
  type ModuleIdentity,
  type ModuleInstance,
  type PeSectionMapping,
} from "../../domain/knowledge/moduleCoordinates.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import { isRecord } from "../../kernel/isRecord.js";

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  isRecord(value) ? value : undefined;

const parsePositiveInt = (value: unknown): number | undefined => {
  if (typeof value === "number" && Number.isInteger(value) && value > 0)
    return value;
  if (typeof value === "string" && /^0x[0-9a-f]+$/iu.test(value.trim())) {
    const parsed = Number(BigInt(value.trim()));
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
  }
  return undefined;
};

const parseNonNegativeInt = (value: unknown): number | undefined => {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0)
    return value;
  if (typeof value === "string" && /^0x[0-9a-f]+$/iu.test(value.trim())) {
    const parsed = Number(BigInt(value.trim()));
    return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
  }
  return undefined;
};

const parseHexAddress = (value: unknown): string | undefined => {
  if (typeof value === "string") {
    const norm = normalizeHexAddress(value);
    return norm.ok ? norm.value : undefined;
  }
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    const norm = normalizeHexAddress(BigInt(value));
    return norm.ok ? norm.value : undefined;
  }
  return undefined;
};

const parsePeSections = (
  rawSections: unknown,
): readonly PeSectionMapping[] | undefined => {
  if (!Array.isArray(rawSections)) return undefined;
  const sections: PeSectionMapping[] = [];
  for (const item of rawSections) {
    const rec = asRecord(item);
    if (rec === undefined) continue;
    const name = typeof rec.name === "string" ? rec.name : undefined;
    const virtualAddress = parseHexAddress(
      rec.virtual_address ?? rec.virtualAddress ?? rec.rva,
    );
    const virtualSize = parseNonNegativeInt(
      rec.virtual_size ?? rec.virtualSize,
    );
    const pointerToRawData = parseNonNegativeInt(
      rec.pointer_to_raw_data ?? rec.pointerToRawData ?? rec.file_offset,
    );
    const sizeOfRawData = parseNonNegativeInt(
      rec.size_of_raw_data ?? rec.sizeOfRawData ?? rec.raw_size,
    );
    if (
      name !== undefined &&
      virtualAddress !== undefined &&
      virtualSize !== undefined &&
      pointerToRawData !== undefined &&
      sizeOfRawData !== undefined
    ) {
      sections.push({
        name,
        virtual_address: virtualAddress,
        virtual_size: virtualSize,
        pointer_to_raw_data: pointerToRawData,
        size_of_raw_data: sizeOfRawData,
      });
    }
  }
  return sections.length > 0 ? sections : undefined;
};

/**
 * Extract a genuine `ModuleIdentity` only when real image_base and size_of_image
 * were observed in a static inspection result. Never fabricates missing fields.
 */
export const extractObservedModuleIdentity = (
  result: JsonValue,
  target: BinaryTarget,
): ModuleIdentity | undefined => {
  const rec = asRecord(result);
  if (rec === undefined) return undefined;
  const header =
    asRecord(rec.optional_header) ?? asRecord(rec.pe_header) ?? rec;
  const imageBase = parseHexAddress(
    header.image_base ?? header.imageBase ?? rec.declared_image_base,
  );
  const sizeOfImage = parsePositiveInt(
    header.size_of_image ?? header.sizeOfImage ?? rec.size_of_image,
  );
  if (imageBase === undefined || sizeOfImage === undefined) return undefined;

  const sections = parsePeSections(rec.sections);
  const name = basename(target.callerInputPath ?? target.path);
  const role = name.toLowerCase().endsWith(".dll")
    ? "dll"
    : name.toLowerCase().endsWith(".sys")
      ? "driver"
      : "main_executable";

  return {
    module_sha256: target.sha256,
    role,
    name: name.length > 0 ? name : target.sha256,
    format: target.format,
    architecture: target.architecture ?? "unknown",
    declared_image_base: imageBase,
    size_of_image: sizeOfImage,
    ...(sections === undefined ? {} : { sections: [...sections] }),
  };
};

/**
 * Extract observed runtime `ModuleInstance` records from Frida/dynamic results
 * only when PID, base_address, mapped_size, and a verifiable module_sha256 exist.
 */
export const extractObservedModuleInstances = (
  result: JsonValue,
  sessionId: string,
  target: BinaryTarget,
): readonly ModuleInstance[] => {
  const rec = asRecord(result);
  if (rec === undefined) return [];
  const defaultPid = parsePositiveInt(rec.pid);
  const rawModules = Array.isArray(rec.modules)
    ? rec.modules
    : rec.base_address !== undefined
      ? [rec]
      : [];

  const instances: ModuleInstance[] = [];
  rawModules.forEach((item, index) => {
    const mod = asRecord(item);
    if (mod === undefined) return;
    const pid = parsePositiveInt(mod.pid) ?? defaultPid;
    const baseAddress = parseHexAddress(mod.base_address ?? mod.baseAddress);
    const mappedSize = parsePositiveInt(
      mod.mapped_size ?? mod.mappedSize ?? mod.size,
    );
    const sha =
      typeof mod.module_sha256 === "string" &&
      /^[0-9a-f]{64}$/u.test(mod.module_sha256)
        ? mod.module_sha256
        : mod.matches_target === true ||
            (typeof mod.name === "string" &&
              mod.name.toLowerCase() ===
                basename(target.callerInputPath ?? target.path).toLowerCase())
          ? target.sha256
          : undefined;
    if (
      pid === undefined ||
      baseAddress === undefined ||
      mappedSize === undefined ||
      sha === undefined
    )
      return;
    const created = createModuleInstance({
      module_sha256: sha,
      session_id: sessionId,
      pid,
      base_address: baseAddress,
      mapped_size: mappedSize,
      load_sequence: index,
      hash_status: sha === target.sha256 ? "computed" : "unreadable",
    });
    if (created.ok) instances.push(created.value);
  });
  return instances;
};
