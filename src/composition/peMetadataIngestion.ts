import { readFile, stat } from "node:fs/promises";
import { basename } from "node:path";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { Evidence } from "../domain/evidence.js";
import {
  normalizeHexAddress,
  type ModuleIdentity,
  type PeSectionMapping,
} from "../domain/knowledge/moduleCoordinates.js";
import { readPeImage } from "../domain/native/peImage.js";
import { MAX_INSPECT_PE_IMPORT_FILE_BYTES } from "../domain/native/peImports.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { sha256Hex } from "../kernel/sha256Hex.js";
import type {
  PeMetadataIngestionOutcome,
  PeMetadataIngestionPort,
  PeMetadataIngestionRequest,
} from "../ports/knowledge/PeMetadataIngestionPort.js";
import { createNativeExportsService } from "./binaryDiagnostics/nativeExports.js";
import { createPeImportsService } from "./binaryDiagnostics/peImports.js";

const inferModuleRole = (target: BinaryTarget): ModuleIdentity["role"] => {
  const lower = (target.callerInputPath ?? target.path).toLowerCase();
  if (lower.endsWith(".dll")) return "dll";
  if (lower.endsWith(".sys")) return "driver";
  return "main_executable";
};

const extractPeModuleIdentityFromDisk = async (
  target: BinaryTarget,
  warnings: string[],
): Promise<ModuleIdentity | undefined> => {
  try {
    const info = await stat(target.path);
    if (info.size > MAX_INSPECT_PE_IMPORT_FILE_BYTES) {
      warnings.push(
        `PE module identity skipped: file size ${String(info.size)} exceeds ${String(MAX_INSPECT_PE_IMPORT_FILE_BYTES)} byte bound.`,
      );
      return undefined;
    }
    const bytes = await readFile(target.path);
    const actualSha = sha256Hex(bytes);
    if (actualSha !== target.sha256) {
      warnings.push(
        `PE module identity rejected: artifact SHA-256 changed on disk (${actualSha} !== ${target.sha256}).`,
      );
      return undefined;
    }
    const pe = readPeImage(bytes, "headers");
    const base = normalizeHexAddress(pe.image_base);
    if (!base.ok || pe.pe_size_of_image <= 0) {
      warnings.push(
        "PE module identity skipped: image_base or SizeOfImage is invalid.",
      );
      return undefined;
    }
    const sections: PeSectionMapping[] = [];
    for (const sec of pe.sections) {
      const va = normalizeHexAddress(BigInt(sec.virtual_address));
      if (!va.ok) continue;
      sections.push({
        name: sec.name,
        virtual_address: va.value,
        virtual_size: sec.virtual_size,
        pointer_to_raw_data: sec.raw_offset,
        size_of_raw_data: sec.raw_size,
      });
    }
    const name = basename(target.callerInputPath ?? target.path);
    return {
      module_sha256: target.sha256,
      role: inferModuleRole(target),
      name: name.length > 0 ? name : target.sha256,
      format: "pe",
      architecture: target.architecture ?? "unknown",
      declared_image_base: base.value,
      size_of_image: pe.pe_size_of_image,
      ...(sections.length > 0 ? { sections } : {}),
    };
  } catch (cause) {
    warnings.push(`PE module identity failed: ${errorMessage(cause)}`);
    return undefined;
  }
};

const inspectVerifiedPeEvidence = async (options: {
  readonly label: string;
  readonly targetSha256: string;
  readonly service: {
    inspect: (
      input: unknown,
      execOptions?: { readonly signal?: AbortSignal },
    ) => Promise<
      | { readonly ok: true; readonly value: Evidence }
      | { readonly ok: false; readonly error: { readonly message: string } }
    >;
    close: () => Promise<void>;
  };
  readonly path: string;
  readonly signal: AbortSignal | undefined;
  readonly warnings: string[];
}): Promise<Evidence | undefined> => {
  const { label, targetSha256, service, path, signal, warnings } = options;
  try {
    const res = await service.inspect(
      { path },
      signal === undefined ? undefined : { signal },
    );
    if (!res.ok) {
      warnings.push(`${label} failed: ${res.error.message}`);
      return undefined;
    }
    const evSha =
      res.value.subject.identity.kind === "file"
        ? res.value.subject.identity.sha256
        : undefined;
    if (evSha !== targetSha256) {
      warnings.push(
        `${label} rejected: observed SHA-256 (${String(evSha)}) does not match target (${targetSha256}).`,
      );
      return undefined;
    }
    return res.value;
  } catch (cause) {
    warnings.push(`${label} threw: ${errorMessage(cause)}`);
    return undefined;
  } finally {
    await service.close();
  }
};

/**
 * Production PE metadata ingestion adapter using bounded header parsing,
 * `PeImportsService`, and `NativeExportsService`, verifying SHA-256 integrity
 * on the exact inspected bytes.
 */
export const createPeMetadataIngestionAdapter =
  (): PeMetadataIngestionPort => ({
    ingestPeMetadata: async (
      request: PeMetadataIngestionRequest,
    ): Promise<PeMetadataIngestionOutcome> => {
      const { target, signal } = request;
      if (target.format !== "pe") {
        return { evidence: [], warnings: [] };
      }
      const warnings: string[] = [];
      const evidence: Evidence[] = [];

      const moduleIdentity = request.includeModuleIdentity
        ? await extractPeModuleIdentityFromDisk(target, warnings)
        : undefined;

      if (request.includeImports && signal?.aborted !== true) {
        const importsEv = await inspectVerifiedPeEvidence({
          label: "inspect_pe_imports",
          targetSha256: target.sha256,
          service: createPeImportsService(),
          path: target.path,
          signal,
          warnings,
        });
        if (importsEv !== undefined) evidence.push(importsEv);
      }

      if (request.includeExports && signal?.aborted !== true) {
        const exportsEv = await inspectVerifiedPeEvidence({
          label: "inspect_native_exports",
          targetSha256: target.sha256,
          service: createNativeExportsService(),
          path: target.path,
          signal,
          warnings,
        });
        if (exportsEv !== undefined) evidence.push(exportsEv);
      }

      return {
        ...(moduleIdentity === undefined ? {} : { moduleIdentity }),
        evidence,
        warnings,
      };
    },
  });
