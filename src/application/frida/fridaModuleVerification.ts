import { readFile, stat } from "node:fs/promises";
import { basename } from "node:path";
import { readPeImage } from "../../domain/native/peImage.js";
import { MAX_INSPECT_PE_IMPORT_FILE_BYTES } from "../../domain/native/peImports.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import { isRecord } from "../../kernel/isRecord.js";
import { sha256Hex } from "../../kernel/sha256Hex.js";
import type { DynamicReportedModule } from "../../ports/knowledge/DynamicObservationSink.js";
import type { StartFridaSessionInput } from "../../ports/frida/FridaInstrumentationPort.js";

export interface PreSpawnFileVerification {
  readonly programPath: string;
  readonly sha256?: string;
  readonly peSizeOfImage?: number;
  readonly peHeaderSha256?: string;
  readonly reason?: string;
}

export interface PostSpawnFileVerification {
  readonly diskFileSha256?: string;
  readonly peSizeOfImage?: number;
  readonly peHeaderSha256?: string;
  readonly toctouMismatch: boolean;
  readonly reason?: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/iu;

const tryReadPeHeaderFacts = (
  bytes: Buffer,
): { readonly peSizeOfImage?: number; readonly peHeaderSha256?: string } => {
  try {
    const pe = readPeImage(bytes, "headers");
    const headerSlice = bytes.subarray(
      0,
      Math.min(bytes.length, pe.pe_size_of_headers),
    );
    return {
      peSizeOfImage: pe.pe_size_of_image,
      peHeaderSha256: sha256Hex(headerSlice),
    };
  } catch {
    return {};
  }
};

/**
 * Compute pre-spawn SHA-256 and PE header digest on the actual regular file bytes
 * for local `spawn(program)` sessions. Never trusts caller-supplied hashes.
 */
export const verifySpawnFileBeforeLaunch = async (
  input: StartFridaSessionInput,
): Promise<PreSpawnFileVerification | undefined> => {
  if (input.mode !== "spawn") return undefined;
  const isLocal =
    (input.deviceId === undefined || input.deviceId === "local") &&
    input.remote === undefined;
  if (!isLocal) {
    return {
      programPath: input.program,
      reason: "Remote Frida spawn cannot verify local filesystem bytes.",
    };
  }
  try {
    const info = await stat(input.program);
    if (!info.isFile()) {
      return {
        programPath: input.program,
        reason: "Spawn target path is not a regular file.",
      };
    }
    if (info.size > MAX_INSPECT_PE_IMPORT_FILE_BYTES) {
      return {
        programPath: input.program,
        reason: "Spawn target exceeds file verification size bound.",
      };
    }
    const bytes = await readFile(input.program);
    const peFacts = tryReadPeHeaderFacts(bytes);
    return {
      programPath: input.program,
      sha256: sha256Hex(bytes),
      ...peFacts,
    };
  } catch {
    return {
      programPath: input.program,
      reason: "Unable to read spawn target bytes before launch.",
    };
  }
};

/**
 * Re-verify the spawned file on disk after session execution to detect TOCTOU
 * replacement between pre-spawn verification and runtime observation.
 */
export const verifySpawnFileAfterLaunch = async (
  pre: PreSpawnFileVerification | undefined,
): Promise<PostSpawnFileVerification | undefined> => {
  if (pre === undefined) return undefined;
  if (pre.sha256 === undefined) {
    return {
      toctouMismatch: false,
      ...(pre.reason === undefined ? {} : { reason: pre.reason }),
    };
  }
  try {
    const bytes = await readFile(pre.programPath);
    const postSha = sha256Hex(bytes);
    if (postSha !== pre.sha256) {
      return {
        toctouMismatch: true,
        reason: `TOCTOU detected: '${pre.programPath}' changed on disk (${pre.sha256} -> ${postSha}).`,
      };
    }
    return {
      diskFileSha256: postSha,
      ...(pre.peSizeOfImage === undefined
        ? {}
        : { peSizeOfImage: pre.peSizeOfImage }),
      ...(pre.peHeaderSha256 === undefined
        ? {}
        : { peHeaderSha256: pre.peHeaderSha256 }),
      toctouMismatch: false,
    };
  } catch {
    return {
      toctouMismatch: true,
      reason: `TOCTOU detected: '${pre.programPath}' became unreadable after spawn.`,
    };
  }
};

const extractRuntimeModuleCandidates = (
  messages: readonly JsonValue[],
): readonly Record<string, unknown>[] => {
  const out: Record<string, unknown>[] = [];
  for (const msg of messages) {
    if (!isRecord(msg)) continue;
    const payload = isRecord(msg.payload) ? msg.payload : msg;
    if (Array.isArray(payload.modules)) {
      for (const item of payload.modules) {
        if (isRecord(item)) out.push(item);
      }
    } else if (isRecord(payload.module)) {
      out.push(payload.module);
    } else if (
      typeof payload.base_address === "string" &&
      typeof payload.mapped_size === "number"
    ) {
      out.push(payload);
    }
  }
  return out;
};

const hasConcreteLoadCorroboration = (
  candidate: Record<string, unknown>,
  post: PostSpawnFileVerification,
): boolean => {
  if (post.diskFileSha256 === undefined || post.toctouMismatch) return false;
  const runtimeSha =
    typeof candidate.runtime_image_sha256 === "string" &&
    SHA256_HEX.test(candidate.runtime_image_sha256)
      ? candidate.runtime_image_sha256.toLowerCase()
      : undefined;
  if (runtimeSha !== undefined && runtimeSha === post.diskFileSha256) {
    return true;
  }
  const runtimeHeaderSha =
    typeof candidate.pe_header_sha256 === "string" &&
    SHA256_HEX.test(candidate.pe_header_sha256)
      ? candidate.pe_header_sha256.toLowerCase()
      : undefined;
  const mappedSize =
    typeof candidate.mapped_size === "number"
      ? candidate.mapped_size
      : undefined;
  return (
    runtimeHeaderSha !== undefined &&
    post.peHeaderSha256 !== undefined &&
    post.peSizeOfImage !== undefined &&
    runtimeHeaderSha === post.peHeaderSha256 &&
    mappedSize === post.peSizeOfImage
  );
};

const readDeclaredSha = (cand: Record<string, unknown>): string | undefined => {
  const raw =
    typeof cand.module_sha256 === "string"
      ? cand.module_sha256
      : typeof cand.declared_sha256 === "string"
        ? cand.declared_sha256
        : undefined;
  return raw !== undefined && SHA256_HEX.test(raw)
    ? raw.toLowerCase()
    : undefined;
};

const readCandidateBounds = (
  cand: Record<string, unknown>,
):
  | { readonly base_address: string; readonly mapped_size: number }
  | undefined => {
  const base =
    typeof cand.base_address === "string" ? cand.base_address : undefined;
  const size =
    typeof cand.mapped_size === "number" &&
    Number.isInteger(cand.mapped_size) &&
    cand.mapped_size > 0
      ? cand.mapped_size
      : undefined;
  return base !== undefined && size !== undefined
    ? { base_address: base, mapped_size: size }
    : undefined;
};

const toReportedModule = (
  cand: Record<string, unknown>,
  options: {
    readonly mode: "attach" | "spawn";
    readonly expectedExeName?: string;
    readonly postVerification?: PostSpawnFileVerification;
  },
): DynamicReportedModule | undefined => {
  const bounds = readCandidateBounds(cand);
  if (bounds === undefined) return undefined;
  const name = typeof cand.name === "string" ? cand.name : undefined;
  const path = typeof cand.path === "string" ? cand.path : undefined;
  const identityFields = {
    ...(name === undefined ? {} : { name }),
    ...(path === undefined ? {} : { path }),
    ...bounds,
  };
  const isMainCandidate =
    options.mode === "spawn" &&
    (cand.is_main_executable === true ||
      (options.expectedExeName !== undefined &&
        name?.toLowerCase() === options.expectedExeName));

  const post = options.postVerification;
  if (
    isMainCandidate &&
    post !== undefined &&
    !post.toctouMismatch &&
    post.diskFileSha256 !== undefined
  ) {
    return {
      ...identityFields,
      disk_file_sha256: post.diskFileSha256,
      load_correspondence: hasConcreteLoadCorroboration(cand, post)
        ? "verified"
        : "unverified",
      is_main_executable: true,
    };
  }
  const declaredSha = readDeclaredSha(cand);
  return {
    ...identityFields,
    ...(declaredSha === undefined ? {} : { declared_sha256: declaredSha }),
  };
};

/**
 * Extract `DynamicReportedModule[]` from Frida messages while enforcing strict
 * correspondence proof and preventing main-executable hash inheritance to DLLs.
 */
export const extractFridaReportedModules = (options: {
  readonly mode: "attach" | "spawn";
  readonly programPath?: string;
  readonly messages: readonly JsonValue[];
  readonly postVerification?: PostSpawnFileVerification;
}): readonly DynamicReportedModule[] => {
  const candidates = extractRuntimeModuleCandidates(options.messages);
  const expectedExeName =
    options.programPath === undefined
      ? undefined
      : basename(options.programPath).toLowerCase();
  const modules: DynamicReportedModule[] = [];
  for (const cand of candidates) {
    const mod = toReportedModule(cand, {
      mode: options.mode,
      ...(expectedExeName === undefined ? {} : { expectedExeName }),
      ...(options.postVerification === undefined
        ? {}
        : { postVerification: options.postVerification }),
    });
    if (mod !== undefined) modules.push(mod);
  }
  return modules;
};
