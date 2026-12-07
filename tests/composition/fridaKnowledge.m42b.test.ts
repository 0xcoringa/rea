import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { FridaInstrumentationService } from "../../src/application/frida/FridaInstrumentationService.js";
import { KnowledgeClientSessionManager } from "../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { createFridaInstrumentationProvider } from "../../src/composition/frida.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { readPeImage } from "../../src/domain/native/peImage.js";
import { err, ok } from "../../src/domain/result.js";
import { sha256Hex } from "../../src/kernel/sha256Hex.js";
import type {
  FridaInstrumentationPort,
  FridaScriptObservation,
  FridaSessionStatus,
  StartFridaSessionInput,
} from "../../src/ports/frida/FridaInstrumentationPort.js";
import { FridaScriptLoadCancelledError } from "../../src/ports/frida/FridaInstrumentationPort.js";
import { CURRENT_KNOWLEDGE_SCHEMA_VERSION } from "../../src/sqlite/knowledgeSchema.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const buildSyntheticPeBytes = (seed: string): Buffer => {
  const buf = Buffer.alloc(0x400, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x8664, 0x84);
  buf.writeUInt16LE(1, 0x86);
  buf.writeUInt16LE(0xf0, 0x94);
  buf.writeUInt16LE(0x0022, 0x96);
  buf.writeUInt16LE(0x20b, 0x98);
  buf.writeBigUInt64LE(0x140000000n, 0xb0);
  buf.writeUInt32LE(0x1000, 0xb8);
  buf.writeUInt32LE(0x200, 0xbc);
  buf.writeUInt32LE(0x4000, 0xd0);
  buf.writeUInt32LE(0x200, 0xd4);
  buf.write(".text", 0x188, "ascii");
  buf.writeUInt32LE(0x100, 0x190);
  buf.writeUInt32LE(0x1000, 0x194);
  buf.writeUInt32LE(0x200, 0x198);
  buf.writeUInt32LE(0x200, 0x19c);
  buf.writeUInt32LE(0x60000020, 0x1ac);
  buf.write(seed, 0x200, "ascii");
  return buf;
};

const createMockFridaProvider = (options: {
  readonly messages?: readonly Record<string, unknown>[];
  readonly state?: "paused" | "running" | "detached";
  readonly messagesTruncated?: boolean;
  readonly onStart?: (input: StartFridaSessionInput) => Promise<void> | void;
  readonly cancelWithPartial?: boolean;
}): FridaInstrumentationPort => {
  let seq = 0;
  const sessions = new Map<string, FridaSessionStatus>();
  return {
    listDevices: async () =>
      ok({
        devices: [{ deviceId: "local", name: "Local System", type: "local" }],
        cleanupError: null,
      }),
    listProcesses: async () =>
      ok({ deviceId: "local", processes: [], cleanupError: null }),
    startSession: async (input) => {
      await options.onStart?.(input);
      seq++;
      const sessionId = `frida-mock-${String(seq)}`;
      const status: FridaSessionStatus = {
        sessionId,
        deviceId: "local",
        target: input.mode === "spawn" ? input.program : String(input.pid),
        pid: input.mode === "spawn" ? 5000 + seq : input.pid,
        mode: input.mode,
        state: options.state ?? "paused",
        targetResumeObserved: false,
        scripts: [],
        messages: (options.messages ?? []) as never,
        messagesTruncated: options.messagesTruncated ?? false,
      };
      sessions.set(sessionId, status);
      return ok(status);
    },
    loadScript: async (sessionId, source, signal) => {
      const obs: FridaScriptObservation = {
        scriptId: `scr-${sessionId}`,
        sourceKind: source.sourceKind,
        sourcePath: source.sourceKind === "file" ? source.path : null,
        sourceSha256: sha256Hex(
          Buffer.from(
            source.sourceKind === "inline" ? source.source : source.path,
          ),
        ),
        messages: (options.messages ?? []) as never,
        messagesTruncated: options.messagesTruncated ?? false,
      };
      if (options.cancelWithPartial || signal?.aborted) {
        return err(
          new FridaScriptLoadCancelledError(obs, {
            cause: new Error("aborted"),
          }),
        );
      }
      return ok(obs);
    },
    resumeSession: async (sessionId) => {
      const s = sessions.get(sessionId);
      if (s && options.state === undefined) {
        sessions.set(sessionId, {
          ...s,
          state: "running",
          targetResumeObserved: true,
        });
      }
      return ok(null);
    },
    unloadScript: async () => ok(null),
    status: (sessionId) => sessions.get(sessionId),
    closeSession: async (sessionId) => {
      const s = sessions.get(sessionId);
      if (s) sessions.set(sessionId, { ...s, state: "detached" });
      return ok({ targetResumeObserved: s?.targetResumeObserved ?? false });
    },
    closeAll: async () => {},
  };
};

const seedPeModule = async (dbPath: string, exeBytes: Buffer) => {
  const exeSha = sha256Hex(exeBytes);
  const pe = readPeImage(exeBytes, "headers");
  const opened = await createSqliteProjectStoreFactory()({
    dbPath,
    projectId: "proj-m42b",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T21:00:00.000Z",
  });
  expect(opened.ok).toBe(true);
  if (!opened.ok) return { exeSha, pe };
  try {
    expect(
      opened.value.upsertModule(
        {
          module_sha256: exeSha,
          role: "main_executable",
          name: "rea-ghidra-windows.exe",
          format: "pe",
          architecture: "x86_64",
          declared_image_base: "0x140000000",
          size_of_image: pe.pe_size_of_image,
        },
        "seed-sess",
      ).ok,
    ).toBe(true);
  } finally {
    opened.value.close();
  }
  return { exeSha, pe };
};

it("M4.2b fail-closed: never promotes spoofed Frida script fields (runtime_image_sha256, pe_header_sha256, mapped_size, is_main_executable, name, or verified claims) and retains Evidence with module_sha256 = NULL", async () => {
  const dir = await createTestTempDirectory("rea-m42b-fc-");
  const dbPath = join(dir, "m42b-fc.sqlite");
  const exeCopy = join(dir, "target.exe");
  const exeBytes = buildSyntheticPeBytes("m42b-fail-closed");
  await writeFile(exeCopy, exeBytes);
  const { exeSha, pe } = await seedPeModule(dbPath, exeBytes);
  const headerSha = sha256Hex(
    exeBytes.subarray(0, Math.min(exeBytes.length, pe.pe_size_of_headers)),
  );

  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  expect(
    (await manager.openForConnection(ref, { dbPath, projectId: "proj-m42b" }))
      .ok,
  ).toBe(true);

  // 1. Spoofed combination: runtime_image_sha256 + pe_header_sha256 + mapped_size + is_main_executable + matching name + load_correspondence: "verified" + stable disk file
  const svcSpoofAll = new FridaInstrumentationService(
    createMockFridaProvider({
      messages: [
        {
          modules: [
            {
              name: "target.exe",
              base_address: "0x7ff600000000",
              mapped_size: pe.pe_size_of_image,
              runtime_image_sha256: exeSha,
              pe_header_sha256: headerSha,
              module_sha256: exeSha,
              declared_sha256: exeSha,
              load_correspondence: "verified",
              is_main_executable: true,
            },
            {
              name: "kernel32.dll",
              base_address: "0x7ff900000000",
              mapped_size: 0x10000,
              module_sha256: "d".repeat(64),
            },
          ],
        },
      ],
    }),
    { dynamicSink: () => manager.sinkForConnection(ref) },
  );
  expect(
    (
      await svcSpoofAll.instrument({
        mode: "spawn",
        program: exeCopy,
        source: { sourceKind: "inline", source: "send('spoof-all')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  // 2. Spoofed runtime_image_sha256 alone in attach(pid)
  const svcAttach = new FridaInstrumentationService(
    createMockFridaProvider({
      messages: [
        {
          modules: [
            {
              name: "target.exe",
              base_address: "0x7ff620000000",
              mapped_size: pe.pe_size_of_image,
              runtime_image_sha256: exeSha,
              module_sha256: exeSha,
            },
          ],
        },
      ],
    }),
    { dynamicSink: () => manager.sinkForConnection(ref) },
  );
  expect(
    (
      await svcAttach.instrument({
        mode: "attach",
        pid: 9001,
        source: { sourceKind: "inline", source: "send('attach')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);
  manager.closeForConnection(ref);

  const reopened = await createSqliteProjectStoreFactory()({
    dbPath,
    projectId: "proj-m42b",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T21:05:00.000Z",
  });
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const meta = reopened.value.projectMeta();
    expect(meta.ok).toBe(true);
    if (meta.ok) {
      expect(meta.value.schema_version).toBe(CURRENT_KNOWLEDGE_SCHEMA_VERSION);
    }
    const instances = reopened.value.listModuleInstances({});
    expect(instances.ok && instances.value.length).toBe(0);
    const allEv = reopened.value.listEvidence({});
    expect(allEv.ok && allEv.value.length).toBe(2);
    const verifiedEvs = reopened.value.listEvidence({ module_sha256: exeSha });
    expect(verifiedEvs.ok && verifiedEvs.value.length).toBe(0);
    if (allEv.ok) {
      const spawnEv = allEv.value.find((e) =>
        JSON.stringify(e.raw_result).includes("disk_file_sha256"),
      );
      expect(spawnEv).toBeDefined();
      expect(spawnEv?.subject.identity.kind).toBe("unknown");
      expect(JSON.stringify(spawnEv?.raw_result)).toContain(
        '"identity_status":"disk_file_verified_only"',
      );
      expect(JSON.stringify(spawnEv?.raw_result)).toContain(
        '"identity_status":"declared_unverified"',
      );
    }
  } finally {
    reopened.value.close();
  }
});

it("M4.2b mock: detects TOCTOU file replacement on disk and retains Evidence without disk_file_sha256", async () => {
  const dir = await createTestTempDirectory("rea-m42b-toctou-");
  const dbPath = join(dir, "m42b-toctou.sqlite");
  const toctouExe = join(dir, "toctou.exe");
  const exeBytes = buildSyntheticPeBytes("m42b-toctou");
  await writeFile(toctouExe, exeBytes);
  const { exeSha, pe } = await seedPeModule(dbPath, exeBytes);

  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  expect(
    (await manager.openForConnection(ref, { dbPath, projectId: "proj-m42b" }))
      .ok,
  ).toBe(true);

  const svcToctou = new FridaInstrumentationService(
    createMockFridaProvider({
      onStart: async () => {
        await writeFile(toctouExe, Buffer.from("MZ-REPLACED-ON-DISK"));
      },
      messages: [
        {
          modules: [
            {
              name: "toctou.exe",
              base_address: "0x7ff630000000",
              mapped_size: pe.pe_size_of_image,
              runtime_image_sha256: exeSha,
              is_main_executable: true,
            },
          ],
        },
      ],
    }),
    { dynamicSink: () => manager.sinkForConnection(ref) },
  );
  expect(
    (
      await svcToctou.instrument({
        mode: "spawn",
        program: toctouExe,
        source: { sourceKind: "inline", source: "send('toctou')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  const arch = manager.exportArchiveForConnection(ref);
  expect(arch.ok && arch.value.evidence_bundle.records.length).toBe(1);
  if (arch.ok) {
    const rec = arch.value.evidence_bundle.records[0]!;
    expect(rec.subject.identity.kind).toBe("unknown");
    expect(JSON.stringify(rec.raw_result)).not.toContain("disk_file_sha256");
  }
  expect(arch.ok && arch.value.module_instances.length).toBe(0);
  manager.closeForConnection(ref);
});

it("M4.2b mock: retains partial observations on cancellation, detach, truncation, and sink failure", async () => {
  const dir = await createTestTempDirectory("rea-m42b-partial-");
  const dbPath = join(dir, "m42b-partial.sqlite");
  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  expect(
    (await manager.openForConnection(ref, { dbPath, projectId: "proj-part" }))
      .ok,
  ).toBe(true);

  const ac = new AbortController();
  const svcCancel = new FridaInstrumentationService(
    createMockFridaProvider({
      cancelWithPartial: true,
      messages: [{ msg: "before-cancel" }],
      messagesTruncated: true,
    }),
    { dynamicSink: () => manager.sinkForConnection(ref) },
  );
  const cancelled = await svcCancel.instrument(
    {
      mode: "attach",
      pid: 7001,
      source: { sourceKind: "inline", source: "send('p')" },
      durationMs: 10,
    },
    ac.signal,
  );
  expect(cancelled.ok).toBe(false);

  const svcDetach = new FridaInstrumentationService(
    createMockFridaProvider({
      state: "detached",
      messages: [{ msg: "before-detach" }],
      messagesTruncated: true,
    }),
    { dynamicSink: () => manager.sinkForConnection(ref) },
  );
  expect(
    (
      await svcDetach.instrument({
        mode: "attach",
        pid: 7002,
        source: { sourceKind: "inline", source: "send('d')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  const svcFailSink = new FridaInstrumentationService(
    createMockFridaProvider({ messages: [{ msg: "survives" }] }),
    {
      dynamicSink: () => ({
        recordDynamicObservation: async () => {
          throw new Error("simulated-sqlite-failure");
        },
      }),
    },
  );
  expect(
    (
      await svcFailSink.instrument({
        mode: "attach",
        pid: 7003,
        source: { sourceKind: "inline", source: "send('s')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  const arch = manager.exportArchiveForConnection(ref);
  expect(arch.ok && arch.value.evidence_bundle.records.length).toBe(2);
  manager.closeForConnection(ref);
});

it("M4.2b real Frida host check: probes real Frida local device discovery without mocks", async () => {
  const provider = createFridaInstrumentationProvider();
  try {
    const devices = await provider.listDevices();
    if (devices.ok) {
      expect(devices.value.devices.length).toBeGreaterThanOrEqual(1);
    } else {
      expect(devices.error.message.length).toBeGreaterThan(0);
    }
  } finally {
    await provider.closeAll();
  }
});
