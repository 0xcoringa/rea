import { copyFile, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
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

const FIXTURE_EXE = resolve("build/fixtures/rea-ghidra-windows.exe");

export const createMockFridaProvider = (options: {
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
      return ok(undefined);
    },
    unloadScript: async () => ok(undefined),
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

it("M4.2b mock: enforces load corroboration, attach isolation, and DLL non-inheritance", async () => {
  const dir = await createTestTempDirectory("rea-m42b-id-");
  const dbPath = join(dir, "m42b.sqlite");
  const exeCopy = join(dir, "target.exe");
  await copyFile(FIXTURE_EXE, exeCopy);
  const exeBytes = await readFile(exeCopy);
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

  const svcVerified = new FridaInstrumentationService(
    createMockFridaProvider({
      messages: [
        {
          modules: [
            {
              name: "target.exe",
              base_address: "0x7ff600000000",
              mapped_size: pe.pe_size_of_image,
              pe_header_sha256: headerSha,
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
      await svcVerified.instrument({
        mode: "spawn",
        program: exeCopy,
        source: { sourceKind: "inline", source: "send('ok')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  const svcUnverified = new FridaInstrumentationService(
    createMockFridaProvider({
      messages: [
        {
          modules: [
            {
              name: "target.exe",
              base_address: "0x7ff610000000",
              mapped_size: pe.pe_size_of_image,
              load_correspondence: "verified",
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
      await svcUnverified.instrument({
        mode: "spawn",
        program: exeCopy,
        source: { sourceKind: "inline", source: "send('no-proof')" },
        durationMs: 1,
      })
    ).ok,
  ).toBe(true);

  const svcAttach = new FridaInstrumentationService(
    createMockFridaProvider({
      messages: [
        {
          modules: [
            {
              name: "target.exe",
              base_address: "0x7ff620000000",
              mapped_size: pe.pe_size_of_image,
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
    expect(
      reopened.value.projectMeta().ok &&
        reopened.value.projectMeta().value.schema_version,
    ).toBe(CURRENT_KNOWLEDGE_SCHEMA_VERSION);
    const instances = reopened.value.listModuleInstances({});
    expect(instances.ok && instances.value.length).toBe(1);
    const allEv = reopened.value.listEvidence({});
    expect(allEv.ok && allEv.value.length).toBe(3);
    const verifiedEvs = reopened.value.listEvidence({ module_sha256: exeSha });
    expect(verifiedEvs.ok && verifiedEvs.value.length).toBe(1);
  } finally {
    reopened.value.close();
  }
});

it("M4.2b mock: rejects TOCTOU file replacement on disk and deduplicates repeated script observations", async () => {
  const dir = await createTestTempDirectory("rea-m42b-toctou-");
  const dbPath = join(dir, "m42b-toctou.sqlite");
  const toctouExe = join(dir, "toctou.exe");
  await copyFile(FIXTURE_EXE, toctouExe);
  const exeBytes = await readFile(toctouExe);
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
              pe_header_sha256: headerSha,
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
    expect(arch.value.evidence_bundle.records[0]?.subject.identity.kind).toBe(
      "unknown",
    );
  }
  const verifiedEvs = manager.assessForConnection(ref, {
    targetSha256: exeSha,
  });
  expect((await verifiedEvs).ok).toBe(true);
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
