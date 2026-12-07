import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AnalysisProviderRegistry } from "../../src/application/binary/AnalysisProviderRegistry.js";
import { composeKnowledgeBinarySession } from "../../src/application/binary/BinarySessionComposition.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { createAnalysisProfile } from "../../src/domain/analysisProfile.js";
import type { JsonValue } from "../../src/domain/jsonValue.js";
import {
  rvaToFileOffset,
  rvaToStaticVa,
  runtimeVaToRva,
} from "../../src/domain/knowledge/moduleCoordinates.js";
import { ProviderAdapterError } from "../../src/domain/providerAdapterError.js";
import { err, ok } from "../../src/domain/result.js";
import type {
  AnalysisClient,
  AnalysisOperation,
  AnalysisProviderCandidate,
  CapabilityDescriptor,
} from "../../src/ports/AnalysisProvider.js";
import type { InvestigationProjectStorePort } from "../../src/ports/InvestigationProjectStorePort.js";
import { SqliteInvestigationProjectStore } from "../../src/sqlite/SqliteInvestigationProjectStore.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const buildFakePeBytes = (seed: string): Buffer => {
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

const createLabProvider = (
  id: "ghidra" | "frida",
  operations: readonly Exclude<AnalysisOperation, "health">[],
  handlers: Partial<
    Record<
      AnalysisOperation,
      (params: Readonly<Record<string, JsonValue>>) => JsonValue
    >
  >,
): AnalysisProviderCandidate => {
  const identity = {
    id,
    name: id === "ghidra" ? "Ghidra Lab" : "Frida Lab",
    version: id === "ghidra" ? "12.2" : "17.23.2",
  };
  const capabilities: CapabilityDescriptor[] = operations.map((operation) => ({
    operation,
    available: true,
    reason: null,
    provider: identity,
    ...(id === "ghidra" ? { cachePolicy: "snapshot" as const } : {}),
    effects: {
      mutatesArtifact: false,
      launchesProcess: false,
      mayShowUi: false,
      mayAccessNetwork: false,
      mayWriteFilesystem: false,
      changesPermissions: false,
      requiresRoot: false,
    },
    limitations: [],
  }));
  const client: AnalysisClient = {
    execute: async (operation, parameters) => {
      const handler = handlers[operation];
      const result: JsonValue = handler ? handler(parameters) : { ok: true };
      return ok({
        provider: identity,
        operation,
        parameters,
        rawResult: result,
        result,
        requiresSourceEvidence: true,
        confidence: "observed",
        authority: id === "ghidra" ? "shipped-artifact" : "controlled-replay",
        environment: null,
        limitations: [],
        locations: [{ kind: "address", address: "0x140001000" }],
        evidenceLinks: [],
      });
    },
    close: async () => ok(null),
  };
  return {
    identity: () => identity,
    capabilities: () => capabilities,
    inspectAvailability: () => ({
      status: "available",
      code: null,
      reason: null,
      diagnostics: {},
    }),
    inspectTargetSupport: () => ({
      status: "supported",
      code: null,
      reason: null,
      diagnostics: {},
    }),
    resolveAnalysisProfile: async () =>
      ok({ profile: createAnalysisProfile(identity, { lab: true }) }),
    createClient: () => client,
  };
};

const createPersistFixtureProviders = (exeSha: string, dllSha: string) => ({
  ghidra: createLabProvider(
    "ghidra",
    ["binary_overview", "procedure_pseudo_code"],
    {
      binary_overview: () => ({
        image_base: "0x140000000",
        size_of_image: 0x4000,
        sections: [
          {
            name: ".text",
            virtual_address: "0x1000",
            virtual_size: 0x1000,
            pointer_to_raw_data: 0x400,
            size_of_raw_data: 0x1000,
          },
        ],
      }),
      procedure_pseudo_code: () => ({
        pseudocode: "int main(void) { return 42; }",
      }),
    },
  ),
  frida: createLabProvider("frida", ["observe_native_calls"], {
    observe_native_calls: (params) => ({
      pid: params.pid ?? 4100,
      modules: [
        {
          name: "target.exe",
          module_sha256: exeSha,
          base_address: "0x7ff610000000",
          mapped_size: 0x4000,
        },
        {
          name: "plugin.dll",
          module_sha256: dllSha,
          base_address: "0x7ff920000000",
          mapped_size: 0x2000,
        },
      ],
    }),
  }),
});

const verifyReopenedSession = async (input: {
  readonly ghidra: AnalysisProviderCandidate;
  readonly frida: AnalysisProviderCandidate;
  readonly exePath: string;
  readonly dbPath: string;
  readonly decompEvidenceId: string;
  readonly dllSha: string;
}) => {
  const session2 = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([input.ghidra]),
    auxiliaryProviders: [input.frida],
    knowledgeConfig: {
      storeFactory: createSqliteProjectStoreFactory(),
      defaultAdapter: "mcp",
    },
  });
  expect(
    (
      await session2.open(input.exePath, {
        providerId: "ghidra",
        knowledgeProject: { dbPath: input.dbPath, projectId: "proj-m23-lab" },
      })
    ).ok,
  ).toBe(true);
  const recoveredEvidence = session2.knowledgeEvidence(input.decompEvidenceId);
  expect(recoveredEvidence.ok).toBe(true);
  if (recoveredEvidence.ok) {
    expect(recoveredEvidence.value?.operation).toBe("procedure_pseudo_code");
  }
  const recoveredSessions = session2.knowledgeSessions();
  expect(recoveredSessions.ok).toBe(true);
  if (recoveredSessions.ok) {
    expect(recoveredSessions.value).toHaveLength(2);
    expect(recoveredSessions.value[0]!.status).toBe("closed");
    expect(recoveredSessions.value[1]!.status).toBe("active");
  }
  const recoveredDllInstances = session2.knowledgeModuleInstances({
    module_sha256: input.dllSha,
  });
  expect(recoveredDllInstances.ok).toBe(true);
  if (recoveredDllInstances.ok) {
    expect(recoveredDllInstances.value).toHaveLength(2);
  }
  const archive = session2.exportKnowledgeArchive();
  expect(archive.ok).toBe(true);
  if (archive.ok) {
    expect(archive.value.evidence_bundle.records.length).toBeGreaterThanOrEqual(
      3,
    );
    expect(archive.value.modules.length).toBeGreaterThanOrEqual(1);
  }
  expect((await session2.dispose()).ok).toBe(true);
};

describe("BinarySession without persistent knowledge project (M2.3)", () => {
  it("preserves prior BinarySession behavior when no persistent knowledge project is requested", async () => {
    const dir = await createTestTempDirectory("rea-m23-no-proj-");
    const exePath = join(dir, "plain.exe");
    await writeFile(exePath, buildFakePeBytes("plain"));
    const ghidra = createLabProvider("ghidra", ["procedure_pseudo_code"], {
      procedure_pseudo_code: () => ({ code: "return 1;" }),
    });
    const session = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([ghidra]),
      knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
    });
    expect((await session.open(exePath, { providerId: "ghidra" })).ok).toBe(
      true,
    );
    expect(
      (
        await session.execute("procedure_pseudo_code", {
          procedure: "0x140001000",
        })
      ).ok,
    ).toBe(true);
    expect(session.knowledgeProjectMeta().ok).toBe(false);
    expect((await session.dispose()).ok).toBe(true);
  });
});

describe("BinarySession + Knowledge Engine persistence and recovery (M2.3)", () => {
  it("persists static/dynamic tool evidence, modules, ASLR instances, coordinates, and recovers across reopen idempotently", async () => {
    const dir = await createTestTempDirectory("rea-m23-persist-");
    const exePath = join(dir, "target.exe");
    const dllPath = join(dir, "plugin.dll");
    const exeBytes = buildFakePeBytes("target-exe");
    const dllBytes = buildFakePeBytes("plugin-dll");
    await Promise.all([
      writeFile(exePath, exeBytes),
      writeFile(dllPath, dllBytes),
    ]);
    const exeSha = createHash("sha256").update(exeBytes).digest("hex");
    const dllSha = createHash("sha256").update(dllBytes).digest("hex");
    const dbPath = join(dir, "investigation.sqlite");
    const { ghidra, frida } = createPersistFixtureProviders(exeSha, dllSha);

    const session1 = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([ghidra]),
      auxiliaryProviders: [frida],
      knowledgeConfig: {
        storeFactory: createSqliteProjectStoreFactory(),
        defaultAdapter: "cli",
      },
    });
    expect(
      (
        await session1.open(dllPath, {
          providerId: "ghidra",
          knowledgeProject: {
            dbPath,
            projectId: "proj-m23-lab",
            nowUtc: "2026-12-04T16:09:00.000Z",
          },
        })
      ).ok,
    ).toBe(true);
    expect((await session1.execute("binary_overview", {})).ok).toBe(true);
    expect((await session1.open(exePath, { providerId: "ghidra" })).ok).toBe(
      true,
    );
    expect((await session1.execute("binary_overview", {})).ok).toBe(true);
    const decomp1 = await session1.execute("procedure_pseudo_code", {
      procedure: "0x140001000",
    });
    expect(decomp1.ok).toBe(true);
    const decompEvidenceId = decomp1.ok ? decomp1.value.evidenceId! : "";
    expect(
      (
        await session1.execute("procedure_pseudo_code", {
          procedure: "0x140001000",
        })
      ).ok,
    ).toBe(true);
    expect(
      (await session1.execute("observe_native_calls", { pid: 4100 })).ok,
    ).toBe(true);
    expect(
      (await session1.execute("observe_native_calls", { pid: 5200 })).ok,
    ).toBe(true);

    const instances = session1.knowledgeModuleInstances({
      module_sha256: exeSha,
    });
    expect(instances.ok).toBe(true);
    if (instances.ok) {
      expect(instances.value).toHaveLength(2);
      const rvaRes = runtimeVaToRva(
        "0x7ff610001020",
        instances.value.find((i) => i.pid === 4100)!,
      );
      expect(rvaRes.ok).toBe(true);
      if (rvaRes.ok) {
        expect(rvaRes.value.rva).toBe("0x1020");
        expect(rvaToStaticVa(rvaRes.value.rva, "0x140000000")).toEqual(
          ok("0x140001020"),
        );
        expect(
          rvaToFileOffset(rvaRes.value.rva, [
            {
              name: ".text",
              virtual_address: "0x1000",
              virtual_size: 0x1000,
              pointer_to_raw_data: 0x400,
              size_of_raw_data: 0x1000,
            },
          ]),
        ).toEqual(
          ok({ status: "mapped", file_offset: 0x420, section_name: ".text" }),
        );
      }
    }

    expect((await session1.resetInvestigation()).ok).toBe(true);
    expect((await session1.dispose()).ok).toBe(true);
    await verifyReopenedSession({
      ghidra,
      frida,
      exePath,
      dbPath,
      decompEvidenceId,
      dllSha,
    });
  });
});

describe("BinarySession persistence failure isolation (M2.3)", () => {
  it("surfaces persistence failures explicitly and retains the in-memory Evidence for recovery", async () => {
    const dir = await createTestTempDirectory("rea-m23-persist-fail-");
    const exePath = join(dir, "fail.exe");
    await writeFile(exePath, buildFakePeBytes("fail-persist"));
    const dbPath = join(dir, "fail.sqlite");
    const ghidra = createLabProvider("ghidra", ["procedure_pseudo_code"], {
      procedure_pseudo_code: () => ({ code: "return 7;" }),
    });
    const failingFactory = async (
      opts: Parameters<typeof SqliteInvestigationProjectStore.open>[0],
    ) => {
      const opened = await SqliteInvestigationProjectStore.open(opts);
      if (!opened.ok) return opened;
      const realStore = opened.value;
      const wrappedStore: InvestigationProjectStorePort = {
        projectMeta: () => realStore.projectMeta(),
        close: () => realStore.close(),
        startSession: (s) => realStore.startSession(s),
        heartbeatSession: (id, ts) => realStore.heartbeatSession(id, ts),
        closeSession: (id, ts) => realStore.closeSession(id, ts),
        reconcileStaleSessions: (fn, now) =>
          realStore.reconcileStaleSessions(fn, now),
        listSessions: () => realStore.listSessions(),
        upsertModule: (m, s) => realStore.upsertModule(m, s),
        listModules: (f) => realStore.listModules(f),
        recordModuleInstance: (i) => realStore.recordModuleInstance(i),
        listModuleInstances: (f) => realStore.listModuleInstances(f),
        recordEvidence: () =>
          err(
            new ProviderAdapterError("sqlite", "record_evidence", {
              userMessage: "Simulated SQLITE_FULL disk write failure",
            }),
          ),
        getEvidence: (id) => realStore.getEvidence(id),
        listEvidence: (f) => realStore.listEvidence(f),
        appendUnknownRevision: (u, b) => realStore.appendUnknownRevision(u, b),
        getUnknownHead: (id) => realStore.getUnknownHead(id),
        listUnknowns: (f) => realStore.listUnknowns(f),
        getUnknownBinding: (id) => realStore.getUnknownBinding(id),
        saveHypothesisRevision: (h, r) =>
          realStore.saveHypothesisRevision(h, r),
        getHypothesis: (id) => realStore.getHypothesis(id),
        listHypotheses: (f) => realStore.listHypotheses(f),
        listHypothesisRevisions: (id) => realStore.listHypothesisRevisions(id),
        saveExperiment: (e) => realStore.saveExperiment(e),
        getExperiment: (id) => realStore.getExperiment(id),
        listExperiments: (f) => realStore.listExperiments(f),
        savePortableAnnotationRevision: (a, r) =>
          realStore.savePortableAnnotationRevision(a, r),
        listPortableAnnotations: (f) => realStore.listPortableAnnotations(f),
        listPortableAnnotationRevisions: (id) =>
          realStore.listPortableAnnotationRevisions(id),
        upsertGraphProjection: (p) => realStore.upsertGraphProjection(p),
        queryGraph: (q) => realStore.queryGraph(q),
        getStaticProjectionCache: (k) => realStore.getStaticProjectionCache(k),
        putStaticProjectionCache: (e) => realStore.putStaticProjectionCache(e),
        exportEvidenceBundle: () => realStore.exportEvidenceBundle(),
        importEvidenceBundle: (b, s) => realStore.importEvidenceBundle(b, s),
        exportProjectArchive: (t) => realStore.exportProjectArchive(t),
        importProjectArchive: (a) => realStore.importProjectArchive(a),
      };
      return ok(wrappedStore);
    };

    const session = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([ghidra]),
      knowledgeConfig: { storeFactory: failingFactory },
    });
    expect(
      (
        await session.open(exePath, {
          providerId: "ghidra",
          knowledgeProject: { dbPath, projectId: "proj-fail" },
        })
      ).ok,
    ).toBe(true);
    const execRes = await session.execute("procedure_pseudo_code", {
      procedure: "0x140001000",
    });
    expect(execRes.ok).toBe(false);
    if (!execRes.ok) {
      expect(execRes.error.partialObservation).toBeDefined();
      const retained = execRes.error.partialObservation as {
        readonly evidence_id?: string;
      };
      expect(retained.evidence_id).toBeTypeOf("string");
      expect(session.evidenceById(retained.evidence_id!)).toBeDefined();
    }
    expect((await session.dispose()).ok).toBe(true);
  });
});
