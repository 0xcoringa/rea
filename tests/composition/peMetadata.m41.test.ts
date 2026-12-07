import { copyFile, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { expect, it } from "vitest";
import { AnalysisProviderRegistry } from "../../src/application/binary/AnalysisProviderRegistry.js";
import { composeKnowledgeBinarySession } from "../../src/application/binary/BinarySessionComposition.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { createPeMetadataIngestionAdapter } from "../../src/composition/peMetadataIngestion.js";
import { createAnalysisProfile } from "../../src/domain/analysisProfile.js";
import { ok } from "../../src/domain/result.js";
import { sha256Hex } from "../../src/kernel/sha256Hex.js";
import type {
  AnalysisClient,
  AnalysisProviderCandidate,
} from "../../src/ports/AnalysisProvider.js";
import type {
  PeMetadataIngestionPort,
  PeMetadataIngestionRequest,
} from "../../src/ports/knowledge/PeMetadataIngestionPort.js";
import { createBinarySessionTargets } from "../fixtures/binarySession.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const FIXTURE_EXE = resolve("build/fixtures/rea-ghidra-windows.exe");

const createLabProvider = (): AnalysisProviderCandidate => {
  const identity = {
    id: "ghidra" as const,
    name: "Ghidra Lab",
    version: "12.2",
  };
  const client: AnalysisClient = {
    execute: async (operation, parameters) =>
      ok({
        provider: identity,
        operation,
        parameters,
        rawResult: { ok: true },
        result: { ok: true },
        requiresSourceEvidence: true,
        confidence: "observed",
        authority: "shipped-artifact",
        environment: null,
        limitations: [],
        locations: [],
        evidenceLinks: [],
      }),
    close: async () => ok(null),
  };
  return {
    identity: () => identity,
    capabilities: () => [],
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

it("M4.1: ingests ModuleIdentity, PE imports, and PE exports on open and stays idempotent on reopen", async () => {
  const dir = await createTestTempDirectory("rea-m41-pe-");
  const dbPath = join(dir, "m41.sqlite");
  const exeBytes = await readFile(FIXTURE_EXE);
  const exeSha = sha256Hex(exeBytes);

  const calls: PeMetadataIngestionRequest[] = [];
  const realAdapter = createPeMetadataIngestionAdapter();
  const spyAdapter: PeMetadataIngestionPort = {
    ingestPeMetadata: async (req) => {
      calls.push(req);
      return realAdapter.ingestPeMetadata(req);
    },
  };

  const session1 = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([createLabProvider()]),
    knowledgeConfig: {
      storeFactory: createSqliteProjectStoreFactory(),
      peMetadataIngestion: spyAdapter,
    },
  });
  try {
    const opened = await session1.open(FIXTURE_EXE, {
      providerId: "ghidra",
      knowledgeProject: {
        dbPath,
        projectId: "proj-m41",
        nowUtc: "2026-12-06T19:00:00.000Z",
      },
    });
    expect(opened.ok, opened.ok ? "" : opened.error.message).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      includeModuleIdentity: true,
      includeImports: true,
      includeExports: true,
    });
  } finally {
    expect((await session1.dispose()).ok).toBe(true);
  }

  const storeFactory = createSqliteProjectStoreFactory();
  const storeOpened = await storeFactory({
    dbPath,
    projectId: "proj-m41",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T19:01:00.000Z",
  });
  expect(storeOpened.ok).toBe(true);
  if (!storeOpened.ok) return;
  try {
    const mods = storeOpened.value.listModules({ module_sha256: exeSha });
    expect(mods.ok).toBe(true);
    if (mods.ok) {
      expect(mods.value).toHaveLength(1);
      expect(mods.value[0]!.size_of_image).toBeGreaterThan(0);
      expect(mods.value[0]!.sections?.length ?? 0).toBeGreaterThan(0);
    }
    const imports = storeOpened.value.listEvidence({
      module_sha256: exeSha,
      operation: "inspect_pe_imports",
    });
    const exportsList = storeOpened.value.listEvidence({
      module_sha256: exeSha,
      operation: "inspect_native_exports",
    });
    expect(imports.ok && imports.value.length).toBe(1);
    expect(exportsList.ok && exportsList.value.length).toBe(1);
  } finally {
    storeOpened.value.close();
  }

  const session2 = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([createLabProvider()]),
    knowledgeConfig: {
      storeFactory: createSqliteProjectStoreFactory(),
      peMetadataIngestion: spyAdapter,
    },
  });
  try {
    const reopened = await session2.open(FIXTURE_EXE, {
      providerId: "ghidra",
      knowledgeProject: {
        dbPath,
        projectId: "proj-m41",
        nowUtc: "2026-12-06T19:02:00.000Z",
      },
    });
    expect(reopened.ok).toBe(true);
    expect(calls).toHaveLength(1);
  } finally {
    expect((await session2.dispose()).ok).toBe(true);
  }
});

it("recovers only missing PE steps when prior ingestion was partial, and skips non-PE targets", async () => {
  const dir = await createTestTempDirectory("rea-m41-partial-");
  const dbPath = join(dir, "m41-partial.sqlite");
  const exeBytes = await readFile(FIXTURE_EXE);
  const exeSha = sha256Hex(exeBytes);

  const storeFactory = createSqliteProjectStoreFactory();
  const preOpen = await storeFactory({
    dbPath,
    projectId: "proj-m41-partial",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T19:00:00.000Z",
  });
  expect(preOpen.ok).toBe(true);
  if (!preOpen.ok) return;
  preOpen.value.upsertModule(
    {
      module_sha256: exeSha,
      role: "main_executable",
      name: "rea-ghidra-windows.exe",
      format: "pe",
      architecture: "x86_64",
      declared_image_base: "0x140000000",
      size_of_image: 0x1000,
    },
    "seed-sess",
  );
  preOpen.value.close();

  const calls: PeMetadataIngestionRequest[] = [];
  const realAdapter = createPeMetadataIngestionAdapter();
  const spyAdapter: PeMetadataIngestionPort = {
    ingestPeMetadata: async (req) => {
      calls.push(req);
      return realAdapter.ingestPeMetadata(req);
    },
  };

  const session = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([createLabProvider()]),
    knowledgeConfig: {
      storeFactory: createSqliteProjectStoreFactory(),
      peMetadataIngestion: spyAdapter,
    },
  });
  try {
    expect((await session.open(FIXTURE_EXE, { providerId: "ghidra" })).ok).toBe(
      true,
    );
    expect(calls).toHaveLength(0);
    expect(
      (
        await session.openKnowledgeProject({
          dbPath,
          projectId: "proj-m41-partial",
          nowUtc: "2026-12-06T19:01:00.000Z",
        })
      ).ok,
    ).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      includeModuleIdentity: false,
      includeImports: true,
      includeExports: true,
    });

    const [elfPath] = await createBinarySessionTargets();
    expect((await session.open(elfPath, { providerId: "ghidra" })).ok).toBe(
      true,
    );
    expect(calls).toHaveLength(1);
  } finally {
    expect((await session.dispose()).ok).toBe(true);
  }
});

it("rejects tampered SHA-256 on disk without failing session open", async () => {
  const dir = await createTestTempDirectory("rea-m41-tamper-");
  const exeCopy = join(dir, "copy.exe");
  await copyFile(FIXTURE_EXE, exeCopy);

  const adapter = createPeMetadataIngestionAdapter();
  const outcome = await adapter.ingestPeMetadata({
    target: {
      kind: "executable",
      path: exeCopy,
      format: "pe",
      architecture: "x86_64",
      availableArchitectures: ["x86_64"],
      executableRole: "application",
      managed: false,
      sha256: "f".repeat(64),
    },
    includeModuleIdentity: true,
    includeImports: true,
    includeExports: true,
  });
  expect(outcome.moduleIdentity).toBeUndefined();
  expect(outcome.evidence).toHaveLength(0);
  expect(outcome.warnings.length).toBeGreaterThanOrEqual(1);
});
