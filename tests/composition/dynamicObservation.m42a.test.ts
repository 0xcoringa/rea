import { join } from "node:path";
import { expect, it } from "vitest";
import { KnowledgeClientSessionManager } from "../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { classifyDynamicModuleIdentity } from "../../src/application/knowledge/dynamicObservationBridge.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { createEvidence } from "../../src/domain/evidence.js";
import { createModuleInstance } from "../../src/domain/knowledge/moduleCoordinates.js";
import { unknownTarget } from "../../src/domain/targetIdentity.js";
import { CURRENT_KNOWLEDGE_SCHEMA_VERSION } from "../../src/sqlite/knowledgeSchema.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const EXE_SHA = "a".repeat(64);
const DLL_SHA = "b".repeat(64);
const DECLARED_SHA = "c".repeat(64);

const makeDynamicEvidence = (
  tag: string,
  operation = "instrument_with_frida",
) =>
  createEvidence(
    unknownTarget("not-observed"),
    { id: "frida", name: "Frida", version: "17.23.2" },
    {
      predicateType: "rea.frida.instrumentation-observation",
      operation,
      parameters: { tag },
      result: { tag },
      confidence: "observed",
      authority: "external-service",
      environment: null,
      limitations: [],
    },
  );

const seedModule = async (dbPath: string, moduleSha = EXE_SHA) => {
  const factory = createSqliteProjectStoreFactory();
  const opened = await factory({
    dbPath,
    projectId: "proj-m42a",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T20:00:00.000Z",
  });
  expect(opened.ok).toBe(true);
  if (!opened.ok) return;
  try {
    expect(
      opened.value.upsertModule(
        {
          module_sha256: moduleSha,
          role: moduleSha === EXE_SHA ? "main_executable" : "dll",
          name: moduleSha === EXE_SHA ? "app.exe" : "helper.dll",
          format: "pe",
          architecture: "x86_64",
          declared_image_base: "0x140000000",
          size_of_image: 0x4000,
        },
        "seed-sess",
      ).ok,
    ).toBe(true);
  } finally {
    opened.value.close();
  }
};

it("M4.2a unit: classifies verified_loaded_module, disk_file_verified_only, declared_unverified, and unknown strictly", () => {
  expect(
    classifyDynamicModuleIdentity({
      base_address: "0x7ff600000000",
      mapped_size: 0x2000,
      disk_file_sha256: EXE_SHA,
      load_correspondence: "verified",
    }),
  ).toEqual({ status: "verified_loaded_module", sha256: EXE_SHA });

  expect(
    classifyDynamicModuleIdentity({
      base_address: "0x7ff600000000",
      mapped_size: 0x2000,
      disk_file_sha256: EXE_SHA,
      load_correspondence: "unverified",
    }),
  ).toEqual({ status: "disk_file_verified_only", diskFileSha256: EXE_SHA });

  expect(
    classifyDynamicModuleIdentity({
      base_address: "0x7ff600000000",
      mapped_size: 0x2000,
      declared_sha256: DECLARED_SHA,
    }),
  ).toEqual({ status: "declared_unverified", declaredSha256: DECLARED_SHA });

  expect(
    classifyDynamicModuleIdentity({
      base_address: "0x7ff600000000",
      mapped_size: 0x2000,
    }),
  ).toEqual({ status: "unknown" });

  const inst1 = createModuleInstance({
    module_sha256: EXE_SHA,
    session_id: "k-sess-1",
    provider_session_id: "frida-1",
    pid: 4100,
    base_address: "0x7ff600000000",
    mapped_size: 0x2000,
    load_sequence: 0,
  });
  const inst2 = createModuleInstance({
    module_sha256: EXE_SHA,
    session_id: "k-sess-1",
    provider_session_id: "frida-2",
    pid: 4100,
    base_address: "0x7ff600000000",
    mapped_size: 0x2000,
    load_sequence: 0,
  });
  expect(inst1.ok && inst2.ok).toBe(true);
  if (inst1.ok && inst2.ok) {
    expect(inst1.value.instance_id).not.toBe(inst2.value.instance_id);
  }
});

it("M4.2a integration (identity & correspondence): enforces correspondence, blocks DLL inheritance, and retains partial-failure Evidence", async () => {
  expect(CURRENT_KNOWLEDGE_SCHEMA_VERSION).toBe(1);
  const dir = await createTestTempDirectory("rea-m42a-id-");
  const dbPath = join(dir, "m42a-id.sqlite");
  await seedModule(dbPath, EXE_SHA);

  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  expect(
    (
      await manager.openForConnection(ref, {
        dbPath,
        projectId: "proj-m42a",
        nowUtc: "2026-12-06T20:00:00.000Z",
      })
    ).ok,
  ).toBe(true);
  const sink = manager.sinkForConnection(ref)!;

  const diskOnlyEv = makeDynamicEvidence("disk-only");
  const r1 = await sink.recordDynamicObservation({
    evidence: diskOnlyEv,
    providerId: "frida",
    providerSessionId: "frida-s0",
    pid: 4000,
    modules: [
      {
        name: "app.exe",
        base_address: "0x7ff610000000",
        mapped_size: 0x4000,
        disk_file_sha256: EXE_SHA,
        load_correspondence: "unverified",
      },
    ],
  });
  expect(r1.ok && r1.value.assignedModuleSha256).toBeNull();
  expect(r1.ok && r1.value.persistedModuleInstances).toBe(0);

  const declaredEv = makeDynamicEvidence("declared-only");
  const r2 = await sink.recordDynamicObservation({
    evidence: declaredEv,
    providerId: "frida",
    providerSessionId: "frida-s0",
    pid: 4000,
    modules: [
      {
        name: "script-mod.dll",
        base_address: "0x7ff910000000",
        mapped_size: 0x2000,
        declared_sha256: DECLARED_SHA,
      },
    ],
  });
  expect(r2.ok && r2.value.assignedModuleSha256).toBeNull();
  expect(r2.ok && r2.value.persistedModuleInstances).toBe(0);

  const badInstEv = makeDynamicEvidence("missing-module-fk");
  const r3 = await sink.recordDynamicObservation({
    evidence: badInstEv,
    providerId: "frida",
    providerSessionId: "frida-s3",
    pid: 4200,
    modules: [
      {
        name: "missing-module.dll",
        base_address: "0x7ff930000000",
        mapped_size: 0x2000,
        disk_file_sha256: DLL_SHA,
        load_correspondence: "verified",
      },
    ],
  });
  expect(r3.ok && r3.value.persisted).toBe(true);
  expect(r3.ok && r3.value.persistedModuleInstances).toBe(0);
  expect(r3.ok && r3.value.warnings.length).toBeGreaterThanOrEqual(1);
  manager.closeForConnection(ref);

  const reopened = await createSqliteProjectStoreFactory()({
    dbPath,
    projectId: "proj-m42a",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T20:05:00.000Z",
  });
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const listEvRes = reopened.value.listEvidence({});
    expect(listEvRes.ok, listEvRes.ok ? "" : listEvRes.error.message).toBe(
      true,
    );
    if (listEvRes.ok) {
      expect(listEvRes.value).toHaveLength(3);
    }
    const badId = r3.ok ? r3.value.evidenceId : "";
    const diskOnlyId = r1.ok ? r1.value.evidenceId : "";
    const persistedBad = reopened.value.getEvidence(badId);
    expect(persistedBad.ok && persistedBad.value?.evidence_id).toBe(badId);
    const persistedDiskOnly = reopened.value.getEvidence(diskOnlyId);
    expect(
      persistedDiskOnly.ok && persistedDiskOnly.value?.subject.identity.kind,
    ).toBe("unknown");
  } finally {
    reopened.value.close();
  }
});

it("M4.2a integration (sessions & recovery): disambiguates PID reuse, resets load_sequence, deduplicates, and recovers SQLite v1 after reopen", async () => {
  const dir = await createTestTempDirectory("rea-m42a-sess-");
  const dbPath = join(dir, "m42a-sess.sqlite");
  await seedModule(dbPath, EXE_SHA);

  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  expect(
    (
      await manager.openForConnection(ref, {
        dbPath,
        projectId: "proj-m42a",
        nowUtc: "2026-12-06T20:00:00.000Z",
      })
    ).ok,
  ).toBe(true);
  const sink = manager.sinkForConnection(ref)!;

  const verifiedEv = makeDynamicEvidence("verified-main-plus-dll");
  const r1 = await sink.recordDynamicObservation({
    evidence: verifiedEv,
    providerId: "frida",
    providerSessionId: "frida-s1",
    pid: 4100,
    modules: [
      {
        name: "app.exe",
        base_address: "0x7ff620000000",
        mapped_size: 0x4000,
        disk_file_sha256: EXE_SHA,
        load_correspondence: "verified",
        is_main_executable: true,
      },
      {
        name: "unknown.dll",
        base_address: "0x7ff920000000",
        mapped_size: 0x2000,
      },
    ],
  });
  expect(r1.ok && r1.value.assignedModuleSha256).toBe(EXE_SHA);
  expect(r1.ok && r1.value.persistedModuleInstances).toBe(1);
  expect(r1.ok && r1.value.skippedModuleInstances).toBe(1);

  const r1Dup = await sink.recordDynamicObservation({
    evidence: verifiedEv,
    providerId: "frida",
    providerSessionId: "frida-s1",
    pid: 4100,
    modules: [
      {
        name: "app.exe",
        base_address: "0x7ff620000000",
        mapped_size: 0x4000,
        disk_file_sha256: EXE_SHA,
        load_correspondence: "verified",
        is_main_executable: true,
      },
      {
        name: "unknown.dll",
        base_address: "0x7ff920000000",
        mapped_size: 0x2000,
      },
    ],
  });
  expect(r1Dup.ok, r1Dup.ok ? "" : r1Dup.error.message).toBe(true);
  if (r1Dup.ok) {
    expect(r1Dup.value.disposition).toBe("duplicate");
    expect(r1Dup.value.persistedModuleInstances).toBe(0);
  }

  const s2Ev = makeDynamicEvidence("pid-reuse-s2");
  const r2 = await sink.recordDynamicObservation({
    evidence: s2Ev,
    providerId: "frida",
    providerSessionId: "frida-s2",
    pid: 4100,
    modules: [
      {
        name: "app.exe",
        base_address: "0x7ff620000000",
        mapped_size: 0x4000,
        disk_file_sha256: EXE_SHA,
        load_correspondence: "verified",
        is_main_executable: true,
      },
    ],
  });
  expect(r2.ok && r2.value.persistedModuleInstances).toBe(1);
  manager.closeForConnection(ref);

  const reopened = await createSqliteProjectStoreFactory()({
    dbPath,
    projectId: "proj-m42a",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T20:05:00.000Z",
  });
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const meta = reopened.value.projectMeta();
    expect(meta.ok && meta.value.schema_version).toBe(1);
    const instances = reopened.value.listModuleInstances({ pid: 4100 });
    expect(instances.ok).toBe(true);
    if (instances.ok) {
      expect(instances.value).toHaveLength(2);
      expect(instances.value[0]!.load_sequence).toBe(0);
      expect(instances.value[1]!.load_sequence).toBe(0);
      expect(instances.value[0]!.instance_id).not.toBe(
        instances.value[1]!.instance_id,
      );
    }
    const allEvidence = reopened.value.listEvidence({});
    expect(allEvidence.ok && allEvidence.value.length).toBe(2);
  } finally {
    reopened.value.close();
  }
});

it("M4.2a MCP isolation: sinkForConnection never leaks across simultaneous connections", async () => {
  const dir = await createTestTempDirectory("rea-m42a-iso-");
  const dbA = join(dir, "a.sqlite");
  const dbB = join(dir, "b.sqlite");

  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const refA = {};
  const refB = {};
  const refUnopened = {};

  expect(manager.sinkForConnection(refUnopened)).toBeUndefined();
  expect(
    (await manager.openForConnection(refA, { dbPath: dbA, projectId: "A" })).ok,
  ).toBe(true);
  expect(
    (await manager.openForConnection(refB, { dbPath: dbB, projectId: "B" })).ok,
  ).toBe(true);

  const sinkA = manager.sinkForConnection(refA)!;
  const sinkB = manager.sinkForConnection(refB)!;
  expect(manager.sinkForConnection(refUnopened)).toBeUndefined();

  const evA = makeDynamicEvidence("only-a");
  const evB = makeDynamicEvidence("only-b");
  const resA = await sinkA.recordDynamicObservation({
    evidence: evA,
    providerId: "gdb",
    providerSessionId: "gdb-a",
    pid: 101,
  });
  expect(resA.ok).toBe(true);
  const resB = await sinkB.recordDynamicObservation({
    evidence: evB,
    providerId: "rizin",
    providerSessionId: "rz-b",
    pid: 202,
  });
  expect(resB.ok).toBe(true);

  try {
    const archA = manager.exportArchiveForConnection(refA);
    const archB = manager.exportArchiveForConnection(refB);
    expect(archA.ok, archA.ok ? "" : archA.error.message).toBe(true);
    expect(archB.ok, archB.ok ? "" : archB.error.message).toBe(true);
    if (archA.ok && resA.ok) {
      expect(
        archA.value.evidence_bundle.records.map((r) => r.evidence_id),
      ).toEqual([resA.value.evidenceId]);
    }
    if (archB.ok && resB.ok) {
      expect(
        archB.value.evidence_bundle.records.map((r) => r.evidence_id),
      ).toEqual([resB.value.evidenceId]);
    }
  } finally {
    manager.closeForConnection(refA);
    manager.closeForConnection(refB);
  }
});
