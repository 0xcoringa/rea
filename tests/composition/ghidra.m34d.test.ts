import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { createBinarySession } from "../../src/composition/binary.js";
import {
  createKnowledgeClientSessionManager,
  createSqliteProjectStoreFactory,
} from "../../src/composition/knowledgeProject.js";
import { parseConfig } from "../../src/config/parseConfig.js";
import { createHypothesis } from "../../src/domain/knowledge/hypothesis.js";
import { silentLogger } from "../../src/logger.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const GHIDRA_DIR = "C:\\ghidra_12.2_PUBLIC";
const FIXTURE_EXE = resolve("build/fixtures/rea-ghidra-windows.exe");
const CAN_RUN_REAL_GHIDRA =
  process.platform === "win32" &&
  existsSync(GHIDRA_DIR) &&
  existsSync(FIXTURE_EXE);

const collectRealGhidraEvidence = async (
  dbPath: string,
  exePath: string,
): Promise<readonly string[]> => {
  const env = {
    ...process.env,
    GHIDRA_INSTALL_DIR: GHIDRA_DIR,
    REA_ANALYSIS_PROVIDER: "ghidra",
  };
  const configured = parseConfig(env);
  expect(configured.ok).toBe(true);
  if (!configured.ok) return [];

  const session = createBinarySession(configured.value, silentLogger, env);
  const evidenceIds: string[] = [];
  const ctx = { snapshotContext: "session-target" as const };

  try {
    const opened = await session.open(exePath, {
      providerId: "ghidra",
      knowledgeProject: {
        dbPath,
        projectId: "proj-m34d-ghidra",
        nowUtc: "2026-12-06T18:00:00.000Z",
      },
    });
    expect(
      opened.ok,
      opened.ok
        ? ""
        : `${opened.error.message} :: ${JSON.stringify(opened.error)}`,
    ).toBe(true);
    if (!opened.ok) return [];

    const segments = await session.execute("list_segments", {}, ctx);
    const procedures = await session.execute("list_procedures", {}, ctx);
    const strings = await session.execute("list_strings", {}, ctx);
    for (const res of [segments, procedures, strings]) {
      expect(res.ok, res.ok ? "" : res.error.message).toBe(true);
      if (res.ok) expect(res.value.provider.id).toBe("ghidra");
    }

    const procItems = procedures.ok
      ? (procedures.value.result as Array<{
          value?: string;
          procedure?: { external?: boolean };
        }>)
      : [];
    const targetProc =
      procItems.find((item) => item.procedure?.external !== true && item.value)
        ?.value ?? procItems[0]?.value;
    expect(procItems.length).toBeGreaterThan(0);
    expect(targetProc).toBeTruthy();

    if (targetProc !== undefined) {
      for (const op of [
        "procedure_pseudo_code",
        "procedure_assembly",
      ] as const) {
        const res = await session.execute(op, { procedure: targetProc }, ctx);
        expect(res.ok, res.ok ? "" : res.error.message).toBe(true);
        if (res.ok) expect(res.value.provider.id).toBe("ghidra");
      }
    }

    const exported = session.exportKnowledgeArchive();
    expect(exported.ok).toBe(true);
    if (exported.ok) {
      for (const rec of exported.value.evidence_bundle.records) {
        evidenceIds.push(rec.evidence_id);
        const recovered = session.knowledgeEvidence(rec.evidence_id);
        expect(recovered.ok).toBe(true);
        if (recovered.ok) {
          expect(recovered.value?.confidence).toBe("observed");
          expect(recovered.value?.provider.id).toBeTruthy();
        }
      }
    }
    expect(evidenceIds.length).toBeGreaterThanOrEqual(5);
  } finally {
    const disposed = await session.dispose();
    expect(disposed.ok).toBe(true);
  }
  return evidenceIds;
};

const seedHypothesisAndVerifyStore = async (
  dbPath: string,
  exeSha: string,
  primaryEvidenceId: string,
): Promise<void> => {
  const storeFactory = createSqliteProjectStoreFactory();
  const storeOpened = await storeFactory({
    dbPath,
    projectId: "proj-m34d-ghidra",
    reaPackageVersion: "7.0.0",
    nowUtc: "2026-12-06T18:01:00.000Z",
  });
  expect(
    storeOpened.ok,
    storeOpened.ok
      ? ""
      : `${storeOpened.error.message}: ${String(storeOpened.error.cause)}`,
  ).toBe(true);
  if (!storeOpened.ok) return;
  const store = storeOpened.value;

  try {
    const missingEv = store.getEvidence("non-existent-evidence-id");
    expect(missingEv.ok).toBe(true);
    if (missingEv.ok) expect(missingEv.value).toBeUndefined();

    const sessions = store.listSessions();
    expect(sessions.ok).toBe(true);
    const sessionId =
      sessions.ok && sessions.value.length > 0
        ? sessions.value[0]!.session_id
        : "sess-fallback";
    if (sessions.ok && sessions.value.length > 0) {
      expect(sessions.value[0]!.status).toBe("closed");
    }

    const modules = store.listModules({ module_sha256: exeSha });
    expect(modules.ok).toBe(true);
    if (modules.ok) {
      expect(modules.value).toHaveLength(1);
      expect(modules.value[0]!.size_of_image).toBeGreaterThan(0);
    }

    const storedEvidence = store.listEvidence({});
    expect(storedEvidence.ok).toBe(true);
    if (storedEvidence.ok) {
      expect(storedEvidence.value.length).toBeGreaterThanOrEqual(7);
    }

    const { hypothesis, revision } = createHypothesis({
      target_sha256: exeSha,
      module_sha256: exeSha,
      statement: "Entry procedure exists in static Ghidra listing",
      session_id: sessionId,
      recorded_at_utc: "2026-12-06T18:01:00.000Z",
      supporting_evidence_ids: [primaryEvidenceId],
      tags: ["m34d"],
    });
    expect(store.saveHypothesisRevision(hypothesis, revision).ok).toBe(true);
  } finally {
    store.close();
  }
};

const evaluateWithIntelligenceManager = async (
  dbPath: string,
  exeSha: string,
  expectedEvidenceCount: number,
): Promise<void> => {
  const manager = createKnowledgeClientSessionManager("mcp");
  const ref = {};
  try {
    expect((await manager.openForConnection(ref, { dbPath })).ok).toBe(true);

    const archive = manager.exportArchiveForConnection(
      ref,
      "2026-12-06T18:02:00.000Z",
    );
    expect(archive.ok).toBe(true);
    if (archive.ok) {
      expect(archive.value.evidence_bundle.records.length).toBe(
        expectedEvidenceCount,
      );
    }

    const graph = manager.queryGraphForConnection(ref, {}, {});
    expect(graph.ok).toBe(true);
    if (graph.ok) expect(graph.value.nodes.length).toBeGreaterThan(0);

    const assessed = await manager.assessForConnection(ref, {
      targetSha256: exeSha,
      nowUtc: "2026-12-06T18:02:00.000Z",
      persistHypothesisRevisions: true,
      persistSynthesizedHypotheses: true,
      persistPlannedExperiments: false,
    });
    expect(assessed.ok, assessed.ok ? "" : assessed.error.message).toBe(true);
    if (assessed.ok) {
      expect(assessed.value.target_sha256).toBe(exeSha);
      expect(assessed.value.hypotheses.length).toBeGreaterThan(0);
      expect(assessed.value.used_reasoning_fallback).toBe(false);
      for (const h of assessed.value.hypotheses) {
        expect(["proposed", "supported", "refuted", "uncertain"]).toContain(
          h.status,
        );
      }
    }
  } finally {
    manager.closeForConnection(ref);
  }
};

describe.skipIf(!CAN_RUN_REAL_GHIDRA)(
  "M3.4d Real Ghidra 12.2 -> BinarySession -> SQLite -> IntelligenceEngine E2E",
  () => {
    it("produces real Ghidra 12.2 Evidence, persists to SQLite, recovers it, and evaluates via IntelligenceEngineService", async () => {
      const dir = await createTestTempDirectory("rea-m34d-ghidra-");
      const dbPath = join(dir, "m34d-ghidra.sqlite");
      const exeBytes = await readFile(FIXTURE_EXE);
      const exeSha = createHash("sha256").update(exeBytes).digest("hex");

      const evidenceIds = await collectRealGhidraEvidence(dbPath, FIXTURE_EXE);
      expect(evidenceIds.length).toBeGreaterThanOrEqual(5);
      await seedHypothesisAndVerifyStore(dbPath, exeSha, evidenceIds[0]!);
      await evaluateWithIntelligenceManager(dbPath, exeSha, evidenceIds.length);
    }, 180_000);
  },
);
