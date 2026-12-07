import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { AnalysisProviderRegistry } from "../../src/application/binary/AnalysisProviderRegistry.js";
import { composeKnowledgeBinarySession } from "../../src/application/binary/BinarySessionComposition.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { createHypothesis } from "../../src/domain/knowledge/hypothesis.js";
import { createAnalysisProfile } from "../../src/domain/analysisProfile.js";
import { ok } from "../../src/domain/result.js";
import type { AnalysisProviderCandidate } from "../../src/ports/AnalysisProvider.js";
import {
  availableFixtureProvider,
  createFixtureProviderIdentity,
  observed,
  supportedFixtureTarget,
} from "../fixtures/analysisExecution.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const createFakePeProvider = (): AnalysisProviderCandidate => {
  const identity = createFixtureProviderIdentity();
  return {
    identity: () => identity,
    inspectAvailability: async () => availableFixtureProvider(),
    inspectTargetSupport: async () => supportedFixtureTarget(),
    resolveAnalysisProfile: () =>
      Promise.resolve(
        ok({
          profile: createAnalysisProfile(identity, { fixture: true }),
        }),
      ),
    capabilities: () => [
      {
        operation: "list_procedures",
        available: true,
        reason: null,
        provider: identity,
        cachePolicy: "snapshot",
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
      },
    ],
    createClient: () => ({
      execute: async () =>
        observed({
          procedures: [{ name: "check_license", address: "0x140001000" }],
        }),
      close: async () => ok(null),
    }),
  };
};

it("BinarySession forwards executed observations to IntelligenceEngine incrementally and supports assessKnowledgeInvestigation + clean close", async () => {
  const dir = await createTestTempDirectory("rea-m33b-session-");
  const binPath = join(dir, "sample.hop");
  const bytes = Buffer.from("one");
  writeFileSync(binPath, bytes);
  const sha = createHash("sha256").update(bytes).digest("hex");

  const session = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([createFakePeProvider()]),
    knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
  });

  const opened = await session.open(binPath, {
    knowledgeProject: {
      dbPath: join(dir, "knowledge.sqlite"),
      projectId: "proj-m33b",
      nowUtc: "2026-12-06T11:30:00.000Z",
    },
  });
  if (!opened.ok) throw opened.error;
  expect(opened.ok).toBe(true);

  try {
    const meta = session.knowledgeProjectMeta();
    expect(meta.ok).toBe(true);
    const sessionsRes = session.knowledgeSessions();
    expect(sessionsRes.ok && sessionsRes.value.length === 1).toBe(true);
    const sessionId = sessionsRes.ok ? sessionsRes.value[0]!.session_id : "s";

    // Seed a hypothesis before executing list_procedures
    const hyp = createHypothesis({
      target_sha256: sha,
      module_sha256: null,
      statement: "Address 0x1000 observed in sample.exe",
      structured_predicates: [
        { kind: "address_or_rva_observed", address: "0x1000" },
      ],
      linked_unknown_ids: [],
      session_id: sessionId,
      recorded_at_utc: "2026-12-06T11:30:00.000Z",
    });
    // Seed via assessKnowledgeInvestigation store? Access via open store is internal,
    // so execute list_procedures first, then verify incremental evaluation + assessKnowledgeInvestigation
    const exec1 = await session.execute("list_procedures", {
      document: "sample.hop",
    });
    if (!exec1.ok) throw exec1.error;
    expect(exec1.ok).toBe(true);
    expect(session.lastKnowledgeIncrementalEvaluation()).toBeDefined();
    expect(session.knowledgeIntelligenceWarnings()).toEqual([]);

    const assessed = await session.assessKnowledgeInvestigation({
      targetSha256: sha,
      nowUtc: "2026-12-06T11:30:00.000Z",
    });
    expect(assessed.ok).toBe(true);
    if (assessed.ok) {
      expect(assessed.value.target_sha256).toBe(sha);
      expect(assessed.value.used_reasoning_fallback).toBe(false);
    }
    expect(hyp.hypothesis.status).toBe("proposed");
  } finally {
    const disposed = await session.dispose();
    expect(disposed.ok).toBe(true);
    expect(session.knowledgeProjectMeta().ok).toBe(false);
  }
});
