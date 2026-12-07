import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { AnalysisProviderRegistry } from "../../src/application/binary/AnalysisProviderRegistry.js";
import { composeKnowledgeBinarySession } from "../../src/application/binary/BinarySessionComposition.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import { AnalysisCapabilityUnavailableError } from "../../src/domain/analysisErrorCore.js";
import { createAnalysisProfile } from "../../src/domain/analysisProfile.js";
import { createEvidence } from "../../src/domain/evidence.js";
import { createHypothesis } from "../../src/domain/knowledge/hypothesis.js";
import { moduleIdentitySchema } from "../../src/domain/knowledge/moduleCoordinates.js";
import { err, ok } from "../../src/domain/result.js";
import {
  createAnalysisExecution,
  type AnalysisProviderCandidate,
} from "../../src/ports/AnalysisProvider.js";
import type { ReasoningModelPort } from "../../src/ports/ReasoningModelPort.js";
import { SqliteInvestigationProjectStore } from "../../src/sqlite/SqliteInvestigationProjectStore.js";
import {
  availableFixtureProvider,
  createFixtureProviderIdentity,
  supportedFixtureTarget,
} from "../fixtures/analysisExecution.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const createProviderWithCounter = (
  executeCalls: string[],
  resultPayload: Record<string, unknown> = { passed: true },
): AnalysisProviderCandidate => {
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
      execute: async (operation) => {
        executeCalls.push(operation);
        return ok(
          createAnalysisExecution(resultPayload, identity, {
            locations: [{ kind: "address", address: "0x1000" }],
          }),
        );
      },
      close: async () => ok(null),
    }),
  };
};

const seedTargetProject = async (
  dbPath: string,
  sha: string,
  foreignSha: string,
) => {
  const preOpen = await SqliteInvestigationProjectStore.open({
    dbPath,
    projectId: "proj-m33c-e2e",
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: sha,
    nowUtc: "2026-12-06T12:00:00.000Z",
  });
  expect(preOpen.ok).toBe(true);
  if (!preOpen.ok) throw preOpen.error;
  const hyp = createHypothesis({
    target_sha256: sha,
    module_sha256: null,
    statement: "Target scope matches sample.hop",
    structured_predicates: [{ kind: "scope_match", target_sha256: sha }],
    linked_unknown_ids: [],
    session_id: "sess-seed",
    recorded_at_utc: "2026-12-06T12:00:00.000Z",
  });
  try {
    expect(
      preOpen.value.upsertModule(
        moduleIdentitySchema.parse({
          module_sha256: sha,
          role: "main_executable",
          name: "sample.hop",
          format: "pe",
          architecture: "x86_64",
          declared_image_base: "0x140000000",
          size_of_image: 0x10000,
        }),
        "sess-seed",
      ).ok,
    ).toBe(true);
    expect(
      preOpen.value.saveHypothesisRevision(hyp.hypothesis, hyp.revision).ok,
    ).toBe(true);
    const foreignEv = createEvidence(
      {
        path: "C:\\fixtures\\foreign.exe",
        sha256: foreignSha,
        format: "pe",
        architecture: "x86_64",
      },
      { id: "ghidra", name: "Ghidra", version: "11.2" },
      {
        operation: "list_procedures",
        parameters: {},
        rawResult: null,
        result: { passed: false },
        confidence: "observed",
        authority: "controlled-replay",
        limitations: [],
        locations: [],
      },
    );
    expect(
      preOpen.value.recordEvidence(foreignEv, "sess-seed", foreignSha).ok,
    ).toBe(true);
  } finally {
    preOpen.value.close();
  }
  return hyp;
};

it("BinarySession end-to-end: incremental update, idempotency, and target/module isolation", async () => {
  const dir = await createTestTempDirectory("rea-m33c-e2e-");
  const binPath = join(dir, "sample.hop");
  const bytes = Buffer.from("one-m33c");
  writeFileSync(binPath, bytes);
  const sha = createHash("sha256").update(bytes).digest("hex");
  const foreignSha = "f".repeat(64);
  const dbPath = join(dir, "knowledge.sqlite");
  const hyp = await seedTargetProject(dbPath, sha, foreignSha);

  const executeCalls: string[] = [];
  const session = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([
      createProviderWithCounter(executeCalls, {
        address: "0x1000",
        rva: "0x1000",
      }),
    ]),
    knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
  });

  const opened = await session.open(binPath, {
    knowledgeProject: {
      dbPath,
      projectId: "proj-m33c-e2e",
      nowUtc: "2026-12-06T12:00:00.000Z",
    },
  });
  expect(opened.ok).toBe(true);

  try {
    const exec1 = await session.execute("list_procedures", {
      document: "sample.hop",
    });
    expect(exec1.ok).toBe(true);
    const inc1 = session.lastKnowledgeIncrementalEvaluation();
    expect(inc1).toBeDefined();
    expect(
      inc1?.linker_batch.evaluations.some(
        (e) =>
          e.hypothesis.hypothesis_id === hyp.hypothesis.hypothesis_id &&
          e.hypothesis.status === "supported",
      ),
    ).toBe(true);

    const exec2 = await session.execute("list_procedures", {
      document: "sample.hop",
    });
    expect(exec2.ok).toBe(true);
    expect(executeCalls).toHaveLength(1);
  } finally {
    const disposed = await session.dispose();
    expect(disposed.ok).toBe(true);
  }
});

it("BinarySession end-to-end: ReasoningModelPort disabled/functional/fallback, factual promotion block, and zero tool execution", async () => {
  const dir = await createTestTempDirectory("rea-m33c-model-");
  const binPath = join(dir, "sample.hop");
  const bytes = Buffer.from("two-m33c");
  writeFileSync(binPath, bytes);
  const sha = createHash("sha256").update(bytes).digest("hex");
  const foreignSha = "f".repeat(64);
  const dbPath = join(dir, "knowledge.sqlite");
  const hyp = await seedTargetProject(dbPath, sha, foreignSha);

  const executeCalls: string[] = [];
  const session = composeKnowledgeBinarySession({
    registry: new AnalysisProviderRegistry([
      createProviderWithCounter(executeCalls, {
        address: "0x1000",
        rva: "0x1000",
      }),
    ]),
    knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
  });
  expect(
    (
      await session.open(binPath, {
        knowledgeProject: {
          dbPath,
          projectId: "proj-m33c-e2e",
          nowUtc: "2026-12-06T12:00:00.000Z",
        },
      })
    ).ok,
  ).toBe(true);

  try {
    const noModel = await session.assessKnowledgeInvestigation({
      targetSha256: sha,
      nowUtc: "2026-12-06T12:00:00.000Z",
    });
    expect(noModel.ok).toBe(true);
    if (noModel.ok) expect(noModel.value.used_reasoning_fallback).toBe(false);
    expect(executeCalls).toHaveLength(0);

    // 4. Functional ReasoningModelPort -> stays 'proposed', blocks foreign target, isolates notes, zero tool execution
    const functionalModel: ReasoningModelPort = {
      modelId: "functional-m33c",
      modelVersion: "1.0",
      async propose() {
        return ok({
          model_id: "functional-m33c",
          model_version: "1.0",
          proposed_hypotheses: [
            {
              target_sha256: sha,
              module_sha256: sha,
              statement: "Model-suggested hypothesis remains proposed",
              structured_predicates: [
                { kind: "scope_match", target_sha256: sha, module_sha256: sha },
              ],
              supporting_evidence_ids: [],
              linked_unknown_ids: [],
              rationale: "local scope",
            },
            {
              target_sha256: foreignSha,
              module_sha256: null,
              statement: "Foreign target must be rejected",
              structured_predicates: [
                { kind: "scope_match", target_sha256: foreignSha },
              ],
              supporting_evidence_ids: [],
              linked_unknown_ids: [],
              rationale: "foreign",
            },
          ],
          proposed_experiments: [],
          prioritization_notes: [
            {
              item_id: hyp.hypothesis.hypothesis_id,
              rationale: "advisory note only",
            },
          ],
        });
      },
    };
    const withModel = await session.assessKnowledgeInvestigation({
      targetSha256: sha,
      nowUtc: "2026-12-06T12:00:00.000Z",
      reasoningModel: functionalModel,
    });
    expect(withModel.ok).toBe(true);
    if (withModel.ok) {
      expect(withModel.value.used_reasoning_fallback).toBe(false);
      const modelHyp = withModel.value.hypotheses.find((h) =>
        h.statement.includes("Model-suggested"),
      );
      expect(modelHyp?.status).toBe("proposed");
      expect(
        withModel.value.hypotheses.some((h) => h.target_sha256 === foreignSha),
      ).toBe(false);
      expect(withModel.value.advisory_notes).toHaveLength(1);
    }
    expect(executeCalls).toHaveLength(0);

    // 5. Failing / timeout ReasoningModelPort -> deterministic fallback
    const failingModel: ReasoningModelPort = {
      modelId: "failing-m33c",
      modelVersion: "1.0",
      async propose() {
        return err(
          new AnalysisCapabilityUnavailableError(
            "reasoning",
            "propose",
            "Simulated timeout",
          ),
        );
      },
    };
    const fallbackRes = await session.assessKnowledgeInvestigation({
      targetSha256: sha,
      nowUtc: "2026-12-06T12:00:00.000Z",
      reasoningModel: failingModel,
    });
    expect(fallbackRes.ok).toBe(true);
    if (fallbackRes.ok) {
      expect(fallbackRes.value.used_reasoning_fallback).toBe(true);
      expect(fallbackRes.value.warnings.length).toBeGreaterThan(0);
    }
    expect(executeCalls).toHaveLength(0);
  } finally {
    const disposed = await session.dispose();
    expect(disposed.ok).toBe(true);
  }
});
