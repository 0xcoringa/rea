import { join } from "node:path";
import { expect, it } from "vitest";
import { IntelligenceEngineService } from "../../src/application/intelligence/IntelligenceEngineService.js";
import { ReasoningModelValidator } from "../../src/application/intelligence/ReasoningModelValidator.js";
import { AnalysisCapabilityUnavailableError } from "../../src/domain/analysisErrorCore.js";
import { createEvidence } from "../../src/domain/evidence.js";
import { moduleIdentitySchema } from "../../src/domain/knowledge/moduleCoordinates.js";
import { sessionRecordSchema } from "../../src/domain/knowledge/projectArchive.js";
import { createResidualUnknown } from "../../src/domain/residualUnknown.js";
import { err, ok } from "../../src/domain/result.js";
import type { ReasoningModelPort } from "../../src/ports/ReasoningModelPort.js";
import { SqliteInvestigationProjectStore } from "../../src/sqlite/SqliteInvestigationProjectStore.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const SHA = "d".repeat(64);
const FOREIGN_SHA = "e".repeat(64);
const SESSION_ID = "sess-m32d";
const TARGET = {
  path: "C:\\fixtures\\sample.exe",
  sha256: SHA,
  format: "pe" as const,
  architecture: "x86_64" as const,
};
const GHIDRA = {
  id: "ghidra",
  name: "Ghidra",
  version: "11.2",
};

const setupStore = async (
  dir: string,
): Promise<SqliteInvestigationProjectStore> => {
  const opened = await SqliteInvestigationProjectStore.open({
    dbPath: join(dir, "knowledge.sqlite"),
    projectId: "proj-m32d",
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: SHA,
    nowUtc: "2026-12-05T00:00:00.000Z",
  });
  expect(opened.ok).toBe(true);
  if (!opened.ok) throw opened.error;
  const store = opened.value;
  try {
    const sessRes = store.startSession(
      sessionRecordSchema.parse({
        session_id: SESSION_ID,
        started_at_utc: "2026-12-05T00:00:00.000Z",
        closed_at_utc: null,
        adapter: "mcp",
        target_sha256: SHA,
        provider_id: "ghidra",
        provider_version: "11.2",
        profile_digest: "1".repeat(64),
        owner_pid: process.pid,
        owner_process_start_token: "tok-d",
        lease_heartbeat_utc: "2026-12-05T00:00:00.000Z",
        lease_ttl_ms: 60000,
        status: "active",
      }),
    );
    expect(sessRes.ok).toBe(true);
    const mod = moduleIdentitySchema.parse({
      module_sha256: SHA,
      role: "main_executable",
      name: "sample.exe",
      format: "pe",
      architecture: "x86_64",
      declared_image_base: "0x140000000",
      size_of_image: 0x20000,
    });
    expect(store.upsertModule(mod, SESSION_ID).ok).toBe(true);
    return store;
  } catch (error) {
    store.close();
    throw error;
  }
};

it("assessInvestigation synthesizes and evaluates hypotheses in the same cycle, and evaluateEvidenceIncrementally verifies canonical store persistence", async () => {
  const dir = await createTestTempDirectory("rea-m32d-engine-");
  const store = await setupStore(dir);
  try {
    const ev = createEvidence(TARGET, GHIDRA, {
      operation: "list_procedures",
      parameters: { detail: "summary" },
      rawResult: null,
      result: {
        procedures: [{ name: "check_auth", address: "0x140001000" }],
        pseudocodeAbsence: { reason: "stripped_pdb" },
      },
      confidence: "observed",
      authority: "shipped-artifact",
      limitations: [],
      locations: [{ kind: "address", address: "0x1000" }],
    });
    expect(store.recordEvidence(ev, SESSION_ID, SHA).ok).toBe(true);

    const unk = createResidualUnknown(
      {
        question: "Does check_auth at 0x1000 validate license?",
        domain: "control-flow",
        severity: "high",
        supporting_evidence_ids: [ev.evidence_id],
        contradicting_evidence_ids: [],
        required_authority: "shipped-artifact",
        required_confidence: "observed",
        required_environment: null,
        recommended_probes: [],
        relationships: [],
      },
      ev.evidence_id,
      SHA,
    );
    expect(store.appendUnknownRevision(unk).ok).toBe(true);

    const engine = new IntelligenceEngineService();
    const assessment = await engine.assessInvestigation({
      store,
      targetSha256: SHA,
      sessionId: SESSION_ID,
      recordedAtUtc: "2026-12-05T00:00:00.000Z",
      persistHypothesisRevisions: false,
      persistSynthesizedHypotheses: true,
      persistPlannedExperiments: false,
    });
    expect(assessment.ok).toBe(true);
    if (!assessment.ok) throw assessment.error;
    // Synthesized hypotheses evaluated in the same cycle
    expect(assessment.value.hypotheses.length).toBeGreaterThan(0);
    expect(assessment.value.linker_batch.evaluations.length).toBe(
      assessment.value.hypotheses.length,
    );
    expect(assessment.value.prioritized_items.length).toBeGreaterThan(0);
    expect(assessment.value.planned_experiments.length).toBeGreaterThan(0);

    // Incremental evaluation: non-persisted evidence rejected fail-closed
    const unpersistedEv = createEvidence(TARGET, GHIDRA, {
      operation: "list_segments",
      parameters: {},
      rawResult: null,
      result: { segments: [] },
      confidence: "observed",
      authority: "shipped-artifact",
      limitations: [],
      locations: [],
    });
    const missingRes = engine.evaluateEvidenceIncrementally({
      store,
      evidence: unpersistedEv,
      targetSha256: SHA,
      sessionId: SESSION_ID,
    });
    expect(missingRes.ok).toBe(false);

    // Incremental evaluation: tampered canonical digest rejected fail-closed
    const tamperedEv = { ...ev, operation: "tampered_operation" };
    const mismatchRes = engine.evaluateEvidenceIncrementally({
      store,
      evidence: tamperedEv,
      targetSha256: SHA,
      sessionId: SESSION_ID,
    });
    expect(mismatchRes.ok).toBe(false);

    // Incremental evaluation: canonical persisted evidence succeeds and is idempotent
    const inc1 = engine.evaluateEvidenceIncrementally({
      store,
      evidence: ev,
      targetSha256: SHA,
      sessionId: SESSION_ID,
    });
    const inc2 = engine.evaluateEvidenceIncrementally({
      store,
      evidence: ev,
      targetSha256: SHA,
      sessionId: SESSION_ID,
    });
    expect(inc1.ok && inc2.ok).toBe(true);
  } finally {
    store.close();
  }
});

it("ReasoningModelValidator enforces fail-closed target/module/reference checks, isolates advisory notes, and falls back deterministically on model failure", async () => {
  const dir = await createTestTempDirectory("rea-m32d-validator-");
  const store = await setupStore(dir);
  try {
    const validator = new ReasoningModelValidator();
    const failingModel: ReasoningModelPort = {
      modelId: "test-model",
      modelVersion: "1.0",
      async propose() {
        return err(
          new AnalysisCapabilityUnavailableError(
            "reasoning_model",
            "propose",
            "Model unavailable",
          ),
        );
      },
    };

    const engine = new IntelligenceEngineService();
    const fallbackRes = await engine.assessInvestigation({
      store,
      targetSha256: SHA,
      sessionId: SESSION_ID,
      recordedAtUtc: "2026-12-05T00:00:00.000Z",
      reasoningModel: failingModel,
    });
    expect(fallbackRes.ok).toBe(true);
    if (fallbackRes.ok) {
      expect(fallbackRes.value.used_reasoning_fallback).toBe(true);
      expect(fallbackRes.value.warnings.length).toBeGreaterThan(0);
    }

    const adversarialModel: ReasoningModelPort = {
      modelId: "adversarial",
      modelVersion: "1.0",
      async propose() {
        return ok({
          model_id: "adversarial",
          model_version: "1.0",
          proposed_hypotheses: [
            {
              target_sha256: FOREIGN_SHA,
              module_sha256: null,
              statement: "Foreign target should be rejected",
              structured_predicates: [
                { kind: "scope_match", target_sha256: FOREIGN_SHA },
              ],
              supporting_evidence_ids: [],
              linked_unknown_ids: [],
              rationale: "foreign",
            },
            {
              target_sha256: SHA,
              module_sha256: SHA,
              statement: "Valid local hypothesis",
              structured_predicates: [
                { kind: "scope_match", target_sha256: SHA, module_sha256: SHA },
              ],
              supporting_evidence_ids: [],
              linked_unknown_ids: [],
              rationale: "valid",
            },
          ],
          proposed_experiments: [],
          prioritization_notes: [
            { item_id: "non_existent_item", rationale: "should be rejected" },
          ],
        });
      },
    };

    const validated = await validator.invokeAndValidate({
      reasoningModel: adversarialModel,
      context: validator.buildBoundedContext({
        projectId: "proj-m32d",
        targetSha256: SHA,
        modules: [],
        unknowns: [],
        hypotheses: [],
        gaps: [],
        contradictions: [],
        evidence: [],
      }),
      sessionId: SESSION_ID,
      recordedAtUtc: "2026-12-05T00:00:00.000Z",
      knownModuleSha256s: new Set([SHA]),
      knownEvidenceIds: new Set(),
      knownUnknownIds: new Set(),
      knownHypothesisIds: new Set(),
      knownItemIds: new Set(),
    });
    expect(validated.used_fallback).toBe(false);
    expect(validated.accepted_hypotheses).toHaveLength(1);
    expect(validated.accepted_hypotheses[0]?.hypothesis.status).toBe(
      "proposed",
    );
    expect(validated.advisory_notes).toHaveLength(0);
    expect(validated.warnings.length).toBeGreaterThanOrEqual(2);
  } finally {
    store.close();
  }
});
