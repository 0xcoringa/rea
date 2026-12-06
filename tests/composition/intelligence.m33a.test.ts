import { join } from "node:path";
import { expect, it } from "vitest";
import { IntelligenceEngineService } from "../../src/application/intelligence/IntelligenceEngineService.js";
import { SessionKnowledgeBridge } from "../../src/application/knowledge/SessionKnowledgeBridge.js";
import { AnalysisCapabilityUnavailableError } from "../../src/domain/analysisErrorCore.js";
import { createEvidence } from "../../src/domain/evidence.js";
import { createHypothesis } from "../../src/domain/knowledge/hypothesis.js";
import { err } from "../../src/domain/result.js";
import { SqliteInvestigationProjectStore } from "../../src/sqlite/SqliteInvestigationProjectStore.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const SHA = "e".repeat(64);
const TARGET = {
  kind: "file" as const,
  path: "C:\\fixtures\\bridge_sample.exe",
  selectedPath: "C:\\fixtures\\bridge_sample.exe",
  sourcePath: "C:\\fixtures\\bridge_sample.exe",
  callerInputPath: "C:\\fixtures\\bridge_sample.exe",
  name: "bridge_sample.exe",
  sha256: SHA,
  size: 4096,
  format: "pe" as const,
  architecture: "x86_64",
};
const GHIDRA = { id: "ghidra", name: "Ghidra", version: "11.2" };

it("SessionKnowledgeBridge forwards newly added Evidence to IntelligenceEngine, deduplicates duplicates, and preserves Evidence when incremental evaluation fails", async () => {
  const dir = await createTestTempDirectory("rea-m33a-bridge-");
  const bridge = new SessionKnowledgeBridge({
    storeFactory: (opts) => SqliteInvestigationProjectStore.open(opts),
  });
  const opened = await bridge.openProject(
    {
      dbPath: join(dir, "knowledge.sqlite"),
      projectId: "proj-m33a",
      primaryTargetSha256: SHA,
      nowUtc: "2026-12-06T11:00:00.000Z",
    },
    TARGET as never,
  );
  expect(opened.ok).toBe(true);

  try {
    const store = bridge.storeForAnalysis!;
    const hyp = createHypothesis({
      target_sha256: SHA,
      module_sha256: null,
      statement: "verify_diff passes",
      structured_predicates: [
        { kind: "differential_check_passed", target_operation: "verify_diff" },
      ],
      linked_unknown_ids: [],
      session_id: bridge.activeSessionId!,
      recorded_at_utc: "2026-12-06T11:00:00.000Z",
    });
    expect(store.saveHypothesisRevision(hyp.hypothesis, hyp.revision).ok).toBe(
      true,
    );

    const ev = createEvidence(
      {
        path: "C:\\fixtures\\bridge_sample.exe",
        sha256: SHA,
        format: "pe",
        architecture: "x86_64",
      },
      GHIDRA,
      {
        operation: "verify_diff",
        parameters: {},
        rawResult: null,
        result: { passed: true },
        confidence: "observed",
        authority: "controlled-replay",
        limitations: [],
        locations: [],
      },
    );

    // First observation -> added + evaluated incrementally
    const rec1 = bridge.recordRetainedObservation({
      evidence: ev,
      target: TARGET as never,
    });
    expect(rec1.ok).toBe(true);
    if (rec1.ok) {
      expect(rec1.value.disposition).toBe("added");
      expect(rec1.value.evaluatedEvidenceIds).toEqual([ev.evidence_id]);
    }
    const updatedHyp = store.getHypothesis(hyp.hypothesis.hypothesis_id);
    expect(updatedHyp.ok && updatedHyp.value?.status === "supported").toBe(
      true,
    );

    // Duplicate observation -> disposition === "duplicate", NOT re-evaluated
    const rec2 = bridge.recordRetainedObservation({
      evidence: ev,
      target: TARGET as never,
    });
    expect(rec2.ok).toBe(true);
    if (rec2.ok) {
      expect(rec2.value.disposition).toBe("duplicate");
      expect(rec2.value.evaluatedEvidenceIds).toBeUndefined();
    }

    // Failure in incremental evaluation MUST NOT discard persisted Evidence
    const failingEngine = new IntelligenceEngineService();
    failingEngine.evaluateEvidenceIncrementally = () =>
      err(
        new AnalysisCapabilityUnavailableError(
          "intelligence",
          "evaluate",
          "Simulated incremental failure",
        ),
      );
    const bridgeFail = new SessionKnowledgeBridge({
      storeFactory: (opts) => SqliteInvestigationProjectStore.open(opts),
      intelligenceEngine: failingEngine,
    });
    expect(
      (
        await bridgeFail.openProject(
          {
            dbPath: join(dir, "knowledge-fail.sqlite"),
            projectId: "proj-m33a-fail",
            primaryTargetSha256: SHA,
          },
          TARGET as never,
        )
      ).ok,
    ).toBe(true);
    try {
      const recFail = bridgeFail.recordRetainedObservation({
        evidence: ev,
        target: TARGET as never,
      });
      expect(recFail.ok).toBe(true);
      expect(bridgeFail.intelligenceWarnings).toHaveLength(1);
      const persistedEv = bridgeFail.getEvidence(ev.evidence_id);
      expect(persistedEv.ok && persistedEv.value?.evidence_id).toBe(
        ev.evidence_id,
      );
    } finally {
      bridgeFail.closeProject();
    }
  } finally {
    bridge.closeProject();
  }
});
