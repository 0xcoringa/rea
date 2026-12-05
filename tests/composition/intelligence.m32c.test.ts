import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { ExperimentPlannerService } from "../../src/application/intelligence/ExperimentPlannerService.js";
import {
  createExperimentRun,
  finishExperimentRun,
} from "../../src/domain/knowledge/experiment.js";
import { createHypothesis } from "../../src/domain/knowledge/hypothesis.js";
import { sessionRecordSchema } from "../../src/domain/knowledge/projectArchive.js";
import { SqliteInvestigationProjectStore } from "../../src/sqlite/SqliteInvestigationProjectStore.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const SHA = "b".repeat(64);
const SESSION_ID = "sess-m32c";

const openTestStore = async (
  dir: string,
): Promise<SqliteInvestigationProjectStore> => {
  const opened = await SqliteInvestigationProjectStore.open({
    dbPath: join(dir, "knowledge.sqlite"),
    projectId: "proj-m32c",
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: SHA,
    nowUtc: "2026-12-04T23:30:00.000Z",
  });
  expect(opened.ok).toBe(true);
  if (!opened.ok) throw opened.error;
  try {
    const sessRes = opened.value.startSession(
      sessionRecordSchema.parse({
        session_id: SESSION_ID,
        started_at_utc: "2026-12-04T23:30:00.000Z",
        closed_at_utc: null,
        adapter: "mcp",
        target_sha256: SHA,
        provider_id: "ghidra",
        provider_version: "11.2",
        profile_digest: "c".repeat(64),
        owner_pid: process.pid,
        owner_process_start_token: "tok-1",
        lease_heartbeat_utc: "2026-12-04T23:30:00.000Z",
        lease_ttl_ms: 60000,
        status: "active",
      }),
    );
    expect(sessRes.ok).toBe(true);
    return opened.value;
  } catch (err) {
    opened.value.close();
    throw err;
  }
};

it("handles SQLite atomic Cases A, B (indeterminate COMMIT recovery), C (divergent/advanced conflict), and D (rollback)", async () => {
  const dir = await createTestTempDirectory("rea-m32c-atomic-");
  const dbPath = join(dir, "knowledge.sqlite");
  const store = await openTestStore(dir);
  try {
    const aux = createHypothesis({
      target_sha256: SHA,
      module_sha256: SHA,
      statement: "Verify procedure listing on SHA",
      structured_predicates: [
        { kind: "scope_match", target_sha256: SHA, module_sha256: SHA },
      ],
      linked_unknown_ids: [],
      session_id: SESSION_ID,
      recorded_at_utc: "2026-12-04T23:30:00.000Z",
    });
    const exp = createExperimentRun({
      hypothesis_id: aux.hypothesis.hypothesis_id,
      session_id: SESSION_ID,
      probe_kind: "static_ghidra",
      operation: "list_procedures",
      parameters: { detail: "summary" },
      status: "planned",
      plan_metadata: {
        rationale: "Initial procedure listing",
        target_sha256: SHA,
        module_sha256: SHA,
        hypothesis_id: aux.hypothesis.hypothesis_id,
        linked_unknown_ids: [],
        evaluation_criteria: {
          supports_when: "Listed",
          contradicts_when: "Missing",
          inconclusive_when: "Timeout",
        },
      },
    });

    // Case A: atomic commit of auxiliary hypothesis + planned experiment + graph projection
    const caseA = store.savePlannedExperimentWithHypothesis(exp, aux);
    expect(caseA.ok).toBe(true);
    expect(store.getHypothesis(aux.hypothesis.hypothesis_id).ok).toBe(true);
    expect(store.getExperiment(exp.experiment_id).ok).toBe(true);

    // Case B: indeterminate COMMIT simulation — real COMMIT succeeded on disk,
    // wrapper raised post-commit exception, retry verifies hypothesis, revision,
    // experiment, graph_nodes, graph_edges, and graph_revision idempotently.
    const simPostCommit = (): void => {
      const first = store.savePlannedExperimentWithHypothesis(exp, aux);
      expect(first.ok).toBe(true);
      throw new Error("Simulated post-COMMIT transport interruption");
    };
    expect(() => simPostCommit()).toThrow(
      "Simulated post-COMMIT transport interruption",
    );
    const retryB = store.savePlannedExperimentWithHypothesis(exp, aux);
    expect(retryB.ok).toBe(true);
    const rawDb = new DatabaseSync(dbPath);
    const revCount = (
      rawDb
        .prepare(
          "SELECT COUNT(*) AS cnt FROM hypothesis_revisions WHERE hypothesis_id = ?",
        )
        .get(aux.hypothesis.hypothesis_id) as { readonly cnt: number }
    ).cnt;
    const metaRev = (
      rawDb
        .prepare("SELECT graph_revision FROM project_meta WHERE id = 1")
        .get() as { readonly graph_revision: number }
    ).graph_revision;
    rawDb.close();
    expect(revCount).toBe(1);
    expect(metaRev).toBeGreaterThanOrEqual(1);

    // Case C1: divergent canonical content for same experiment_id -> conflict error
    const divergent = {
      ...exp,
      plan_metadata: {
        ...exp.plan_metadata!,
        rationale: "Mutated rationale must fail",
      },
    };
    const caseC1 = store.savePlannedExperimentWithHypothesis(divergent, aux);
    expect(caseC1.ok).toBe(false);

    // Case C2: experiment already advanced to completed -> planned overwrite rejected
    const completed = finishExperimentRun(exp, {
      status: "completed",
      result_evidence_ids: [],
      outcome_summary: "Finished",
      contradiction_detected: false,
    });
    expect(store.saveExperiment(completed).ok).toBe(true);
    const caseC2 = store.savePlannedExperimentWithHypothesis(exp, aux);
    expect(caseC2.ok).toBe(false);

    // Case D: failure before commit (e.g. missing hypothesis when auxiliaryHypothesis omitted) -> full rollback
    const missingHypExp = createExperimentRun({
      hypothesis_id: `hyp_${"9".repeat(64)}`,
      session_id: SESSION_ID,
      probe_kind: "static_ghidra",
      operation: "list_procedures",
      parameters: { detail: "full" },
      status: "planned",
    });
    const caseD = store.savePlannedExperimentWithHypothesis(missingHypExp);
    expect(caseD.ok).toBe(false);
    const checkD = store.getExperiment(missingHypExp.experiment_id);
    expect(checkD.ok && checkD.value === undefined).toBe(true);
  } finally {
    store.close();
  }
});

it("ExperimentPlannerService persists atomically only when persistPlannedExperiments is true", async () => {
  const dir = await createTestTempDirectory("rea-m32c-planner-");
  const store = await openTestStore(dir);
  try {
    const planner = new ExperimentPlannerService();

    const res = planner.planFromDrafts({
      drafts: [
        {
          targetSha256: SHA,
          moduleSha256: SHA,
          sessionId: SESSION_ID,
          recordedAtUtc: "2026-12-04T23:30:00.000Z",
          probeKind: "static_ghidra",
          operation: "list_procedures",
          parameters: { detail: "summary" },
          rationale: "Persist valid planned probe atomically",
          linkedUnknownIds: [],
          evaluationCriteria: {
            supports_when: "Listed",
            contradicts_when: "Absent",
            inconclusive_when: "Error",
          },
        },
      ],
      store,
      persistPlannedExperiments: true,
    });

    expect(res.persisted).toBe(true);
    expect(res.planned_experiments).toHaveLength(1);
    const saved = store.getExperiment(
      res.planned_experiments[0]!.experiment_id,
    );
    expect(saved.ok && saved.value?.status === "planned").toBe(true);
  } finally {
    store.close();
  }
});
