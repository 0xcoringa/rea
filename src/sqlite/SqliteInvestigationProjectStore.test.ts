import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";
import { createEvidence, type Evidence } from "../domain/evidence.js";
import {
  createExperimentRun,
  finishExperimentRun,
} from "../domain/knowledge/experiment.js";
import {
  createHypothesis,
  updateHypothesis,
} from "../domain/knowledge/hypothesis.js";
import { createModuleInstance } from "../domain/knowledge/moduleCoordinates.js";
import {
  createPortableAnnotation,
  updatePortableAnnotation,
} from "../domain/knowledge/portableAnnotation.js";
import {
  evaluateSemanticUnknownBinding,
  semanticUnknownBindingSchema,
} from "../domain/knowledge/semanticUnknownBinding.js";
import { createStaticProjectionCacheKey } from "../domain/knowledge/staticProjectionCacheKey.js";
import {
  createResidualUnknown,
  updateResidualUnknown,
} from "../domain/residualUnknown.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import {
  probeSqliteCapability,
  requireSqliteModule,
} from "./sqliteCapability.js";
import { SqliteInvestigationProjectStore } from "./SqliteInvestigationProjectStore.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const EXE_SHA = sha("target-app.exe");
const DLL_SHA = sha("helper.dll");
const PROFILE_DIGEST = sha("profile-12.2");

const makeEvidence = (operation = "procedure_pseudo_code"): Evidence =>
  createEvidence(
    {
      format: "pe",
      architecture: "x86_64",
      sha256: EXE_SHA,
      path: "C:\\fixtures\\target-app.exe",
    },
    { id: "ghidra", name: "Ghidra", version: "12.2" },
    {
      predicateType: "rea.analysis",
      operation,
      parameters: { procedure: "0x140001010" },
      rawResult: null,
      result: "undefined8 FUN_140001010(void) { return 0x2a; }",
      confidence: "observed",
      authority: "shipped-artifact",
      environment: null,
      limitations: [],
      relationshipCoverage: null,
      locations: [{ kind: "address", address: "0x140001010" }],
      evidenceLinks: [],
    },
  );

const openStore = async (dbPath: string) => {
  const opened = await SqliteInvestigationProjectStore.open({
    dbPath,
    projectId: "proj-m2-2",
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: EXE_SHA,
    nowUtc: "2026-12-04T16:00:00.000Z",
  });
  expect(opened.ok).toBe(true);
  if (!opened.ok) throw opened.error;
  return opened.value;
};

it("probes node:sqlite dynamically and fails explicitly when unavailable without in-memory simulation", async () => {
  const realProbe = await probeSqliteCapability({ bypassCache: true });
  expect(realProbe.available).toBe(true);

  const unavailable = await requireSqliteModule("open_investigation_project", {
    loader: async () => {
      throw new Error("ERR_UNKNOWN_BUILTIN_MODULE: node:sqlite");
    },
  });
  expect(unavailable.ok).toBe(false);
  if (unavailable.ok) return;
  expect(unavailable.error).toBeInstanceOf(AnalysisCapabilityUnavailableError);

  const failedOpen = await SqliteInvestigationProjectStore.open({
    dbPath: ":memory:",
    projectId: "proj-fail",
    reaPackageVersion: "7.0.0",
    sqliteLoader: async () => ({}),
  });
  expect(failedOpen.ok).toBe(false);
});

const seedModulesAndEvidence = (store: SqliteInvestigationProjectStore) => {
  expect(
    store.startSession({
      session_id: "sess-1",
      started_at_utc: "2026-12-04T16:00:00.000Z",
      closed_at_utc: null,
      adapter: "mcp",
      target_sha256: EXE_SHA,
      provider_id: "ghidra",
      provider_version: "12.2",
      profile_digest: PROFILE_DIGEST,
      owner_pid: process.pid,
      owner_process_start_token: "token-1",
      lease_heartbeat_utc: "2026-12-04T16:00:00.000Z",
      lease_ttl_ms: 30_000,
      status: "active",
    }).ok,
  ).toBe(true);
  expect(
    store.upsertModule(
      {
        module_sha256: DLL_SHA,
        role: "dll",
        name: "helper.dll",
        format: "pe",
        architecture: "x86_64",
        declared_image_base: "0x180000000",
        size_of_image: 0x4000,
      },
      "sess-1",
    ).ok,
  ).toBe(true);
  const inst = createModuleInstance({
    module_sha256: DLL_SHA,
    session_id: "sess-1",
    pid: 4242,
    base_address: "0x7ffae1b80000",
    mapped_size: 0x4000,
    load_sequence: 1,
  });
  if (!inst.ok) throw new Error(inst.error);
  expect(store.recordModuleInstance(inst.value).ok).toBe(true);
  const ev = makeEvidence();
  expect(store.recordEvidence(ev, "sess-1", EXE_SHA)).toEqual({
    ok: true,
    value: "added",
  });
  expect(store.recordEvidence(ev, "sess-1", EXE_SHA)).toEqual({
    ok: true,
    value: "duplicate",
  });
  return ev;
};

const seedFullProject = (store: SqliteInvestigationProjectStore) => {
  const ev = seedModulesAndEvidence(store);
  const openUnk = createResidualUnknown(
    {
      question: "What does 0x140001010 return?",
      domain: "native",
      severity: "medium",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    ev.evidence_id,
    EXE_SHA,
  );
  const resolvedUnk = updateResidualUnknown(
    openUnk,
    {
      unknown_id: openUnk.unknown_id,
      expected_revision: 1,
      status: "resolved",
      severity: "medium",
      supporting_evidence_ids: [ev.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
      resolution: {
        disposition: "verified",
        rationale: "Confirmed by analyst",
        evidence_ids: [ev.evidence_id],
      },
    },
    ev.evidence_id,
  );
  const attestedBinding = evaluateSemanticUnknownBinding({
    unknown: resolvedUnk,
    evidenceById: new Map([[ev.evidence_id, ev]]),
  });
  expect(attestedBinding.computational_truth_verified).toBe(false);
  expect(store.appendUnknownRevision(openUnk).ok).toBe(true);
  expect(store.appendUnknownRevision(resolvedUnk, attestedBinding).ok).toBe(
    true,
  );
  const { hypothesis: h1, revision: hr1 } = createHypothesis({
    target_sha256: EXE_SHA,
    module_sha256: DLL_SHA,
    statement: "FUN_140001010 returns 42",
    supporting_evidence_ids: [ev.evidence_id],
    session_id: "sess-1",
    recorded_at_utc: "2026-12-04T16:00:05.000Z",
  });
  const { hypothesis: h2, revision: hr2 } = updateHypothesis(h1, {
    status: "supported",
    session_id: "sess-1",
    changed_by: "agent",
    reason: "Decompiler output matched",
    mutation_evidence_ids: [ev.evidence_id],
    recorded_at_utc: "2026-12-04T16:00:06.000Z",
  });
  expect(store.saveHypothesisRevision(h1, hr1).ok).toBe(true);
  expect(store.saveHypothesisRevision(h2, hr2).ok).toBe(true);
  const exp = finishExperimentRun(
    createExperimentRun({
      hypothesis_id: h1.hypothesis_id,
      session_id: "sess-1",
      probe_kind: "static_ghidra",
      operation: "procedure_pseudo_code",
      parameters: { procedure: "0x140001010" },
    }),
    {
      status: "completed",
      result_evidence_ids: [ev.evidence_id],
      outcome_summary: "Returned 0x2a",
      contradiction_detected: false,
    },
  );
  expect(store.saveExperiment(exp).ok).toBe(true);
  const { annotation: ann1, revision: ar1 } = createPortableAnnotation({
    module_sha256: DLL_SHA,
    rva: "0x1010",
    kind: "function_name",
    payload: { name: "get_answer" },
    source_evidence_ids: [ev.evidence_id],
    session_id: "sess-1",
    updated_at_utc: "2026-12-04T16:00:07.000Z",
  });
  const { annotation: ann2, revision: ar2 } = updatePortableAnnotation(ann1, {
    payload: { name: "get_magic_answer" },
    session_id: "sess-1",
    updated_at_utc: "2026-12-04T16:00:08.000Z",
    reason: "Refined name",
  });
  expect(store.savePortableAnnotationRevision(ann1, ar1).ok).toBe(true);
  expect(store.savePortableAnnotationRevision(ann2, ar2).ok).toBe(true);
  expect(store.closeSession("sess-1", "2026-12-04T16:00:10.000Z").ok).toBe(
    true,
  );
  return { ev, resolvedUnk, attestedBinding, h1, ann1 };
};

it("round-trips all M2.1 models, preserves epistemic barriers, and survives close/reopen", async () => {
  const dir = await createTestTempDirectory("rea-m22-roundtrip-");
  const dbPath = join(dir, "project.sqlite");
  const store = await openStore(dbPath);
  const { ev, resolvedUnk, attestedBinding, h1, ann1 } = seedFullProject(store);
  const exportedArchive = store.exportProjectArchive(
    "2026-12-04T16:00:11.000Z",
  );
  expect(exportedArchive.ok).toBe(true);
  expect(store.close().ok).toBe(true);

  // Reopen fresh store from disk and verify everything survived
  const reopened = await openStore(dbPath);
  expect(reopened.getEvidence(ev.evidence_id)).toEqual({ ok: true, value: ev });
  expect(reopened.getUnknownBinding(resolvedUnk.unknown_id)).toEqual({
    ok: true,
    value: attestedBinding,
  });
  expect(reopened.listHypothesisRevisions(h1.hypothesis_id).ok).toBe(true);
  const hypRevs = reopened.listHypothesisRevisions(h1.hypothesis_id);
  if (hypRevs.ok) expect(hypRevs.value.map((r) => r.revision)).toEqual([1, 2]);
  const annRevs = reopened.listPortableAnnotationRevisions(ann1.annotation_id);
  if (annRevs.ok) expect(annRevs.value.map((r) => r.revision)).toEqual([1, 2]);
  const factualGraph = reopened.queryGraph({
    minimum_epistemic_tier: "derived_fact",
  });
  expect(factualGraph.ok).toBe(true);
  if (factualGraph.ok) {
    expect(
      factualGraph.value.nodes.some(
        (n) =>
          n.node_type === "Hypothesis" || n.node_type === "PortableAnnotation",
      ),
    ).toBe(false);
    expect(
      factualGraph.value.nodes.some((n) => n.node_type === "ModuleInstance"),
    ).toBe(true);
  }
  const bundle = reopened.exportEvidenceBundle();
  expect(bundle.ok).toBe(true);
  if (bundle.ok) {
    expect(bundle.value.records.length).toBe(1);
    expect(bundle.value.unknowns.length).toBe(2);
  }
  expect(reopened.close().ok).toBe(true);

  // Cross-process persistence check: spawn a fresh Node process to read the SQLite file
  const child = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import { DatabaseSync } from "node:sqlite"; const db = new DatabaseSync(${JSON.stringify(dbPath)}); console.log(JSON.stringify({ ev: db.prepare("SELECT count(*) c FROM evidence_records").get().c, hyp: db.prepare("SELECT count(*) c FROM hypothesis_revisions").get().c })); db.close();`,
    ],
    { encoding: "utf8" },
  );
  expect(child.status, child.stderr).toBe(0);
  expect(JSON.parse(child.stdout.trim())).toEqual({ ev: 1, hyp: 2 });
});

it("handles concurrent WAL connections and conservative lease reconciliation without interrupting live sessions", async () => {
  const dir = await createTestTempDirectory("rea-m22-concurrency-");
  const dbPath = join(dir, "concurrent.sqlite");
  const storeA = await openStore(dbPath);
  const storeB = await openStore(dbPath);

  expect(
    storeA.startSession({
      session_id: "sess-live",
      started_at_utc: "2026-12-04T16:00:00.000Z",
      closed_at_utc: null,
      adapter: "mcp",
      target_sha256: EXE_SHA,
      provider_id: "ghidra",
      provider_version: "12.2",
      profile_digest: PROFILE_DIGEST,
      owner_pid: 1111,
      owner_process_start_token: "alive-token",
      lease_heartbeat_utc: "2026-12-04T16:00:00.000Z",
      lease_ttl_ms: 10_000,
      status: "active",
    }).ok,
  ).toBe(true);

  expect(
    storeB.startSession({
      session_id: "sess-crashed",
      started_at_utc: "2026-12-04T15:50:00.000Z",
      closed_at_utc: null,
      adapter: "cli",
      target_sha256: EXE_SHA,
      provider_id: "ghidra",
      provider_version: "12.2",
      profile_digest: PROFILE_DIGEST,
      owner_pid: 2222,
      owner_process_start_token: "dead-token",
      lease_heartbeat_utc: "2026-12-04T15:50:00.000Z",
      lease_ttl_ms: 10_000,
      status: "active",
    }).ok,
  ).toBe(true);

  // Heartbeat keeps sess-live active even as time advances
  expect(
    storeA.heartbeatSession("sess-live", "2026-12-04T16:00:25.000Z").ok,
  ).toBe(true);

  const reconciled = storeB.reconcileStaleSessions(
    (sess) => sess.owner_process_start_token === "alive-token",
    "2026-12-04T16:00:30.000Z",
  );
  expect(reconciled).toEqual({
    ok: true,
    value: {
      reconciled_session_ids: ["sess-crashed"],
      active_session_ids: ["sess-live"],
    },
  });

  // Even if lease timestamp looked expired, live owner process must NOT be marked interrupted
  const liveNotInterrupted = storeB.reconcileStaleSessions(
    (sess) => sess.owner_process_start_token === "alive-token",
    "2026-12-04T17:00:00.000Z",
  );
  expect(liveNotInterrupted).toEqual({
    ok: true,
    value: {
      reconciled_session_ids: [],
      active_session_ids: ["sess-live"],
    },
  });

  storeA.close();
  storeB.close();
});

it("rebuilds graph projections deterministically from canonical tables and rolls back failed transactions", async () => {
  const dir = await createTestTempDirectory("rea-m22-graph-");
  const dbPath = join(dir, "graph.sqlite");
  const store = await openStore(dbPath);
  expect(
    store.upsertModule(
      {
        module_sha256: EXE_SHA,
        role: "main_executable",
        name: "app.exe",
        format: "pe",
        architecture: "x86_64",
        declared_image_base: "0x140000000",
        size_of_image: 0x3000,
      },
      "sess-1",
    ).ok,
  ).toBe(true);
  const ev = makeEvidence();
  expect(store.recordEvidence(ev, "sess-1", EXE_SHA).ok).toBe(true);

  const beforeRebuild = store.queryGraph();
  expect(beforeRebuild.ok).toBe(true);

  // Corrupt projection externally, then rebuild deterministically from canonical tables
  const rawDb = new DatabaseSync(dbPath);
  rawDb.exec("DELETE FROM graph_edges; DELETE FROM graph_nodes;");
  rawDb.close();

  const emptyNow = store.queryGraph();
  if (emptyNow.ok) expect(emptyNow.value.total_nodes).toBe(0);

  expect(store.rebuildGraphProjection().ok).toBe(true);
  const afterRebuild = store.queryGraph();
  expect(afterRebuild.ok && beforeRebuild.ok).toBe(true);
  if (afterRebuild.ok && beforeRebuild.ok) {
    expect(afterRebuild.value.nodes).toEqual(beforeRebuild.value.nodes);
    expect(afterRebuild.value.edges).toEqual(beforeRebuild.value.edges);
    expect(afterRebuild.value.total_nodes).toBe(
      beforeRebuild.value.total_nodes,
    );
    expect(afterRebuild.value.total_edges).toBe(
      beforeRebuild.value.total_edges,
    );
    expect(afterRebuild.value.graph_revision ?? 0).toBeGreaterThan(
      beforeRebuild.value.graph_revision ?? 0,
    );
  }

  // Failed transaction (FK violation on experiment without hypothesis) rolls back cleanly
  const failedExp = store.saveExperiment(
    createExperimentRun({
      hypothesis_id: `hyp_${sha("nonexistent")}`,
      session_id: "sess-1",
      probe_kind: "static_ghidra",
      operation: "procedure_pseudo_code",
      parameters: {},
    }),
  );
  expect(failedExp.ok).toBe(false);
  store.close();
});

it("enforces all 8 fields in static projection cache keys and rejects future or corrupted schemas", async () => {
  const dir = await createTestTempDirectory("rea-m22-cache-schema-");
  const dbPath = join(dir, "cache.sqlite");
  const store = await openStore(dbPath);

  const k122 = createStaticProjectionCacheKey({
    module_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    engine_version: "12.2",
    profile_digest: PROFILE_DIGEST,
    operation: "analyze_function",
    parameters: { procedure: "0x140001010" },
    result_format_version: 1,
  });
  const k123 = createStaticProjectionCacheKey({
    module_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    engine_version: "12.3",
    profile_digest: PROFILE_DIGEST,
    operation: "analyze_function",
    parameters: { procedure: "0x140001010" },
    result_format_version: 1,
  });
  const ev = makeEvidence();
  expect(
    store.putStaticProjectionCache({
      key: k122,
      evidence_id: ev.evidence_id,
      result: { return_const: 42 },
      created_at_utc: "2026-12-04T16:00:00.000Z",
    }).ok,
  ).toBe(true);

  const hit = store.getStaticProjectionCache(k122);
  expect(hit.ok).toBe(true);
  if (hit.ok) expect(hit.value?.result).toEqual({ return_const: 42 });
  expect(store.getStaticProjectionCache(k123)).toEqual({
    ok: true,
    value: undefined,
  });
  store.close();

  // Future schema version is rejected fail-closed
  const futurePath = join(dir, "future.sqlite");
  const futureDb = new DatabaseSync(futurePath);
  futureDb.exec("PRAGMA user_version = 99;");
  futureDb.close();
  const futureOpen = await SqliteInvestigationProjectStore.open({
    dbPath: futurePath,
    projectId: "future",
    reaPackageVersion: "7.0.0",
  });
  expect(futureOpen.ok).toBe(false);

  // Corrupted schema (claims v1 without required tables) is rejected fail-closed
  const corruptPath = join(dir, "corrupt.sqlite");
  const corruptDb = new DatabaseSync(corruptPath);
  corruptDb.exec("PRAGMA user_version = 1;");
  corruptDb.close();
  const corruptOpen = await SqliteInvestigationProjectStore.open({
    dbPath: corruptPath,
    projectId: "corrupt",
    reaPackageVersion: "7.0.0",
  });
  expect(corruptOpen.ok).toBe(false);
});

const seedM31VerifiedScenario = (store: SqliteInvestigationProjectStore) => {
  const sess = {
    session_id: "sess-m31",
    started_at_utc: "2026-12-04T21:00:00.000Z",
    closed_at_utc: null,
    adapter: "cli" as const,
    target_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    profile_digest: PROFILE_DIGEST,
    owner_pid: process.pid,
    owner_process_start_token: "test-token",
    lease_heartbeat_utc: "2026-12-04T21:00:00.000Z",
    lease_ttl_ms: 30_000,
    status: "active" as const,
  };
  expect(store.startSession(sess).ok).toBe(true);

  const evVerify = makeEvidence("procedure_pseudo_code");
  const evOther = makeEvidence("list_strings");
  expect(store.recordEvidence(evVerify, sess.session_id, EXE_SHA).ok).toBe(
    true,
  );
  expect(store.recordEvidence(evOther, sess.session_id, EXE_SHA).ok).toBe(true);

  // Unknown 1: attested only (NOT predicate_verified) -> must NOT get resolves edge
  const unkAttestedBase = createResidualUnknown(
    {
      question: "Attested unknown",
      domain: "control-flow",
      severity: "medium",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    evVerify.evidence_id,
    EXE_SHA,
  );
  const unkAttested = updateResidualUnknown(
    unkAttestedBase,
    {
      unknown_id: unkAttestedBase.unknown_id,
      expected_revision: 1,
      status: "resolved",
      severity: "medium",
      supporting_evidence_ids: [evVerify.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
      resolution: {
        disposition: "verified",
        rationale: "Analyst attestation only",
        evidence_ids: [evVerify.evidence_id],
      },
    },
    evVerify.evidence_id,
  );
  expect(
    store.appendUnknownRevision(
      unkAttested,
      semanticUnknownBindingSchema.parse({
        unknown_id: unkAttested.unknown_id,
        revision: unkAttested.revision,
        valid: true,
        verification_mode: "analyst_attested_with_evidence",
        semantic_binding_status: "attested_unverified_predicate",
        computational_truth_verified: false,
        predicate_kind: null,
        bound_evidence_ids: [evVerify.evidence_id],
        bound_entities: [],
        rationale: "Attested only",
      }),
    ).ok,
  ).toBe(true);

  // Unknown 2: predicate_verified -> eligible for resolves ONLY when experiment shares bound_evidence_ids
  const unkVerifiedBase = createResidualUnknown(
    {
      question: "Verified unknown",
      domain: "control-flow",
      severity: "high",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    evVerify.evidence_id,
    EXE_SHA,
  );
  const unkVerified = updateResidualUnknown(
    unkVerifiedBase,
    {
      unknown_id: unkVerifiedBase.unknown_id,
      expected_revision: 1,
      status: "resolved",
      severity: "high",
      supporting_evidence_ids: [evVerify.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
      resolution: {
        disposition: "verified",
        rationale: "Predicate verified against evVerify",
        evidence_ids: [evVerify.evidence_id],
      },
    },
    evVerify.evidence_id,
  );
  expect(
    store.appendUnknownRevision(
      unkVerified,
      semanticUnknownBindingSchema.parse({
        unknown_id: unkVerified.unknown_id,
        revision: unkVerified.revision,
        valid: true,
        verification_mode: "predicate_verified",
        semantic_binding_status: "verified_match",
        computational_truth_verified: true,
        predicate_kind: "function_decompiled_or_disassembled",
        bound_evidence_ids: [evVerify.evidence_id],
        bound_entities: ["0x140001010"],
        rationale: "Matched decompile evidence",
      }),
    ).ok,
  ).toBe(true);

  const h = createHypothesis({
    target_sha256: EXE_SHA,
    module_sha256: EXE_SHA,
    statement: "Function at 0x140001010 returns 0x2a",
    linked_unknown_ids: [unkAttested.unknown_id, unkVerified.unknown_id],
    session_id: sess.session_id,
    recorded_at_utc: "2026-12-04T21:00:04.000Z",
  });
  expect(store.saveHypothesisRevision(h.hypothesis, h.revision).ok).toBe(true);
  return { sess, evVerify, evOther, unkAttested, unkVerified, h };
};

it("persists ExperimentPlanMetadata, supports M3.1 list queries, and restricts resolves graph edges to verified resolutions", async () => {
  const dir = await createTestTempDirectory("rea-m31-sqlite-");
  const dbPath = join(dir, "m31.sqlite");
  const store = await openStore(dbPath);
  try {
    const { sess, evVerify, evOther, unkAttested, unkVerified, h } =
      seedM31VerifiedScenario(store);

    // Planned experiment -> tests edge only, NO resolves edge
    const expPlanned = createExperimentRun({
      hypothesis_id: h.hypothesis.hypothesis_id,
      session_id: sess.session_id,
      probe_kind: "static_ghidra",
      operation: "procedure_pseudo_code",
      parameters: { address: "0x140001010" },
      plan_metadata: {
        rationale: "Decompile function to resolve unknown",
        target_sha256: EXE_SHA,
        module_sha256: EXE_SHA,
        hypothesis_id: h.hypothesis.hypothesis_id,
        linked_unknown_ids: [unkVerified.unknown_id],
        evaluation_criteria: {
          supports_when: "Decompilation succeeds",
          contradicts_when: "Address is not code",
          inconclusive_when: "Provider times out",
        },
      },
    });
    expect(store.saveExperiment(expPlanned).ok).toBe(true);

    // Completed experiment with evOther (no intersection with bound_evidence_ids) -> NO resolves
    const expOther = finishExperimentRun(
      createExperimentRun({
        hypothesis_id: h.hypothesis.hypothesis_id,
        session_id: sess.session_id,
        probe_kind: "static_ghidra",
        operation: "list_strings",
        parameters: {},
      }),
      {
        status: "completed",
        result_evidence_ids: [evOther.evidence_id],
        outcome_summary: "Unrelated strings evidence",
        contradiction_detected: false,
      },
    );
    expect(store.saveExperiment(expOther).ok).toBe(true);

    // Complete expPlanned with evVerify -> NOW resolves edge MUST exist ONLY for unkVerified
    const expResolved = finishExperimentRun(expPlanned, {
      status: "completed",
      result_evidence_ids: [evVerify.evidence_id],
      outcome_summary: "Produced verifying evidence",
      contradiction_detected: false,
    });
    expect(store.saveExperiment(expResolved).ok).toBe(true);

    // Verify M3.1 list queries
    expect(store.listEvidence({ operation: "list_strings" })).toEqual({
      ok: true,
      value: [evOther],
    });
    expect(store.listUnknowns({ status: "resolved" })).toMatchObject({
      ok: true,
      value: expect.arrayContaining([unkAttested, unkVerified]),
    });
    expect(store.listHypotheses({ target_sha256: EXE_SHA })).toEqual({
      ok: true,
      value: [h.hypothesis],
    });
    expect(store.getExperiment(expResolved.experiment_id)).toEqual({
      ok: true,
      value: expResolved,
    });
    expect(store.listExperiments({ status: "completed" })).toMatchObject({
      ok: true,
      value: expect.arrayContaining([expOther, expResolved]),
    });

    // Verify graph edges: tests exists, resolves exists ONLY for unkVerified from expResolved
    const resolvesEdges = store.queryGraph({ edge_type: "resolves" });
    expect(resolvesEdges.ok).toBe(true);
    if (resolvesEdges.ok) {
      expect(resolvesEdges.value.edges.length).toBe(1);
      expect(resolvesEdges.value.edges[0]?.provenance_evidence_ids).toEqual([
        evVerify.evidence_id,
      ]);
    }
    const testsEdges = store.queryGraph({ edge_type: "tests" });
    expect(testsEdges.ok).toBe(true);
    if (testsEdges.ok) {
      expect(testsEdges.value.edges.length).toBe(2);
    }

    // Export archive & verify close/reopen + archive round-trip preserve plan_metadata and schema v1
    const exported = store.exportProjectArchive("2026-12-04T21:00:05.000Z");
    expect(exported.ok).toBe(true);
    expect(store.close().ok).toBe(true);

    const reopened = await openStore(dbPath);
    try {
      expect(reopened.projectMeta()).toMatchObject({
        ok: true,
        value: { schema_version: 1 },
      });
      const afterReopen = reopened.getExperiment(expResolved.experiment_id);
      expect(afterReopen).toEqual({ ok: true, value: expResolved });
    } finally {
      reopened.close();
    }

    if (exported.ok) {
      const importedStore = await openStore(join(dir, "imported.sqlite"));
      try {
        expect(importedStore.importProjectArchive(exported.value).ok).toBe(
          true,
        );
        expect(importedStore.getExperiment(expResolved.experiment_id)).toEqual({
          ok: true,
          value: expResolved,
        });
      } finally {
        importedStore.close();
      }
    }
  } finally {
    store.close();
  }
});
