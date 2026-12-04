import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { AnalysisProviderRegistry } from "../../src/application/binary/AnalysisProviderRegistry.js";
import { composeKnowledgeBinarySession } from "../../src/application/binary/BinarySessionComposition.js";
import {
  buildStaticCacheKey,
  lookupStaticProjectionCache,
} from "../../src/application/knowledge/StaticProjectionCacheService.js";
import {
  createKnowledgeClientSessionManager,
  createSqliteProjectStoreFactory,
} from "../../src/composition/knowledgeProject.js";
import { createAnalysisProfile } from "../../src/domain/analysisProfile.js";
import { createEvidence } from "../../src/domain/evidence.js";
import {
  createKnowledgeGraphEdgeId,
  createKnowledgeGraphNodeId,
} from "../../src/domain/knowledge/knowledgeGraph.js";
import { createProjectArchive } from "../../src/domain/knowledge/projectArchive.js";
import { ok } from "../../src/domain/result.js";
import type {
  AnalysisClient,
  AnalysisOperation,
  AnalysisProviderCandidate,
  CapabilityDescriptor,
} from "../../src/ports/AnalysisProvider.js";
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

const createCountingLabProvider = (
  id: "ghidra" | "frida",
  version: string,
  calls: string[],
): AnalysisProviderCandidate => {
  const identity = {
    id,
    name: id === "ghidra" ? "Ghidra Lab" : "Frida Lab",
    version,
  };
  const ops: Exclude<AnalysisOperation, "health">[] =
    id === "ghidra"
      ? ["inspect_binary_layout", "procedure_pseudo_code"]
      : ["observe_native_calls"];
  const capabilities: CapabilityDescriptor[] = ops.map((operation) => ({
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
      calls.push(`${id}@${version}:${operation}`);
      const result =
        operation === "procedure_pseudo_code"
          ? { pseudocode: `int fn_${version}(void) { return 42; }` }
          : { ok: true };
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
        relationshipCoverage: null,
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

describe("M2.4 Scenario #1: SHA-256 build isolation", () => {
  it("isolates new builds by module_sha256 without erasing old build history, and preserves evidence_id + payload on cache hit", async () => {
    const dir = await createTestTempDirectory("rea-m24-cache-");
    const appPath = join(dir, "app.exe");
    const dbPath = join(dir, "proj.sqlite");
    const v1Bytes = buildFakePeBytes("build-v1");
    const v2Bytes = buildFakePeBytes("build-v2");
    const sha1 = createHash("sha256").update(v1Bytes).digest("hex");
    const sha2 = createHash("sha256").update(v2Bytes).digest("hex");

    await writeFile(appPath, v1Bytes);
    const calls1: string[] = [];
    const s1 = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([
        createCountingLabProvider("ghidra", "12.2", calls1),
      ]),
      knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
    });
    expect(
      (
        await s1.open(appPath, {
          providerId: "ghidra",
          knowledgeProject: { dbPath, projectId: "proj-cache" },
        })
      ).ok,
    ).toBe(true);
    const r1 = await s1.execute("procedure_pseudo_code", {
      procedure: "0x140001000",
    });
    expect(r1.ok).toBe(true);
    const evId1 = r1.ok ? r1.value.evidenceId! : "";
    expect(
      s1.annotateKnowledgeLocation({
        module_sha256: sha1,
        rva: "0x1000",
        kind: "function_name",
        payload: { name: "old_main" },
        source_evidence_ids: [evId1],
      }).ok,
    ).toBe(true);
    expect((await s1.dispose()).ok).toBe(true);

    const calls2: string[] = [];
    const s2 = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([
        createCountingLabProvider("ghidra", "12.2", calls2),
      ]),
      knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
    });
    expect(
      (
        await s2.open(appPath, {
          providerId: "ghidra",
          knowledgeProject: { dbPath, projectId: "proj-cache" },
        })
      ).ok,
    ).toBe(true);
    const r2 = await s2.execute("procedure_pseudo_code", {
      procedure: "0x140001000",
    });
    expect(r2.ok && calls2.length === 0).toBe(true);
    if (r2.ok) {
      expect(r2.value.evidenceId).toBe(evId1);
      expect(r2.value.result).toEqual({
        pseudocode: "int fn_12.2(void) { return 42; }",
      });
    }
    expect((await s2.dispose()).ok).toBe(true);

    await writeFile(appPath, v2Bytes);
    const calls3: string[] = [];
    const s3 = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([
        createCountingLabProvider("ghidra", "12.2", calls3),
      ]),
      knowledgeConfig: { storeFactory: createSqliteProjectStoreFactory() },
    });
    expect(
      (
        await s3.open(appPath, {
          providerId: "ghidra",
          knowledgeProject: { dbPath, projectId: "proj-cache" },
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await s3.execute("procedure_pseudo_code", {
          procedure: "0x140001000",
        })
      ).ok,
    ).toBe(true);
    expect(calls3).toHaveLength(1);
    const annSha2 = s3.knowledgeAnnotations({ module_sha256: sha2 });
    const annSha1 = s3.knowledgeAnnotations({ module_sha256: sha1 });
    expect(annSha2.ok && annSha2.value).toHaveLength(0);
    expect(annSha1.ok && annSha1.value).toHaveLength(1);
    expect(s3.knowledgeEvidence(evId1).ok).toBe(true);
    expect((await s3.dispose()).ok).toBe(true);
  });
});

describe("M2.4 Scenario #2: Static cache integrity fail-closed", () => {
  it("fails closed when cached Evidence is missing or cached result_json is corrupted", async () => {
    const dir = await createTestTempDirectory("rea-m24-cache-corrupt-");
    const dbPath = join(dir, "corrupt.sqlite");
    const modSha = "a".repeat(64);
    const profileDigest = "b".repeat(64);
    const storeRes = await SqliteInvestigationProjectStore.open({
      dbPath,
      projectId: "proj-corrupt",
      reaPackageVersion: "7.0.0",
    });
    if (!storeRes.ok) throw storeRes.error;
    const store = storeRes.value;
    const ev = createEvidence(
      {
        path: "C:\\lab\\x.exe",
        sha256: modSha,
        format: "pe",
        architecture: "x86_64",
      },
      { id: "ghidra", name: "Ghidra", version: "12.2" },
      {
        predicateType: "rea.analysis",
        operation: "procedure_pseudo_code",
        parameters: { procedure: "0x1000" },
        rawResult: { pseudocode: "ok" },
        result: { pseudocode: "ok" },
        authority: "shipped-artifact",
        confidence: "observed",
        environment: null,
        limitations: [],
        relationshipCoverage: null,
        locations: [],
        evidenceLinks: [],
      },
    );
    expect(
      store.startSession({
        session_id: "s-1",
        started_at_utc: "2026-12-04T18:00:00.000Z",
        closed_at_utc: null,
        adapter: "mcp",
        target_sha256: modSha,
        provider_id: "ghidra",
        provider_version: "12.2",
        profile_digest: profileDigest,
        owner_pid: process.pid,
        owner_process_start_token: "native:x",
        lease_heartbeat_utc: "2026-12-04T18:00:00.000Z",
        lease_ttl_ms: 30_000,
        status: "active",
      }).ok,
    ).toBe(true);
    expect(store.recordEvidence(ev, "s-1", modSha).ok).toBe(true);
    const key = buildStaticCacheKey({
      module_sha256: modSha,
      provider_id: "ghidra",
      provider_version: "12.2",
      engine_version: "12.2",
      profile_digest: profileDigest,
      operation: "procedure_pseudo_code",
      parameters: { procedure: "0x1000" },
    });
    expect(
      store.putStaticProjectionCache({
        key,
        evidence_id: ev.evidence_id,
        result: { pseudocode: "tampered" },
        created_at_utc: "2026-12-04T18:00:00.000Z",
      }).ok,
    ).toBe(true);
    expect(lookupStaticProjectionCache(store, key).ok).toBe(false);
    expect(store.close().ok).toBe(true);

    const rawDb = new DatabaseSync(dbPath);
    rawDb
      .prepare("DELETE FROM evidence_records WHERE evidence_id = ?")
      .run(ev.evidence_id);
    rawDb.close();
    const reopened = await SqliteInvestigationProjectStore.open({
      dbPath,
      projectId: "proj-corrupt",
      reaPackageVersion: "7.0.0",
    });
    if (!reopened.ok) throw reopened.error;
    expect(lookupStaticProjectionCache(reopened.value, key).ok).toBe(false);
    expect(reopened.value.close().ok).toBe(true);
  });
});

const recordResolvedUnknown = (
  session: ReturnType<typeof composeKnowledgeBinarySession>,
  evId: string,
  question: string,
) => {
  const unk = session.recordUnknown({
    question,
    domain: "native",
    severity: "medium",
    supporting_evidence_ids: [evId],
    contradicting_evidence_ids: [],
    required_authority: "shipped-artifact",
    required_confidence: "observed",
    required_environment: null,
    recommended_probes: [],
    relationships: [],
  });
  if (!unk.ok) throw unk.error;
  expect(
    session.updateUnknown({
      unknown_id: unk.value.unknown_id,
      expected_revision: 1,
      status: "resolved",
      severity: "medium",
      supporting_evidence_ids: [evId],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
      resolution: {
        disposition: "verified",
        rationale: "Analyst verified",
        evidence_ids: [evId],
      },
    }).ok,
  ).toBe(true);
  return unk.value.unknown_id;
};

describe("M2.4 Scenario #3: Semantic verification matrix for verify_unknown_resolution", () => {
  it("enforces computational truth only for predicate_verified and rejects scope/entity mismatches and unverified attestations", async () => {
    const dir = await createTestTempDirectory("rea-m24-sem-");
    const exePath = join(dir, "a.exe");
    const otherSha = createHash("sha256")
      .update(buildFakePeBytes("other-bin"))
      .digest("hex");
    await writeFile(exePath, buildFakePeBytes("main-bin"));

    const session = composeKnowledgeBinarySession({
      registry: new AnalysisProviderRegistry([
        createCountingLabProvider("ghidra", "12.2", []),
      ]),
    });
    expect((await session.open(exePath, { providerId: "ghidra" })).ok).toBe(
      true,
    );
    const execRes = await session.execute("procedure_pseudo_code", {
      procedure: "0x140001000",
    });
    if (!execRes.ok) throw execRes.error;
    const unkId = recordResolvedUnknown(
      session,
      execRes.value.evidenceId!,
      "Decompile 0x140001000",
    );

    const legacy = session.verifyUnknownResolution(unkId);
    expect(legacy.ok && !legacy.value.truthVerified).toBe(true);

    const verified = session.verifyUnknownResolution(unkId, {
      predicate: {
        kind: "function_decompiled_or_disassembled",
        target_coordinate: "0x140001000",
      },
    });
    expect(verified.ok && verified.value.truthVerified).toBe(true);

    const entityMismatch = session.verifyUnknownResolution(unkId, {
      predicate: {
        kind: "function_decompiled_or_disassembled",
        target_coordinate: "0x140009999",
      },
    });
    expect(entityMismatch.ok && entityMismatch.value.truthVerified).toBe(false);

    const unsupported = session.verifyUnknownResolution(unkId, {
      predicate: { kind: "magic_llm_intuition" },
    });
    expect(unsupported.ok && unsupported.value.truthVerified).toBe(false);

    const foreignEv = createEvidence(
      {
        path: "C:\\lab\\b.exe",
        sha256: otherSha,
        format: "pe",
        architecture: "x86_64",
      },
      { id: "ghidra", name: "Ghidra", version: "12.2" },
      {
        predicateType: "rea.analysis",
        operation: "procedure_pseudo_code",
        parameters: { procedure: "0x140001000" },
        rawResult: { code: "x" },
        result: { code: "x" },
        authority: "shipped-artifact",
        confidence: "observed",
        environment: null,
        limitations: [],
        relationshipCoverage: null,
        locations: [{ kind: "address", address: "0x140001000" }],
        evidenceLinks: [],
      },
    );
    expect(session.recordEvidence(foreignEv).ok).toBe(true);
    const foreignUnkId = recordResolvedUnknown(
      session,
      foreignEv.evidence_id,
      "Foreign scope check",
    );
    const scopeCheck = session.verifyUnknownResolution(foreignUnkId, {
      predicate: {
        kind: "function_decompiled_or_disassembled",
        target_coordinate: "0x140001000",
      },
    });
    expect(
      scopeCheck.ok &&
        !scopeCheck.value.valid &&
        scopeCheck.value.semantic_binding.semantic_binding_status,
    ).toBe("scope_mismatch");
    expect((await session.dispose()).ok).toBe(true);
  });
});

describe("M2.4 Scenario #4: Graph pagination", () => {
  it("paginates cross-page edges, enforces query_fingerprint & graph_revision, and rejects stale/mismatched cursors", async () => {
    const dir = await createTestTempDirectory("rea-m24-graph-");
    const dbPath = join(dir, "graph.sqlite");
    const manager = createKnowledgeClientSessionManager("mcp");
    const conn = {};
    const opened = await manager.openForConnection(conn, {
      dbPath,
      projectId: "proj-graph",
    });
    if (!opened.ok) throw opened.error;

    const storeRes = await SqliteInvestigationProjectStore.open({
      dbPath,
      projectId: "proj-graph",
      reaPackageVersion: "7.0.0",
    });
    if (!storeRes.ok) throw storeRes.error;
    const store = storeRes.value;
    const modSha = "c".repeat(64);
    const n1 = createKnowledgeGraphNodeId("Function", "fn1");
    const n2 = createKnowledgeGraphNodeId("Function", "fn2");
    const n3 = createKnowledgeGraphNodeId("Function", "fn3");
    const e12 = createKnowledgeGraphEdgeId({
      source_node_id: n1,
      target_node_id: n2,
      edge_type: "static_calls",
      epistemic_tier: "observed_fact",
    });
    expect(
      store.upsertGraphProjection({
        nodes: [n1, n2, n3].map((node_id, idx) => ({
          node_id,
          node_type: "Function",
          module_sha256: modSha,
          rva_or_offset: `0x${String(idx + 1)}000`,
          label: `fn${String(idx + 1)}`,
          epistemic_tier: "observed_fact",
          attributes: {},
          provenance_evidence_ids: [],
        })),
        edges: [
          {
            edge_id: e12,
            source_node_id: n1,
            target_node_id: n2,
            edge_type: "static_calls",
            epistemic_tier: "observed_fact",
            confidence: "observed",
            weight_or_count: 1,
            provenance_evidence_ids: [],
            session_id: opened.value.session_id,
          },
        ],
      }).ok,
    ).toBe(true);

    const allNodes: string[] = [];
    const allEdges: string[] = [];
    let cursor = undefined;
    let firstCursor = undefined;
    for (let i = 0; i < 10; i++) {
      const page = manager.queryGraphForConnection(
        conn,
        { module_sha256: modSha },
        { detail: "summary", budgetBytes: 850, ...(cursor ? { cursor } : {}) },
      );
      if (!page.ok) throw page.error;
      if (i === 0) firstCursor = page.value.next_cursor;
      for (const n of page.value.nodes) allNodes.push(n.node_id);
      for (const e of page.value.edges) allEdges.push(e.edge_id);
      if (page.value.next_cursor === null) break;
      cursor = page.value.next_cursor;
    }
    expect(new Set(allNodes).size).toBe(3);
    expect(allEdges).toContain(e12);

    expect(
      manager.queryGraphForConnection(
        conn,
        { module_sha256: modSha, node_type: "Module" },
        { detail: "summary", budgetBytes: 850, cursor: firstCursor! },
      ).ok,
    ).toBe(false);

    const n4 = createKnowledgeGraphNodeId("Function", "fn4");
    expect(
      store.upsertGraphProjection({
        nodes: [
          {
            node_id: n4,
            node_type: "Function",
            module_sha256: modSha,
            rva_or_offset: "0x4000",
            label: "fn4",
            epistemic_tier: "observed_fact",
            attributes: {},
            provenance_evidence_ids: [],
          },
        ],
        edges: [],
      }).ok,
    ).toBe(true);
    expect(
      manager.queryGraphForConnection(
        conn,
        { module_sha256: modSha },
        { detail: "summary", budgetBytes: 850, cursor: firstCursor! },
      ).ok,
    ).toBe(false);

    const tooSmall = manager.queryGraphForConnection(
      conn,
      { module_sha256: modSha },
      { detail: "summary", budgetBytes: 50 },
    );
    expect(tooSmall.ok && tooSmall.value.budget_exceeded).toBe(true);

    expect(store.close().ok).toBe(true);
    manager.disconnectConnection(conn);
  });
});

describe("M2.4 Scenario #5: Archive conflict rollback", () => {
  it("rejects duplicate IDs with different non-identifier fields on archive import with full rollback", async () => {
    const dir = await createTestTempDirectory("rea-m24-import-conflict-");
    const dbPath = join(dir, "import.sqlite");
    const manager = createKnowledgeClientSessionManager("mcp");
    const conn = {};
    const opened = await manager.openForConnection(conn, {
      dbPath,
      projectId: "proj-imp",
    });
    if (!opened.ok) throw opened.error;

    const modSha = "d".repeat(64);
    const storeRes = await SqliteInvestigationProjectStore.open({
      dbPath,
      projectId: "proj-imp",
      reaPackageVersion: "7.0.0",
    });
    if (!storeRes.ok) throw storeRes.error;
    const store = storeRes.value;
    expect(
      store.upsertModule(
        {
          module_sha256: modSha,
          role: "main_executable",
          name: "orig.exe",
          format: "pe",
          architecture: "x86_64",
          declared_image_base: "0x140000000",
          size_of_image: 0x4000,
        },
        opened.value.session_id,
      ).ok,
    ).toBe(true);
    const exported = store.exportProjectArchive("2026-12-04T18:00:00.000Z");
    if (!exported.ok) throw exported.error;

    expect(store.importProjectArchive(exported.value).ok).toBe(true);

    const conflictingArchive = createProjectArchive({
      rea_package_version: exported.value.rea_package_version,
      exported_at_utc: exported.value.exported_at_utc,
      project_meta: exported.value.project_meta,
      evidence_bundle: exported.value.evidence_bundle,
      sessions: exported.value.sessions,
      modules: [
        {
          ...exported.value.modules[0]!,
          size_of_image: 0x9000,
        },
      ],
      module_instances: exported.value.module_instances,
      hypotheses: exported.value.hypotheses,
      hypothesis_revisions: exported.value.hypothesis_revisions,
      experiments: exported.value.experiments,
      portable_annotations: exported.value.portable_annotations,
      portable_annotation_revisions:
        exported.value.portable_annotation_revisions,
      unknown_resolution_bindings: exported.value.unknown_resolution_bindings,
      graph_nodes: exported.value.graph_nodes,
      graph_edges: exported.value.graph_edges,
    });
    expect(store.importProjectArchive(conflictingArchive).ok).toBe(false);
    const reExported = store.exportProjectArchive("2026-12-04T18:00:01.000Z");
    expect(reExported.ok && reExported.value.modules[0]!.size_of_image).toBe(
      0x4000,
    );

    expect(store.close().ok).toBe(true);
    manager.disconnectConnection(conn);
  });
});
