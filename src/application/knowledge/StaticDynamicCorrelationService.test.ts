import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { KnowledgeClientSessionManager } from "./KnowledgeClientSessionManager.js";
import {
  correlateModuleObservations,
  MAX_CORRELATION_EXAMINED_RECORDS,
} from "./StaticDynamicCorrelationService.js";
import {
  AnalysisInputError,
  AnalysisResourceConstraintError,
} from "../../domain/analysisErrorCore.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  createModuleInstance,
  moduleIdentitySchema,
  type ModuleIdentity,
  type ModuleInstance,
} from "../../domain/knowledge/moduleCoordinates.js";
import type {
  ProjectMeta,
  SessionRecord,
} from "../../domain/knowledge/projectArchive.js";
import { err, ok } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const APP_SHA = sha("app.exe");
const DLL_SHA = sha("helper.dll");

const makeStaticModule = (
  moduleSha = APP_SHA,
  name = "app.exe",
  withSections = true,
): ModuleIdentity =>
  moduleIdentitySchema.parse({
    module_sha256: moduleSha,
    role: "main_executable",
    name,
    format: "pe",
    architecture: "x86_64",
    declared_image_base: "0x140000000",
    size_of_image: 0x10000,
    ...(withSections
      ? {
          sections: [
            {
              name: ".text",
              virtual_address: "0x1000",
              virtual_size: 0x2000,
              pointer_to_raw_data: 0x400,
              size_of_raw_data: 0x2000,
            },
          ],
        }
      : {}),
  });

const makeInstance = (overrides: {
  readonly module_sha256?: string;
  readonly session_id?: string;
  readonly pid?: number;
  readonly base_address?: string;
  readonly load_sequence?: number | null;
  readonly lifecycle_state?:
    | "loaded"
    | "unloaded"
    | "session_ended"
    | "unknown";
  readonly unloaded_at_monotonic_ms?: number | null;
}): ModuleInstance => {
  const res = createModuleInstance({
    module_sha256: overrides.module_sha256 ?? APP_SHA,
    session_id: overrides.session_id ?? "sess-1",
    pid: overrides.pid ?? 4242,
    base_address: overrides.base_address ?? "0x7ff700000000",
    mapped_size: 0x10000,
    load_sequence: overrides.load_sequence ?? 0,
    loaded_at_monotonic_ms: 100,
    unloaded_at_monotonic_ms: overrides.unloaded_at_monotonic_ms ?? null,
    lifecycle_state: overrides.lifecycle_state ?? "loaded",
    hash_status: "computed",
  });
  if (!res.ok) throw new Error(res.error);
  return res.value;
};

const makeEvidence = (options: {
  readonly address: string;
  readonly pid?: number;
  readonly modules?: readonly Record<string, unknown>[];
  readonly fileSubjectSha?: string | null;
  readonly op?: string;
}): Evidence =>
  createEvidence(
    options.fileSubjectSha === null
      ? {
          kind: "process",
          pid: options.pid ?? 4242,
          start_time: "2026-12-07T00:00:00Z",
          executable_sha256: APP_SHA,
        }
      : {
          path: "C:\\targets\\app.exe",
          format: "pe",
          sha256: options.fileSubjectSha ?? APP_SHA,
          architecture: "x86_64",
        },
    { id: "frida", name: "Frida", version: "16.0.0" },
    {
      predicateType: "rea.dynamic.hook",
      operation: options.op ?? "hook_hit",
      parameters: {},
      result: { pid: options.pid ?? 4242 },
      rawResult: {
        dynamic_provenance: {
          provider_id: "frida",
          provider_session_id: "frida-1",
          ...(options.pid === undefined ? {} : { pid: options.pid }),
          modules: options.modules ?? [],
        },
      },
      confidence: "observed",
      authority: "controlled-replay",
      environment: null,
      limitations: [],
      locations: [{ kind: "address", address: options.address }],
      evidenceLinks: [],
    },
  );

interface FakeEvidenceRow {
  readonly evidence: Evidence;
  readonly session_id: string;
  readonly module_sha256: string | null;
}

class FakeCorrelationStore {
  projectId: string;
  graphRevision = 1;
  sessions: SessionRecord[] = [];
  modules: ModuleIdentity[] = [];
  instances: ModuleInstance[] = [];
  evidences: FakeEvidenceRow[] = [];
  listEvidenceCalls: Array<{ module_sha256?: string; session_id?: string }> =
    [];

  constructor(projectId = "proj-1") {
    this.projectId = projectId;
  }

  asPort(): InvestigationProjectStorePort {
    const notUsed = () => {
      throw new Error("Not used in Grupo 2 correlation service tests");
    };
    return {
      projectMeta: () =>
        ok({
          schema_version: 1,
          project_id: this.projectId,
          created_at_monotonic_ms: 0,
          created_at_utc: "2026-12-07T00:00:00Z",
          primary_target_sha256: null,
          rea_package_version: "7.0.0",
          notes: null,
        } satisfies ProjectMeta),
      close: () => ok(undefined),
      startSession: (s) => {
        this.sessions.push(s);
        return ok(s);
      },
      heartbeatSession: () => ok(undefined),
      closeSession: () => ok(undefined),
      reconcileStaleSessions: () =>
        ok({ reconciled_session_ids: [], active_session_ids: [] }),
      listSessions: () => ok(this.sessions),
      upsertModule: (m) => {
        const idx = this.modules.findIndex(
          (x) => x.module_sha256 === m.module_sha256,
        );
        if (idx >= 0) this.modules[idx] = m;
        else this.modules.push(m);
        return ok(undefined);
      },
      listModules: (filters) =>
        ok(
          filters?.module_sha256 === undefined
            ? this.modules
            : this.modules.filter(
                (m) => m.module_sha256 === filters.module_sha256,
              ),
        ),
      recordModuleInstance: (inst) => {
        const idx = this.instances.findIndex(
          (x) => x.instance_id === inst.instance_id,
        );
        if (idx >= 0) this.instances[idx] = inst;
        else this.instances.push(inst);
        return ok(undefined);
      },
      listModuleInstances: (filters) =>
        ok(
          this.instances.filter((inst) => {
            if (
              filters?.session_id !== undefined &&
              inst.session_id !== filters.session_id
            )
              return false;
            if (
              filters?.module_sha256 !== undefined &&
              inst.module_sha256 !== filters.module_sha256
            )
              return false;
            if (filters?.pid !== undefined && inst.pid !== filters.pid)
              return false;
            return true;
          }),
        ),
      recordEvidence: (ev, sessionId, moduleSha = null) => {
        this.evidences.push({
          evidence: ev,
          session_id: sessionId,
          module_sha256: moduleSha,
        });
        return ok("added");
      },
      getEvidence: (evidenceId) =>
        ok(
          this.evidences.find((r) => r.evidence.evidence_id === evidenceId)
            ?.evidence,
        ),
      listEvidence: (filters) => {
        this.listEvidenceCalls.push({ ...filters });
        return ok(
          this.evidences
            .filter((r) => {
              if (
                filters?.module_sha256 !== undefined &&
                r.module_sha256 !== filters.module_sha256
              )
                return false;
              if (
                filters?.session_id !== undefined &&
                r.session_id !== filters.session_id
              )
                return false;
              if (
                filters?.operation !== undefined &&
                r.evidence.operation !== filters.operation
              )
                return false;
              return true;
            })
            .map((r) => r.evidence),
        );
      },
      appendUnknownRevision: notUsed,
      getUnknownHead: notUsed,
      listUnknowns: notUsed,
      getUnknownBinding: notUsed,
      saveHypothesisRevision: notUsed,
      getHypothesis: notUsed,
      listHypotheses: notUsed,
      listHypothesisRevisions: notUsed,
      saveExperiment: notUsed,
      getExperiment: notUsed,
      listExperiments: notUsed,
      savePortableAnnotationRevision: notUsed,
      listPortableAnnotations: notUsed,
      listPortableAnnotationRevisions: notUsed,
      upsertGraphProjection: notUsed,
      queryGraph: () =>
        ok({
          nodes: [],
          edges: [],
          total_nodes: 0,
          total_edges: 0,
          graph_revision: this.graphRevision,
        }),
      getStaticProjectionCache: notUsed,
      putStaticProjectionCache: notUsed,
      exportEvidenceBundle: notUsed,
      importEvidenceBundle: notUsed,
      exportProjectArchive: notUsed,
      importProjectArchive: notUsed,
    };
  }
}

describe("StaticDynamicCorrelationService (Grupo 2)", () => {
  it("requires at least one selector and forbids global scans", () => {
    const store = new FakeCorrelationStore();
    const res = correlateModuleObservations(store.asPort(), {});
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toBeInstanceOf(AnalysisInputError);
    }
    expect(store.listEvidenceCalls).toHaveLength(0);
  });

  it("supports targeted lookup by evidence_id without scanning unrelated sessions", () => {
    const store = new FakeCorrelationStore();
    store.sessions.push({
      session_id: "sess-1",
      target_sha256: APP_SHA,
      provider_id: "frida",
      provider_version: "16.0.0",
      profile_digest: sha("profile-1"),
      adapter: "mcp",
      owner_pid: 100,
      owner_process_start_token: "tok-1",
      lease_heartbeat_utc: "2026-12-07T00:00:00Z",
      lease_ttl_ms: 60_000,
      started_at_utc: "2026-12-07T00:00:00Z",
      closed_at_utc: null,
      status: "active",
    });
    store.modules.push(makeStaticModule(APP_SHA));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    const ev = makeEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    store.evidences.push({
      evidence: ev,
      session_id: "sess-1",
      module_sha256: APP_SHA,
    });

    const res = correlateModuleObservations(store.asPort(), {
      evidence_id: ev.evidence_id,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.total_correlations).toBe(1);
      expect(res.value.correlations[0]?.status).toBe("confirmed");
      expect(res.value.correlations[0]?.coordinate.rva).toBe("0x1234");
    }
  });

  it("discovers sessions via ModuleInstances when querying by module_sha256 and includes NULL module_sha256 evidence", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(makeStaticModule(APP_SHA));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    const unlinkedEv = makeEvidence({
      address: "0x7ff700001200",
      pid: 4242,
      fileSubjectSha: null,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "disk_file_verified_only",
          disk_file_sha256: APP_SHA,
        },
      ],
    });
    store.evidences.push({
      evidence: unlinkedEv,
      session_id: "sess-1",
      module_sha256: null,
    });

    const res = correlateModuleObservations(store.asPort(), {
      module_sha256: APP_SHA,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.total_correlations).toBe(1);
      expect(res.value.correlations[0]?.status).toBe("probable");
      expect(res.value.counts_by_status.probable).toBe(1);
    }
    // Never issued an unbounded empty filter scan
    expect(
      store.listEvidenceCalls.every(
        (c) => c.session_id !== undefined || c.module_sha256 !== undefined,
      ),
    ).toBe(true);
  });

  it("preserves all four epistemic states and computes counts_by_status over the full filtered examined set", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(
      makeStaticModule(APP_SHA),
      makeStaticModule(DLL_SHA, "helper.dll"),
    );
    const inst = makeInstance({
      module_sha256: APP_SHA,
      session_id: "sess-1",
      pid: 4242,
    });
    store.instances.push(inst);

    const evConfirmed = makeEvidence({
      address: "0x7ff700001100",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const evProbable = makeEvidence({
      address: "0x7ff800001100",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff800000000",
          mapped_size: 0x10000,
          identity_status: "disk_file_verified_only",
          disk_file_sha256: DLL_SHA,
        },
      ],
    });
    const evAmbiguous = makeEvidence({
      address: "0x7ff700001500",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
        {
          base_address: "0x7ff700001000",
          mapped_size: 0x5000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: DLL_SHA,
        },
      ],
    });
    const evUnresolved = makeEvidence({
      address: "0x7ff900001000",
      pid: 4242,
      modules: [],
    });

    for (const ev of [evConfirmed, evProbable, evAmbiguous, evUnresolved]) {
      store.evidences.push({
        evidence: ev,
        session_id: "sess-1",
        module_sha256: null,
      });
    }

    const page1 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 2,
      detail: "complete",
    });
    expect(page1.ok).toBe(true);
    if (!page1.ok) return;
    expect(page1.value.correlations).toHaveLength(2);
    expect(page1.value.total_correlations).toBe(4);
    expect(page1.value.counts_by_status).toEqual({
      confirmed: 1,
      probable: 1,
      ambiguous: 1,
      unresolved: 1,
    });
    expect(page1.value.next_cursor).not.toBeNull();

    const page2 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 2,
      detail: "complete",
      cursor: page1.value.next_cursor!,
    });
    expect(page2.ok).toBe(true);
    if (!page2.ok) return;
    expect(page2.value.correlations).toHaveLength(2);
    expect(page2.value.next_cursor).toBeNull();
    const allIds = [
      ...page1.value.correlations.map((c) => c.correlation_id),
      ...page2.value.correlations.map((c) => c.correlation_id),
    ];
    expect(new Set(allIds).size).toBe(4);
  });

  it("caps examined records at maxExaminedRecords (<= 2000) and signals truncation", () => {
    const store = new FakeCorrelationStore();
    for (let i = 0; i < 6; i++) {
      store.evidences.push({
        evidence: makeEvidence({
          address: `0x7ff70000${(0x1000 + i * 4).toString(16)}`,
          pid: 4242,
          modules: [],
        }),
        session_id: "sess-1",
        module_sha256: null,
      });
    }

    expect(MAX_CORRELATION_EXAMINED_RECORDS).toBe(2_000);
    const res = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      maxExaminedRecords: 3,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.examined_evidence_count).toBe(3);
      expect(res.value.truncated_by_scan_limit).toBe(true);
      expect(res.value.scan_limit_note).toContain("maxExaminedRecords=3");
    }
  });

  it("invalidates cursor via snapshot_fingerprint when relevant data changes even with identical IDs and graph_revision", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(makeStaticModule(APP_SHA, "app.exe", false));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    for (let i = 0; i < 3; i++) {
      store.evidences.push({
        evidence: makeEvidence({
          address: `0x7ff7000010${i}0`,
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: APP_SHA,
      });
    }

    const page1 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
    });
    expect(page1.ok).toBe(true);
    if (!page1.ok || page1.value.next_cursor === null) return;

    // Mutate ModuleIdentity.sections WITHOUT changing module_sha256 or graph_revision
    store.modules[0] = makeStaticModule(APP_SHA, "app.exe", true);

    const stale = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
      cursor: page1.value.next_cursor,
    });
    expect(stale.ok).toBe(false);
    if (!stale.ok) {
      expect(stale.error).toBeInstanceOf(AnalysisInputError);
      expect((stale.error as AnalysisInputError).issues[0]?.message).toContain(
        "CorrelationSnapshotStaleError",
      );
    }
  });

  it("enforces budget_bytes, falls back to minimal item when needed, and returns AnalysisResourceConstraintError when even minimal item cannot fit", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(makeStaticModule(APP_SHA));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    for (let i = 0; i < 3; i++) {
      store.evidences.push({
        evidence: makeEvidence({
          address: `0x7ff7000010${i}0`,
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: APP_SHA,
      });
    }

    const fullSingle = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
      detail: "complete",
    });
    expect(fullSingle.ok).toBe(true);
    if (!fullSingle.ok) return;

    // Budget smaller than full complete item, but enough for minimal item fallback
    const tightBudget = fullSingle.value.serialized_bytes - 20;
    const minimalFallback = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 3,
      detail: "complete",
      budgetBytes: tightBudget,
    });
    expect(minimalFallback.ok).toBe(true);
    if (minimalFallback.ok) {
      expect(minimalFallback.value.correlations).toHaveLength(1);
      expect(minimalFallback.value.serialized_bytes).toBeLessThanOrEqual(
        tightBudget,
      );
      expect(minimalFallback.value.next_cursor?.offset).toBe(1);
    }

    // Impossibly small budget -> controlled AnalysisResourceConstraintError
    const impossible = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
      budgetBytes: 50,
    });
    expect(impossible.ok).toBe(false);
    if (!impossible.ok) {
      expect(impossible.error).toBeInstanceOf(AnalysisResourceConstraintError);
      const rc = impossible.error as AnalysisResourceConstraintError;
      expect(rc.reportedLimits?.setting_id).toBe(
        "delivery.agent_result_budget_bytes",
      );
    }
  });

  it("isolates projects and sessions across KnowledgeClientSessionManager connections", async () => {
    const storeA = new FakeCorrelationStore("proj-A");
    const storeB = new FakeCorrelationStore("proj-B");
    storeA.modules.push(makeStaticModule(APP_SHA));
    storeA.instances.push(makeInstance({ session_id: "sess-A", pid: 100 }));
    storeA.evidences.push({
      evidence: makeEvidence({
        address: "0x7ff700001200",
        pid: 100,
        modules: [
          {
            base_address: "0x7ff700000000",
            mapped_size: 0x10000,
            identity_status: "verified_loaded_module",
            verified_module_sha256: APP_SHA,
          },
        ],
      }),
      session_id: "sess-A",
      module_sha256: APP_SHA,
    });

    const manager = new KnowledgeClientSessionManager(async (opts) => {
      const store = opts.dbPath.includes("A") ? storeA : storeB;
      return ok(store.asPort());
    }, "mcp");

    const connA = {};
    const connB = {};
    const openA = await manager.openForConnection(connA, {
      dbPath: "C:\\projA.sqlite",
    });
    const openB = await manager.openForConnection(connB, {
      dbPath: "C:\\projB.sqlite",
    });
    expect(openA.ok).toBe(true);
    expect(openB.ok).toBe(true);
    if (!openA.ok || !openB.ok) return;

    // Force session_id of storeA evidence to match openA's session_id
    storeA.instances[0] = makeInstance({
      session_id: openA.value.session_id,
      pid: 100,
    });
    storeA.evidences[0] = {
      ...storeA.evidences[0]!,
      session_id: openA.value.session_id,
    };

    const resA = manager.correlateModuleObservationsForConnection(connA, {
      session_id: openA.value.session_id,
    });
    const resB = manager.correlateModuleObservationsForConnection(connB, {
      session_id: openA.value.session_id,
    });
    expect(resA.ok).toBe(true);
    expect(resB.ok).toBe(true);
    if (resA.ok && resB.ok) {
      expect(resA.value.total_correlations).toBe(1);
      expect(resB.value.total_correlations).toBe(0);
    }
  });

  it("scopes by instance_id and session_id while excluding unrelated instances and sessions", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(
      makeStaticModule(APP_SHA),
      makeStaticModule(DLL_SHA, "helper.dll"),
    );
    const inst1 = makeInstance({
      module_sha256: APP_SHA,
      session_id: "sess-1",
      pid: 4242,
      base_address: "0x7ff700000000",
    });
    const inst2 = makeInstance({
      module_sha256: DLL_SHA,
      session_id: "sess-1",
      pid: 4242,
      base_address: "0x7ff800000000",
    });
    const instOtherSession = makeInstance({
      module_sha256: APP_SHA,
      session_id: "sess-2",
      pid: 5555,
      base_address: "0x7ff700000000",
    });
    store.instances.push(inst1, inst2, instOtherSession);

    store.evidences.push(
      {
        evidence: makeEvidence({
          address: "0x7ff700001200",
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: APP_SHA,
      },
      {
        evidence: makeEvidence({
          address: "0x7ff800001300",
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff800000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: DLL_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: DLL_SHA,
      },
      {
        evidence: makeEvidence({
          address: "0x7ff700001400",
          pid: 5555,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-2",
        module_sha256: APP_SHA,
      },
    );

    const byInst = correlateModuleObservations(store.asPort(), {
      instance_id: inst1.instance_id,
    });
    expect(byInst.ok).toBe(true);
    if (byInst.ok) {
      expect(byInst.value.total_correlations).toBe(1);
      expect(byInst.value.correlations[0]?.coordinate.instance_id).toBe(
        inst1.instance_id,
      );
      expect(byInst.value.correlations[0]?.session_id).toBe("sess-1");
    }

    const bySess = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
    });
    expect(bySess.ok).toBe(true);
    if (bySess.ok) {
      expect(bySess.value.total_correlations).toBe(2);
      expect(
        bySess.value.correlations.every((c) => c.session_id === "sess-1"),
      ).toBe(true);
    }
  });

  it("produces deterministic ordering regardless of evidence insertion order", () => {
    const storeA = new FakeCorrelationStore();
    const storeB = new FakeCorrelationStore();
    for (const s of [storeA, storeB]) {
      s.modules.push(makeStaticModule(APP_SHA));
      s.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    }
    const ev1 = makeEvidence({
      address: "0x7ff700001200",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const ev2 = makeEvidence({
      address: "0x7ff700001100",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const ev3 = makeEvidence({
      address: "0x7ff900001000",
      pid: 4242,
      modules: [],
    });

    storeA.evidences.push(
      { evidence: ev1, session_id: "sess-1", module_sha256: APP_SHA },
      { evidence: ev2, session_id: "sess-1", module_sha256: APP_SHA },
      { evidence: ev3, session_id: "sess-1", module_sha256: null },
    );
    storeB.evidences.push(
      { evidence: ev3, session_id: "sess-1", module_sha256: null },
      { evidence: ev1, session_id: "sess-1", module_sha256: APP_SHA },
      { evidence: ev2, session_id: "sess-1", module_sha256: APP_SHA },
    );

    const resA = correlateModuleObservations(storeA.asPort(), {
      session_id: "sess-1",
    });
    const resB = correlateModuleObservations(storeB.asPort(), {
      session_id: "sess-1",
    });
    expect(resA.ok).toBe(true);
    expect(resB.ok).toBe(true);
    if (resA.ok && resB.ok) {
      expect(resA.value.correlations).toEqual(resB.value.correlations);
      expect(resA.value.correlations.map((c) => c.coordinate.rva)).toEqual([
        "0x1100",
        "0x1200",
        null,
      ]);
    }
  });

  it("rejects cursor when query_fingerprint or graph_revision diverges", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(makeStaticModule(APP_SHA));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    for (let i = 0; i < 2; i++) {
      store.evidences.push({
        evidence: makeEvidence({
          address: `0x7ff7000010${i}0`,
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: APP_SHA,
      });
    }

    const page1 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
    });
    expect(page1.ok).toBe(true);
    if (!page1.ok || page1.value.next_cursor === null) return;

    // Divergent query_fingerprint (changed filter)
    const wrongQuery = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      status: "confirmed",
      limit: 1,
      cursor: page1.value.next_cursor,
    });
    expect(wrongQuery.ok).toBe(false);
    if (!wrongQuery.ok) {
      expect(wrongQuery.error).toBeInstanceOf(AnalysisInputError);
      expect(
        (wrongQuery.error as AnalysisInputError).issues[0]?.message,
      ).toContain("CorrelationCursorMismatchError");
    }

    // Divergent graph_revision
    store.graphRevision += 1;
    const wrongRevision = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 1,
      cursor: page1.value.next_cursor,
    });
    expect(wrongRevision.ok).toBe(false);
    if (!wrongRevision.ok) {
      expect(wrongRevision.error).toBeInstanceOf(AnalysisInputError);
      expect(
        (wrongRevision.error as AnalysisInputError).issues[0]?.message,
      ).toContain("CorrelationSnapshotStaleError");
    }
  });

  it("advances cursor monotonically when budget stops before the next item without duplication or omission", () => {
    const store = new FakeCorrelationStore();
    store.modules.push(makeStaticModule(APP_SHA));
    store.instances.push(makeInstance({ session_id: "sess-1", pid: 4242 }));
    for (let i = 0; i < 3; i++) {
      store.evidences.push({
        evidence: makeEvidence({
          address: `0x7ff7000010${i}0`,
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        session_id: "sess-1",
        module_sha256: APP_SHA,
      });
    }

    const twoItems = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 2,
      detail: "summary",
    });
    expect(twoItems.ok).toBe(true);
    if (!twoItems.ok) return;

    // Budget allows 2 items, but not 3 (even though limit=10)
    const budgetForTwo = twoItems.value.serialized_bytes + 10;
    const page1 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 10,
      detail: "summary",
      budgetBytes: budgetForTwo,
    });
    expect(page1.ok).toBe(true);
    if (!page1.ok) return;
    expect(page1.value.correlations).toHaveLength(2);
    expect(page1.value.serialized_bytes).toBeLessThanOrEqual(budgetForTwo);
    expect(page1.value.next_cursor?.offset).toBe(2);

    const page2 = correlateModuleObservations(store.asPort(), {
      session_id: "sess-1",
      limit: 10,
      detail: "summary",
      budgetBytes: budgetForTwo,
      cursor: page1.value.next_cursor!,
    });
    expect(page2.ok).toBe(true);
    if (!page2.ok) return;
    expect(page2.value.correlations).toHaveLength(1);
    expect(page2.value.next_cursor).toBeNull();

    const ids = [
      ...page1.value.correlations.map((c) => c.correlation_id),
      ...page2.value.correlations.map((c) => c.correlation_id),
    ];
    expect(new Set(ids).size).toBe(3);
  });
});
