import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { z } from "zod";
import { KnowledgeClientSessionManager } from "../application/knowledge/KnowledgeClientSessionManager.js";
import { correlateModuleObservationsInputSchema } from "../contracts/knowledgeToolContracts.js";
import { createEvidence, type Evidence } from "../domain/evidence.js";
import {
  createModuleInstance,
  moduleIdentitySchema,
  type ModuleIdentity,
  type ModuleInstance,
} from "../domain/knowledge/moduleCoordinates.js";
import type {
  ProjectMeta,
  SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import { ok } from "../domain/result.js";
import type { InvestigationProjectStorePort } from "../ports/InvestigationProjectStorePort.js";
import type { ContractToolBindings } from "./contractToolBindings.js";
import type { ValueToolRequest } from "./contractToolHandler.js";
import { createKnowledgeServiceBindings } from "./knowledgeToolBindings.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const APP_SHA = sha("app.exe");

const makeStaticModule = (moduleSha = APP_SHA): ModuleIdentity =>
  moduleIdentitySchema.parse({
    module_sha256: moduleSha,
    role: "main_executable",
    name: "app.exe",
    format: "pe",
    architecture: "x86_64",
    declared_image_base: "0x140000000",
    size_of_image: 0x10000,
  });

const makeInstance = (sessionId: string): ModuleInstance => {
  const res = createModuleInstance({
    module_sha256: APP_SHA,
    session_id: sessionId,
    pid: 4242,
    base_address: "0x7ff700000000",
    mapped_size: 0x10000,
    load_sequence: 0,
    loaded_at_monotonic_ms: 100,
    unloaded_at_monotonic_ms: null,
    lifecycle_state: "loaded",
    hash_status: "computed",
  });
  if (!res.ok) throw new Error(res.error);
  return res.value;
};

const makeEvidence = (address: string): Evidence =>
  createEvidence(
    {
      path: "C:\\targets\\app.exe",
      format: "pe",
      sha256: APP_SHA,
      architecture: "x86_64",
    },
    { id: "frida", name: "Frida", version: "16.0.0" },
    {
      predicateType: "rea.dynamic.hook",
      operation: "hook_hit",
      parameters: {},
      result: { pid: 4242 },
      rawResult: {
        dynamic_provenance: {
          provider_id: "frida",
          provider_session_id: "frida-1",
          pid: 4242,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        },
      },
      confidence: "observed",
      authority: "controlled-replay",
      environment: null,
      limitations: [],
      locations: [{ kind: "address", address }],
      evidenceLinks: [],
    },
  );

const makeFakeStore = (
  projectId: string,
  initialModules: ModuleIdentity[] = [],
  initialInstances: ModuleInstance[] = [],
  initialEvidences: Array<{
    evidence: Evidence;
    session_id: string;
    module_sha256: string | null;
  }> = [],
): InvestigationProjectStorePort => {
  const sessions: SessionRecord[] = [];
  const notUsed = () => {
    throw new Error("Not used");
  };
  return {
    projectMeta: () =>
      ok({
        schema_version: 1,
        project_id: projectId,
        created_at_monotonic_ms: 0,
        created_at_utc: "2026-12-07T00:00:00Z",
        primary_target_sha256: null,
        rea_package_version: "7.0.0",
        notes: null,
      } satisfies ProjectMeta),
    close: () => ok(undefined),
    startSession: (s) => {
      sessions.push(s);
      return ok(s);
    },
    heartbeatSession: () => ok(undefined),
    closeSession: () => ok(undefined),
    reconcileStaleSessions: () =>
      ok({ reconciled_session_ids: [], active_session_ids: [] }),
    listSessions: () => ok(sessions),
    upsertModule: () => ok(undefined),
    listModules: () => ok(initialModules),
    recordModuleInstance: () => ok(undefined),
    listModuleInstances: (f) =>
      ok(
        initialInstances.filter(
          (i) => f?.session_id === undefined || i.session_id === f.session_id,
        ),
      ),
    recordEvidence: () => ok("added"),
    getEvidence: (id) =>
      ok(initialEvidences.find((e) => e.evidence.evidence_id === id)?.evidence),
    listEvidence: (f) =>
      ok(
        initialEvidences
          .filter(
            (e) =>
              (f?.session_id === undefined || e.session_id === f.session_id) &&
              (f?.module_sha256 === undefined ||
                e.module_sha256 === f.module_sha256),
          )
          .map((e) => e.evidence),
      ),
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
        graph_revision: 1,
      }),
    getStaticProjectionCache: notUsed,
    putStaticProjectionCache: notUsed,
    exportEvidenceBundle: notUsed,
    importEvidenceBundle: notUsed,
    exportProjectArchive: notUsed,
    importProjectArchive: notUsed,
  };
};

type CorrelateToolInput = z.input<
  typeof correlateModuleObservationsInputSchema
>;

const callCorrelate = (
  bindings: ContractToolBindings,
  input: CorrelateToolInput,
) => {
  const binding = bindings.correlate_module_observations;
  if (binding?.value === undefined) {
    throw new Error("correlate_module_observations value binding missing");
  }
  const request: ValueToolRequest = {
    signal: new AbortController().signal,
    progress: {
      report: async () => {},
    } as ValueToolRequest["progress"],
    context: {} as ValueToolRequest["context"],
  };
  return binding.value(input, request);
};

describe("knowledgeToolBindings correlate_module_observations (Grupo 3)", () => {
  it("enforces connection authorization and isolates projects across connections", async () => {
    const evidencesA: Array<{
      evidence: Evidence;
      session_id: string;
      module_sha256: string | null;
    }> = [];
    const instancesA: ModuleInstance[] = [];
    const storeA = makeFakeStore(
      "proj-A",
      [makeStaticModule()],
      instancesA,
      evidencesA,
    );
    const storeB = makeFakeStore("proj-B", [], [], []);

    const manager = new KnowledgeClientSessionManager(
      async (opts) => ok(opts.dbPath.includes("A") ? storeA : storeB),
      "mcp",
    );
    const connA = {};
    const connB = {};
    const bindingsA = createKnowledgeServiceBindings({
      manager,
      connectionRef: connA,
    });
    const bindingsB = createKnowledgeServiceBindings({
      manager,
      connectionRef: connB,
    });

    // Unopened connection is denied
    const denied = await callCorrelate(bindingsA, {
      session_id: "sess-missing",
    });
    expect(denied.ok).toBe(false);

    const openA = await manager.openForConnection(connA, {
      dbPath: "C:\\A.sqlite",
    });
    const openB = await manager.openForConnection(connB, {
      dbPath: "C:\\B.sqlite",
    });
    expect(openA.ok && openB.ok).toBe(true);
    if (!openA.ok || !openB.ok) return;

    instancesA.push(makeInstance(openA.value.session_id));
    evidencesA.push({
      evidence: makeEvidence("0x7ff700001234"),
      session_id: openA.value.session_id,
      module_sha256: APP_SHA,
    });

    const resA = await callCorrelate(bindingsA, {
      session_id: openA.value.session_id,
    });
    const resB = await callCorrelate(bindingsB, {
      session_id: openA.value.session_id,
    });

    expect(resA.ok).toBe(true);
    expect(resB.ok).toBe(true);
    if (resA.ok && resB.ok) {
      const valA = resA.value as { total_correlations: number };
      const valB = resB.value as { total_correlations: number };
      expect(valA.total_correlations).toBe(1);
      expect(valB.total_correlations).toBe(0);
    }
  });
});
