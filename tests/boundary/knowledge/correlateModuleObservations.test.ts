import { createHash } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it, onTestFinished } from "vitest";
import type { z } from "zod";
import { correlateModuleObservations } from "../../../src/application/knowledge/StaticDynamicCorrelationService.js";
import { CLI_COMMAND_REGISTRATIONS } from "../../../src/cli/cliCommandRegistrations.js";
import { createCliShell } from "../../../src/cli/cliShell.js";
import * as knowledgeCommandsModule from "../../../src/cli/knowledgeCommands.js";
import { createKnowledgeClientSessionManager } from "../../../src/composition/knowledgeProject.js";
import { knowledgeOutputSchemas } from "../../../src/contracts/knowledgeOutputSchemas.js";
import {
  correlateModuleObservationsInputSchema,
  KNOWLEDGE_TOOL_CONTRACTS,
} from "../../../src/contracts/knowledgeToolContracts.js";
import {
  AnalysisInputError,
  AnalysisResourceConstraintError,
} from "../../../src/domain/analysisErrorCore.js";
import { createEvidence, type Evidence } from "../../../src/domain/evidence.js";
import {
  createModuleInstance,
  moduleIdentitySchema,
  type ModuleIdentity,
} from "../../../src/domain/knowledge/moduleCoordinates.js";
import { sessionRecordSchema } from "../../../src/domain/knowledge/projectArchive.js";
import type { ContractToolBindings } from "../../../src/server/contractToolBindings.js";
import type { ValueToolRequest } from "../../../src/server/contractToolHandler.js";
import { createKnowledgeServiceBindings } from "../../../src/server/knowledgeToolBindings.js";
import { CURRENT_KNOWLEDGE_SCHEMA_VERSION } from "../../../src/sqlite/knowledgeSchema.js";
import { SqliteInvestigationProjectStore } from "../../../src/sqlite/SqliteInvestigationProjectStore.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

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
    role: moduleSha === APP_SHA ? "main_executable" : "dll",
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
            {
              name: ".bss",
              virtual_address: "0x4000",
              virtual_size: 0x2000,
              pointer_to_raw_data: 0,
              size_of_raw_data: 0,
            },
          ],
        }
      : {}),
  });

const makeDynamicEvidence = (options: {
  readonly address: string;
  readonly pid?: number;
  readonly fileSubjectSha?: string | null;
  readonly modules?: readonly Record<string, unknown>[];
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

const snapshotSqliteCounts = (dbPath: string) => {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const count = (table: string, where = ""): number => {
      const row = db
        .prepare(`SELECT COUNT(*) AS c FROM ${table} ${where}`)
        .get() as { readonly c: number };
      return row.c;
    };
    const tables = (
      db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
        )
        .all() as unknown as readonly { readonly name: string }[]
    ).map((r) => r.name);
    return {
      tables,
      modules: count("modules"),
      module_instances: count("module_instances"),
      evidence_records: count("evidence_records"),
      graph_nodes: count("graph_nodes"),
      graph_edges: count("graph_edges"),
      observed_execution_edges: count(
        "graph_edges",
        "WHERE edge_type = 'observed_execution_of'",
      ),
    };
  } finally {
    db.close();
  }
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

const runCli = async (
  args: readonly string[],
): Promise<{
  readonly stdout: string;
  readonly exitCode: number | undefined;
}> => {
  const cli = createCliShell({
    selectedEnvironment: {},
    registrations: [
      {
        registration: CLI_COMMAND_REGISTRATIONS.knowledge,
        module: knowledgeCommandsModule,
      },
    ],
  });
  let stdout = "";
  let exitCode: number | undefined;
  await cli.serve(args, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    exit: (code) => {
      exitCode = code;
    },
  });
  return { stdout, exitCode };
};

const makeSession = (sessionId: string, adapter: "mcp" | "cli") =>
  sessionRecordSchema.parse({
    session_id: sessionId,
    target_sha256: APP_SHA,
    provider_id: "frida",
    provider_version: "16.0.0",
    profile_digest: sha("profile-1"),
    adapter,
    owner_pid: process.pid,
    owner_process_start_token: `tok-${sessionId}`,
    lease_heartbeat_utc: "2026-12-07T00:00:00.000Z",
    lease_ttl_ms: 60_000,
    started_at_utc: "2026-12-07T00:00:00.000Z",
    closed_at_utc: null,
    status: "active",
  });

const openRealSqliteStore = async (
  dbPath: string,
  projectId = "proj-m43",
): Promise<SqliteInvestigationProjectStore> => {
  const res = await SqliteInvestigationProjectStore.open({
    dbPath,
    projectId,
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: APP_SHA,
    nowUtc: "2026-12-07T00:00:00.000Z",
  });
  expect(res.ok).toBe(true);
  if (!res.ok) throw res.error;
  onTestFinished(() => {
    res.value.close();
  });
  return res.value;
};

describe("M4.3 P0 end-to-end boundary (Grupo 4)", () => {
  it("persists canonical SQLite v1 entities, correlates across reopen with zero side effects, and enforces epistemological rules", async () => {
    const dir = await createTestTempDirectory("rea-m43-sqlite-");
    const dbPath = join(dir, "project.sqlite");

    const store = await openRealSqliteStore(dbPath, "proj-m43-1");

    const meta = store.projectMeta();
    expect(meta.ok).toBe(true);
    if (meta.ok) {
      expect(meta.value.schema_version).toBe(CURRENT_KNOWLEDGE_SCHEMA_VERSION);
      expect(CURRENT_KNOWLEDGE_SCHEMA_VERSION).toBe(1);
    }

    const sessionId = "sess-m43-1";
    expect(store.startSession(makeSession(sessionId, "mcp")).ok).toBe(true);

    expect(
      store.upsertModule(makeStaticModule(APP_SHA, "app.exe"), sessionId).ok,
    ).toBe(true);
    expect(
      store.upsertModule(makeStaticModule(DLL_SHA, "helper.dll"), sessionId).ok,
    ).toBe(true);

    const instRes = createModuleInstance({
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
    expect(instRes.ok).toBe(true);
    if (!instRes.ok) return;
    expect(store.recordModuleInstance(instRes.value).ok).toBe(true);

    // 1. Confirmed (.text) + Confirmed (.bss no_file_backing)
    const evConfirmedText = makeDynamicEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const evConfirmedBss = makeDynamicEvidence({
      address: "0x7ff700004500",
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    // 2. Probable (disk_file_verified_only, even though ModuleInstance exists with hash_status=computed)
    const evProbable = makeDynamicEvidence({
      address: "0x7ff700001300",
      pid: 4242,
      fileSubjectSha: null,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "disk_file_verified_only",
          disk_file_sha256: APP_SHA,
        },
      ],
    });
    // 3. Ambiguous (overlapping provenance intervals)
    const evAmbiguous = makeDynamicEvidence({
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
    // 4. Unresolved (GDB/Rizin modules: [])
    const evUnresolved = makeDynamicEvidence({
      address: "0x7ff900001000",
      pid: 4242,
      fileSubjectSha: null,
      modules: [],
    });

    for (const ev of [
      evConfirmedText,
      evConfirmedBss,
      evProbable,
      evAmbiguous,
      evUnresolved,
    ]) {
      expect(store.recordEvidence(ev, sessionId, null).ok).toBe(true);
    }

    const revBefore = store.queryGraph({ node_offset: 0, edge_offset: 0 });
    expect(store.close().ok).toBe(true);

    const beforeCounts = snapshotSqliteCounts(dbPath);
    expect(beforeCounts.tables).not.toContain("correlations");
    expect(beforeCounts.observed_execution_edges).toBe(0);

    // Reopen SQLite database and correlate
    const reopened = await openRealSqliteStore(dbPath, "proj-m43-1");

    const firstRun = correlateModuleObservations(reopened, {
      session_id: sessionId,
      detail: "complete",
    });
    expect(firstRun.ok).toBe(true);
    if (!firstRun.ok) return;

    expect(firstRun.value.counts_by_status).toEqual({
      confirmed: 2,
      probable: 1,
      ambiguous: 1,
      unresolved: 1,
    });
    const bssItem = firstRun.value.correlations.find(
      (c) => c.coordinate.rva === "0x4500",
    );
    expect(bssItem?.status).toBe("confirmed");
    expect(bssItem?.coordinate.file_offset).toBeNull();
    expect(bssItem?.coordinate.file_offset_status).toBe("no_file_backing");

    // Reopen again and verify deterministic equivalence
    expect(reopened.close().ok).toBe(true);
    const reopened2 = await openRealSqliteStore(dbPath, "proj-m43-1");
    const secondRun = correlateModuleObservations(reopened2, {
      session_id: sessionId,
      detail: "complete",
    });
    expect(secondRun.ok).toBe(true);
    if (secondRun.ok) {
      expect(secondRun.value.correlations).toEqual(firstRun.value.correlations);
      expect(secondRun.value.snapshot_fingerprint).toBe(
        firstRun.value.snapshot_fingerprint,
      );
    }
    const revAfter = reopened2.queryGraph({ node_offset: 0, edge_offset: 0 });
    const metaAfter = reopened2.projectMeta();
    expect(reopened2.close().ok).toBe(true);

    const afterCounts = snapshotSqliteCounts(dbPath);
    expect(afterCounts).toEqual(beforeCounts);
    if (revBefore.ok && revAfter.ok) {
      expect(revAfter.value.graph_revision).toBe(
        revBefore.value.graph_revision,
      );
    }
    if (metaAfter.ok) {
      expect(metaAfter.value.schema_version).toBe(1);
    }
  });

  it("executes full MCP binding flow over real SQLite v1 with isolation, pagination, cursor invalidation, and budget limits", async () => {
    const dir = await createTestTempDirectory("rea-m43-mcp-");
    const dbA = join(dir, "projA.sqlite");
    const dbB = join(dir, "projB.sqlite");

    const manager = createKnowledgeClientSessionManager("mcp");
    const connA = {};
    const connB = {};
    onTestFinished(() => {
      manager.closeForConnection(connA);
      manager.closeForConnection(connB);
    });
    const bindingsA = createKnowledgeServiceBindings({
      manager,
      connectionRef: connA,
    });
    const bindingsB = createKnowledgeServiceBindings({
      manager,
      connectionRef: connB,
    });

    // Contract discovery & unauthorized connection refusal
    expect(
      KNOWLEDGE_TOOL_CONTRACTS.some(
        (c) => c.name === "correlate_module_observations",
      ),
    ).toBe(true);
    const unauth = await callCorrelate(bindingsA, {
      session_id: "sess-1",
    });
    expect(unauth.ok).toBe(false);

    const openA = await manager.openForConnection(connA, { dbPath: dbA });
    const openB = await manager.openForConnection(connB, { dbPath: dbB });
    expect(openA.ok && openB.ok).toBe(true);
    if (!openA.ok || !openB.ok) return;

    expect(manager.closeForConnection(connA).ok).toBe(true);
    const seedStore = await openRealSqliteStore(dbA, openA.value.project_id);
    const targetSession = "sess-seed-a";
    seedStore.startSession(makeSession(targetSession, "mcp"));
    seedStore.upsertModule(makeStaticModule(APP_SHA), targetSession);
    const inst = createModuleInstance({
      module_sha256: APP_SHA,
      session_id: targetSession,
      pid: 700,
      base_address: "0x7ff700000000",
      mapped_size: 0x10000,
      load_sequence: 0,
      loaded_at_monotonic_ms: 10,
      unloaded_at_monotonic_ms: null,
      lifecycle_state: "loaded",
      hash_status: "computed",
    });
    if (!inst.ok) return;
    seedStore.recordModuleInstance(inst.value);
    for (let i = 0; i < 3; i++) {
      seedStore.recordEvidence(
        makeDynamicEvidence({
          address: `0x7ff7000010${i}0`,
          pid: 700,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        targetSession,
        APP_SHA,
      );
    }
    expect(seedStore.close().ok).toBe(true);

    const reopenA = await manager.openForConnection(connA, { dbPath: dbA });
    expect(reopenA.ok).toBe(true);

    // Invalid input (missing selector) throws ZodError at binding boundary
    await expect(callCorrelate(bindingsA, {})).rejects.toThrow();

    // Page 1 via MCP binding
    const page1 = await callCorrelate(bindingsA, {
      session_id: targetSession,
      limit: 2,
      detail: "summary",
    });
    expect(page1.ok).toBe(true);
    if (!page1.ok) return;
    const parsedPage1 =
      knowledgeOutputSchemas.correlate_module_observations.parse({
        result: page1.value,
      });
    expect(parsedPage1.result.correlations).toHaveLength(2);
    expect(parsedPage1.result.total_correlations).toBe(3);
    expect(parsedPage1.result.counts_by_status.confirmed).toBe(3);
    expect(parsedPage1.result.serialized_bytes).toBeLessThanOrEqual(
      parsedPage1.result.budget_bytes,
    );
    expect(parsedPage1.result.next_cursor).not.toBeNull();

    // Isolation: connection B sees 0 correlations for targetSession
    const resB = await callCorrelate(bindingsB, {
      session_id: targetSession,
    });
    expect(resB.ok).toBe(true);
    if (resB.ok) {
      const parsedB =
        knowledgeOutputSchemas.correlate_module_observations.parse({
          result: resB.value,
        });
      expect(parsedB.result.total_correlations).toBe(0);
    }

    // Page 2 via cursor
    const page2 = await callCorrelate(bindingsA, {
      session_id: targetSession,
      limit: 2,
      detail: "summary",
      cursor: parsedPage1.result.next_cursor!,
    });
    expect(page2.ok).toBe(true);
    if (!page2.ok) return;
    const parsedPage2 =
      knowledgeOutputSchemas.correlate_module_observations.parse({
        result: page2.value,
      });
    expect(parsedPage2.result.correlations).toHaveLength(1);
    expect(parsedPage2.result.next_cursor).toBeNull();

    const allIds = [
      ...parsedPage1.result.correlations.map((c) => c.correlation_id),
      ...parsedPage2.result.correlations.map((c) => c.correlation_id),
    ];
    expect(new Set(allIds).size).toBe(3);

    // Budget refusal when minimal item/envelope cannot fit
    const bridgeStore = await openRealSqliteStore(dbA, openA.value.project_id);
    const tooSmall = correlateModuleObservations(bridgeStore, {
      session_id: targetSession,
      budgetBytes: 50,
    });
    expect(tooSmall.ok).toBe(false);
    if (!tooSmall.ok) {
      expect(tooSmall.error).toBeInstanceOf(AnalysisResourceConstraintError);
    }
    bridgeStore.close();

    // Mutate DB (add evidence -> bumps graph_revision & snapshot) and verify stale cursor is rejected
    expect(manager.closeForConnection(connA).ok).toBe(true);
    const mutateStore = await openRealSqliteStore(dbA, openA.value.project_id);
    mutateStore.recordEvidence(
      makeDynamicEvidence({
        address: "0x7ff700001090",
        pid: 700,
        modules: [],
      }),
      targetSession,
      null,
    );
    mutateStore.close();
    await manager.openForConnection(connA, { dbPath: dbA });
    const stale = await callCorrelate(bindingsA, {
      session_id: targetSession,
      limit: 2,
      detail: "summary",
      cursor: parsedPage1.result.next_cursor!,
    });
    expect(stale.ok).toBe(false);
    if (!stale.ok) {
      expect(stale.error).toBeInstanceOf(AnalysisInputError);
    }

    manager.closeForConnection(connA);
    manager.closeForConnection(connB);
  });

  it("executes correlate-module-observations CLI end-to-end against real SQLite v1 --db with pagination and validation errors", async () => {
    const dir = await createTestTempDirectory("rea-m43-cli-");
    const dbPath = join(dir, "cli-project.sqlite");

    const store = await openRealSqliteStore(dbPath, "proj-cli-1");
    const sessionId = "sess-cli-1";
    store.startSession(makeSession(sessionId, "cli"));
    store.upsertModule(makeStaticModule(APP_SHA), sessionId);
    const inst = createModuleInstance({
      module_sha256: APP_SHA,
      session_id: sessionId,
      pid: 8080,
      base_address: "0x7ff700000000",
      mapped_size: 0x10000,
      load_sequence: 0,
      loaded_at_monotonic_ms: 10,
      unloaded_at_monotonic_ms: null,
      lifecycle_state: "loaded",
      hash_status: "computed",
    });
    if (!inst.ok) return;
    store.recordModuleInstance(inst.value);
    for (let i = 0; i < 2; i++) {
      store.recordEvidence(
        makeDynamicEvidence({
          address: `0x7ff7000011${i}0`,
          pid: 8080,
          modules: [
            {
              base_address: "0x7ff700000000",
              mapped_size: 0x10000,
              identity_status: "verified_loaded_module",
              verified_module_sha256: APP_SHA,
            },
          ],
        }),
        sessionId,
        APP_SHA,
      );
    }
    store.close();

    // 1. Discovery (--help)
    const help = await runCli(["correlate-module-observations", "--help"]);
    expect(help.stdout).toContain("correlate-module-observations");

    // 2. Missing selector refusal
    const missingSelector = await runCli([
      "--json",
      "correlate-module-observations",
      "--db",
      dbPath,
    ]);
    expect(missingSelector.exitCode).not.toBe(0);

    // 3. Page 1 via CLI
    const cliPage1 = await runCli([
      "--json",
      "correlate-module-observations",
      "--db",
      dbPath,
      "--session-id",
      sessionId,
      "--limit",
      "1",
      "--detail",
      "complete",
    ]);
    expect(cliPage1.exitCode === undefined || cliPage1.exitCode === 0).toBe(
      true,
    );
    const json1 = JSON.parse(cliPage1.stdout) as {
      readonly correlations: readonly { correlation_id: string }[];
      readonly total_correlations: number;
      readonly next_cursor: unknown;
    };
    expect(json1.correlations).toHaveLength(1);
    expect(json1.total_correlations).toBe(2);
    expect(json1.next_cursor).not.toBeNull();

    // 4. Page 2 via CLI --cursor
    const cliPage2 = await runCli([
      "--json",
      "correlate-module-observations",
      "--db",
      dbPath,
      "--session-id",
      sessionId,
      "--limit",
      "1",
      "--detail",
      "complete",
      "--cursor",
      JSON.stringify(json1.next_cursor),
    ]);
    expect(cliPage2.exitCode === undefined || cliPage2.exitCode === 0).toBe(
      true,
    );
    const json2 = JSON.parse(cliPage2.stdout) as {
      readonly correlations: readonly { correlation_id: string }[];
      readonly next_cursor: unknown;
    };
    expect(json2.correlations).toHaveLength(1);
    expect(json2.next_cursor).toBeNull();
    expect(json2.correlations[0]?.correlation_id).not.toBe(
      json1.correlations[0]?.correlation_id,
    );
  });
});
