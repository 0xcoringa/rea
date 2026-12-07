import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { expect, it } from "vitest";
import { AnalysisInputError } from "../../../src/domain/analysisErrorCore.js";
import { KnowledgeClientSessionManager } from "../../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { createSqliteProjectStoreFactory } from "../../../src/composition/knowledgeProject.js";
import { err, ok } from "../../../src/domain/result.js";
import { sha256Hex } from "../../../src/kernel/sha256Hex.js";
import type { AnalysisOperationPort } from "../../../src/ports/AnalysisProvider.js";
import type {
  FridaInstrumentationPort,
  FridaScriptObservation,
  FridaSessionStatus,
} from "../../../src/ports/frida/FridaInstrumentationPort.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { createTestMcp } from "../../support/mcp/mcpFixture.js";

const createMockPort = (tag: string): FridaInstrumentationPort => {
  const sessions = new Map<string, FridaSessionStatus>();
  let seq = 0;
  return {
    listDevices: async () =>
      ok({
        devices: [{ deviceId: "local", name: "Local System", type: "local" }],
        cleanupError: null,
      }),
    listProcesses: async () =>
      ok({ deviceId: "local", processes: [], cleanupError: null }),
    startSession: async (input) => {
      seq++;
      const sessionId = randomUUID();
      const status: FridaSessionStatus = {
        sessionId,
        deviceId: "local",
        target: input.mode === "spawn" ? input.program : String(input.pid),
        pid: input.mode === "spawn" ? 8000 + seq : input.pid,
        mode: input.mode,
        state: "paused",
        targetResumeObserved: false,
        scripts: [],
        messages: [{ tag }] as never,
        messagesTruncated: false,
      };
      sessions.set(sessionId, status);
      return ok(status);
    },
    loadScript: async (sessionId, source) => {
      const obs: FridaScriptObservation = {
        scriptId: randomUUID(),
        sourceKind: source.sourceKind,
        sourcePath: null,
        sourceSha256: sha256Hex(Buffer.from(tag)),
        messages: [{ tag }] as never,
        messagesTruncated: false,
      };
      return ok(obs);
    },
    resumeSession: async () => ok(null),
    unloadScript: async () => ok(null),
    status: (sessionId) => sessions.get(sessionId),
    closeSession: async () => ok({ targetResumeObserved: false }),
    closeAll: async () => {},
  };
};

const createFixedAnalysisPort = (): AnalysisOperationPort => ({
  execute: async (operation) => err(new AnalysisInputError(operation)),
});

it("M4.2b MCP isolation: isolates Frida observations across two simultaneous MCP connections", async () => {
  const dir = await createTestTempDirectory("rea-m42b-mcp-");
  const dbA = join(dir, "mcp-a.sqlite");
  const dbB = join(dir, "mcp-b.sqlite");

  const knowledgeManager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const mcp = createTestMcp();
  const serverA = createServer(
    { kind: "fixed", analysis: createFixedAnalysisPort() },
    {
      fridaInstrumentation: createMockPort("A"),
      knowledgeManager,
      environment: { REA_MCP_TOOL_FAMILIES: "session,frida,knowledge" },
    },
  );
  const serverB = createServer(
    { kind: "fixed", analysis: createFixedAnalysisPort() },
    {
      fridaInstrumentation: createMockPort("B"),
      knowledgeManager,
      environment: { REA_MCP_TOOL_FAMILIES: "session,frida,knowledge" },
    },
  );
  const clientA = await mcp.connect(serverA);
  const clientB = await mcp.connect(serverB);

  try {
    expect(
      (
        await clientA.callTool({
          name: "open_investigation_project",
          arguments: { db_path: dbA, project_id: "A" },
        })
      ).isError,
    ).not.toBe(true);
    expect(
      (
        await clientB.callTool({
          name: "open_investigation_project",
          arguments: { db_path: dbB, project_id: "B" },
        })
      ).isError,
    ).not.toBe(true);

    const resA = await clientA.callTool({
      name: "instrument_with_frida",
      arguments: {
        mode: "attach",
        device_id: "local",
        pid: 1111,
        source_kind: "inline",
        source: "send('A')",
        duration_ms: 1,
      },
    });
    expect(resA.isError, JSON.stringify(resA.content)).not.toBe(true);

    const resB = await clientB.callTool({
      name: "instrument_with_frida",
      arguments: {
        mode: "attach",
        device_id: "local",
        pid: 2222,
        source_kind: "inline",
        source: "send('B')",
        duration_ms: 1,
      },
    });
    expect(resB.isError, JSON.stringify(resB.content)).not.toBe(true);
  } finally {
    knowledgeManager.closeForConnection(serverA);
    knowledgeManager.closeForConnection(serverB);
    await mcp.close();
  }

  const storeA = await createSqliteProjectStoreFactory()({
    dbPath: dbA,
    projectId: "A",
    reaPackageVersion: "7.0.0",
  });
  const storeB = await createSqliteProjectStoreFactory()({
    dbPath: dbB,
    projectId: "B",
    reaPackageVersion: "7.0.0",
  });
  expect(storeA.ok && storeB.ok).toBe(true);
  if (storeA.ok && storeB.ok) {
    try {
      const evsA = storeA.value.listEvidence({});
      const evsB = storeB.value.listEvidence({});
      expect(evsA.ok && evsA.value.length).toBe(1);
      expect(evsB.ok && evsB.value.length).toBe(1);
      expect(
        evsA.ok &&
          JSON.stringify(evsA.value[0]?.normalized_result).includes("1111"),
      ).toBe(true);
      expect(
        evsB.ok &&
          JSON.stringify(evsB.value[0]?.normalized_result).includes("2222"),
      ).toBe(true);
    } finally {
      storeA.value.close();
      storeB.value.close();
    }
  }
});
