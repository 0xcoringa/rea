import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { KnowledgeClientSessionManager } from "../../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { createSqliteProjectStoreFactory } from "../../../src/composition/knowledgeProject.js";
import {
  AnalysisInputError,
  AnalysisOutputError,
} from "../../../src/domain/analysisErrorCore.js";
import type { AnalysisOperationPort } from "../../../src/ports/AnalysisProvider.js";
import { createEvidence } from "../../../src/domain/evidence.js";
import { err, ok } from "../../../src/domain/result.js";
import { unknownTarget } from "../../../src/domain/targetIdentity.js";
import type { GdbSessionManager } from "../../../src/gdb/GdbSessionManager.js";
import type { RizinDebugSessionManager } from "../../../src/rizin/RizinDebugSessionManager.js";
import { createServer } from "../../../src/server/createServer.js";
import { HOST_PLATFORM } from "../../../src/platform/HostPlatform.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { createTestMcp } from "../../support/mcp/mcpFixture.js";

const createFakeGdbManager = (tag: string) => {
  const sessions = new Set<string>();
  const closeSpy = vi.fn(async (sessionId: string) => {
    sessions.delete(sessionId);
    return ok({ target_state: "none_observed" as const });
  });
  const manager = {
    start: async () => {
      const session_id = randomUUID();
      sessions.add(session_id);
      return ok({ session_id, mi_version: "mi3" as const });
    },
    execute: async (sessionId: string, command: string) => {
      const evidence = createEvidence(
        unknownTarget("not-observed"),
        { id: "gnu.gdb", name: "GNU GDB", version: null },
        {
          predicateType: "rea.debugger.console-observation",
          operation: "gdb_console",
          parameters: { session_id: sessionId, command },
          result: {
            command,
            mi: "",
            records: [],
            console: tag,
            target: "",
            log: "",
            output_truncated: false,
            completion_status: "complete",
          },
        },
      );
      return ok({
        result: {
          command,
          mi: [],
          records: [],
          console: tag,
          target: "",
          log: "",
          output_truncated: false,
          completion_status: "complete" as const,
          target_identity: unknownTarget("not-observed"),
        },
        evidence,
      });
    },
    status: (sessionId: string) =>
      sessions.has(sessionId)
        ? {
            session_id: sessionId,
            mi_version: "mi3" as const,
            state: "ready" as const,
            recent_mi_records: [],
            recent_mi_records_truncated: false,
            mi_invalid_utf8: false,
            stderr: "",
            stderr_observed_bytes: 0,
            stderr_truncated: false,
            stderr_invalid_utf8: false,
            diagnostics_truncated: false,
            inferior_tty: null,
            inferior_tty_verified: false,
          }
        : undefined,
    close: closeSpy,
    closeAll: async () => {},
    retryCleanupFailures: async () => ok(undefined),
  } as unknown as GdbSessionManager;
  return { manager, closeSpy };
};

const createFakeRizinManager = (tag: string) => {
  const sessions = new Set<string>();
  const closeSpy = vi.fn(async (sessionId: string) => {
    sessions.delete(sessionId);
    return ok({ target_state: "unknown" as const });
  });
  const manager = {
    start: async () => {
      const session_id = randomUUID();
      sessions.add(session_id);
      return ok({ session_id, backend: null });
    },
    execute: async (sessionId: string, command: string) => {
      if (command === "fail-partial") {
        const partialEv = createEvidence(
          unknownTarget("not-observed"),
          { id: "rizin.debugger", name: "Rizin Debugger", version: null },
          {
            predicateType: "rea.debugger.command-observation",
            operation: "rizin_debug_command",
            parameters: { session_id: sessionId, command },
            result: {
              command,
              output: tag,
              output_scope: "command_and_interleaved_session_output",
              output_truncated: true,
              completion_status: "unknown",
              backend: null,
            },
          },
        );
        return err(
          new AnalysisOutputError("rizin", "rizin_debug_command", {
            userMessage: "command truncated",
            partialObservation: partialEv,
          }),
        );
      }
      const evidence = createEvidence(
        unknownTarget("not-observed"),
        { id: "rizin.debugger", name: "Rizin Debugger", version: null },
        {
          predicateType: "rea.debugger.command-observation",
          operation: "rizin_debug_command",
          parameters: { session_id: sessionId, command },
          result: {
            command,
            output: tag,
            output_scope: "command_and_interleaved_session_output",
            output_truncated: false,
            completion_status: "complete",
            backend: null,
          },
        },
      );
      return ok({
        result: {
          command,
          output: tag,
          output_scope: "command_and_interleaved_session_output" as const,
          output_truncated: false,
          completion_status: "complete" as const,
          backend: null,
        },
        evidence,
      });
    },
    status: (sessionId: string) =>
      sessions.has(sessionId)
        ? {
            session_id: sessionId,
            state: "ready" as const,
            inferior_tty: "/dev/pts/1",
            recent_output: [],
            recent_output_truncated: false,
            diagnostics_truncated: false,
            output_invalid_utf8: false,
          }
        : undefined,
    close: closeSpy,
    closeAll: async () => {},
    retryCleanupFailures: async () => ok(undefined),
  } as unknown as RizinDebugSessionManager;
  return { manager, closeSpy };
};

const createFixedAnalysisPort = (): AnalysisOperationPort => ({
  execute: async (operation) => err(new AnalysisInputError(operation)),
});

it("M4.2c MCP isolation: isolates GDB and Rizin observations across two simultaneous MCP connections", async () => {
  const dir = await createTestTempDirectory("rea-m42c-mcp-");
  const dbA = join(dir, "mcp-a.sqlite");
  const dbB = join(dir, "mcp-b.sqlite");

  const knowledgeManager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const gdbA = createFakeGdbManager("A");
  const gdbB = createFakeGdbManager("B");
  const rzA = createFakeRizinManager("A");
  const rzB = createFakeRizinManager("B");

  const mcp = createTestMcp();
  const linuxHost = { ...HOST_PLATFORM, platform: "linux" as const };
  const providerEnvironment = {
    REA_GDB_COMMAND: process.execPath,
    REA_RIZIN_COMMAND: process.execPath,
  };
  const serverA = createServer(
    { kind: "fixed", analysis: createFixedAnalysisPort() },
    {
      gdbSessions: gdbA.manager,
      rizinDebugSessions: rzA.manager,
      knowledgeManager,
      host: linuxHost,
      providerEnvironment,
      environment: { REA_MCP_TOOL_FAMILIES: "session,native,knowledge" },
    },
  );
  const serverB = createServer(
    { kind: "fixed", analysis: createFixedAnalysisPort() },
    {
      gdbSessions: gdbB.manager,
      rizinDebugSessions: rzB.manager,
      knowledgeManager,
      host: linuxHost,
      providerEnvironment,
      environment: { REA_MCP_TOOL_FAMILIES: "session,native,knowledge" },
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

    // Start GDB on A and Rizin on B.
    const gdbStartA = await clientA.callTool({
      name: "start_gdb_session",
      arguments: {},
    });
    expect(gdbStartA.isError, JSON.stringify(gdbStartA.content)).not.toBe(true);
    const gdbSessionIdA = (
      gdbStartA.structuredContent as { session_id: string }
    ).session_id;

    const rzStartB = await clientB.callTool({
      name: "start_rizin_debug_session",
      arguments: { path: "/tmp/dummy", inferior_tty: "/dev/pts/1" },
    });
    expect(rzStartB.isError).not.toBe(true);
    const rzSessionIdB = (rzStartB.structuredContent as { session_id: string })
      .session_id;

    // Status checks must NOT persist Evidence.
    const gdbStatusA = await clientA.callTool({
      name: "gdb_session_status",
      arguments: { session_id: gdbSessionIdA },
    });
    expect(gdbStatusA.isError).not.toBe(true);
    const rzStatusB = await clientB.callTool({
      name: "rizin_debug_session_status",
      arguments: { session_id: rzSessionIdB },
    });
    expect(rzStatusB.isError).not.toBe(true);

    // Execute commands on each client.
    const gdbExecA = await clientA.callTool({
      name: "gdb_console",
      arguments: { session_id: gdbSessionIdA, command: "info registers" },
    });
    expect(gdbExecA.isError, JSON.stringify(gdbExecA.content)).not.toBe(true);

    const rzExecB = await clientB.callTool({
      name: "rizin_debug_command",
      arguments: { session_id: rzSessionIdB, command: "dr" },
    });
    expect(rzExecB.isError, JSON.stringify(rzExecB.content)).not.toBe(true);

    // Partial observation error on B preserves error response and persists partial Evidence.
    const rzPartialB = await clientB.callTool({
      name: "rizin_debug_command",
      arguments: { session_id: rzSessionIdB, command: "fail-partial" },
    });
    expect(rzPartialB.isError).toBe(true);

    // Close sessions cleanly.
    const gdbCloseA = await clientA.callTool({
      name: "close_gdb_session",
      arguments: { session_id: gdbSessionIdA },
    });
    expect(gdbCloseA.isError).not.toBe(true);
    const rzCloseB = await clientB.callTool({
      name: "close_rizin_debug_session",
      arguments: { session_id: rzSessionIdB },
    });
    expect(rzCloseB.isError).not.toBe(true);
    expect(gdbA.closeSpy).toHaveBeenCalledTimes(1);
    expect(rzB.closeSpy).toHaveBeenCalledTimes(1);
  } finally {
    knowledgeManager.closeForConnection(serverA);
    knowledgeManager.closeForConnection(serverB);
    await mcp.close();
  }

  const factory = createSqliteProjectStoreFactory();
  const storeA = await factory({
    dbPath: dbA,
    projectId: "A",
    reaPackageVersion: "7.0.0",
  });
  const storeB = await factory({
    dbPath: dbB,
    projectId: "B",
    reaPackageVersion: "7.0.0",
  });
  expect(storeA.ok && storeB.ok).toBe(true);
  if (!storeA.ok || !storeB.ok) return;
  try {
    const evA = storeA.value.listEvidence({});
    const evB = storeB.value.listEvidence({});
    expect(evA.ok && evA.value).toHaveLength(1);
    expect(evB.ok && evB.value).toHaveLength(2);
    if (evA.ok) {
      expect(evA.value[0]?.operation).toBe("gdb_console");
    }
    if (evB.ok) {
      expect(
        evB.value.every((e) => e.operation === "rizin_debug_command"),
      ).toBe(true);
    }
    expect(storeA.value.listModuleInstances({})).toEqual(ok([]));
    expect(storeB.value.listModuleInstances({})).toEqual(ok([]));
  } finally {
    storeA.value.close();
    storeB.value.close();
  }
});
