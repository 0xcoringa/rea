import { join } from "node:path";
import { expect, it, vi } from "vitest";
import {
  persistDebuggerObservation,
  type DebuggerCommandExecutionLike,
  type DebuggerObservationLogger,
} from "../../src/application/knowledge/debuggerObservationBridge.js";
import { KnowledgeClientSessionManager } from "../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import {
  AnalysisCancelledError,
  AnalysisOutputError,
} from "../../src/domain/analysisErrorCore.js";
import { createEvidence } from "../../src/domain/evidence.js";
import { err, ok } from "../../src/domain/result.js";
import { unknownTarget } from "../../src/domain/targetIdentity.js";
import { sha256Hex } from "../../src/kernel/sha256Hex.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const makeDebuggerEvidence = (options: {
  readonly providerId: "gdb" | "rizin";
  readonly sessionId: string;
  readonly command: string;
  readonly completionStatus?: "complete" | "unknown";
  readonly outputTruncated?: boolean;
  readonly pid?: number;
  readonly launchSha256?: string;
}) => {
  const subject =
    options.launchSha256 === undefined
      ? unknownTarget("not-observed")
      : {
          path: "/tmp/target-bin",
          format: "elf" as const,
          sha256: options.launchSha256,
        };
  return createEvidence(
    subject,
    {
      id: options.providerId === "gdb" ? "gnu.gdb" : "rizin.debugger",
      name: options.providerId === "gdb" ? "GNU GDB" : "Rizin Debugger",
      version: null,
    },
    {
      predicateType:
        options.providerId === "gdb"
          ? "rea.debugger.console-observation"
          : "rea.debugger.command-observation",
      operation:
        options.providerId === "gdb" ? "gdb_console" : "rizin_debug_command",
      parameters: {
        session_id: options.sessionId,
        command: options.command,
      },
      result: {
        command: options.command,
        completion_status: options.completionStatus ?? "complete",
        output_truncated: options.outputTruncated ?? false,
        ...(options.pid === undefined ? {} : { pid: options.pid }),
      },
    },
  );
};

const reopenStore = (dbPath: string) =>
  createSqliteProjectStoreFactory()({
    dbPath,
    projectId: "m42c-test",
    reaPackageVersion: "7.0.0",
  });

it("persists GDB and Rizin observations independently and reopens SQLite cleanly", async () => {
  const dir = await createTestTempDirectory("rea-m42c-bridge-");
  const dbPath = join(dir, "knowledge.sqlite");
  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  try {
    const opened = await manager.openForConnection(ref, { dbPath });
    expect(opened.ok).toBe(true);

    const gdbEv = makeDebuggerEvidence({
      providerId: "gdb",
      sessionId: "gdb-sess-1",
      command: "info registers",
      launchSha256: sha256Hex(Buffer.from("gdb-launch-elf")),
    });
    const rizinEv = makeDebuggerEvidence({
      providerId: "rizin",
      sessionId: "rz-sess-1",
      command: "dr",
      launchSha256: sha256Hex(Buffer.from("rizin-launch-elf")),
    });

    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "gdb-sess-1",
      executed: ok({
        result: { completion_status: "complete", output_truncated: false },
        evidence: gdbEv,
      }),
    });

    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "rizin",
      sessionId: "rz-sess-1",
      executed: ok({
        result: { completion_status: "complete", output_truncated: false },
        evidence: rizinEv,
      }),
    });
  } finally {
    manager.closeForConnection(ref);
  }

  const reopened = await reopenStore(dbPath);
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const listed = reopened.value.listEvidence({});
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.value).toHaveLength(2);
    const predicates = listed.value.map((e) => e.predicate_type);
    expect(predicates).toContain("rea.debugger.console-observation");
    expect(predicates).toContain("rea.debugger.command-observation");

    // Confirm zero ModuleIdentity and zero ModuleInstance rows (fail-closed: module_sha256 = NULL).
    const modules = reopened.value.listModules({});
    expect(modules.ok && modules.value).toEqual([]);
    const instances = reopened.value.listModuleInstances({});
    expect(instances.ok && instances.value).toEqual([]);

    const gdbStored = listed.value.find(
      (e) => e.predicate_type === "rea.debugger.console-observation",
    );
    expect(gdbStored).toBeDefined();
    if (gdbStored !== undefined) {
      const raw = gdbStored.raw_result as Record<string, unknown>;
      const prov = raw.dynamic_provenance as Record<string, unknown>;
      expect(prov.provider_id).toBe("gdb");
      expect(prov.provider_session_id).toBe("gdb-sess-1");
      expect(prov.is_partial).toBe(false);
      expect(prov.modules).toEqual([]);
    }
  } finally {
    reopened.value.close();
  }
});

it("is a no-op when no knowledge project is open (sink returns undefined)", async () => {
  const ev = makeDebuggerEvidence({
    providerId: "gdb",
    sessionId: "gdb-no-project",
    command: "bt",
  });
  await expect(
    persistDebuggerObservation({
      sink: () => undefined,
      providerId: "gdb",
      sessionId: "gdb-no-project",
      executed: ok({
        result: { completion_status: "complete", output_truncated: false },
        evidence: ev,
      }),
    }),
  ).resolves.toBeUndefined();
});

it("marks timeout, truncation, and completion_status unknown as isPartial: true", async () => {
  const dir = await createTestTempDirectory("rea-m42c-partial-");
  const dbPath = join(dir, "partial.sqlite");
  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  try {
    expect((await manager.openForConnection(ref, { dbPath })).ok).toBe(true);

    const truncatedEv = makeDebuggerEvidence({
      providerId: "rizin",
      sessionId: "rz-trunc",
      command: "px 999999",
      completionStatus: "unknown",
      outputTruncated: true,
    });
    const timeoutEv = makeDebuggerEvidence({
      providerId: "gdb",
      sessionId: "gdb-timeout",
      command: "continue",
      completionStatus: "unknown",
      outputTruncated: false,
    });

    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "rizin",
      sessionId: "rz-trunc",
      executed: ok({
        result: { completion_status: "unknown", output_truncated: true },
        evidence: truncatedEv,
      }),
    });
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "gdb-timeout",
      executed: ok({
        result: { completion_status: "unknown", output_truncated: false },
        evidence: timeoutEv,
      }),
    });
  } finally {
    manager.closeForConnection(ref);
  }

  const reopened = await reopenStore(dbPath);
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const listed = reopened.value.listEvidence({});
    expect(listed.ok && listed.value).toHaveLength(2);
    if (listed.ok) {
      for (const item of listed.value) {
        const prov = (item.raw_result as Record<string, unknown>)
          .dynamic_provenance as Record<string, unknown>;
        expect(prov.is_partial).toBe(true);
      }
    }
  } finally {
    reopened.value.close();
  }
});

it("persists partialObservation from error and skips cancellation before command dispatch", async () => {
  const dir = await createTestTempDirectory("rea-m42c-cancel-");
  const dbPath = join(dir, "cancel.sqlite");
  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  try {
    expect((await manager.openForConnection(ref, { dbPath })).ok).toBe(true);

    // Cancellation BEFORE dispatch: no partialObservation -> nothing persisted.
    const cancelBefore = new AnalysisCancelledError("gdb_console", {
      userMessage: "aborted",
    });
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "gdb-cancel-before",
      executed: err(cancelBefore),
    });

    // Cancellation AFTER dispatch: carries partialObservation -> persisted with isPartial: true.
    const partialEv = makeDebuggerEvidence({
      providerId: "rizin",
      sessionId: "rz-cancel-after",
      command: "dc",
      completionStatus: "unknown",
    });
    const cancelAfter = new AnalysisCancelledError("rizin_debug_command", {
      userMessage: "aborted",
      partialObservation: partialEv,
    });
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "rizin",
      sessionId: "rz-cancel-after",
      executed: err(cancelAfter),
    });
  } finally {
    manager.closeForConnection(ref);
  }

  const reopened = await reopenStore(dbPath);
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const listed = reopened.value.listEvidence({});
    expect(listed.ok).toBe(true);
    if (listed.ok) {
      expect(listed.value).toHaveLength(1);
      const first = listed.value[0];
      expect(first).toBeDefined();
      if (first === undefined) return;
      const prov = (first.raw_result as Record<string, unknown>)
        .dynamic_provenance as Record<string, unknown>;
      expect(prov.provider_id).toBe("rizin");
      expect(prov.provider_session_id).toBe("rz-cancel-after");
      expect(prov.is_partial).toBe(true);
    }
  } finally {
    reopened.value.close();
  }
});

it("deduplicates identical Evidence and tracks PID reuse across distinct sessions", async () => {
  const dir = await createTestTempDirectory("rea-m42c-dedup-");
  const dbPath = join(dir, "dedup.sqlite");
  const manager = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const ref = {};
  try {
    expect((await manager.openForConnection(ref, { dbPath })).ok).toBe(true);

    const ev1 = makeDebuggerEvidence({
      providerId: "gdb",
      sessionId: "sess-a",
      command: "info proc",
      pid: 4242,
    });
    const execution: DebuggerCommandExecutionLike = {
      result: {
        completion_status: "complete",
        output_truncated: false,
        pid: 4242,
      },
      evidence: ev1,
    };

    // Persist same Evidence twice in same session -> deduplicated by store.
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "sess-a",
      executed: ok(execution),
    });
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "sess-a",
      executed: ok(execution),
    });

    // Reused PID in a distinct session -> recorded with its own provider_session_id.
    const ev2 = makeDebuggerEvidence({
      providerId: "gdb",
      sessionId: "sess-b",
      command: "info proc",
      pid: 4242,
    });
    await persistDebuggerObservation({
      sink: () => manager.sinkForConnection(ref),
      providerId: "gdb",
      sessionId: "sess-b",
      executed: ok({
        result: {
          completion_status: "complete",
          output_truncated: false,
          pid: 4242,
        },
        evidence: ev2,
      }),
    });
  } finally {
    manager.closeForConnection(ref);
  }

  const reopened = await reopenStore(dbPath);
  expect(reopened.ok).toBe(true);
  if (!reopened.ok) return;
  try {
    const listed = reopened.value.listEvidence({});
    expect(listed.ok).toBe(true);
    if (listed.ok) {
      expect(listed.value).toHaveLength(2);
      const sessionIds = listed.value.map(
        (e) =>
          (
            (e.raw_result as Record<string, unknown>)
              .dynamic_provenance as Record<string, unknown>
          ).provider_session_id,
      );
      expect(new Set(sessionIds)).toEqual(new Set(["sess-a", "sess-b"]));
      for (const e of listed.value) {
        const prov = (e.raw_result as Record<string, unknown>)
          .dynamic_provenance as Record<string, unknown>;
        expect(prov.pid).toBe(4242);
      }
    }
  } finally {
    reopened.value.close();
  }
});

it("logs warning and never throws when sink fails or throws", async () => {
  const warn = vi.fn();
  const logger: DebuggerObservationLogger = { warn };
  const ev = makeDebuggerEvidence({
    providerId: "gdb",
    sessionId: "gdb-fail",
    command: "x/i $pc",
  });

  await expect(
    persistDebuggerObservation({
      sink: () => ({
        recordDynamicObservation: async () =>
          err(
            new AnalysisOutputError("knowledge", "write_failed", {
              userMessage: "disk full",
            }),
          ),
      }),
      providerId: "gdb",
      sessionId: "gdb-fail",
      executed: ok({
        result: { completion_status: "complete" },
        evidence: ev,
      }),
      logger,
    }),
  ).resolves.toBeUndefined();

  await expect(
    persistDebuggerObservation({
      sink: () => ({
        recordDynamicObservation: async () => {
          throw new Error("boom");
        },
      }),
      providerId: "rizin",
      sessionId: "rz-fail",
      executed: ok({
        result: { completion_status: "complete" },
        evidence: ev,
      }),
      logger,
    }),
  ).resolves.toBeUndefined();

  expect(warn).toHaveBeenCalledTimes(2);
});
