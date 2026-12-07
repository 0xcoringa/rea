import { existsSync } from "node:fs";
import { join } from "node:path";
import pino from "pino";
import { expect, it, vi } from "vitest";
import { registerReverseEngineeringCommands } from "../../../src/cli/reverseEngineeringCommands.js";
import { createSqliteProjectStoreFactory } from "../../../src/composition/knowledgeProject.js";
import {
  CLI_COMMANDS,
  cliCommandFor,
} from "../../../src/contracts/cliCommandNames.js";
import { AnalysisOutputError } from "../../../src/domain/analysisErrorCore.js";
import { createEvidence } from "../../../src/domain/evidence.js";
import { err, ok } from "../../../src/domain/result.js";
import { unknownTarget } from "../../../src/domain/targetIdentity.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { createCommandCli } from "../../support/cli/commandCli.js";

const createMockGdbCliManager = () => {
  const closeSpy = vi.fn(async () =>
    ok({ target_state: "none_observed" as const }),
  );
  const closeAllSpy = vi.fn(async () => {});
  const factory = () => ({
    start: async () =>
      ok({ session_id: "cli-gdb-1", mi_version: "mi3" as const }),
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
            completion_status: "complete",
            output_truncated: false,
          },
        },
      );
      return ok({
        result: {
          command,
          mi: "",
          records: [],
          console: "ok",
          target: "",
          log: "",
          output_truncated: false,
          completion_status: "complete" as const,
        },
        evidence,
      });
    },
    close: closeSpy,
    closeAll: closeAllSpy,
  });
  return { factory, closeSpy, closeAllSpy };
};

const createMockRizinCliManager = () => {
  const closeSpy = vi.fn(async () =>
    ok({ target_state: "none_observed" as const }),
  );
  const closeAllSpy = vi.fn(async () => {});
  const factory = () => ({
    start: async () => ok({ session_id: "cli-rz-1", backend: null }),
    execute: async (sessionId: string, command: string) => {
      if (command === "fail-cmd") {
        const partialEv = createEvidence(
          unknownTarget("not-observed"),
          { id: "rizin.debugger", name: "Rizin Debugger", version: null },
          {
            predicateType: "rea.debugger.command-observation",
            operation: "rizin_debug_command",
            parameters: { session_id: sessionId, command },
            result: {
              command,
              completion_status: "unknown",
              output_truncated: true,
            },
          },
        );
        return err(
          new AnalysisOutputError("rizin", "rizin_debug_command", {
            userMessage: "command failed with partial",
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
            completion_status: "complete",
            output_truncated: false,
          },
        },
      );
      return ok({
        result: {
          command,
          output: "ok",
          output_scope: "command_and_interleaved_session_output" as const,
          output_truncated: false,
          completion_status: "complete" as const,
          backend: null,
        },
        evidence,
      });
    },
    close: closeSpy,
    closeAll: closeAllSpy,
  });
  return { factory, closeSpy, closeAllSpy };
};

it("M4.2c CLI: debug-with-gdb and debug-with-rizin support optional --db persistence and clean close", async () => {
  const dir = await createTestTempDirectory("rea-m42c-cli-");
  const gdbDb = join(dir, "gdb.sqlite");
  const rizinDb = join(dir, "rizin.sqlite");
  const unusedDb = join(dir, "unused.sqlite");

  const gdbMock = createMockGdbCliManager();
  const rizinMock = createMockRizinCliManager();
  const cli = createCommandCli();
  const runCli = async (args: string[]) => {
    let stdout = "";
    await cli.serve(args, {
      stdout: (s: string) => {
        stdout += s;
      },
    });
    return { stdout };
  };

  registerReverseEngineeringCommands(
    cli,
    pino({ level: "silent" }),
    {},
    gdbMock.factory,
    undefined,
    rizinMock.factory,
  );

  // Without --db: no database is created.
  const noDbOut = await runCli([
    cliCommandFor(CLI_COMMANDS.debugWithGdb),
    "bt",
    "--inferior-tty",
    "/dev/pts/1",
  ]);
  expect(noDbOut.stdout).toContain("gdb_console");
  expect(existsSync(unusedDb)).toBe(false);

  // GDB with --db: persists Evidence and closes manager + project.
  const gdbOut = await runCli([
    cliCommandFor(CLI_COMMANDS.debugWithGdb),
    "info registers",
    "--inferior-tty",
    "/dev/pts/1",
    "--db",
    gdbDb,
  ]);
  expect(gdbOut.stdout).toContain("gdb_console");

  // Rizin with --db (success + failure with partialObservation): persists both and closes cleanly.
  const rzOut = await runCli([
    cliCommandFor(CLI_COMMANDS.debugWithRizin),
    "/tmp/target",
    "dr",
    "--inferior-tty",
    "/dev/pts/1",
    "--db",
    rizinDb,
  ]);
  expect(rzOut.stdout).toContain("rizin_debug_command");

  await runCli([
    cliCommandFor(CLI_COMMANDS.debugWithRizin),
    "/tmp/target",
    "fail-cmd",
    "--inferior-tty",
    "/dev/pts/1",
    "--db",
    rizinDb,
  ]);

  expect(gdbMock.closeSpy).toHaveBeenCalledTimes(2);
  expect(gdbMock.closeAllSpy).toHaveBeenCalledTimes(2);
  expect(rizinMock.closeSpy).toHaveBeenCalledTimes(2);
  expect(rizinMock.closeAllSpy).toHaveBeenCalledTimes(2);

  const factory = createSqliteProjectStoreFactory();
  const gdbStore = await factory({
    dbPath: gdbDb,
    projectId: "gdb-cli",
    reaPackageVersion: "7.0.0",
  });
  const rzStore = await factory({
    dbPath: rizinDb,
    projectId: "rz-cli",
    reaPackageVersion: "7.0.0",
  });
  expect(gdbStore.ok && rzStore.ok).toBe(true);
  if (!gdbStore.ok || !rzStore.ok) return;
  try {
    const gdbListed = gdbStore.value.listEvidence({});
    expect(gdbListed.ok && gdbListed.value).toHaveLength(1);
    const rzListed = rzStore.value.listEvidence({});
    expect(rzListed.ok && rzListed.value).toHaveLength(2);
    expect(gdbStore.value.listModuleInstances({})).toEqual(ok([]));
    expect(rzStore.value.listModuleInstances({})).toEqual(ok([]));
  } finally {
    gdbStore.value.close();
    rzStore.value.close();
  }
});
