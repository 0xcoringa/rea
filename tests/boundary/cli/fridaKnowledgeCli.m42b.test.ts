import { join } from "node:path";
import { expect, it } from "vitest";
import { CLI_COMMAND_REGISTRATIONS } from "../../../src/cli/cliCommandRegistrations.js";
import { createCliShell } from "../../../src/cli/cliShell.js";
import { createSqliteProjectStoreFactory } from "../../../src/composition/knowledgeProject.js";
import { ok } from "../../../src/domain/result.js";
import { sha256Hex } from "../../../src/kernel/sha256Hex.js";
import type {
  FridaInstrumentationPort,
  FridaScriptObservation,
  FridaSessionStatus,
} from "../../../src/ports/frida/FridaInstrumentationPort.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const createMockPort = (): FridaInstrumentationPort => {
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
      const sessionId = `cli-frida-${String(seq)}`;
      const status: FridaSessionStatus = {
        sessionId,
        deviceId: "local",
        target: input.mode === "spawn" ? input.program : String(input.pid),
        pid: input.mode === "spawn" ? 9000 + seq : input.pid,
        mode: input.mode,
        state: "paused",
        targetResumeObserved: false,
        scripts: [],
        messages: [{ via: "cli" }] as never,
        messagesTruncated: false,
      };
      sessions.set(sessionId, status);
      return ok(status);
    },
    loadScript: async (sessionId) => {
      const obs: FridaScriptObservation = {
        scriptId: `scr-${sessionId}`,
        sourceKind: "inline",
        sourcePath: null,
        sourceSha256: sha256Hex(Buffer.from("cli")),
        messages: [{ via: "cli" }] as never,
        messagesTruncated: false,
      };
      return ok(obs);
    },
    resumeSession: async () => ok(undefined),
    unloadScript: async () => ok(undefined),
    status: (sessionId) => sessions.get(sessionId),
    closeSession: async () => ok({ targetResumeObserved: false }),
    closeAll: async () => {},
  };
};

it("M4.2b CLI: supports instrument-with-frida with --db persistence and without --db", async () => {
  const dir = await createTestTempDirectory("rea-m42b-cli-");
  const dbCli = join(dir, "cli.sqlite");
  const cli = createCliShell({
    selectedEnvironment: {},
    fridaInstrumentation: createMockPort(),
    registrations: [
      {
        registration: CLI_COMMAND_REGISTRATIONS.frida,
        module: await CLI_COMMAND_REGISTRATIONS.frida.load(),
      },
    ],
  });

  let outNoDb = "";
  await cli.serve(
    [
      "instrument-with-frida",
      "attach",
      "3333",
      "--script",
      "send('no-db')",
      "--duration-ms",
      "1",
    ],
    { stdout: (s: string) => (outNoDb += s), stderr: () => {} },
  );
  expect(outNoDb).toContain("instrument_with_frida");

  let outWithDb = "";
  await cli.serve(
    [
      "instrument-with-frida",
      "attach",
      "4444",
      "--script",
      "send('with-db')",
      "--duration-ms",
      "1",
      "--db",
      dbCli,
    ],
    { stdout: (s: string) => (outWithDb += s), stderr: () => {} },
  );
  expect(outWithDb).toContain("instrument_with_frida");

  const cliStore = await createSqliteProjectStoreFactory()({
    dbPath: dbCli,
    projectId: "cli-proj",
    reaPackageVersion: "7.0.0",
  });
  expect(cliStore.ok).toBe(true);
  if (cliStore.ok) {
    try {
      const evs = cliStore.value.listEvidence({});
      expect(evs.ok && evs.value.length).toBe(1);
    } finally {
      cliStore.value.close();
    }
  }
});
