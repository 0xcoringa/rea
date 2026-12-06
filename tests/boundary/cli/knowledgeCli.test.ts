import { join } from "node:path";
import { expect, it } from "vitest";
import {
  CLI_COMMAND_REGISTRATIONS,
  CLI_REGISTRATION_ORDER,
} from "../../../src/cli/cliCommandRegistrations.js";
import { createCliShell } from "../../../src/cli/cliShell.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const SHA = "a".repeat(64);

const createKnowledgeCli = async () => {
  const reg = CLI_COMMAND_REGISTRATIONS.knowledge;
  const mod = await reg.load();
  return createCliShell({
    selectedEnvironment: {},
    registrations: [{ registration: reg, module: mod }],
  });
};

const runServe = async (
  cli: Awaited<ReturnType<typeof createKnowledgeCli>>,
  args: readonly string[],
) => {
  let out = "";
  let errOut = "";
  await cli.serve(args, {
    stdout: (text: string) => {
      out += text;
    },
    stderr: (text: string) => {
      errOut += text;
    },
  });
  return { out, errOut };
};

it("registers Knowledge/Intelligence CLI commands in CLI registration order and discovers them via --help", async () => {
  expect(CLI_REGISTRATION_ORDER).toContain("knowledge");
  const cli = await createKnowledgeCli();
  const help = await runServe(cli, ["--help"]);
  expect(help.out).toContain("assess-investigation");
  expect(help.out).toContain("query-investigation-graph");
  expect(help.out).toContain("list-portable-annotations");
  expect(help.out).toContain("annotate-module-location");
  expect(help.out).toContain("export-investigation-project");
  expect(help.out).toContain("import-investigation-project");
});

it("CLI executes assess-investigation, query-investigation-graph, list-portable-annotations, export/import, and reports invalid arguments", async () => {
  const dir = await createTestTempDirectory("rea-m34c-cli-");
  const dbPath = join(dir, "cli-proj.sqlite");
  const exportPath = join(dir, "archive.json");
  const db2Path = join(dir, "cli-proj-2.sqlite");
  const cli = await createKnowledgeCli();

  // 1. assess-investigation (no LLM dependency, deterministic)
  const assess = await runServe(cli, [
    "assess-investigation",
    "--db",
    dbPath,
    "--target",
    SHA,
    "--now_utc",
    "2026-12-06T14:30:00.000Z",
    "--json",
  ]);
  const assessJson = JSON.parse(assess.out) as Record<string, unknown>;
  expect(assessJson.target_sha256).toBe(SHA);
  expect(assessJson.used_reasoning_fallback).toBe(false);

  // 2. Invalid target SHA -> structured CLI error envelope
  const invalid = await runServe(cli, [
    "assess-investigation",
    "--db",
    dbPath,
    "--target",
    "bad-sha",
    "--json",
  ]);
  const invalidJson = JSON.parse(invalid.out || invalid.errOut) as Record<
    string,
    unknown
  >;
  expect(invalidJson.error).toBe("Analysis failed");

  // 3. query-investigation-graph
  const graph = await runServe(cli, [
    "query-investigation-graph",
    "--db",
    dbPath,
    "--json",
  ]);
  const graphJson = JSON.parse(graph.out) as {
    readonly graph_revision: number;
    readonly nodes: readonly unknown[];
  };
  expect(graphJson.graph_revision).toBeGreaterThanOrEqual(0);
  expect(Array.isArray(graphJson.nodes)).toBe(true);

  // 4. list-portable-annotations (empty result)
  const anns = await runServe(cli, [
    "list-portable-annotations",
    "--db",
    dbPath,
    "--module",
    SHA,
    "--json",
  ]);
  const annsJson = JSON.parse(anns.out) as {
    readonly annotations: readonly unknown[];
  };
  expect(annsJson.annotations).toEqual([]);

  // 5. export-investigation-project -> import-investigation-project into second SQLite project
  const exp = await runServe(cli, [
    "export-investigation-project",
    "--db",
    dbPath,
    "--output",
    exportPath,
    "--json",
  ]);
  const expJson = JSON.parse(exp.out) as { readonly project_format: number };
  expect(expJson.project_format).toBe(1);

  const imp = await runServe(cli, [
    "import-investigation-project",
    "--db",
    db2Path,
    "--input",
    exportPath,
    "--json",
  ]);
  const impJson = JSON.parse(imp.out) as { readonly imported: boolean };
  expect(impJson.imported).toBe(true);
});
