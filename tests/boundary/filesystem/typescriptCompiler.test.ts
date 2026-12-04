import { spawnSync } from "node:child_process";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { expect, it } from "vitest";
import { z } from "zod";

import {
  resolveTypeScriptCompiler,
  resolveTypeScriptResourcePolicy,
  selectTypeScriptCompiler,
} from "../../../scripts/run-typescript.mjs";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const repository = fileURLToPath(new URL("../../../", import.meta.url));
const launcher = join(repository, "scripts/run-typescript.mjs");
const require = createRequire(import.meta.url);
const rustPackage = z
  .object({
    version: z.string(),
    optionalDependencies: z.record(z.string(), z.string()),
  })
  .parse(
    JSON.parse(await readFile(require.resolve("tsrs/package.json"), "utf8")),
  );
const officialPackage = z
  .object({ version: z.string() })
  .parse(
    JSON.parse(
      await readFile(require.resolve("typescript/package.json"), "utf8"),
    ),
  );
const execute = (script: string, args: string[]) =>
  spawnSync(process.execPath, [script, ...args], {
    encoding: "utf8",
    timeout: 15_000,
    env: { ...process.env, TURBO_HASH: undefined },
  });

it.each([
  ["linux", "x64", "tsrs"],
  ["linux", "arm64", "tsrs"],
  ["darwin", "arm64", "tsrs"],
  ["darwin", "x64", "tsrs"],
  ["win32", "x64", "typescript"],
  ["win32", "arm64", "typescript"],
  ["android", "arm64", "typescript"],
  ["linux", "riscv64", "typescript"],
])(
  "selects %s/%s compiler %s from the pinned inventory",
  (platform, arch, compiler) => {
    expect(
      selectTypeScriptCompiler(
        platform,
        arch,
        rustPackage.optionalDependencies,
      ),
    ).toBe(compiler);
  },
);

it("always retains the official compiler on Windows", () => {
  expect(
    selectTypeScriptCompiler("win32", "x64", { "@tsrs/win32-x64": "future" }),
  ).toBe("typescript");
});

it("runs the selected installed compiler", () => {
  const result = execute(launcher, ["--version"]);
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  const compiler = selectTypeScriptCompiler(
    process.platform,
    process.arch,
    rustPackage.optionalDependencies,
  );
  expect(result.stdout).toContain(
    compiler === "tsrs"
      ? `tsrs ${rustPackage.version}`
      : `Version ${officialPackage.version}`,
  );
});

it("forwards build arguments and preserves real type errors and exit status", async () => {
  const root = await createTestTempDirectory("rea-typescript-compiler-");
  const input = join(root, "input.ts");
  await writeFile(
    join(root, "tsconfig.json"),
    JSON.stringify({
      compilerOptions: {
        strict: true,
        target: "ES2023",
        types: [],
        outDir: "output",
      },
      files: ["input.ts"],
    }),
  );
  await writeFile(input, "export const value: number = 1;\n");
  const valid = execute(launcher, ["-p", root, "--pretty", "false"]);
  expect(valid.error).toBeUndefined();
  expect(valid.status, valid.stdout + valid.stderr).toBe(0);
  expect(await readFile(join(root, "output/input.js"), "utf8")).toContain(
    "value = 1",
  );
  const resourceArgs =
    resolveTypeScriptCompiler().name === "tsrs"
      ? ["--checkers", "1", "--maxMemory", "1G"]
      : ["--checkers", "1"];
  const checked = execute(launcher, ["-p", root, "--noEmit", ...resourceArgs]);
  expect(checked.error).toBeUndefined();
  expect(checked.status, checked.stdout + checked.stderr).toBe(0);
  await writeFile(input, 'export const value: number = "invalid";\n');
  const invalid = execute(launcher, [
    "-p",
    root,
    "--noEmit",
    "--pretty",
    "false",
  ]);
  const direct = execute(resolveTypeScriptCompiler().launcher, [
    "-p",
    root,
    "--noEmit",
    "--pretty",
    "false",
  ]);
  expect(direct.error).toBeUndefined();
  expect(direct.status, direct.stdout + direct.stderr).toBeGreaterThan(0);
  expect(direct.stdout + direct.stderr).toContain("TS2322");
  expect(invalid.error).toBeUndefined();
  expect(invalid.status, invalid.stdout + invalid.stderr).toBe(direct.status);
  expect(invalid.stdout + invalid.stderr).toContain("TS2322");
  expect(await readFile(join(root, "output/input.js"), "utf8")).toContain(
    "value = 1",
  );
});

it.skipIf(process.platform === "win32")(
  "does not retry failed supported compilers with the official compiler",
  async () => {
    const root = await createTestTempDirectory("rea-typescript-failure-");
    const script = join(root, "run-typescript.mjs");
    await copyFile(launcher, script);
    for (const name of ["tsrs", "typescript"]) {
      const directory = join(root, "node_modules", name);
      await mkdir(directory, { recursive: true });
      await writeFile(
        join(directory, "package.json"),
        JSON.stringify({
          name,
          type: "module",
          bin: { [name === "tsrs" ? "tsrs" : "tsc"]: "cli.mjs" },
          optionalDependencies: {
            [`@tsrs/${process.platform}-${process.arch}`]: "fixture",
          },
        }),
      );
      await writeFile(
        join(directory, "cli.mjs"),
        name === "tsrs"
          ? 'console.error("supported compiler failed"); process.exitCode = 42;\n'
          : 'console.log("unexpected fallback");\n',
      );
    }
    const result = execute(script, ["--noEmit"]);
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout + result.stderr).toBe(42);
    expect(result.stderr).toContain("supported compiler failed");
    expect(result.stdout).not.toContain("unexpected fallback");
    // The same selection must expose a missing installed launcher as a failure.
    await writeFile(
      join(root, "node_modules/tsrs/package.json"),
      JSON.stringify({
        name: "tsrs",
        bin: { tsrs: "missing.mjs" },
        optionalDependencies: {
          [`@tsrs/${process.platform}-${process.arch}`]: "fixture",
        },
      }),
    );
    const missing = execute(script, ["--noEmit"]);
    expect(missing.status, missing.stdout + missing.stderr).toBe(1);
    expect(missing.stderr).toContain("ERR_MODULE_NOT_FOUND");
    expect(missing.stdout).not.toContain("unexpected fallback");
  },
);

it.each([undefined, "typescript@stale"])(
  "rejects missing or stale compiler identity %s inside a Turbo task",
  (identity) => {
    const result = spawnSync(process.execPath, [launcher, "--version"], {
      encoding: "utf8",
      timeout: 15_000,
      env: {
        ...process.env,
        TURBO_HASH: "compiler-task",
        REA_TYPESCRIPT_COMPILER: identity,
      },
    });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stdout + result.stderr).toBe(1);
    expect(result.stderr).toContain("Compiler identity is missing or stale");
  },
);

const MIB = 1024 * 1024;

it("adapts TypeScript compiler resource policy to constrained, extreme-low, and high memory hosts", () => {
  const constrained = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["-p", "tsconfig.build.json"],
    env: {},
    totalMemoryBytes: 7079 * MIB,
    freeMemoryBytes: 2500 * MIB,
    parallelism: 4,
  });
  expect(constrained.defaultArgs).toEqual(["--checkers", "1"]);
  expect(constrained.envOverrides).toEqual({
    GOMEMLIMIT: "1375MiB",
    GOMAXPROCS: "2",
  });
  expect(constrained.warning).toBeUndefined();

  // Never clamp up to 1024 MiB when free memory is below 1024 MiB.
  const tightConstrained = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["-p", "tsconfig.build.json"],
    env: {},
    totalMemoryBytes: 7079 * MIB,
    freeMemoryBytes: 900 * MIB,
    parallelism: 4,
  });
  expect(tightConstrained.defaultArgs).toEqual(["--checkers", "1"]);
  expect(tightConstrained.envOverrides.GOMEMLIMIT).toBe("495MiB");

  const extremeLow = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["-p", "tsconfig.build.json"],
    env: {},
    totalMemoryBytes: 4096 * MIB,
    freeMemoryBytes: 500 * MIB,
    parallelism: 4,
  });
  expect(extremeLow.defaultArgs).toEqual(["--checkers", "1"]);
  expect(extremeLow.envOverrides).toEqual({
    GOMEMLIMIT: "275MiB",
    GOMAXPROCS: "1",
  });
  expect(extremeLow.warning).toContain("Extreme low free memory");

  const criticalLow = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["-p", "tsconfig.build.json"],
    env: {},
    totalMemoryBytes: 4096 * MIB,
    freeMemoryBytes: 200 * MIB,
    parallelism: 4,
  });
  expect(criticalLow.defaultArgs).toEqual(["--checkers", "1"]);
  expect(criticalLow.envOverrides).toEqual({
    GOMEMLIMIT: "200MiB",
    GOMAXPROCS: "1",
  });
  expect(criticalLow.warning).toContain("Extreme low free memory");

  const highMemory = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["-p", "tsconfig.build.json"],
    env: {},
    totalMemoryBytes: 32768 * MIB,
    freeMemoryBytes: 20480 * MIB,
    parallelism: 8,
  });
  expect(highMemory.defaultArgs).toEqual(["--checkers", "2"]);
  expect(highMemory.envOverrides).toEqual({
    GOMEMLIMIT: "3072MiB",
  });
  expect(highMemory.warning).toBeUndefined();
});

it("preserves explicit --checkers N, --checkers=N, GOMEMLIMIT, and GOMAXPROCS overrides", () => {
  const spaced = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["--checkers", "4", "--noEmit"],
    env: { GOMEMLIMIT: "4GiB", GOMAXPROCS: "4" },
    totalMemoryBytes: 4096 * MIB,
    freeMemoryBytes: 500 * MIB,
    parallelism: 4,
  });
  expect(spaced.defaultArgs).toEqual([]);
  expect(spaced.envOverrides).toEqual({});

  const equals = resolveTypeScriptResourcePolicy({
    compilerName: "typescript",
    args: ["--checkers=3", "--noEmit"],
    env: { GOMEMLIMIT: "2500MiB" },
    totalMemoryBytes: 7079 * MIB,
    freeMemoryBytes: 1500 * MIB,
    parallelism: 4,
  });
  expect(equals.defaultArgs).toEqual([]);
  expect(equals.envOverrides).toEqual({ GOMAXPROCS: "2" });

  const tsrs = resolveTypeScriptResourcePolicy({
    compilerName: "tsrs",
    args: ["--checkers=2", "--maxMemory=2G"],
    env: {},
    totalMemoryBytes: 7079 * MIB,
    freeMemoryBytes: 1500 * MIB,
    parallelism: 4,
  });
  expect(tsrs.defaultArgs).toEqual([]);
  expect(tsrs.envOverrides).toEqual({});
});

it("preserves both --checkers N and --checkers=N identically to invoking the compiler directly", () => {
  const spaced = execute(launcher, ["--checkers", "1", "--version"]);
  expect(spaced.error).toBeUndefined();
  expect(spaced.status, spaced.stdout + spaced.stderr).toBe(0);

  const equalsViaLauncher = execute(launcher, ["--checkers=1", "--version"]);
  const equalsDirect = execute(resolveTypeScriptCompiler().launcher, [
    "--checkers=1",
    "--version",
  ]);
  expect(equalsViaLauncher.error).toBeUndefined();
  expect(equalsViaLauncher.status).toBe(equalsDirect.status);
  expect(equalsViaLauncher.stdout + equalsViaLauncher.stderr).toBe(
    equalsDirect.stdout + equalsDirect.stderr,
  );
});
