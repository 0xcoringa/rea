#!/usr/bin/env node

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { availableParallelism, freemem, totalmem } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const MIB = 1024 * 1024;
const EXTREME_LOW_FREE_MEM_MIB = 768;
const CONSTRAINED_TOTAL_MEM_MIB = 8192;
const CONSTRAINED_FREE_MEM_MIB = 3072;
const EXTREME_LOW_SOFT_FLOOR_MIB = 256;
const CONSTRAINED_SOFT_CAP_MIB = 1536;
const HIGH_MEM_SOFT_TARGET_MIB = 3072;

const hasFlag = (args, name) =>
  args.some((argument) => argument === name || argument.startsWith(`${name}=`));

const positiveMiB = (bytes) =>
  typeof bytes === "number" && Number.isFinite(bytes) && bytes > 0
    ? bytes / MIB
    : undefined;

/** Use the pinned package's platform inventory; let its launcher select libc. */
export const selectTypeScriptCompiler = (
  platform,
  arch,
  optionalDependencies,
) => {
  if (platform === "win32") return "typescript";
  const prefix = `@tsrs/${platform}-${arch}`;
  return Object.keys(optionalDependencies).some(
    (name) => name === prefix || name.startsWith(`${prefix}-`),
  )
    ? "tsrs"
    : "typescript";
};

export const resolveTypeScriptCompiler = () => {
  const require = createRequire(import.meta.url);
  const rustPackagePath = require.resolve("tsrs/package.json");
  const rustPackage = JSON.parse(readFileSync(rustPackagePath, "utf8"));
  const compiler = selectTypeScriptCompiler(
    process.platform,
    process.arch,
    rustPackage.optionalDependencies,
  );
  const packagePath =
    compiler === "tsrs"
      ? rustPackagePath
      : require.resolve("typescript/package.json");
  const metadata =
    compiler === "tsrs"
      ? rustPackage
      : JSON.parse(readFileSync(packagePath, "utf8"));
  const command = compiler === "tsrs" ? "tsrs" : "tsc";
  return {
    name: compiler,
    identity: `${compiler}@${metadata.version}`,
    launcher: resolve(dirname(packagePath), metadata.bin[command]),
  };
};

const clampPositiveInt = (value, fallback) =>
  typeof value === "number" && Number.isFinite(value) && value >= 1
    ? Math.floor(value)
    : fallback;

const hasNonEmptyEnv = (env, key) => env[key] !== undefined && env[key] !== "";

const resolveGoSoftMemoryTarget = ({
  freeMemMiB,
  extremeLowMemory,
  constrainedMemory,
}) => {
  if (freeMemMiB === undefined)
    return { gomemlimit: undefined, warning: undefined };
  if (extremeLowMemory) {
    // Keep soft Go GC target below freeMemMiB even under extreme pressure.
    const proportionalMiB = Math.max(64, Math.floor(freeMemMiB * 0.55));
    const softTargetMiB = Math.min(
      Math.max(EXTREME_LOW_SOFT_FLOOR_MIB, proportionalMiB),
      Math.max(64, Math.floor(freeMemMiB)),
    );
    const gomemlimit = `${softTargetMiB}MiB`;
    return {
      gomemlimit,
      warning: `Extreme low free memory (${Math.floor(freeMemMiB)} MiB); running tsc with --checkers 1 and soft Go GC target GOMEMLIMIT=${gomemlimit} (not a hard process cap).`,
    };
  }
  if (constrainedMemory) {
    const softTargetMiB = Math.min(
      CONSTRAINED_SOFT_CAP_MIB,
      Math.floor(freeMemMiB * 0.55),
    );
    return { gomemlimit: `${softTargetMiB}MiB`, warning: undefined };
  }
  return { gomemlimit: `${HIGH_MEM_SOFT_TARGET_MIB}MiB`, warning: undefined };
};

/**
 * Compute adaptive resource flags and Go runtime GC hints without overriding
 * explicit caller choices. Note that GOMEMLIMIT is a soft Go GC target, not a
 * hard OS working-set cap.
 * @param {{
 *   readonly compilerName: "tsrs" | "typescript";
 *   readonly args: readonly string[];
 *   readonly env: Readonly<Record<string, string | undefined>>;
 *   readonly totalMemoryBytes?: number;
 *   readonly freeMemoryBytes?: number;
 *   readonly parallelism?: number;
 * }} input
 */
export const resolveTypeScriptResourcePolicy = ({
  compilerName,
  args,
  env,
  totalMemoryBytes,
  freeMemoryBytes,
  parallelism = 1,
}) => {
  const safeParallelism = clampPositiveInt(parallelism, 1);
  const checkersSpecified = hasFlag(args, "--checkers");
  if (compilerName === "tsrs") {
    const defaults = [
      ...(checkersSpecified
        ? []
        : ["--checkers", String(Math.min(2, safeParallelism))]),
      ...(hasFlag(args, "--maxMemory") ? [] : ["--maxMemory", "3G"]),
    ];
    return { defaultArgs: defaults, envOverrides: {}, warning: undefined };
  }

  const totalMemMiB = positiveMiB(totalMemoryBytes);
  const freeMemMiB = positiveMiB(freeMemoryBytes);
  const extremeLowMemory =
    freeMemMiB !== undefined && freeMemMiB < EXTREME_LOW_FREE_MEM_MIB;
  const constrainedMemory =
    extremeLowMemory ||
    freeMemMiB === undefined ||
    (totalMemMiB !== undefined && totalMemMiB <= CONSTRAINED_TOTAL_MEM_MIB) ||
    freeMemMiB < CONSTRAINED_FREE_MEM_MIB;

  const defaultArgs = checkersSpecified
    ? []
    : [
        "--checkers",
        String(constrainedMemory ? 1 : Math.min(2, safeParallelism)),
      ];

  /** @type {Record<string, string>} */
  const envOverrides = {};
  const { gomemlimit, warning } = hasNonEmptyEnv(env, "GOMEMLIMIT")
    ? { gomemlimit: undefined, warning: undefined }
    : resolveGoSoftMemoryTarget({
        freeMemMiB,
        extremeLowMemory,
        constrainedMemory,
      });
  if (gomemlimit !== undefined) envOverrides.GOMEMLIMIT = gomemlimit;

  if (!hasNonEmptyEnv(env, "GOMAXPROCS")) {
    if (extremeLowMemory) envOverrides.GOMAXPROCS = "1";
    else if (constrainedMemory)
      envOverrides.GOMAXPROCS = String(Math.min(2, safeParallelism));
  }

  return { defaultArgs, envOverrides, warning };
};

const main = async () => {
  const compiler = resolveTypeScriptCompiler();
  if (
    process.env.TURBO_HASH !== undefined &&
    process.env.REA_TYPESCRIPT_COMPILER !== compiler.identity
  )
    throw new Error(
      "Compiler identity is missing or stale. Run Turbo through scripts/run-turbo.mjs.",
    );
  const args = process.argv.slice(2);
  // Both tsrs and TypeScript 7 (tsgo) accept --checkers; only tsrs accepts
  // --maxMemory (TypeScript 7 uses GOMEMLIMIT as a soft Go GC target).
  // Preserve explicit resource choices rather than injecting another value.
  const policy = resolveTypeScriptResourcePolicy({
    compilerName: compiler.name,
    args,
    env: process.env,
    totalMemoryBytes: totalmem(),
    freeMemoryBytes: freemem(),
    parallelism: availableParallelism(),
  });
  if (policy.warning !== undefined && !args.includes("--version"))
    process.stderr.write(`${policy.warning}\n`);
  for (const [key, value] of Object.entries(policy.envOverrides))
    if (process.env[key] === undefined || process.env[key] === "")
      process.env[key] = value;
  process.argv.splice(2, 0, ...policy.defaultArgs);
  // Delegate execution, diagnostics, status and signals to the package's launcher.
  // An unavailable binary on a supported host must fail rather than hide drift.
  await import(pathToFileURL(compiler.launcher).href);
};

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();
