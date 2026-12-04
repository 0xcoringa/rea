import type { DatabaseSync as NodeSqliteDatabaseSync } from "node:sqlite";
import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";
import { err, ok, type Result } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";

export interface NodeSqliteModule {
  readonly DatabaseSync: typeof NodeSqliteDatabaseSync;
}

export type SqliteCapabilityStatus =
  | {
      readonly available: true;
      readonly module: NodeSqliteModule;
    }
  | {
      readonly available: false;
      readonly reason: string;
    };

let cachedDefaultProbe: Promise<SqliteCapabilityStatus> | undefined;

const runRuntimeProbe = async (
  loader: () => Promise<unknown>,
): Promise<SqliteCapabilityStatus> => {
  try {
    const loaded = await loader();
    if (
      typeof loaded !== "object" ||
      loaded === null ||
      !("DatabaseSync" in loaded) ||
      typeof loaded.DatabaseSync !== "function"
    )
      return {
        available: false,
        reason: "node:sqlite module did not export DatabaseSync",
      };
    const sqliteModule = loaded as NodeSqliteModule;
    const db = new sqliteModule.DatabaseSync(":memory:");
    try {
      db.exec(
        "CREATE TABLE _rea_probe (id INTEGER PRIMARY KEY, val TEXT NOT NULL);",
      );
      db.prepare("INSERT INTO _rea_probe (id, val) VALUES (?, ?)").run(1, "ok");
      const row = db
        .prepare("SELECT val FROM _rea_probe WHERE id = ?")
        .get(1) as { readonly val?: unknown } | undefined;
      if (row?.val !== "ok")
        return {
          available: false,
          reason:
            "node:sqlite functional memory probe failed to round-trip row",
        };
    } finally {
      db.close();
    }
    return { available: true, module: sqliteModule };
  } catch (cause: unknown) {
    return { available: false, reason: errorMessage(cause) };
  }
};

/**
 * Dynamically probe `node:sqlite` availability in the active runtime without
 * static top-level imports or hardcoded Node version checks.
 */
export const probeSqliteCapability = async (options?: {
  readonly loader?: () => Promise<unknown>;
  readonly bypassCache?: boolean;
}): Promise<SqliteCapabilityStatus> => {
  if (options?.loader !== undefined) return runRuntimeProbe(options.loader);
  if (options?.bypassCache === true || cachedDefaultProbe === undefined) {
    cachedDefaultProbe = runRuntimeProbe(() => import("node:sqlite"));
  }
  return cachedDefaultProbe;
};

/** Require `node:sqlite` fail-closed; never silently falls back to in-memory storage. */
export const requireSqliteModule = async (
  operation: string,
  options?: {
    readonly loader?: () => Promise<unknown>;
    readonly bypassCache?: boolean;
  },
): Promise<Result<NodeSqliteModule, AnalysisCapabilityUnavailableError>> => {
  const status = await probeSqliteCapability(options);
  if (status.available) return ok(status.module);
  return err(
    new AnalysisCapabilityUnavailableError(
      "sqlite",
      operation,
      `SQLite project persistence is unavailable in this runtime (${status.reason}).`,
      {
        userMessage:
          "SQLite project persistence requires a Node.js runtime with functional node:sqlite support.",
        remediationAction:
          "Run REA with Node.js 24.22.1+ or 26.12.1+ (or a Node 22 build providing node:sqlite) when opening a persistent SQLite project.",
      },
    ),
  );
};
