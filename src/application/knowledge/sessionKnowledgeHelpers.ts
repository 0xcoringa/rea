import { randomUUID } from "node:crypto";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisCapabilityUnavailableError } from "../../domain/analysisErrorCore.js";
import type { BinaryTarget } from "../../domain/binaryTargetTypes.js";
import type { SessionRecord } from "../../domain/knowledge/projectArchive.js";
import { ok, type Result } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import { createSessionOwnerLivenessChecker } from "../../process/SessionOwnerIdentity.js";
import type { SessionProviderRoute } from "../binary/SessionProviderRouter.js";

export interface OpenKnowledgeProjectOptions {
  readonly dbPath: string;
  readonly projectId?: string;
  readonly reaPackageVersion?: string;
  readonly adapter?: "cli" | "mcp";
  readonly primaryTargetSha256?: string | null;
  readonly nowUtc?: string;
  readonly busyTimeoutMs?: number;
  readonly leaseTtlMs?: number;
}

export const noProjectOpenError = (operation: string): AnalysisError =>
  new AnalysisCapabilityUnavailableError(
    "knowledge-engine",
    operation,
    "No persistent knowledge project is currently open.",
  );

export const buildOpenStoreInput = (
  options: OpenKnowledgeProjectOptions,
  reaPackageVersion: string,
  nowUtc: string,
  target?: BinaryTarget,
) => ({
  dbPath: options.dbPath,
  projectId:
    options.projectId ?? `proj-${target?.sha256.slice(0, 12) ?? randomUUID()}`,
  reaPackageVersion: options.reaPackageVersion ?? reaPackageVersion,
  primaryTargetSha256: options.primaryTargetSha256 ?? target?.sha256 ?? null,
  nowUtc,
  ...(options.busyTimeoutMs === undefined
    ? {}
    : { busyTimeoutMs: options.busyTimeoutMs }),
});

export const buildSessionRecord = (input: {
  readonly nowUtc: string;
  readonly adapter: "cli" | "mcp";
  readonly startToken: string;
  readonly options: OpenKnowledgeProjectOptions;
  readonly target?: BinaryTarget;
  readonly route?: SessionProviderRoute;
}): SessionRecord => ({
  session_id: `sess-${randomUUID()}`,
  started_at_utc: input.nowUtc,
  closed_at_utc: null,
  adapter: input.adapter,
  target_sha256:
    input.target?.sha256 ?? input.options.primaryTargetSha256 ?? null,
  provider_id:
    input.route?.binding?.identity.id ?? input.route?.identity.id ?? null,
  provider_version:
    input.route?.binding?.identity.version ??
    input.route?.identity.version ??
    null,
  profile_digest: input.route?.profile?.digest ?? null,
  owner_pid: process.pid,
  owner_process_start_token: input.startToken,
  lease_heartbeat_utc: input.nowUtc,
  lease_ttl_ms: input.options.leaseTtlMs ?? 30_000,
  status: "active",
});

export const reconcileStoreSessions = async (
  store: InvestigationProjectStorePort,
  nowUtc: string,
): Promise<Result<void, AnalysisError>> => {
  const existing = store.listSessions();
  if (!existing.ok) return ok(undefined);
  const isAlive = await createSessionOwnerLivenessChecker(existing.value);
  const reconciled = store.reconcileStaleSessions(isAlive, nowUtc);
  return reconciled.ok ? ok(undefined) : reconciled;
};
