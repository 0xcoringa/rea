import { randomUUID } from "node:crypto";
import type { SessionRecord } from "../domain/knowledge/projectArchive.js";
import { processIdentityHasExited } from "./ProcessLifecycle.js";
import type {
  ProcessIdentityObservation,
  ProcessOwnershipHost,
} from "./ProcessOwnership.js";
import {
  readNativeProcessIdentityMap,
  systemProcessOwnershipHost,
} from "./ProcessOwnershipObservation.js";

const NATIVE_TOKEN_PREFIX = "native:";

export type ProcessIdentityReader = (
  processes: readonly { readonly pid: number }[],
) => Promise<ReadonlyMap<number, ProcessIdentityObservation>>;

const defaultIdentityReader =
  (host: ProcessOwnershipHost): ProcessIdentityReader =>
  (processes) =>
    readNativeProcessIdentityMap(
      processes.map((p) => ({
        pid: p.pid,
        parentPid: 0,
        processGroupId: 0,
        state: "running",
        command: "",
      })),
      host,
    );

/**
 * Capture the current process's OS-backed start identity token when readable,
 * falling back to an explicit `unverified:` token if native inspection fails.
 */
export const readCurrentProcessStartToken = async (
  host: ProcessOwnershipHost = systemProcessOwnershipHost,
  identityReader: ProcessIdentityReader = defaultIdentityReader(host),
): Promise<string> => {
  try {
    const map = await identityReader([{ pid: process.pid }]);
    const obs = map.get(process.pid);
    if (obs?.state === "readable")
      return `${NATIVE_TOKEN_PREFIX}${obs.identity}`;
  } catch {
    // Fall back to explicit unverified token when native inspection is unavailable.
  }
  return `unverified:${process.pid}:${randomUUID()}`;
};

const isPidAbsentBySignalZero = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return false;
  } catch (error: unknown) {
    return (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "ESRCH"
    );
  }
};

const evaluateSessionLiveness = (
  session: SessionRecord,
  obs: ProcessIdentityObservation | undefined,
  allowSignalZeroFallback: boolean,
): boolean => {
  if (processIdentityHasExited(obs)) return false;
  if (obs?.state === "unavailable" && allowSignalZeroFallback) {
    if (isPidAbsentBySignalZero(session.owner_pid)) return false;
    // A live PID without native start-time verification must NOT be marked dead.
    return true;
  }
  if (obs?.state !== "readable") return true;
  if (!session.owner_process_start_token.startsWith(NATIVE_TOKEN_PREFIX))
    return true;
  return (
    `${NATIVE_TOKEN_PREFIX}${obs.identity}` ===
    session.owner_process_start_token
  );
};

/**
 * Build a conservative liveness predicate for `reconcileStaleSessions`.
 * Never marks a session dead solely from PID absence of proof: when OS
 * inspection fails or the token is unverified on a live PID, returns `true`
 * so stale reconciliation refuses to interrupt an unverifiable owner.
 */
export const createSessionOwnerLivenessChecker = async (
  sessions: readonly SessionRecord[],
  host: ProcessOwnershipHost = systemProcessOwnershipHost,
  identityReader?: ProcessIdentityReader,
): Promise<(session: SessionRecord) => boolean> => {
  const activeSessions = sessions.filter((s) => s.status === "active");
  if (activeSessions.length === 0) return () => true;

  const uniquePids = [...new Set(activeSessions.map((s) => s.owner_pid))].map(
    (pid) => ({ pid }),
  );
  const usingDefaultHostReader = identityReader === undefined;
  const reader = identityReader ?? defaultIdentityReader(host);
  let observations: ReadonlyMap<number, ProcessIdentityObservation>;
  try {
    observations = await reader(uniquePids);
  } catch {
    return () => true;
  }

  const livenessBySessionId = new Map<string, boolean>();
  for (const session of activeSessions) {
    livenessBySessionId.set(
      session.session_id,
      evaluateSessionLiveness(
        session,
        observations.get(session.owner_pid),
        usingDefaultHostReader,
      ),
    );
  }
  return (session) => livenessBySessionId.get(session.session_id) ?? true;
};
