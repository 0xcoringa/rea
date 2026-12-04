import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import { err, ok, type Result } from "../../domain/result.js";

export interface SessionCapabilityRecord {
  readonly mcp_client_id: string;
  readonly session_id: string;
  readonly token_hex: string;
  readonly connection_ref: object;
  readonly issued_at_utc: string;
  revoked: boolean;
}

const constantTimeTokenMatch = (
  expectedHex: string,
  presentedHex: string,
): boolean => {
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  const presentedBuf = Buffer.from(presentedHex, "utf8");
  if (expectedBuf.length === 0 || expectedBuf.length !== presentedBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, presentedBuf);
};

/**
 * Server-owned capability registry isolating MCP clients sharing one server process.
 * `mcp_client_id` is assigned exclusively by the server from the trusted connection
 * object; `session_capability_token` stays in server memory and is never exposed
 * in tool payloads or logs.
 */
export class SessionCapabilityRegistry {
  readonly #connectionClientIds = new WeakMap<object, string>();
  readonly #bySessionId = new Map<string, SessionCapabilityRecord>();
  readonly #byConnection = new WeakMap<object, Set<string>>();

  /** Assign or retrieve the server-trusted `mcp_client_id` for a connection. */
  clientIdForConnection(connectionRef: object): string {
    const existing = this.#connectionClientIds.get(connectionRef);
    if (existing !== undefined) return existing;
    const assigned = `mcp-client-${randomUUID()}`;
    this.#connectionClientIds.set(connectionRef, assigned);
    return assigned;
  }

  /** Issue an unpredictable 256-bit capability token bound 1:1 to `(connection, client, session)`. */
  issue(
    connectionRef: object,
    sessionId: string,
    nowUtc = new Date().toISOString(),
  ): { readonly mcp_client_id: string; readonly session_id: string } {
    const clientId = this.clientIdForConnection(connectionRef);
    const tokenHex = randomBytes(32).toString("hex");
    const record: SessionCapabilityRecord = {
      mcp_client_id: clientId,
      session_id: sessionId,
      token_hex: tokenHex,
      connection_ref: connectionRef,
      issued_at_utc: nowUtc,
      revoked: false,
    };
    this.#bySessionId.set(sessionId, record);
    let set = this.#byConnection.get(connectionRef);
    if (set === undefined) {
      set = new Set();
      this.#byConnection.set(connectionRef, set);
    }
    set.add(sessionId);
    return { mcp_client_id: clientId, session_id: sessionId };
  }

  /** Obtain the server-held capability token internally for an authenticated connection. */
  internalTokenForConnection(
    connectionRef: object,
    sessionId: string,
  ): string | undefined {
    const rec = this.#bySessionId.get(sessionId);
    if (
      rec === undefined ||
      rec.revoked ||
      rec.connection_ref !== connectionRef
    ) {
      return undefined;
    }
    return rec.token_hex;
  }

  /** Authorize a protected session operation using connection + token validation. */
  authorize(input: {
    readonly operation: string;
    readonly connectionRef: object;
    readonly sessionId: string;
    readonly presentedToken: string | undefined;
  }): Result<SessionCapabilityRecord, AnalysisError> {
    const rec = this.#bySessionId.get(input.sessionId);
    const callerClientId = this.#connectionClientIds.get(input.connectionRef);
    if (
      rec === undefined ||
      rec.revoked ||
      callerClientId === undefined ||
      rec.connection_ref !== input.connectionRef ||
      rec.mcp_client_id !== callerClientId ||
      input.presentedToken === undefined ||
      !constantTimeTokenMatch(rec.token_hex, input.presentedToken)
    ) {
      return err(
        new AnalysisInputError(input.operation, undefined, [
          {
            path: ["session_id"],
            reason: "invalid_value",
            message:
              "Session authorization failed: missing, invalid, revoked, or cross-client session capability.",
          },
        ]),
      );
    }
    return ok(rec);
  }

  /** Revoke one session token on close or expiration. */
  revokeSession(sessionId: string): void {
    const rec = this.#bySessionId.get(sessionId);
    if (rec !== undefined) rec.revoked = true;
  }

  /** Revoke all session tokens owned by a disconnected connection without affecting others. */
  revokeConnection(connectionRef: object): readonly string[] {
    const sessionIds = this.#byConnection.get(connectionRef);
    if (sessionIds === undefined) return [];
    const revoked: string[] = [];
    for (const id of sessionIds) {
      this.revokeSession(id);
      revoked.push(id);
    }
    this.#byConnection.delete(connectionRef);
    return revoked;
  }
}
