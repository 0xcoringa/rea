import { spawn } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { SessionRecord } from "../domain/knowledge/projectArchive.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { SqliteInvestigationProjectStore } from "../sqlite/SqliteInvestigationProjectStore.js";
import type { ProcessIdentityObservation } from "./ProcessOwnership.js";
import {
  createSessionOwnerLivenessChecker,
  readCurrentProcessStartToken,
} from "./SessionOwnerIdentity.js";

const TARGET_SHA = "a".repeat(64);
const PROFILE_DIGEST = "b".repeat(64);

const makeSession = (
  overrides: Partial<SessionRecord> & Pick<SessionRecord, "session_id">,
): SessionRecord => ({
  started_at_utc: "2026-12-04T15:00:00.000Z",
  closed_at_utc: null,
  adapter: "mcp",
  target_sha256: TARGET_SHA,
  provider_id: "ghidra",
  provider_version: "12.2",
  profile_digest: PROFILE_DIGEST,
  owner_pid: process.pid,
  owner_process_start_token: "unverified:placeholder",
  lease_heartbeat_utc: "2026-12-04T15:00:00.000Z",
  lease_ttl_ms: 1_000,
  status: "active",
  ...overrides,
});

describe("SessionOwnerIdentity (M2.2 complementary validation A)", () => {
  it("distinguishes active, exited, PID-reused, and unverifiable owners without relying on PID alone", async () => {
    const dir = await createTestTempDirectory("rea-m23-owner-id-");
    const storeRes = await SqliteInvestigationProjectStore.open({
      dbPath: join(dir, "owner.sqlite"),
      projectId: "owner-check",
      reaPackageVersion: "7.0.0",
    });
    if (!storeRes.ok) throw storeRes.error;
    const store = storeRes.value;

    const liveToken = await readCurrentProcessStartToken();
    const sLive = makeSession({
      session_id: "sess-live",
      owner_pid: process.pid,
      owner_process_start_token: liveToken,
    });
    const sExited = makeSession({
      session_id: "sess-exited",
      owner_pid: 999_001,
      owner_process_start_token: "native:old-start-1",
    });
    const sReused = makeSession({
      session_id: "sess-reused",
      owner_pid: 999_002,
      owner_process_start_token: "native:original-process-token",
    });
    const sUnreadable = makeSession({
      session_id: "sess-unreadable",
      owner_pid: 999_003,
      owner_process_start_token: "native:some-token",
    });
    const sOpaqueLivePid = makeSession({
      session_id: "sess-opaque-live",
      owner_pid: 999_004,
      owner_process_start_token: "unverified:legacy-token",
    });

    for (const s of [sLive, sExited, sReused, sUnreadable, sOpaqueLivePid]) {
      expect(store.startSession(s).ok).toBe(true);
    }

    const fakeObservations = new Map<number, ProcessIdentityObservation>([
      [
        process.pid,
        liveToken.startsWith("native:")
          ? { state: "readable", identity: liveToken.slice("native:".length) }
          : { state: "readable", identity: "current-proc-token" },
      ],
      [999_001, { state: "absent", reason: "not-in-snapshot" }],
      [999_002, { state: "readable", identity: "reused-by-other-process" }],
      [999_003, { state: "unavailable", reason: "permission_denied" }],
      [999_004, { state: "readable", identity: "some-process" }],
    ]);

    const adjustedLive = liveToken.startsWith("native:")
      ? sLive
      : makeSession({
          session_id: "sess-live-native",
          owner_pid: process.pid,
          owner_process_start_token: "native:current-proc-token",
        });
    if (!liveToken.startsWith("native:")) {
      expect(store.startSession(adjustedLive).ok).toBe(true);
    }

    const sessionsRes = store.listSessions();
    if (!sessionsRes.ok) throw sessionsRes.error;

    const isAlive = await createSessionOwnerLivenessChecker(
      sessionsRes.value,
      undefined,
      async () => fakeObservations,
    );

    const rec = store.reconcileStaleSessions(
      isAlive,
      "2026-12-04T16:00:00.000Z",
    );
    if (!rec.ok) throw rec.error;

    expect(rec.value.reconciled_session_ids).toEqual(
      expect.arrayContaining(["sess-exited", "sess-reused"]),
    );
    expect(rec.value.reconciled_session_ids).not.toContain(
      adjustedLive.session_id,
    );
    expect(rec.value.reconciled_session_ids).not.toContain("sess-unreadable");
    expect(rec.value.reconciled_session_ids).not.toContain("sess-opaque-live");
    expect(store.close().ok).toBe(true);
  });

  it("verifies a real spawned child process while alive and after exit", async () => {
    const child = spawn(
      process.execPath,
      ["-e", "setTimeout(() => {}, 2500)"],
      {
        stdio: "ignore",
      },
    );
    expect(child.pid).toBeTypeOf("number");
    const pid = child.pid!;

    const liveBeforeExit = await createSessionOwnerLivenessChecker([
      makeSession({
        session_id: "child-session",
        owner_pid: pid,
        owner_process_start_token: "unverified:child",
      }),
    ]);
    // While child is alive, conservative checker must report alive.
    expect(
      liveBeforeExit(
        makeSession({
          session_id: "child-session",
          owner_pid: pid,
          owner_process_start_token: "unverified:child",
        }),
      ),
    ).toBe(true);

    child.kill();
    await new Promise<void>((resolve) => child.once("exit", () => resolve()));
    await new Promise<void>((resolve) => setTimeout(resolve, 100));

    const afterExit = await createSessionOwnerLivenessChecker([
      makeSession({
        session_id: "child-session",
        owner_pid: pid,
        owner_process_start_token: "unverified:child",
      }),
    ]);
    expect(
      afterExit(
        makeSession({
          session_id: "child-session",
          owner_pid: pid,
          owner_process_start_token: "unverified:child",
        }),
      ),
    ).toBe(false);
  });
});
