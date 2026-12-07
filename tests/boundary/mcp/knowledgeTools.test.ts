import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createKnowledgeClientSessionManager } from "../../../src/composition/knowledgeProject.js";
import { createKnowledgeToolBindings } from "../../../src/server/knowledgeToolBindings.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

describe("M2.4 Scenario #6: MCP client isolation & session_capability_token authorization", () => {
  it("isolates multiple MCP clients in the same process using server-assigned mcp_client_id and 256-bit session_capability_token", async () => {
    const dir = await createTestTempDirectory("rea-m24-mcp-iso-");
    const dbPath = join(dir, "iso.sqlite");
    const manager = createKnowledgeClientSessionManager("mcp");
    const connA = { id: "connA" };
    const connB = { id: "connB" };

    const bindingsA = createKnowledgeToolBindings(manager, connA);
    const bindingsB = createKnowledgeToolBindings(manager, connB);

    const openA = await bindingsA.open_investigation_project({
      db_path: dbPath,
      project_id: "proj-iso",
    });
    const openB = await bindingsB.open_investigation_project({
      db_path: dbPath,
      project_id: "proj-iso",
    });
    expect(openA.ok && openB.ok).toBe(true);
    if (!openA.ok || !openB.ok) return;

    // Server-assigned distinct mcp_client_id & token never exposed in response!
    expect(openA.value.mcp_client_id).not.toBe(openB.value.mcp_client_id);
    expect(JSON.stringify(openA.value)).not.toContain(
      manager.internalTokenForTesting(connA, openA.value.session_id)!,
    );

    // Cross-client close attempt fails closed
    expect(
      (
        await bindingsA.close_investigation_project({
          session_id: openB.value.session_id,
        })
      ).ok,
    ).toBe(false);

    // Token edge cases: missing, wrong length before timingSafeEqual, wrong value
    for (const overrideToken of ["", "short", "f".repeat(64)]) {
      expect(
        manager.authorizeConnectionSession({
          operation: "close_investigation_project",
          connectionRef: connA,
          sessionId: openA.value.session_id,
          overrideToken,
        }).ok,
      ).toBe(false);
    }

    // Disconnecting connA revokes connA's token, yet connB remains 100% active!
    const oldTokenA = manager.internalTokenForTesting(
      connA,
      openA.value.session_id,
    );
    manager.disconnectConnection(connA);
    expect(
      manager.authorizeConnectionSession({
        operation: "close_investigation_project",
        connectionRef: connA,
        sessionId: openA.value.session_id,
        ...(oldTokenA === undefined ? {} : { overrideToken: oldTokenA }),
      }).ok,
    ).toBe(false);

    const modSha = "e".repeat(64);
    expect(
      (
        await bindingsB.annotate_module_location({
          module_sha256: modSha,
          rva: "0x1000",
          kind: "function_name",
          payload: { name: "b_still_alive" },
          source_evidence_ids: [],
        })
      ).ok,
    ).toBe(true);
    expect((await bindingsB.close_investigation_project({})).ok).toBe(true);
  });
});
