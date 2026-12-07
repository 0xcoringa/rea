import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { expect, it } from "vitest";
import { createKnowledgeClientSessionManager } from "../../../src/composition/knowledgeProject.js";
import { AnalysisInputError } from "../../../src/domain/analysisErrorCore.js";
import { err, ok } from "../../../src/domain/result.js";
import type { AnalysisOperationPort } from "../../../src/ports/AnalysisProvider.js";
import type { ReasoningModelPort } from "../../../src/ports/ReasoningModelPort.js";
import { createServer } from "../../../src/server/createServer.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);

const connectClientToServer = async (
  server: ReturnType<typeof createServer>,
  name: string,
) => {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name, version: "1.0.0" },
    { jsonSchemaValidator: createMcpSchemaValidation() },
  );
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return {
    client,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
};

const parseToolJson = (result: { readonly structuredContent?: unknown }) => {
  const envelope = result.structuredContent as {
    readonly result?: Record<string, unknown>;
  };
  return (envelope?.result ?? envelope) as Record<string, unknown>;
};

const createFixedAnalysisPort = (): AnalysisOperationPort => ({
  execute: async (operation) => err(new AnalysisInputError(operation)),
});

it("createServer registers Knowledge/Intelligence MCP tools and enforces strict per-client isolation across two simultaneous clients", async () => {
  const dir = await createTestTempDirectory("rea-m34b-mcp-");
  const sharedManager = createKnowledgeClientSessionManager("mcp");

  const source = {
    kind: "fixed" as const,
    analysis: createFixedAnalysisPort(),
  };
  const serverA = createServer(source, {
    knowledgeManager: sharedManager,
    environment: { REA_MCP_TOOL_FAMILIES: "knowledge" },
  });
  const serverB = createServer(source, {
    knowledgeManager: sharedManager,
    environment: { REA_MCP_TOOL_FAMILIES: "knowledge" },
  });

  const connA = await connectClientToServer(serverA, "client-A");
  const connB = await connectClientToServer(serverB, "client-B");

  try {
    const listed = await connA.client.listTools();
    const names = listed.tools.map((t) => t.name);
    expect(names).toContain("open_investigation_project");
    expect(names).toContain("assess_investigation");
    expect(names).toContain("query_investigation_graph");

    const openA = await connA.client.callTool({
      name: "open_investigation_project",
      arguments: {
        db_path: join(dir, "proj-a.sqlite"),
        project_id: "proj-a",
      },
    });
    if (openA.isError === true) {
      throw new Error(`openA failed: ${JSON.stringify(openA)}`);
    }
    expect(openA.isError).not.toBe(true);
    const openAData = parseToolJson(openA);
    expect(openAData.project_id).toBe("proj-a");

    // Client B has NOT opened a project -> fail closed without leaking Client A
    const crossAssess = await connB.client.callTool({
      name: "assess_investigation",
      arguments: { target_sha256: SHA_A },
    });
    expect(crossAssess.isError).toBe(true);

    // Client B opens its own isolated project
    const openB = await connB.client.callTool({
      name: "open_investigation_project",
      arguments: {
        db_path: join(dir, "proj-b.sqlite"),
        project_id: "proj-b",
      },
    });
    expect(openB.isError).not.toBe(true);
    expect(parseToolJson(openB).project_id).toBe("proj-b");

    // Cross-session close attempt from Client B using Client A's session_id
    const crossClose = await connB.client.callTool({
      name: "close_investigation_project",
      arguments: { session_id: String(openAData.session_id) },
    });
    expect(crossClose.isError).toBe(true);

    // Invalid input rejected by MCP schema validation
    const invalidAssess = await connA.client.callTool({
      name: "assess_investigation",
      arguments: { target_sha256: "not-a-sha" },
    });
    expect(invalidAssess.isError).toBe(true);

    // Client A runs assess_investigation deterministically
    const assessA = await connA.client.callTool({
      name: "assess_investigation",
      arguments: { target_sha256: SHA_A, now_utc: "2026-12-06T14:00:00.000Z" },
    });
    expect(assessA.isError).not.toBe(true);
    const assessAData = parseToolJson(assessA);
    expect(assessAData.target_sha256).toBe(SHA_A);
    expect(assessAData.used_reasoning_fallback).toBe(false);

    // Client A closes its project; Client B remains open and functional
    const closeA = await connA.client.callTool({
      name: "close_investigation_project",
      arguments: {},
    });
    expect(closeA.isError).not.toBe(true);
    const assessB = await connB.client.callTool({
      name: "assess_investigation",
      arguments: { target_sha256: SHA_B, now_utc: "2026-12-06T14:00:00.000Z" },
    });
    expect(assessB.isError).not.toBe(true);
    expect(parseToolJson(assessB).target_sha256).toBe(SHA_B);
  } finally {
    await connA.client
      .callTool({ name: "close_investigation_project", arguments: {} })
      .catch(() => {});
    await connB.client
      .callTool({ name: "close_investigation_project", arguments: {} })
      .catch(() => {});
    await connA.close();
    await connB.close();
  }
});

it("MCP assess_investigation supports optional ReasoningModelPort without factual promotion", async () => {
  const dir = await createTestTempDirectory("rea-m34b-model-");
  const model: ReasoningModelPort = {
    modelId: "mcp-m34b-model",
    modelVersion: "1.0",
    async propose(context) {
      return ok({
        model_id: "mcp-m34b-model",
        model_version: "1.0",
        proposed_hypotheses: [
          {
            target_sha256: context.target_sha256,
            module_sha256: null,
            statement: "MCP model hypothesis remains proposed",
            structured_predicates: [
              { kind: "scope_match", target_sha256: context.target_sha256 },
            ],
            supporting_evidence_ids: [],
            linked_unknown_ids: [],
            rationale: "m34b mcp test",
          },
        ],
        proposed_experiments: [],
        prioritization_notes: [],
      });
    },
  };

  const server = createServer(
    { kind: "fixed", analysis: createFixedAnalysisPort() },
    {
      reasoningModel: model,
      environment: { REA_MCP_TOOL_FAMILIES: "knowledge" },
    },
  );
  const conn = await connectClientToServer(server, "client-model");
  try {
    await conn.client.callTool({
      name: "open_investigation_project",
      arguments: {
        db_path: join(dir, "proj-model.sqlite"),
        project_id: "proj-model",
      },
    });
    const res = await conn.client.callTool({
      name: "assess_investigation",
      arguments: { target_sha256: SHA_A, now_utc: "2026-12-06T14:00:00.000Z" },
    });
    expect(res.isError).not.toBe(true);
    const data = parseToolJson(res);
    const hyps = data.hypotheses as { readonly status: string }[];
    expect(hyps).toHaveLength(1);
    expect(hyps[0]?.status).toBe("proposed");
  } finally {
    await conn.client
      .callTool({ name: "close_investigation_project", arguments: {} })
      .catch(() => {});
    await conn.close();
  }
});
