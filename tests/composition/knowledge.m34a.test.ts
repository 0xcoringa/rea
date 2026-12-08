import { join } from "node:path";
import { expect, it } from "vitest";
import { KnowledgeClientSessionManager } from "../../src/application/knowledge/KnowledgeClientSessionManager.js";
import { createSqliteProjectStoreFactory } from "../../src/composition/knowledgeProject.js";
import {
  KNOWLEDGE_TOOL_CONTRACTS,
  assessInvestigationInputSchema,
} from "../../src/contracts/knowledgeToolContracts.js";
import {
  TOOL_CONTRACTS,
  toolContract,
} from "../../src/contracts/toolContracts.js";
import { toolFamilyId } from "../../src/contracts/toolFamilies.js";
import { knowledgeOutputSchemas } from "../../src/contracts/knowledgeOutputSchemas.js";
import { ok } from "../../src/domain/result.js";
import type { ReasoningModelPort } from "../../src/ports/ReasoningModelPort.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);

it("registers KNOWLEDGE_TOOL_CONTRACTS (including assess_investigation) in TOOL_CONTRACTS with valid input/output schemas", () => {
  expect(KNOWLEDGE_TOOL_CONTRACTS.map((c) => c.name)).toEqual([
    "open_investigation_project",
    "close_investigation_project",
    "annotate_module_location",
    "list_portable_annotations",
    "query_investigation_graph",
    "correlate_module_observations",
    "export_investigation_project",
    "import_investigation_project",
    "assess_investigation",
  ]);

  for (const contract of KNOWLEDGE_TOOL_CONTRACTS) {
    expect(TOOL_CONTRACTS.some((c) => c.name === contract.name)).toBe(true);
    expect(toolContract(contract.name).name).toBe(contract.name);
    expect(toolFamilyId(contract.name)).toBe("knowledge");
    expect(
      knowledgeOutputSchemas[
        contract.name as keyof typeof knowledgeOutputSchemas
      ],
    ).toBeDefined();
  }

  expect(
    assessInvestigationInputSchema.safeParse({ target_sha256: SHA_A }).success,
  ).toBe(true);
  expect(
    assessInvestigationInputSchema.safeParse({ target_sha256: "bad" }).success,
  ).toBe(false);
  expect(
    assessInvestigationInputSchema.safeParse({
      target_sha256: SHA_A,
      unknown_field: true,
    }).success,
  ).toBe(false);
});

it("KnowledgeClientSessionManager.assessForConnection enforces per-connection isolation and supports optional ReasoningModelPort", async () => {
  const dir = await createTestTempDirectory("rea-m34a-manager-");
  const model: ReasoningModelPort = {
    modelId: "m34a-test-model",
    modelVersion: "1.0",
    async propose(context) {
      return ok({
        model_id: "m34a-test-model",
        model_version: "1.0",
        proposed_hypotheses: [
          {
            target_sha256: context.target_sha256,
            module_sha256: null,
            statement: "Optional model hypothesis stays proposed",
            structured_predicates: [
              { kind: "scope_match", target_sha256: context.target_sha256 },
            ],
            supporting_evidence_ids: [],
            linked_unknown_ids: [],
            rationale: "m34a test",
          },
        ],
        proposed_experiments: [],
        prioritization_notes: [],
      });
    },
  };

  const managerNoModel = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
  );
  const managerWithModel = new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    "mcp",
    { reasoningModel: model },
  );

  const connA = { id: "client-A" };
  const connB = { id: "client-B" };
  const connC = { id: "client-C" };

  try {
    // Unopened connection fails closed
    const unauth = await managerNoModel.assessForConnection(connB, {
      targetSha256: SHA_A,
    });
    expect(unauth.ok).toBe(false);

    const openA = await managerNoModel.openForConnection(connA, {
      dbPath: join(dir, "proj-a.sqlite"),
      projectId: "proj-a",
      primaryTargetSha256: SHA_A,
      nowUtc: "2026-12-06T13:00:00.000Z",
    });
    expect(openA.ok).toBe(true);

    // Client B still has no access to Client A's open project
    const crossAssess = await managerNoModel.assessForConnection(connB, {
      targetSha256: SHA_A,
    });
    expect(crossAssess.ok).toBe(false);

    // Client A deterministic assessment without ReasoningModelPort
    const resA = await managerNoModel.assessForConnection(connA, {
      targetSha256: SHA_A,
      nowUtc: "2026-12-06T13:00:00.000Z",
    });
    expect(resA.ok).toBe(true);
    if (resA.ok) {
      expect(resA.value.target_sha256).toBe(SHA_A);
      expect(resA.value.used_reasoning_fallback).toBe(false);
    }

    // Client C with optional ReasoningModelPort
    const openC = await managerWithModel.openForConnection(connC, {
      dbPath: join(dir, "proj-c.sqlite"),
      projectId: "proj-c",
      primaryTargetSha256: SHA_B,
      nowUtc: "2026-12-06T13:00:00.000Z",
    });
    expect(openC.ok).toBe(true);
    const resC = await managerWithModel.assessForConnection(connC, {
      targetSha256: SHA_B,
      nowUtc: "2026-12-06T13:00:00.000Z",
    });
    expect(resC.ok).toBe(true);
    if (resC.ok) {
      expect(resC.value.target_sha256).toBe(SHA_B);
      expect(resC.value.hypotheses).toHaveLength(1);
      expect(resC.value.hypotheses[0]?.status).toBe("proposed");
    }
  } finally {
    managerNoModel.closeForConnection(connA);
    managerWithModel.closeForConnection(connC);
  }
});
