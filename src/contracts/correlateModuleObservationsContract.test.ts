import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AGENT_BUDGET_OPERATIONS } from "../domain/agentBudgetOperations.js";
import { CLI_COMMANDS, cliCommandFor } from "./cliCommandNames.js";
import { knowledgeOutputSchemas } from "./knowledgeOutputSchemas.js";
import {
  correlateModuleObservationsInputSchema,
  KNOWLEDGE_TOOL_CONTRACTS,
} from "./knowledgeToolContracts.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const APP_SHA = sha("app.exe");

describe("correlate_module_observations contract (Grupo 3)", () => {
  it("is registered in KNOWLEDGE_TOOL_CONTRACTS, AGENT_BUDGET_OPERATIONS, and derived CLI_COMMAND_NAMES without duplication", () => {
    const contract = KNOWLEDGE_TOOL_CONTRACTS.find(
      (c) => c.name === "correlate_module_observations",
    );
    expect(contract).toBeDefined();
    expect(contract?.cli).toBe(true);
    expect(AGENT_BUDGET_OPERATIONS).toContain("correlate_module_observations");

    expect(cliCommandFor("correlate_module_observations")).toBe(
      "correlate-module-observations",
    );
    expect(Object.values(CLI_COMMANDS)).not.toContain(
      "correlate-module-observations",
    );
  });

  it("requires at least one selector and enforces strict input limits", () => {
    expect(() => correlateModuleObservationsInputSchema.parse({})).toThrow();
    expect(() =>
      correlateModuleObservationsInputSchema.parse({
        module_sha256: APP_SHA,
        extra_field: true,
      }),
    ).toThrow();
    expect(() =>
      correlateModuleObservationsInputSchema.parse({
        module_sha256: "not-a-sha256",
      }),
    ).toThrow();
    expect(() =>
      correlateModuleObservationsInputSchema.parse({
        session_id: "sess-1",
        limit: 0,
      }),
    ).toThrow();
    expect(() =>
      correlateModuleObservationsInputSchema.parse({
        session_id: "sess-1",
        limit: 201,
      }),
    ).toThrow();

    const valid = correlateModuleObservationsInputSchema.parse({
      session_id: "sess-1",
      limit: 50,
      detail: "complete",
    });
    expect(valid.session_id).toBe("sess-1");
    expect(valid.limit).toBe(50);
    expect(valid.detail).toBe("complete");
  });

  it("validates output schema across all four epistemic states and pagination metadata", () => {
    const parsed = knowledgeOutputSchemas.correlate_module_observations.parse({
      result: {
        correlations: [
          {
            correlation_id: `corr_${sha("c1")}`,
            status: "confirmed",
            epistemic_tier: "derived_fact",
            reason_code: "verified_instance_rva",
            explanation: "ok",
            session_id: "sess-1",
            pid: 4242,
            coordinate: {
              module_sha256: APP_SHA,
              instance_id: `modinst_${sha("i1")}`,
              base_address: "0x7ff700000000",
              raw_va: "0x7ff700001234",
              rva: "0x1234",
              static_va: "0x140001234",
              file_offset: null,
              file_offset_status: "no_file_backing",
            },
            provenance_evidence_ids: [`ev_${sha("e1")}`],
            candidate_instance_ids: [`modinst_${sha("i1")}`],
            candidate_module_sha256s: [APP_SHA],
          },
          {
            correlation_id: `corr_${sha("c2")}`,
            status: "probable",
            epistemic_tier: "hypothesis",
            reason_code: "disk_sha_without_load_proof",
            explanation: "disk only",
            session_id: "sess-1",
            pid: 4242,
            coordinate: {
              module_sha256: APP_SHA,
              instance_id: null,
              base_address: "0x7ff700000000",
              raw_va: "0x7ff700001234",
              rva: "0x1234",
              static_va: "0x140001234",
              file_offset: null,
              file_offset_status: "not_applicable",
            },
            provenance_evidence_ids: [`ev_${sha("e2")}`],
            candidate_instance_ids: [],
            candidate_module_sha256s: [APP_SHA],
          },
          {
            correlation_id: `corr_${sha("c3")}`,
            status: "ambiguous",
            epistemic_tier: "unknown",
            reason_code: "overlapping_provenance_modules",
            explanation: "overlap",
            session_id: "sess-1",
            pid: 4242,
            coordinate: {
              module_sha256: null,
              instance_id: null,
              base_address: null,
              raw_va: "0x7ff700001234",
              rva: null,
              static_va: null,
              file_offset: null,
              file_offset_status: "not_applicable",
            },
            provenance_evidence_ids: [`ev_${sha("e3")}`],
            candidate_instance_ids: [],
            candidate_module_sha256s: [APP_SHA],
          },
          {
            correlation_id: `corr_${sha("c4")}`,
            status: "unresolved",
            epistemic_tier: "unknown",
            reason_code: "missing_load_provenance",
            explanation: "unresolved",
            session_id: "sess-1",
            pid: 4242,
            coordinate: {
              module_sha256: null,
              instance_id: null,
              base_address: null,
              raw_va: "0x7ff700001234",
              rva: null,
              static_va: null,
              file_offset: null,
              file_offset_status: "not_applicable",
            },
            provenance_evidence_ids: [`ev_${sha("e4")}`],
            candidate_instance_ids: [],
            candidate_module_sha256s: [],
          },
        ],
        counts_by_status: {
          confirmed: 1,
          probable: 1,
          ambiguous: 1,
          unresolved: 1,
        },
        total_correlations: 4,
        examined_evidence_count: 4,
        examined_instance_count: 1,
        truncated_by_scan_limit: false,
        graph_revision: 1,
        query_fingerprint: sha("qf"),
        snapshot_fingerprint: sha("sf"),
        offset: 0,
        next_cursor: {
          query_fingerprint: sha("qf"),
          graph_revision: 1,
          offset: 4,
          snapshot_fingerprint: sha("sf"),
        },
        budget_bytes: 65536,
        serialized_bytes: 1024,
        budget_exceeded: false,
      },
    });
    expect(parsed.result.correlations).toHaveLength(4);
    expect(parsed.result.counts_by_status).toEqual({
      confirmed: 1,
      probable: 1,
      ambiguous: 1,
      unresolved: 1,
    });
  });
});
