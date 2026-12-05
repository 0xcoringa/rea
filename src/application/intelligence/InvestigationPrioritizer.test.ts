import { expect, it } from "vitest";
import { createContradictionFinding } from "../../domain/intelligence/contradictionFinding.js";
import { createKnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import { createResidualUnknown } from "../../domain/residualUnknown.js";
import { ExperimentPlannerService } from "./ExperimentPlannerService.js";
import { InvestigationPrioritizer } from "./InvestigationPrioritizer.js";

const SHA = "a".repeat(64);
const EV_ID = `ev_${"1".repeat(64)}`;

it("ExperimentPlannerService validates real Zod contracts and performs zero writes when persistPlannedExperiments is false", () => {
  const planner = new ExperimentPlannerService();
  let writeCount = 0;
  const fakeStore = {
    savePlannedExperimentWithHypothesis: () => {
      writeCount += 1;
      throw new Error(
        "should not write when persistPlannedExperiments is false",
      );
    },
  };

  const valid = planner.validateOperationParameters("list_procedures", {
    detail: "summary",
  });
  expect(valid.ok).toBe(true);

  const invalidParams = planner.validateOperationParameters("list_procedures", {
    limit: -5,
    unexpected_key: true,
  });
  expect(invalidParams.ok).toBe(false);

  const unknownOp = planner.validateOperationParameters(
    "non_existent_tool_op",
    {},
  );
  expect(unknownOp.ok).toBe(false);

  const plan = planner.planFromDrafts({
    drafts: [
      {
        targetSha256: SHA,
        moduleSha256: SHA,
        sessionId: "sess-1",
        recordedAtUtc: "2026-12-04T23:30:00.000Z",
        probeKind: "static_ghidra",
        operation: "list_procedures",
        parameters: { detail: "summary" },
        rationale: "List procedures to locate missing pseudocode",
        linkedUnknownIds: [],
        evaluationCriteria: {
          supports_when: "Procedure located",
          contradicts_when: "Procedure absent",
          inconclusive_when: "Partial listing",
        },
      },
      {
        targetSha256: SHA,
        moduleSha256: SHA,
        sessionId: "sess-1",
        recordedAtUtc: "2026-12-04T23:30:00.000Z",
        probeKind: "static_ghidra",
        operation: "list_procedures",
        parameters: { limit: -1 },
        rationale: "Invalid negative limit",
        linkedUnknownIds: [],
        evaluationCriteria: {
          supports_when: "a",
          contradicts_when: "b",
          inconclusive_when: "c",
        },
      },
    ],
    store: fakeStore as never,
    persistPlannedExperiments: false,
  });

  expect(writeCount).toBe(0);
  expect(plan.persisted).toBe(false);
  expect(plan.planned_experiments).toHaveLength(1);
  expect(plan.auxiliary_hypotheses).toHaveLength(1);
  expect(plan.diagnostic_gaps).toHaveLength(1);
  expect(plan.warnings).toHaveLength(1);
});

it("InvestigationPrioritizer deduplicates blocking dependencies and breaks ties deterministically", () => {
  const prioritizer = new InvestigationPrioritizer();
  const unkBase = createResidualUnknown(
    {
      question: "Base auth check",
      domain: "control-flow",
      severity: "high",
      supporting_evidence_ids: [EV_ID],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    EV_ID,
    SHA,
  );
  const unkDep = createResidualUnknown(
    {
      question: "Dependent unknown",
      domain: "control-flow",
      severity: "medium",
      supporting_evidence_ids: [EV_ID],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [{ type: "depends-on", unknown_id: unkBase.unknown_id }],
    },
    EV_ID,
    SHA,
  );
  const contradiction = createContradictionFinding({
    target_sha256: SHA,
    module_sha256: SHA,
    contradiction_kind: "static_vs_dynamic",
    severity: "critical",
    claim_or_hypothesis_id: unkBase.unknown_id,
    supporting_evidence_ids: [EV_ID],
    contradicting_evidence_ids: [`ev_${"2".repeat(64)}`],
    rationale: "Static vs dynamic mismatch",
  });
  const gap = createKnowledgeGap({
    target_sha256: SHA,
    module_sha256: SHA,
    rva_or_coordinate: null,
    gap_kind: "missing_pseudocode",
    severity: "low",
    summary: "Low severity gap",
    provenance_evidence_ids: [EV_ID],
    linked_unknown_ids: [unkBase.unknown_id, unkBase.unknown_id],
    recommended_probe_kinds: ["static_ghidra"],
  });

  const ranked = prioritizer.prioritize({
    contradictions: [contradiction],
    unknowns: [unkBase, unkDep],
    gaps: [gap],
    hypotheses: [],
    plannedExperiments: [],
  });

  expect(ranked[0]?.item_kind).toBe("contradiction");
  const baseItem = ranked.find((i) => i.item_id === unkBase.unknown_id);
  expect(baseItem).toBeDefined();
  const depFactor = baseItem?.factors.find(
    (f) => f.factor === "blocking_dependency_count",
  );
  expect(depFactor?.applied_points).toBe(5);
  const gapItem = ranked.find((i) => i.item_id === gap.gap_id);
  const gapDepFactor = gapItem?.factors.find(
    (f) => f.factor === "blocking_dependency_count",
  );
  // Deduplicated across duplicate linked_unknown_ids on KnowledgeGap -> 1 distinct dependent unknown (5 pts)
  expect(gapDepFactor?.applied_points).toBe(5);
  expect(ranked[ranked.length - 1]?.item_id).toBe(gap.gap_id);
});
