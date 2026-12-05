import { expect, it } from "vitest";
import {
  createExperimentRun,
  experimentRunSchema,
  finishExperimentRun,
} from "../knowledge/experiment.js";
import {
  contradictionFindingSchema,
  createContradictionFinding,
} from "./contradictionFinding.js";
import {
  comparePriorityItems,
  computeInvestigationPriority,
} from "./investigationPriority.js";
import { createKnowledgeGap } from "./knowledgeGap.js";
import {
  compareStaticAndDynamicCoordinates,
  normalizeDynamicVaToRva,
  normalizeFileOffsetToRva,
} from "./peCoordinateNormalization.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const EV_1 = `ev_${"1".repeat(64)}`;
const EV_2 = `ev_${"2".repeat(64)}`;
const UNK_1 = `unk_${"1".repeat(64)}`;
const UNK_2 = `unk_${"2".repeat(64)}`;
const HYP_1 = `hyp_${"1".repeat(64)}`;
const HYP_2 = `hyp_${"2".repeat(64)}`;

it("prevents KnowledgeGap ID collisions across distinct hypotheses", () => {
  const g1 = createKnowledgeGap({
    target_sha256: SHA_A,
    module_sha256: SHA_A,
    rva_or_coordinate: "0x1000",
    gap_kind: "missing_pseudocode",
    severity: "high",
    summary: "Missing pseudocode for target function",
    provenance_evidence_ids: [EV_1],
    linked_unknown_ids: [UNK_1],
    linked_hypothesis_ids: [HYP_1],
    recommended_probe_kinds: ["static_ghidra"],
  });
  const g2 = createKnowledgeGap({
    target_sha256: SHA_A,
    module_sha256: SHA_A,
    rva_or_coordinate: "0x1000",
    gap_kind: "missing_pseudocode",
    severity: "high",
    summary: "Missing pseudocode for target function",
    provenance_evidence_ids: [EV_1],
    linked_unknown_ids: [UNK_1],
    linked_hypothesis_ids: [HYP_2],
    recommended_probe_kinds: ["static_ghidra"],
  });
  expect(g1.gap_id).not.toBe(g2.gap_id);

  const g1Copy = createKnowledgeGap({
    target_sha256: SHA_A,
    module_sha256: SHA_A,
    rva_or_coordinate: "0x1000",
    gap_kind: "missing_pseudocode",
    severity: "high",
    summary: "Missing pseudocode for target function",
    provenance_evidence_ids: [EV_1],
    linked_unknown_ids: [UNK_1],
    linked_hypothesis_ids: [HYP_1],
    recommended_probe_kinds: ["static_ghidra"],
  });
  expect(g1.gap_id).toBe(g1Copy.gap_id);
});

it("enforces deterministic ContradictionFinding without scope_or_build_mismatch or timestamp drift", () => {
  const c1 = createContradictionFinding({
    target_sha256: SHA_A,
    module_sha256: SHA_A,
    contradiction_kind: "static_vs_dynamic",
    severity: "high",
    claim_or_hypothesis_id: HYP_1,
    supporting_evidence_ids: [EV_2, EV_1],
    contradicting_evidence_ids: [EV_2],
    rationale: "Static complete CFG contradicts observed runtime call",
  });
  const c2 = createContradictionFinding({
    target_sha256: SHA_A,
    module_sha256: SHA_A,
    contradiction_kind: "static_vs_dynamic",
    severity: "high",
    claim_or_hypothesis_id: HYP_1,
    supporting_evidence_ids: [EV_1, EV_2],
    contradicting_evidence_ids: [EV_2],
    rationale: "Static complete CFG contradicts observed runtime call",
  });
  expect(c1.contradiction_id).toBe(c2.contradiction_id);
  expect(c1).toEqual(c2);

  const invalid = contradictionFindingSchema.safeParse({
    ...c1,
    contradiction_kind: "scope_or_build_mismatch",
  });
  expect(invalid.success).toBe(false);
});

it("supports ExperimentPlanMetadata and remains backward-compatible with legacy ExperimentRun", () => {
  const legacy = experimentRunSchema.parse({
    experiment_id: `exp_${"3".repeat(64)}`,
    hypothesis_id: HYP_1,
    session_id: "sess-legacy",
    probe_kind: "static_ghidra",
    operation: "procedure_pseudo_code",
    parameters: { address: "0x1000" },
    status: "planned",
    result_evidence_ids: [],
    outcome_summary: null,
    contradiction_detected: false,
  });
  expect(legacy.plan_metadata).toBeUndefined();

  const planned = createExperimentRun({
    hypothesis_id: HYP_1,
    session_id: "sess-1",
    probe_kind: "dynamic_frida",
    operation: "instrument_with_frida",
    parameters: { target: "0x1000" },
    plan_metadata: {
      rationale: "Verify runtime branch execution under ASLR",
      target_sha256: SHA_A,
      module_sha256: SHA_A,
      hypothesis_id: HYP_1,
      linked_unknown_ids: [UNK_1],
      evaluation_criteria: {
        supports_when: "Runtime call hits RVA 0x1000",
        contradicts_when: "Control flow takes exclusive sibling path",
        inconclusive_when: "Hook does not trigger in timeout window",
      },
    },
  });
  expect(planned.plan_metadata?.hypothesis_id).toBe(HYP_1);

  const finished = finishExperimentRun(planned, {
    status: "completed",
    result_evidence_ids: [EV_1],
    outcome_summary: "Observed runtime call at 0x1000",
    contradiction_detected: false,
  });
  expect(finished.plan_metadata).toEqual(planned.plan_metadata);

  const mismatched = experimentRunSchema.safeParse({
    ...planned,
    plan_metadata: {
      ...planned.plan_metadata!,
      hypothesis_id: HYP_2,
    },
  });
  expect(mismatched.success).toBe(false);
});

it("normalizes PE VA and file_offset to RVA safely and never compares RVA with file_offset directly", () => {
  const mod = {
    module_sha256: SHA_A,
    size_of_image: 0x5000,
    sections: [
      {
        name: ".text",
        virtual_address: "0x1000",
        virtual_size: 0x1000,
        pointer_to_raw_data: 0x400,
        size_of_raw_data: 0x1000,
      },
    ],
  };
  const inst = {
    module_sha256: SHA_A,
    base_address: "0x7ff700000000",
    mapped_size: 0x5000,
  };

  const vaOk = normalizeDynamicVaToRva("0x7ff700001050", inst);
  expect(vaOk).toEqual({ ok: true, value: "0x1050" });

  const rawOk = normalizeFileOffsetToRva(0x450, mod);
  expect(rawOk).toEqual({ ok: true, value: "0x1050" });

  const compared = compareStaticAndDynamicCoordinates({
    module: mod,
    instance: inst,
    staticCoordinate: { kind: "file_offset", file_offset: 0x450 },
    dynamicVa: "0x7ff700001050",
  });
  expect(compared).toEqual({
    ok: true,
    value: { match: true, static_rva: "0x1050", dynamic_rva: "0x1050" },
  });

  // Missing sections -> fail-closed with KnowledgeGap marker
  const missingSections = normalizeFileOffsetToRva(0x450, {
    module_sha256: SHA_A,
    size_of_image: 0x5000,
  });
  expect(missingSections.ok).toBe(false);
  if (!missingSections.ok) {
    expect(missingSections.error.reason).toBe("sections_missing");
    expect(missingSections.error.emit_knowledge_gap).toBe(true);
  }

  // Out-of-bounds VA and integer overflow
  const outside = normalizeDynamicVaToRva("0x7ff700009000", inst);
  expect(outside.ok).toBe(false);
  const overflow = normalizeDynamicVaToRva("0xffffffffffffff00", {
    module_sha256: SHA_A,
    base_address: "0xffffffffffffff00",
    mapped_size: 0x1000,
  });
  expect(overflow.ok).toBe(false);
  if (!overflow.ok) expect(overflow.error.reason).toBe("integer_overflow");

  // Module SHA-256 mismatch
  const mismatch = compareStaticAndDynamicCoordinates({
    module: mod,
    instance: { ...inst, module_sha256: SHA_B },
    staticCoordinate: { kind: "rva", rva: "0x1050" },
    dynamicVa: "0x7ff700001050",
  });
  expect(mismatch.ok).toBe(false);
  if (!mismatch.ok)
    expect(mismatch.error.reason).toBe("module_sha256_mismatch");
});

it("computes deterministic priority scores separating evaluated zero, not_applicable, and missing factors", () => {
  // 1. Deduplication of blocking_dependency_count and separation of factor states
  const item = computeInvestigationPriority({
    item_kind: "unknown",
    item_id: UNK_1,
    severity: "high", // +25
    contradiction_present: false, // evaluated 0
    blocking_dependent_unknown_ids: [UNK_2, UNK_2], // deduplicated -> 1 -> +5
    coverage_or_experiment_gap: true, // +15
    has_executable_probe: false, // evaluated 0
    provenance: { unknown_ids: [UNK_1], module_sha256: SHA_A },
  });
  expect(item.priority_score).toBe(45);
  expect(item.priority_band).toBe("medium");
  expect(item.not_applicable_factors).toEqual([]);
  expect(item.missing_factors).toEqual([]);
  expect(
    item.factors.find((f) => f.factor === "contradiction_present")
      ?.applied_points,
  ).toBe(0);
  expect(
    item.factors.find((f) => f.factor === "blocking_dependency_count")
      ?.applied_points,
  ).toBe(5);

  // 2. Stability when planning a probe: score does not drop
  const withProbe = computeInvestigationPriority({
    item_kind: "unknown",
    item_id: UNK_1,
    severity: "high",
    contradiction_present: false,
    blocking_dependent_unknown_ids: [UNK_2],
    coverage_or_experiment_gap: true,
    has_executable_probe: true, // +10
    provenance: { unknown_ids: [UNK_1], module_sha256: SHA_A },
  });
  expect(withProbe.priority_score).toBe(55);
  expect(withProbe.priority_score).toBeGreaterThanOrEqual(item.priority_score);

  // 3. Distinction between not_applicable_factors and missing_factors
  const partial = computeInvestigationPriority({
    item_kind: "knowledge_gap",
    item_id: `gap_${"4".repeat(64)}`,
    severity: "medium", // +15
    contradiction_present: "missing",
    blocking_dependent_unknown_ids: "not_applicable",
    coverage_or_experiment_gap: true, // +15
    has_executable_probe: false, // evaluated 0
    provenance: { module_sha256: SHA_A },
  });
  expect(partial.priority_score).toBe(30);
  expect(partial.not_applicable_factors).toEqual(["blocking_dependency_count"]);
  expect(partial.missing_factors).toEqual(["contradiction_present"]);
  expect(
    partial.factors.find((f) => f.factor === "has_executable_probe")
      ?.applied_points,
  ).toBe(0);

  // 4. Deterministic tie-breaking (kind precedence & Unicode code points)
  const a = computeInvestigationPriority({
    item_kind: "hypothesis",
    item_id: HYP_2,
    severity: "low",
    contradiction_present: false,
    blocking_dependent_unknown_ids: "not_applicable",
    coverage_or_experiment_gap: true,
    has_executable_probe: false,
    provenance: {},
  });
  const b = computeInvestigationPriority({
    item_kind: "hypothesis",
    item_id: HYP_1,
    severity: "low",
    contradiction_present: false,
    blocking_dependent_unknown_ids: "not_applicable",
    coverage_or_experiment_gap: true,
    has_executable_probe: false,
    provenance: {},
  });
  const sorted = [a, b].sort(comparePriorityItems);
  expect(sorted.map((x) => x.item_id)).toEqual([HYP_1, HYP_2]);
});
