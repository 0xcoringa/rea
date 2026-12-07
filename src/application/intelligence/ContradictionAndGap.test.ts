import { expect, it } from "vitest";
import { createEvidence } from "../../domain/evidence.js";
import { createHypothesis } from "../../domain/knowledge/hypothesis.js";
import { createModuleInstance } from "../../domain/knowledge/moduleCoordinates.js";
import { createResidualUnknown } from "../../domain/residualUnknown.js";
import { ContradictionDetectorService } from "./ContradictionDetectorService.js";
import { EvidenceHypothesisLinker } from "./EvidenceHypothesisLinker.js";
import { KnowledgeGapAnalyzer } from "./KnowledgeGapAnalyzer.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const TARGET_A = {
  format: "pe" as const,
  architecture: "x86_64" as const,
  sha256: SHA_A,
  path: "C:\\lab\\a.exe",
};
const GHIDRA = { id: "ghidra", name: "Ghidra", version: "12.2" };
const FRIDA = { id: "frida", name: "Frida", version: "16.0" };

it("detects valid static_vs_dynamic contradictions after PE normalization and emits KnowledgeGap on partial coverage or missing sections", () => {
  const detector = new ContradictionDetectorService();
  const linker = new EvidenceHypothesisLinker();
  const mod = {
    module_sha256: SHA_A,
    role: "main_executable" as const,
    name: "a.exe",
    format: "pe",
    architecture: "x86_64",
    declared_image_base: "0x140000000",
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
  const instRes = createModuleInstance({
    module_sha256: SHA_A,
    session_id: "sess-1",
    pid: 1234,
    base_address: "0x7ff700000000",
    mapped_size: 0x5000,
  });
  if (!instRes.ok) throw new Error(instRes.error);

  const evStaticComplete = createEvidence(TARGET_A, GHIDRA, {
    operation: "inspect_cfg",
    parameters: { file_offset: 0x450 },
    rawResult: null,
    result: { unreachable: true },
    confidence: "derived",
    authority: "shipped-artifact",
    limitations: [],
    relationshipCoverage: { status: "complete" },
    locations: [{ kind: "file-offset", offset: 0x450 }],
  });
  const evDynamicMatch = createEvidence(TARGET_A, FRIDA, {
    operation: "observe_calls",
    parameters: {},
    rawResult: null,
    result: { dynamic_va: "0x7ff700001050" },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: [],
    locations: [{ kind: "address", address: "0x7ff700001050" }],
  });
  const evDynamicDifferentRva = createEvidence(TARGET_A, FRIDA, {
    operation: "observe_calls",
    parameters: {},
    rawResult: null,
    result: { dynamic_va: "0x7ff700001999" },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: [],
    locations: [{ kind: "address", address: "0x7ff700001999" }],
  });

  const batch = linker.linkAll({
    hypotheses: [],
    evidence: [evStaticComplete, evDynamicMatch],
    sessionId: "sess-1",
  });

  // Valid conversion without factual mismatch -> 0 contradictions
  const noMismatch = detector.detect({
    targetSha256: SHA_A,
    linkerBatch: batch,
    modules: [mod],
    instances: [instRes.value],
    evidence: [evStaticComplete, evDynamicDifferentRva],
    unknowns: [],
  });
  expect(noMismatch.contradictions).toEqual([]);

  // Valid conversion WITH factual mismatch -> static_vs_dynamic ContradictionFinding
  const withMismatch = detector.detect({
    targetSha256: SHA_A,
    linkerBatch: batch,
    modules: [mod],
    instances: [instRes.value],
    evidence: [evStaticComplete, evDynamicMatch],
    unknowns: [],
  });
  expect(withMismatch.contradictions).toHaveLength(1);
  expect(withMismatch.contradictions[0]?.contradiction_kind).toBe(
    "static_vs_dynamic",
  );

  // Missing PE sections -> KnowledgeGap, NO contradiction
  const { sections: _sections, ...modWithoutSections } = mod;
  const missingSections = detector.detect({
    targetSha256: SHA_A,
    linkerBatch: batch,
    modules: [modWithoutSections],
    instances: [instRes.value],
    evidence: [evStaticComplete, evDynamicMatch],
    unknowns: [],
  });
  expect(missingSections.contradictions).toEqual([]);
  expect(missingSections.diagnostic_gaps.length).toBeGreaterThan(0);

  // Partial static coverage -> KnowledgeGap, NO contradiction
  const evStaticPartial = createEvidence(TARGET_A, GHIDRA, {
    operation: "inspect_cfg",
    parameters: { rva: "0x1050" },
    rawResult: null,
    result: { unreachable: true },
    confidence: "derived",
    authority: "shipped-artifact",
    limitations: [],
    relationshipCoverage: { status: "partial", limitations: ["indirect"] },
    locations: [{ kind: "address", address: "0x1050" }],
  });
  const partialRes = detector.detect({
    targetSha256: SHA_A,
    linkerBatch: batch,
    modules: [mod],
    instances: [instRes.value],
    evidence: [evStaticPartial, evDynamicMatch],
    unknowns: [],
  });
  expect(partialRes.contradictions).toEqual([]);
  expect(partialRes.diagnostic_gaps.length).toBeGreaterThan(0);
});

it("enforces typed comparability on unknown_relation_conflict and emits KnowledgeGap for non-comparable or inference cases", () => {
  const detector = new ContradictionDetectorService();
  const linker = new EvidenceHypothesisLinker();
  const gapAnalyzer = new KnowledgeGapAnalyzer();

  const evTrue = createEvidence(TARGET_A, FRIDA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: true },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: [],
    locations: [],
  });
  const evFalse = createEvidence(TARGET_A, FRIDA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: false },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: [],
    locations: [],
  });
  const evInferred = createEvidence(TARGET_A, GHIDRA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: false },
    confidence: "inferred",
    authority: "analyst-inference",
    limitations: [],
    locations: [],
  });

  const unkA = createResidualUnknown(
    {
      question: "Diff A passes",
      domain: "diff",
      severity: "high",
      supporting_evidence_ids: [evTrue.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "controlled-replay",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    evTrue.evidence_id,
    SHA_A,
  );
  const unkB = createResidualUnknown(
    {
      question: "Diff B fails",
      domain: "diff",
      severity: "high",
      supporting_evidence_ids: [evFalse.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "controlled-replay",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [{ type: "contradicts", unknown_id: unkA.unknown_id }],
    },
    evFalse.evidence_id,
    SHA_A,
  );
  // Different scope (SHA_B) -> not comparable
  const unkDiffScope = createResidualUnknown(
    {
      question: "Diff C different scope",
      domain: "diff",
      severity: "medium",
      supporting_evidence_ids: [evFalse.evidence_id],
      contradicting_evidence_ids: [],
      required_authority: "controlled-replay",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [{ type: "contradicts", unknown_id: unkA.unknown_id }],
    },
    evFalse.evidence_id,
    SHA_B,
  );

  const { hypothesis: hA } = createHypothesis({
    target_sha256: SHA_A,
    module_sha256: null,
    statement: "verify_diff passes",
    structured_predicates: [
      { kind: "differential_check_passed", target_operation: "verify_diff" },
    ],
    linked_unknown_ids: [unkA.unknown_id],
    session_id: "sess-1",
    recorded_at_utc: "2026-12-04T23:00:00.000Z",
  });
  const { hypothesis: hB } = createHypothesis({
    target_sha256: SHA_A,
    module_sha256: null,
    statement: "verify_diff fails",
    structured_predicates: [
      { kind: "differential_check_passed", target_operation: "verify_diff" },
    ],
    linked_unknown_ids: [unkB.unknown_id],
    session_id: "sess-1",
    recorded_at_utc: "2026-12-04T23:00:00.000Z",
  });

  const batch = linker.linkAll({
    hypotheses: [
      { hypothesis: hA, persisted: true },
      { hypothesis: hB, persisted: true },
    ],
    evidence: [evTrue, evFalse, evInferred],
    sessionId: "sess-1",
    persistRevisions: false,
  });

  const res = detector.detect({
    targetSha256: SHA_A,
    linkerBatch: batch,
    modules: [],
    instances: [],
    evidence: [evTrue, evFalse, evInferred],
    unknowns: [unkA, unkB, unkDiffScope],
  });
  expect(
    res.contradictions.some(
      (c) => c.contradiction_kind === "unknown_relation_conflict",
    ),
  ).toBe(true);
  // unkDiffScope produced a diagnostic KnowledgeGap instead of ContradictionFinding
  expect(
    res.diagnostic_gaps.some((g) =>
      g.linked_unknown_ids.includes(unkDiffScope.unknown_id),
    ),
  ).toBe(true);

  const allGaps = gapAnalyzer.analyze({
    targetSha256: SHA_A,
    modules: [],
    instances: [],
    evidence: [evTrue],
    unknowns: [unkA, unkB],
    hypotheses: [hA],
    diagnosticGaps: res.diagnostic_gaps,
  });
  expect(allGaps.some((g) => g.gap_kind === "unresolved_unknown")).toBe(true);
});
