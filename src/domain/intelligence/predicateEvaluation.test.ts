import { expect, it } from "vitest";
import { createEvidence } from "../evidence.js";
import { evaluatePredicateAgainstEvidence } from "./predicateEvaluation.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const TARGET_A = {
  format: "pe" as const,
  architecture: "x86_64" as const,
  sha256: SHA_A,
  path: "C:\\lab\\a.exe",
};
const TARGET_B = {
  format: "pe" as const,
  architecture: "x86_64" as const,
  sha256: SHA_B,
  path: "C:\\lab\\b.exe",
};
const GHIDRA = { id: "ghidra", name: "Ghidra", version: "12.2" };

it("returns not_applicable for scope/target/module mismatch and never contradiction", () => {
  const evWrongTarget = createEvidence(TARGET_B, GHIDRA, {
    operation: "procedure_pseudo_code",
    parameters: { address: "0x1000" },
    rawResult: null,
    result: { pseudocodeAbsence: { reason: "not_code" } },
    confidence: "observed",
    authority: "shipped-artifact",
    limitations: [],
    locations: [{ kind: "address", address: "0x1000" }],
  });

  const res = evaluatePredicateAgainstEvidence({
    predicate: {
      kind: "function_decompiled_or_disassembled",
      module_sha256: SHA_A,
      target_coordinate: "0x1000",
    },
    evidence: evWrongTarget,
    hypothesisTargetSha256: SHA_A,
    hypothesisModuleSha256: SHA_A,
  });
  expect(res.kind).toBe("not_applicable");
});

it("classifies inference tier and missing match as inconclusive, never contradiction", () => {
  const evInference = createEvidence(TARGET_A, GHIDRA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: false },
    confidence: "inferred",
    authority: "analyst-inference",
    limitations: [],
    locations: [],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "differential_check_passed",
        target_operation: "verify_diff",
      },
      evidence: evInference,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("inconclusive");

  // symbol_or_import_observed missing from list -> inconclusive (no negative refutation)
  const evSymbols = createEvidence(TARGET_A, GHIDRA, {
    operation: "list_imports",
    parameters: {},
    rawResult: null,
    result: { imports: ["kernel32!ExitProcess"] },
    confidence: "observed",
    authority: "shipped-artifact",
    limitations: [],
    locations: [],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "symbol_or_import_observed",
        symbol: "VirtualAlloc",
        module_sha256: SHA_A,
      },
      evidence: evSymbols,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("inconclusive");
});

it("evaluates positive refutation BEFORE support and distinguishes operational failure from observed failure", () => {
  const evPassedFalse = createEvidence(TARGET_A, GHIDRA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: false },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: [],
    locations: [],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "differential_check_passed",
        target_operation: "verify_diff",
      },
      evidence: evPassedFalse,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("contradiction");

  // Operational timeout on differential check -> inconclusive, NOT contradiction
  const evTimeout = createEvidence(TARGET_A, GHIDRA, {
    operation: "verify_diff",
    parameters: {},
    rawResult: null,
    result: { passed: false, error: "Provider timeout" },
    confidence: "observed",
    authority: "controlled-replay",
    limitations: ["Provider timed out during replay"],
    locations: [],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "differential_check_passed",
        target_operation: "verify_diff",
      },
      evidence: evTimeout,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("inconclusive");

  // Positive structural not_code on same coordinate -> contradiction (must NOT match as support)
  const evNotCode = createEvidence(TARGET_A, GHIDRA, {
    operation: "procedure_pseudo_code",
    parameters: { address: "0x1000" },
    rawResult: null,
    result: { pseudocodeAbsence: { reason: "not_code" } },
    confidence: "observed",
    authority: "shipped-artifact",
    limitations: [],
    locations: [{ kind: "address", address: "0x1000" }],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "function_decompiled_or_disassembled",
        module_sha256: SHA_A,
        target_coordinate: "0x1000",
      },
      evidence: evNotCode,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("contradiction");

  // Partial coverage on address exclusion -> inconclusive
  const evPartialExcluded = createEvidence(TARGET_A, GHIDRA, {
    operation: "inspect_cfg",
    parameters: { rva: "0x2000" },
    rawResult: null,
    result: { unreachable: true },
    confidence: "derived",
    authority: "shipped-artifact",
    limitations: [],
    relationshipCoverage: {
      status: "partial",
      limitations: ["indirect-calls"],
    },
    locations: [],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "address_or_rva_observed",
        module_sha256: SHA_A,
        rva: "0x2000",
      },
      evidence: evPartialExcluded,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("inconclusive");

  // Positive support
  const evDecompiled = createEvidence(TARGET_A, GHIDRA, {
    operation: "procedure_pseudo_code",
    parameters: { address: "0x1000" },
    rawResult: null,
    result: "int FUN_1000(void) { return 1; }",
    confidence: "observed",
    authority: "shipped-artifact",
    limitations: [],
    locations: [{ kind: "address", address: "0x1000" }],
  });
  expect(
    evaluatePredicateAgainstEvidence({
      predicate: {
        kind: "function_decompiled_or_disassembled",
        module_sha256: SHA_A,
        target_coordinate: "0x1000",
      },
      evidence: evDecompiled,
      hypothesisTargetSha256: SHA_A,
      hypothesisModuleSha256: SHA_A,
    }).kind,
  ).toBe("support");
});
