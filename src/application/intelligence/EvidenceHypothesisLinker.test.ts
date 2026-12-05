import { expect, it } from "vitest";
import { createEvidence } from "../../domain/evidence.js";
import {
  createHypothesis,
  type Hypothesis,
  type HypothesisRevision,
} from "../../domain/knowledge/hypothesis.js";
import { ok } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import { EvidenceHypothesisLinker } from "./EvidenceHypothesisLinker.js";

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

const createInMemoryStore = () => {
  const hypotheses = new Map<string, Hypothesis>();
  const revisions = new Map<string, HypothesisRevision[]>();
  const store = {
    saveHypothesisRevision: (h: Hypothesis, r: HypothesisRevision) => {
      hypotheses.set(h.hypothesis_id, h);
      const list = revisions.get(h.hypothesis_id) ?? [];
      list.push(r);
      revisions.set(h.hypothesis_id, list);
      return ok(undefined);
    },
    getHypothesis: (id: string) => ok(hypotheses.get(id)),
    listHypothesisRevisions: (id: string) => ok(revisions.get(id) ?? []),
  } as unknown as InvestigationProjectStorePort;
  return store;
};

it("links supporting evidence idempotently and never reopens contradicted hypotheses", () => {
  const store = createInMemoryStore();
  {
    const linker = new EvidenceHypothesisLinker();
    const { hypothesis: h1, revision: r1 } = createHypothesis({
      target_sha256: SHA_A,
      module_sha256: SHA_A,
      statement: "Function at 0x1000 decompiles cleanly",
      structured_predicates: [
        {
          kind: "function_decompiled_or_disassembled",
          module_sha256: SHA_A,
          target_coordinate: "0x1000",
        },
      ],
      session_id: "sess-m32a",
      recorded_at_utc: "2026-12-04T23:00:01.000Z",
    });
    expect(store.saveHypothesisRevision(h1, r1).ok).toBe(true);

    const evSupport = createEvidence(TARGET_A, GHIDRA, {
      operation: "procedure_pseudo_code",
      parameters: { address: "0x1000" },
      rawResult: null,
      result: "int FUN_1000(void) { return 0; }",
      confidence: "observed",
      authority: "shipped-artifact",
      limitations: [],
      locations: [{ kind: "address", address: "0x1000" }],
    });
    const evWrongScope = createEvidence(TARGET_B, GHIDRA, {
      operation: "procedure_pseudo_code",
      parameters: { address: "0x1000" },
      rawResult: null,
      result: { pseudocodeAbsence: { reason: "not_code" } },
      confidence: "observed",
      authority: "shipped-artifact",
      limitations: [],
      locations: [],
    });

    const batch1 = linker.linkAll({
      store,
      hypotheses: [{ hypothesis: h1, persisted: true }],
      evidence: [evWrongScope, evSupport],
      sessionId: "sess-m32a",
      nowUtc: "2026-12-04T23:00:02.000Z",
    });
    expect(batch1.updated_hypothesis_ids).toEqual([h1.hypothesis_id]);
    const hAfterSupport = store.getHypothesis(h1.hypothesis_id);
    expect(hAfterSupport.ok).toBe(true);
    if (!hAfterSupport.ok || hAfterSupport.value === undefined) return;
    expect(hAfterSupport.value.status).toBe("supported");
    expect(hAfterSupport.value.epistemic_tier).toBe("hypothesis");
    expect(hAfterSupport.value.revision).toBe(2);

    // Re-running with identical evidence is idempotent (0 new revisions)
    const batch2 = linker.linkAll({
      store,
      hypotheses: [{ hypothesis: hAfterSupport.value, persisted: true }],
      evidence: [evSupport],
      sessionId: "sess-m32a",
      nowUtc: "2026-12-04T23:00:03.000Z",
    });
    expect(batch2.updated_hypothesis_ids).toEqual([]);
    const revsAfterIdempotent = store.listHypothesisRevisions(h1.hypothesis_id);
    if (revsAfterIdempotent.ok)
      expect(revsAfterIdempotent.value.length).toBe(2);

    // Refuting evidence transitions to contradicted and preserves supporting_evidence_ids
    const evRefute = createEvidence(TARGET_A, GHIDRA, {
      operation: "procedure_pseudo_code",
      parameters: { address: "0x1000" },
      rawResult: null,
      result: { pseudocodeAbsence: { reason: "not_code" } },
      confidence: "observed",
      authority: "shipped-artifact",
      limitations: [],
      locations: [{ kind: "address", address: "0x1000" }],
    });
    const batch3 = linker.linkAll({
      store,
      hypotheses: [{ hypothesis: hAfterSupport.value, persisted: true }],
      evidence: [evRefute],
      sessionId: "sess-m32a",
      nowUtc: "2026-12-04T23:00:04.000Z",
    });
    expect(batch3.updated_hypothesis_ids).toEqual([h1.hypothesis_id]);
    const hContradicted = store.getHypothesis(h1.hypothesis_id);
    if (!hContradicted.ok || hContradicted.value === undefined) return;
    expect(hContradicted.value.status).toBe("contradicted");
    expect(hContradicted.value.supporting_evidence_ids).toEqual([
      evSupport.evidence_id,
    ]);
    expect(hContradicted.value.contradicting_evidence_ids).toEqual([
      evRefute.evidence_id,
    ]);

    // Subsequent supporting evidence never reopens contradicted
    const batch4 = linker.linkAll({
      store,
      hypotheses: [{ hypothesis: hContradicted.value, persisted: true }],
      evidence: [evSupport],
      sessionId: "sess-m32a",
      nowUtc: "2026-12-04T23:00:05.000Z",
    });
    expect(batch4.updated_hypothesis_ids).toEqual([]);
    const revsFinal = store.listHypothesisRevisions(h1.hypothesis_id);
    if (revsFinal.ok) expect(revsFinal.value.length).toBe(3);

    // Transient (unpersisted) hypothesis stays in proposed state and never writes
    const { hypothesis: hTransient } = createHypothesis({
      target_sha256: SHA_A,
      module_sha256: SHA_A,
      statement: "Transient hypothesis at 0x1000",
      structured_predicates: [
        {
          kind: "function_decompiled_or_disassembled",
          module_sha256: SHA_A,
          target_coordinate: "0x1000",
        },
      ],
      session_id: "sess-m32a",
      recorded_at_utc: "2026-12-04T23:00:06.000Z",
    });
    const batchTransient = linker.linkAll({
      store,
      hypotheses: [{ hypothesis: hTransient, persisted: false }],
      evidence: [evSupport],
      sessionId: "sess-m32a",
      nowUtc: "2026-12-04T23:00:07.000Z",
    });
    expect(batchTransient.updated_hypothesis_ids).toEqual([]);
    expect(batchTransient.evaluations[0]?.hypothesis.status).toBe("proposed");
    expect(store.getHypothesis(hTransient.hypothesis_id)).toEqual({
      ok: true,
      value: undefined,
    });
  }
});
