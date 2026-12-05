import { expect, it } from "vitest";
import { AnalysisOutputError } from "../../domain/analysisErrorCore.js";
import type {
  Hypothesis,
  HypothesisRevision,
} from "../../domain/knowledge/hypothesis.js";
import { createResidualUnknown } from "../../domain/residualUnknown.js";
import { err, ok } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import {
  buildCanonicalHypothesisStatement,
  canonicalizeStructuredPredicates,
  HypothesisSynthesisService,
} from "./HypothesisSynthesisService.js";

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const EV_1 = `ev_${"1".repeat(64)}`;

it("canonicalizes predicates deterministically and distinguishes distinct scopes", () => {
  const ordered = canonicalizeStructuredPredicates([
    {
      kind: "symbol_or_import_observed",
      symbol: "  VirtualAlloc  ",
      module_sha256: SHA_A,
    },
    {
      kind: "address_or_rva_observed",
      module_sha256: SHA_A,
      rva: "0x001000",
    },
  ]);
  expect(ordered[0]?.kind).toBe("address_or_rva_observed");
  if (ordered[0]?.kind === "address_or_rva_observed") {
    expect(ordered[0].rva).toBe("0x1000");
  }
  if (ordered[1]?.kind === "symbol_or_import_observed") {
    expect(ordered[1].symbol).toBe("VirtualAlloc");
  }

  const s1 = buildCanonicalHypothesisStatement({
    scopeDigest: SHA_A,
    linkedUnknownIds: [`unk_${"2".repeat(64)}`, `unk_${"1".repeat(64)}`],
    predicates: ordered,
  });
  const s2 = buildCanonicalHypothesisStatement({
    scopeDigest: SHA_B,
    linkedUnknownIds: [`unk_${"1".repeat(64)}`, `unk_${"2".repeat(64)}`],
    predicates: ordered,
  });
  expect(s1).not.toBe(s2);
  expect(s1.startsWith(`[scope:${SHA_A}]`)).toBe(true);
});

it("synthesizes idempotently, skips vague unknowns, and keeps failed persistence transient in proposed state", () => {
  const service = new HypothesisSynthesisService();
  const persistedMap = new Map<string, Hypothesis>();
  const revisions = new Map<string, HypothesisRevision[]>();
  let failSave = false;

  const store = {
    getHypothesis: (id: string) => ok(persistedMap.get(id)),
    saveHypothesisRevision: (h: Hypothesis, r: HypothesisRevision) => {
      if (failSave) {
        return err(
          new AnalysisOutputError(
            "save_hypothesis_revision",
            "Simulated write failure",
          ),
        );
      }
      persistedMap.set(h.hypothesis_id, h);
      const list = revisions.get(h.hypothesis_id) ?? [];
      list.push(r);
      revisions.set(h.hypothesis_id, list);
      return ok(undefined);
    },
  } as unknown as InvestigationProjectStorePort;

  const unkActionable = createResidualUnknown(
    {
      question: "Decompile function at 0x001400",
      domain: "control-flow",
      severity: "high",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [
        {
          operation: "procedure_pseudo_code",
          rationale: "Need decompilation",
        },
      ],
      relationships: [],
    },
    EV_1,
    SHA_A,
  );
  const unkVague = createResidualUnknown(
    {
      question: "What does this program do overall?",
      domain: "behavior",
      severity: "low",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: null,
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    EV_1,
    null,
  );

  // 1. Persists actionable unknown, skips vague unknown
  const res1 = service.synthesize({
    store,
    targetSha256: SHA_A,
    unknowns: [unkActionable, unkVague],
    gaps: [],
    existingHypotheses: [],
    sessionId: "sess-1",
    nowUtc: "2026-12-04T23:00:00.000Z",
  });
  expect(res1.hypotheses).toHaveLength(1);
  expect(res1.unpersisted_hypothesis_ids).toEqual([]);
  expect(res1.warnings).toEqual([]);
  expect(
    revisions.get(res1.hypotheses[0]!.hypothesis.hypothesis_id),
  ).toHaveLength(1);

  // 2. Idempotent re-run creates 0 new revisions
  const res2 = service.synthesize({
    store,
    targetSha256: SHA_A,
    unknowns: [unkActionable, unkVague],
    gaps: [],
    existingHypotheses: [res1.hypotheses[0]!.hypothesis],
    sessionId: "sess-1",
    nowUtc: "2026-12-04T23:00:01.000Z",
  });
  expect(
    revisions.get(res1.hypotheses[0]!.hypothesis.hypothesis_id),
  ).toHaveLength(1);
  expect(res2.unpersisted_hypothesis_ids).toEqual([]);

  // 3. Persistence failure keeps synthesized hypothesis transient in proposed state with warning
  failSave = true;
  const unkFail = createResidualUnknown(
    {
      question: "Inspect 0x2000",
      domain: "control-flow",
      severity: "medium",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [
        { operation: "procedure_assembly", rationale: "Check asm" },
      ],
      relationships: [],
    },
    EV_1,
    SHA_A,
  );
  const resFail = service.synthesize({
    store,
    targetSha256: SHA_A,
    unknowns: [unkFail],
    gaps: [],
    existingHypotheses: [],
    sessionId: "sess-1",
    nowUtc: "2026-12-04T23:00:02.000Z",
  });
  expect(resFail.hypotheses).toHaveLength(1);
  expect(resFail.hypotheses[0]?.persisted).toBe(false);
  expect(resFail.hypotheses[0]?.hypothesis.status).toBe("proposed");
  expect(resFail.unpersisted_hypothesis_ids).toEqual([
    resFail.hypotheses[0]!.hypothesis.hypothesis_id,
  ]);
  expect(resFail.warnings).toHaveLength(1);
});
