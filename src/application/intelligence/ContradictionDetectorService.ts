import {
  createContradictionFinding,
  type ContradictionFinding,
} from "../../domain/intelligence/contradictionFinding.js";
import {
  createKnowledgeGap,
  type KnowledgeGap,
} from "../../domain/intelligence/knowledgeGap.js";
import { compareStaticAndDynamicCoordinates } from "../../domain/intelligence/peCoordinateNormalization.js";
import type { Evidence } from "../../domain/evidence.js";
import type { Hypothesis } from "../../domain/knowledge/hypothesis.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../../domain/knowledge/moduleCoordinates.js";
import {
  evidenceMatchesScope,
  evidenceTargetSha256,
  isQualifyingFactualEvidence,
} from "../../domain/knowledge/semanticUnknownBinding.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { isRecord } from "../../kernel/isRecord.js";
import {
  areUnknownScopesCompatible,
  extractDynamicVaFromEvidence,
  extractStaticCoordinateFromEvidence,
  MUTUALLY_EXCLUSIVE_PREDICATES,
  predicateIdentityKey,
} from "./contradictionHelpers.js";
import type { LinkerEvaluationBatch } from "./types.js";

export interface ContradictionDetectionResult {
  readonly contradictions: readonly ContradictionFinding[];
  readonly diagnostic_gaps: readonly KnowledgeGap[];
}

/**
 * Deterministic contradiction detector consuming `EvidenceHypothesisLinker`
 * outcomes (never duplicating predicate evaluation) and enforcing strict
 * PE coordinate normalization and typed comparability.
 */
export class ContradictionDetectorService {
  detect(input: {
    readonly targetSha256: string;
    readonly linkerBatch: LinkerEvaluationBatch;
    readonly modules: readonly ModuleIdentity[];
    readonly instances: readonly ModuleInstance[];
    readonly evidence: readonly Evidence[];
    readonly unknowns: readonly ResidualUnknown[];
  }): ContradictionDetectionResult {
    const contradictions = new Map<string, ContradictionFinding>();
    const gaps = new Map<string, KnowledgeGap>();

    this.#detectHypothesisPredicateContradictions(
      input.linkerBatch,
      contradictions,
    );
    this.#detectCompetingHypotheses(input.linkerBatch, contradictions);
    this.#detectStaticVsDynamic({
      targetSha256: input.targetSha256,
      modules: input.modules,
      instances: input.instances,
      evidence: input.evidence,
      contradictions,
      gaps,
    });
    this.#detectUnknownRelationConflicts({
      targetSha256: input.targetSha256,
      linkerBatch: input.linkerBatch,
      modules: input.modules,
      evidence: input.evidence,
      unknowns: input.unknowns,
      contradictions,
      gaps,
    });

    return {
      contradictions: Array.from(contradictions.values()),
      diagnostic_gaps: Array.from(gaps.values()),
    };
  }

  #detectHypothesisPredicateContradictions(
    batch: LinkerEvaluationBatch,
    out: Map<string, ContradictionFinding>,
  ): void {
    for (const item of batch.evaluations) {
      const h = item.hypothesis;
      const contradicting = item.outcomes
        .filter((o) => o.kind === "contradiction")
        .map((o) => o.evidence_id);
      if (contradicting.length === 0) continue;
      const supporting =
        h.supporting_evidence_ids.length > 0
          ? h.supporting_evidence_ids
          : contradicting;
      const finding = createContradictionFinding({
        target_sha256: h.target_sha256,
        module_sha256: h.module_sha256,
        contradiction_kind: "evidence_vs_hypothesis_predicate",
        severity: "high",
        claim_or_hypothesis_id: h.hypothesis_id,
        supporting_evidence_ids: supporting,
        contradicting_evidence_ids: contradicting,
        rationale: `Qualifying evidence refuted hypothesis '${h.hypothesis_id}'`,
      });
      out.set(finding.contradiction_id, finding);
    }
  }

  #detectCompetingHypotheses(
    batch: LinkerEvaluationBatch,
    out: Map<string, ContradictionFinding>,
  ): void {
    const evals = batch.evaluations;
    for (let i = 0; i < evals.length; i += 1) {
      const left = evals[i]!.hypothesis;
      const leftSupport = evals[i]!.outcomes.filter(
        (o) => o.kind === "support",
      ).map((o) => o.evidence_id);
      if (leftSupport.length === 0) continue;

      for (let j = i + 1; j < evals.length; j += 1) {
        const right = evals[j]!.hypothesis;
        if (
          left.target_sha256 !== right.target_sha256 ||
          left.module_sha256 !== right.module_sha256
        )
          continue;

        const rightSupport = evals[j]!.outcomes.filter(
          (o) => o.kind === "support",
        ).map((o) => o.evidence_id);
        if (rightSupport.length === 0) continue;

        const leftContradictedByRight = evals[i]!.outcomes.some(
          (o) =>
            o.kind === "contradiction" && rightSupport.includes(o.evidence_id),
        );
        const rightContradictedByLeft = evals[j]!.outcomes.some(
          (o) =>
            o.kind === "contradiction" && leftSupport.includes(o.evidence_id),
        );
        if (!leftContradictedByRight && !rightContradictedByLeft) continue;

        const finding = createContradictionFinding({
          target_sha256: left.target_sha256,
          module_sha256: left.module_sha256,
          contradiction_kind: "competing_hypotheses",
          severity: "high",
          claim_or_hypothesis_id: `${left.hypothesis_id}|${right.hypothesis_id}`,
          supporting_evidence_ids: leftSupport,
          contradicting_evidence_ids: rightSupport,
          rationale: `Competing hypotheses '${left.hypothesis_id}' and '${right.hypothesis_id}' have mutually refuting qualifying evidence`,
        });
        out.set(finding.contradiction_id, finding);
      }
    }
  }

  #detectStaticVsDynamic(input: {
    readonly targetSha256: string;
    readonly modules: readonly ModuleIdentity[];
    readonly instances: readonly ModuleInstance[];
    readonly evidence: readonly Evidence[];
    readonly contradictions: Map<string, ContradictionFinding>;
    readonly gaps: Map<string, KnowledgeGap>;
  }): void {
    const modBySha = new Map(input.modules.map((m) => [m.module_sha256, m]));
    const instBySha = new Map<string, ModuleInstance[]>();
    for (const inst of input.instances) {
      const list = instBySha.get(inst.module_sha256) ?? [];
      list.push(inst);
      instBySha.set(inst.module_sha256, list);
    }

    const staticExcluded = input.evidence.filter(
      (ev) =>
        ev.authority === "shipped-artifact" &&
        ev.confidence !== "inferred" &&
        isRecord(ev.normalized_result) &&
        (ev.normalized_result.unreachable === true ||
          ev.normalized_result.excluded === true),
    );
    const dynamicObserved = input.evidence.filter(
      (ev) =>
        (ev.authority === "controlled-replay" ||
          ev.authority === "external-service") &&
        ev.confidence !== "inferred",
    );

    for (const st of staticExcluded) {
      const stSha = evidenceTargetSha256(st);
      const mod = stSha === undefined ? undefined : modBySha.get(stSha);
      const staticCoord = extractStaticCoordinateFromEvidence(st);
      if (mod === undefined || staticCoord === undefined) continue;

      if (
        st.relationship_coverage?.status !== "complete" ||
        st.limitations.length > 0
      ) {
        const gap = createKnowledgeGap({
          target_sha256: input.targetSha256,
          module_sha256: mod.module_sha256,
          rva_or_coordinate:
            staticCoord.kind === "rva"
              ? staticCoord.rva
              : String(staticCoord.file_offset),
          gap_kind: "partial_relationship_coverage",
          severity: "medium",
          summary:
            "Static exclusion claim lacks complete coverage; cannot confirm static_vs_dynamic contradiction.",
          provenance_evidence_ids: [st.evidence_id],
          recommended_probe_kinds: ["static_ghidra", "dynamic_frida"],
        });
        input.gaps.set(gap.gap_id, gap);
        continue;
      }

      const insts = instBySha.get(mod.module_sha256) ?? [];
      for (const dyn of dynamicObserved) {
        const dynVa = extractDynamicVaFromEvidence(dyn);
        if (dynVa === undefined) continue;
        for (const inst of insts) {
          const cmp = compareStaticAndDynamicCoordinates({
            module: mod,
            instance: inst,
            staticCoordinate: staticCoord,
            dynamicVa: dynVa,
          });
          if (!cmp.ok) {
            const gap = createKnowledgeGap({
              target_sha256: input.targetSha256,
              module_sha256: mod.module_sha256,
              rva_or_coordinate: dynVa,
              gap_kind: "partial_relationship_coverage",
              severity: "medium",
              summary: `PE coordinate normalization failed (${cmp.error.reason}): ${cmp.error.detail}`,
              provenance_evidence_ids: [st.evidence_id, dyn.evidence_id],
              recommended_probe_kinds: ["static_ghidra"],
            });
            input.gaps.set(gap.gap_id, gap);
            continue;
          }
          if (cmp.value.match) {
            const finding = createContradictionFinding({
              target_sha256: input.targetSha256,
              module_sha256: mod.module_sha256,
              contradiction_kind: "static_vs_dynamic",
              severity: "critical",
              claim_or_hypothesis_id: null,
              supporting_evidence_ids: [st.evidence_id],
              contradicting_evidence_ids: [dyn.evidence_id],
              rationale: `Static complete exclusion at RVA ${cmp.value.static_rva} contradicted by runtime observation at VA ${dynVa}`,
            });
            input.contradictions.set(finding.contradiction_id, finding);
          }
        }
      }
    }
  }

  #detectUnknownRelationConflicts(input: {
    readonly targetSha256: string;
    readonly linkerBatch: LinkerEvaluationBatch;
    readonly modules: readonly ModuleIdentity[];
    readonly evidence: readonly Evidence[];
    readonly unknowns: readonly ResidualUnknown[];
    readonly contradictions: Map<string, ContradictionFinding>;
    readonly gaps: Map<string, KnowledgeGap>;
  }): void {
    const unkById = new Map(input.unknowns.map((u) => [u.unknown_id, u]));
    const evById = new Map(input.evidence.map((e) => [e.evidence_id, e]));
    const modSet = new Set(input.modules.map((m) => m.module_sha256));
    const hypsByUnknown = new Map<string, Hypothesis[]>();
    for (const evl of input.linkerBatch.evaluations) {
      for (const uid of evl.hypothesis.linked_unknown_ids) {
        const list = hypsByUnknown.get(uid) ?? [];
        list.push(evl.hypothesis);
        hypsByUnknown.set(uid, list);
      }
    }

    for (const unkA of input.unknowns) {
      for (const rel of unkA.relationships) {
        if (rel.type !== "contradicts") continue;
        const unkB = unkById.get(rel.unknown_id);
        if (unkB === undefined) continue;

        const qualA = this.#qualifyingUnknownEvidence(unkA, evById, modSet);
        const qualB = this.#qualifyingUnknownEvidence(unkB, evById, modSet);
        const match = this.#findMutuallyExclusiveLink({
          unkA,
          unkB,
          qualA,
          qualB,
          hypsByUnknown,
          batch: input.linkerBatch,
        });
        if (match !== undefined) {
          input.contradictions.set(match.contradiction_id, match);
          continue;
        }
        const gap = createKnowledgeGap({
          target_sha256: input.targetSha256,
          module_sha256: null,
          rva_or_coordinate: null,
          gap_kind: "unresolved_unknown",
          severity: unkA.severity,
          summary: `Unknown '${unkA.unknown_id}' declares contradicts '${unkB.unknown_id}' without comparable mutually exclusive factual proof.`,
          provenance_evidence_ids: [
            ...qualA.map((e) => e.evidence_id),
            ...qualB.map((e) => e.evidence_id),
          ],
          linked_unknown_ids: [unkA.unknown_id, unkB.unknown_id],
          recommended_probe_kinds: ["static_ghidra", "differential_replay"],
        });
        input.gaps.set(gap.gap_id, gap);
      }
    }
  }

  #qualifyingUnknownEvidence(
    unknown: ResidualUnknown,
    evById: ReadonlyMap<string, Evidence>,
    modSet: ReadonlySet<string>,
  ): Evidence[] {
    const ids = [
      ...unknown.supporting_evidence_ids,
      ...(unknown.resolution?.evidence_ids ?? []),
    ];
    const result: Evidence[] = [];
    for (const id of ids) {
      const ev = evById.get(id);
      if (
        ev !== undefined &&
        isQualifyingFactualEvidence(unknown, ev) &&
        evidenceMatchesScope(unknown, ev, modSet)
      ) {
        result.push(ev);
      }
    }
    return result;
  }

  #findMutuallyExclusiveLink(input: {
    readonly unkA: ResidualUnknown;
    readonly unkB: ResidualUnknown;
    readonly qualA: readonly Evidence[];
    readonly qualB: readonly Evidence[];
    readonly hypsByUnknown: ReadonlyMap<string, readonly Hypothesis[]>;
    readonly batch: LinkerEvaluationBatch;
  }): ContradictionFinding | undefined {
    if (input.qualA.length === 0 || input.qualB.length === 0) return undefined;
    const hypsA = input.hypsByUnknown.get(input.unkA.unknown_id) ?? [];
    const hypsB = input.hypsByUnknown.get(input.unkB.unknown_id) ?? [];
    const qualAIds = new Set(input.qualA.map((e) => e.evidence_id));
    const qualBIds = new Set(input.qualB.map((e) => e.evidence_id));
    const evalByHyp = new Map(
      input.batch.evaluations.map((e) => [e.hypothesis.hypothesis_id, e]),
    );

    for (const hA of hypsA) {
      const evalA = evalByHyp.get(hA.hypothesis_id);
      if (evalA === undefined) continue;
      for (const hB of hypsB) {
        const evalB = evalByHyp.get(hB.hypothesis_id);
        if (evalB === undefined) continue;
        const finding = this.#evaluateHypothesisPairConflict({
          unkA: input.unkA,
          unkB: input.unkB,
          hA,
          hB,
          evalA,
          evalB,
          qualAIds,
          qualBIds,
        });
        if (finding !== undefined) return finding;
      }
    }
    return undefined;
  }

  #evaluateHypothesisPairConflict(input: {
    readonly unkA: ResidualUnknown;
    readonly unkB: ResidualUnknown;
    readonly hA: Hypothesis;
    readonly hB: Hypothesis;
    readonly evalA: LinkerEvaluationBatch["evaluations"][number];
    readonly evalB: LinkerEvaluationBatch["evaluations"][number];
    readonly qualAIds: ReadonlySet<string>;
    readonly qualBIds: ReadonlySet<string>;
  }): ContradictionFinding | undefined {
    for (const pA of input.hA.structured_predicates) {
      if (!MUTUALLY_EXCLUSIVE_PREDICATES.has(pA.kind)) continue;
      const idA = predicateIdentityKey(pA);
      if (idA === undefined) continue;
      const matchingB = input.hB.structured_predicates.some(
        (pB) => pA.kind === pB.kind && predicateIdentityKey(pB) === idA,
      );
      if (!matchingB) continue;
      if (
        !areUnknownScopesCompatible({
          a: input.unkA,
          b: input.unkB,
          targetA: input.hA.target_sha256,
          targetB: input.hB.target_sha256,
          predicateKind: pA.kind,
        })
      ) {
        continue;
      }
      const direct = this.#directionalExclusiveFinding({
        unkA: input.unkA,
        unkB: input.unkB,
        hyp: input.hA,
        evalResult: input.evalA,
        supQualIds: input.qualAIds,
        conQualIds: input.qualBIds,
        predicateKey: idA,
      });
      if (direct !== undefined) return direct;
      const reverse = this.#directionalExclusiveFinding({
        unkA: input.unkA,
        unkB: input.unkB,
        hyp: input.hB,
        evalResult: input.evalB,
        supQualIds: input.qualBIds,
        conQualIds: input.qualAIds,
        predicateKey: idA,
      });
      if (reverse !== undefined) return reverse;
    }
    return undefined;
  }

  #directionalExclusiveFinding(input: {
    readonly unkA: ResidualUnknown;
    readonly unkB: ResidualUnknown;
    readonly hyp: Hypothesis;
    readonly evalResult: LinkerEvaluationBatch["evaluations"][number];
    readonly supQualIds: ReadonlySet<string>;
    readonly conQualIds: ReadonlySet<string>;
    readonly predicateKey: string;
  }): ContradictionFinding | undefined {
    const sup = input.evalResult.outcomes
      .filter(
        (o) => o.kind === "support" && input.supQualIds.has(o.evidence_id),
      )
      .map((o) => o.evidence_id);
    const con = input.evalResult.outcomes
      .filter(
        (o) =>
          o.kind === "contradiction" && input.conQualIds.has(o.evidence_id),
      )
      .map((o) => o.evidence_id);
    if (sup.length === 0 || con.length === 0) return undefined;
    return createContradictionFinding({
      target_sha256: input.hyp.target_sha256,
      module_sha256: input.hyp.module_sha256,
      contradiction_kind: "unknown_relation_conflict",
      severity: input.unkA.severity,
      claim_or_hypothesis_id: `${input.unkA.unknown_id}|${input.unkB.unknown_id}`,
      supporting_evidence_ids: sup,
      contradicting_evidence_ids: con,
      rationale: `Unknowns '${input.unkA.unknown_id}' and '${input.unkB.unknown_id}' hold mutually exclusive factual evidence on '${input.predicateKey}'`,
    });
  }
}
