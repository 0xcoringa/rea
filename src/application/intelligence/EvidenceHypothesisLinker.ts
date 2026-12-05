import type { Evidence } from "../../domain/evidence.js";
import {
  evaluatePredicateAgainstEvidence,
  type PredicateOutcomeKind,
} from "../../domain/intelligence/predicateEvaluation.js";
import {
  updateHypothesis,
  type Hypothesis,
} from "../../domain/knowledge/hypothesis.js";
import { evidenceTargetSha256 } from "../../domain/knowledge/semanticUnknownBinding.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import type {
  EvidenceEvaluationOutcome,
  HypothesisLinkEvaluation,
  LinkerEvaluationBatch,
} from "./types.js";

const IMMUTABLE_TERMINAL_STATUSES = new Set([
  "contradicted",
  "retired",
  "superseded",
]);

const sameSortedIds = (a: readonly string[], b: readonly string[]): boolean => {
  if (a.length !== b.length) return false;
  const left = [...a].sort();
  const right = [...b].sort();
  return left.every((val, idx) => val === right[idx]);
};

/**
 * Single authority for evaluating `Evidence` against `Hypothesis` predicates
 * (`support`, `contradiction`, `not_applicable`, `inconclusive`) and persisting
 * idempotent `HypothesisRevision` updates without reopening `contradicted` hypotheses.
 */
export class EvidenceHypothesisLinker {
  evaluateOne(
    evidence: Evidence,
    hypothesis: Hypothesis,
  ): EvidenceEvaluationOutcome {
    if (hypothesis.structured_predicates.length === 0) {
      const targetSha = evidenceTargetSha256(evidence);
      const kind: PredicateOutcomeKind =
        targetSha !== undefined && targetSha !== hypothesis.target_sha256
          ? "not_applicable"
          : "inconclusive";
      return {
        evidence_id: evidence.evidence_id,
        hypothesis_id: hypothesis.hypothesis_id,
        kind,
        reason:
          kind === "not_applicable"
            ? `scope_mismatch: evidence target '${targetSha}' differs from '${hypothesis.target_sha256}'`
            : "Hypothesis defines no structured_predicates",
        matched_entities: [],
        predicate_outcomes: [],
      };
    }

    const predicateOutcomes = hypothesis.structured_predicates.map(
      (predicate) => {
        const res = evaluatePredicateAgainstEvidence({
          predicate,
          evidence,
          hypothesisTargetSha256: hypothesis.target_sha256,
          hypothesisModuleSha256: hypothesis.module_sha256,
        });
        return {
          predicate,
          kind: res.kind,
          reason: res.reason,
          ...(res.matched_entity === undefined
            ? {}
            : { matched_entity: res.matched_entity }),
        };
      },
    );

    const firstContradiction = predicateOutcomes.find(
      (o) => o.kind === "contradiction",
    );
    const allNotApplicable = predicateOutcomes.every(
      (o) => o.kind === "not_applicable",
    );
    const supports = predicateOutcomes.filter((o) => o.kind === "support");

    let kind: PredicateOutcomeKind;
    let reason: string;
    if (firstContradiction !== undefined) {
      kind = "contradiction";
      reason = firstContradiction.reason;
    } else if (allNotApplicable) {
      kind = "not_applicable";
      reason = predicateOutcomes[0]!.reason;
    } else if (supports.length > 0) {
      kind = "support";
      reason = supports[0]!.reason;
    } else {
      kind = "inconclusive";
      reason =
        predicateOutcomes.find((o) => o.kind === "inconclusive")?.reason ??
        "Inconclusive evidence";
    }

    return {
      evidence_id: evidence.evidence_id,
      hypothesis_id: hypothesis.hypothesis_id,
      kind,
      reason,
      matched_entities: supports
        .map((s) => s.matched_entity)
        .filter((e): e is string => e !== undefined),
      predicate_outcomes: predicateOutcomes.map(
        ({ predicate, kind: k, reason: r }) => ({
          predicate,
          kind: k,
          reason: r,
        }),
      ),
    };
  }

  linkAll(input: {
    readonly store?: InvestigationProjectStorePort;
    readonly hypotheses: readonly {
      readonly hypothesis: Hypothesis;
      readonly persisted: boolean;
    }[];
    readonly evidence: readonly Evidence[];
    readonly sessionId: string;
    readonly nowUtc?: string;
    readonly persistRevisions?: boolean;
  }): LinkerEvaluationBatch {
    const nowUtc = input.nowUtc ?? new Date().toISOString();
    const persist = input.persistRevisions ?? true;
    const evaluations: HypothesisLinkEvaluation[] = [];
    const updatedHypothesisIds: string[] = [];
    const warnings: string[] = [];

    for (const entry of input.hypotheses) {
      const outcomes = input.evidence.map((ev) =>
        this.evaluateOne(ev, entry.hypothesis),
      );
      if (IMMUTABLE_TERMINAL_STATUSES.has(entry.hypothesis.status)) {
        evaluations.push({
          hypothesis: entry.hypothesis,
          persisted: entry.persisted,
          updated: false,
          outcomes,
        });
        continue;
      }
      const applied = this.#applyLinkOutcomes({
        entry,
        outcomes,
        sessionId: input.sessionId,
        nowUtc,
        persist,
        ...(input.store === undefined ? {} : { store: input.store }),
        warnings,
      });
      if (applied.updated)
        updatedHypothesisIds.push(applied.hypothesis.hypothesis_id);
      evaluations.push({
        hypothesis: applied.hypothesis,
        persisted: entry.persisted,
        updated: applied.updated,
        outcomes,
      });
    }

    return {
      evaluations,
      updated_hypothesis_ids: updatedHypothesisIds,
      warnings,
    };
  }

  #applyLinkOutcomes(input: {
    readonly entry: {
      readonly hypothesis: Hypothesis;
      readonly persisted: boolean;
    };
    readonly outcomes: readonly EvidenceEvaluationOutcome[];
    readonly sessionId: string;
    readonly nowUtc: string;
    readonly persist: boolean;
    readonly store?: InvestigationProjectStorePort;
    readonly warnings: string[];
  }): { readonly hypothesis: Hypothesis; readonly updated: boolean } {
    const current = input.entry.hypothesis;
    const addSupporting = input.outcomes
      .filter((o) => o.kind === "support")
      .map((o) => o.evidence_id);
    const addContradicting = input.outcomes
      .filter((o) => o.kind === "contradiction")
      .map((o) => o.evidence_id);

    const nextSupporting = Array.from(
      new Set([...current.supporting_evidence_ids, ...addSupporting]),
    );
    const nextContradicting = Array.from(
      new Set([...current.contradicting_evidence_ids, ...addContradicting]),
    );
    const allPredicatesSupported =
      current.structured_predicates.length > 0 &&
      current.structured_predicates.every((_, idx) =>
        input.outcomes.some(
          (o) =>
            o.kind === "support" &&
            o.predicate_outcomes[idx]?.kind === "support",
        ),
      );

    let nextStatus = current.status;
    if (nextContradicting.length > 0) nextStatus = "contradicted";
    else if (
      allPredicatesSupported &&
      nextSupporting.length > 0 &&
      current.status !== "supported"
    ) {
      nextStatus = "supported";
    }

    const changed =
      nextStatus !== current.status ||
      !sameSortedIds(nextSupporting, current.supporting_evidence_ids) ||
      !sameSortedIds(nextContradicting, current.contradicting_evidence_ids);
    if (
      !changed ||
      !input.persist ||
      !input.entry.persisted ||
      input.store === undefined
    ) {
      return { hypothesis: current, updated: false };
    }

    const mutationIds = Array.from(
      new Set([
        ...addSupporting.filter(
          (id) => !current.supporting_evidence_ids.includes(id),
        ),
        ...addContradicting.filter(
          (id) => !current.contradicting_evidence_ids.includes(id),
        ),
      ]),
    );
    const advanced = updateHypothesis(current, {
      status: nextStatus,
      add_supporting_evidence_ids: addSupporting,
      add_contradicting_evidence_ids: addContradicting,
      session_id: input.sessionId,
      changed_by:
        nextStatus === "contradicted" ? "contradiction_detector" : "agent",
      reason:
        nextStatus === "contradicted"
          ? "Positive refutation observed in qualifying evidence"
          : "Supporting qualifying evidence linked",
      mutation_evidence_ids: mutationIds,
      recorded_at_utc: input.nowUtc,
    });
    const saved = input.store.saveHypothesisRevision(
      advanced.hypothesis,
      advanced.revision,
    );
    if (!saved.ok) {
      input.warnings.push(
        `hypothesis_revision_persist_failed(${current.hypothesis_id}): ${saved.error.message}`,
      );
      return { hypothesis: current, updated: false };
    }
    return { hypothesis: advanced.hypothesis, updated: true };
  }
}
