import type { ContradictionFinding } from "../../domain/intelligence/contradictionFinding.js";
import {
  comparePriorityItems,
  computeInvestigationPriority,
  type InvestigationPriorityItem,
} from "../../domain/intelligence/investigationPriority.js";
import type { KnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import type { ExperimentRun } from "../../domain/knowledge/experiment.js";
import type { Hypothesis } from "../../domain/knowledge/hypothesis.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";

const ACTIVE_UNKNOWN_STATUSES = new Set<ResidualUnknown["status"]>([
  "open",
  "investigating",
  "blocked",
]);

const buildReverseDependencyIndex = (
  unknowns: readonly ResidualUnknown[],
): ReadonlyMap<string, readonly string[]> => {
  const dependents = new Map<string, Set<string>>();
  for (const unk of unknowns) {
    if (!ACTIVE_UNKNOWN_STATUSES.has(unk.status)) continue;
    for (const rel of unk.relationships) {
      if (rel.type === "depends-on") {
        const set = dependents.get(rel.unknown_id) ?? new Set<string>();
        set.add(unk.unknown_id);
        dependents.set(rel.unknown_id, set);
      }
    }
  }
  const out = new Map<string, readonly string[]>();
  for (const [k, v] of dependents.entries()) {
    out.set(k, Array.from(v));
  }
  return out;
};

const matchingExperimentsForUnknowns = (
  unknownIds: readonly string[],
  hypothesisIds: readonly string[],
  plannedExperiments: readonly ExperimentRun[],
): ExperimentRun[] => {
  const unkSet = new Set(unknownIds);
  const hypSet = new Set(hypothesisIds);
  return plannedExperiments.filter(
    (exp) =>
      exp.status === "planned" &&
      (hypSet.has(exp.hypothesis_id) ||
        (exp.plan_metadata?.linked_unknown_ids ?? []).some((id) =>
          unkSet.has(id),
        )),
  );
};

/**
 * Deterministic investigator prioritizer ranking contradictions, unknowns,
 * knowledge gaps, and hypotheses using `computeInvestigationPriority` and
 * `comparePriorityItems`.
 */
export class InvestigationPrioritizer {
  prioritize(input: {
    readonly contradictions: readonly ContradictionFinding[];
    readonly unknowns: readonly ResidualUnknown[];
    readonly gaps: readonly KnowledgeGap[];
    readonly hypotheses: readonly Hypothesis[];
    readonly plannedExperiments: readonly ExperimentRun[];
  }): readonly InvestigationPriorityItem[] {
    const revDeps = buildReverseDependencyIndex(input.unknowns);
    const activeContradictedHypIds = new Set<string>();
    for (const c of input.contradictions) {
      if (c.claim_or_hypothesis_id !== null) {
        activeContradictedHypIds.add(c.claim_or_hypothesis_id);
      }
    }
    const items: InvestigationPriorityItem[] = [];

    for (const c of input.contradictions) {
      items.push(this.#scoreContradiction(c, input.plannedExperiments));
    }

    for (const u of input.unknowns) {
      if (u.status === "resolved") continue;
      items.push(this.#scoreUnknown(u, revDeps, input.plannedExperiments));
    }

    for (const g of input.gaps) {
      items.push(
        this.#scoreGap({
          gap: g,
          revDeps,
          activeContradictedHypIds,
          plannedExperiments: input.plannedExperiments,
        }),
      );
    }

    for (const h of input.hypotheses) {
      if (
        h.status === "supported" ||
        h.status === "superseded" ||
        h.status === "retired"
      ) {
        continue;
      }
      items.push(
        this.#scoreHypothesis({
          hypothesis: h,
          revDeps,
          activeContradictedHypIds,
          plannedExperiments: input.plannedExperiments,
        }),
      );
    }

    return items.sort(comparePriorityItems);
  }

  #scoreContradiction(
    c: ContradictionFinding,
    plannedExperiments: readonly ExperimentRun[],
  ): InvestigationPriorityItem {
    const exps = matchingExperimentsForUnknowns(
      [],
      c.claim_or_hypothesis_id === null ? [] : [c.claim_or_hypothesis_id],
      plannedExperiments,
    );
    return computeInvestigationPriority({
      item_kind: "contradiction",
      item_id: c.contradiction_id,
      severity: c.severity,
      contradiction_present: true,
      blocking_dependent_unknown_ids: "not_applicable",
      coverage_or_experiment_gap: exps.length === 0,
      has_executable_probe: exps.length > 0,
      recommended_experiments: exps,
      provenance: {
        evidence_ids: [
          ...c.supporting_evidence_ids,
          ...c.contradicting_evidence_ids,
        ],
        hypothesis_ids:
          c.claim_or_hypothesis_id !== null &&
          c.claim_or_hypothesis_id.startsWith("hyp_")
            ? [c.claim_or_hypothesis_id]
            : [],
        module_sha256: c.module_sha256,
      },
    });
  }

  #scoreUnknown(
    u: ResidualUnknown,
    revDeps: ReadonlyMap<string, readonly string[]>,
    plannedExperiments: readonly ExperimentRun[],
  ): InvestigationPriorityItem {
    const deps = revDeps.get(u.unknown_id) ?? [];
    const exps = matchingExperimentsForUnknowns(
      [u.unknown_id],
      [],
      plannedExperiments,
    );
    return computeInvestigationPriority({
      item_kind: "unknown",
      item_id: u.unknown_id,
      severity: u.severity,
      contradiction_present: u.contradicting_evidence_ids.length > 0,
      blocking_dependent_unknown_ids: deps,
      coverage_or_experiment_gap: true,
      has_executable_probe: exps.length > 0,
      recommended_experiments: exps,
      provenance: {
        evidence_ids: u.supporting_evidence_ids,
        unknown_ids: [u.unknown_id],
        module_sha256: u.scope_digest,
      },
    });
  }

  #scoreGap(input: {
    readonly gap: KnowledgeGap;
    readonly revDeps: ReadonlyMap<string, readonly string[]>;
    readonly activeContradictedHypIds: ReadonlySet<string>;
    readonly plannedExperiments: readonly ExperimentRun[];
  }): InvestigationPriorityItem {
    const g = input.gap;
    const deps = new Set<string>();
    for (const uid of g.linked_unknown_ids) {
      for (const dep of input.revDeps.get(uid) ?? []) deps.add(dep);
    }
    const exps = matchingExperimentsForUnknowns(
      g.linked_unknown_ids,
      g.linked_hypothesis_ids,
      input.plannedExperiments,
    );
    return computeInvestigationPriority({
      item_kind: "knowledge_gap",
      item_id: g.gap_id,
      severity: g.severity,
      contradiction_present: g.linked_hypothesis_ids.some((id) =>
        input.activeContradictedHypIds.has(id),
      ),
      blocking_dependent_unknown_ids:
        g.linked_unknown_ids.length === 0 ? "not_applicable" : Array.from(deps),
      coverage_or_experiment_gap: true,
      has_executable_probe: exps.length > 0,
      recommended_experiments: exps,
      provenance: {
        evidence_ids: g.provenance_evidence_ids,
        unknown_ids: g.linked_unknown_ids,
        hypothesis_ids: g.linked_hypothesis_ids,
        module_sha256: g.module_sha256,
      },
    });
  }

  #scoreHypothesis(input: {
    readonly hypothesis: Hypothesis;
    readonly revDeps: ReadonlyMap<string, readonly string[]>;
    readonly activeContradictedHypIds: ReadonlySet<string>;
    readonly plannedExperiments: readonly ExperimentRun[];
  }): InvestigationPriorityItem {
    const h = input.hypothesis;
    const deps = new Set<string>();
    for (const uid of h.linked_unknown_ids) {
      for (const dep of input.revDeps.get(uid) ?? []) deps.add(dep);
    }
    const exps = matchingExperimentsForUnknowns(
      h.linked_unknown_ids,
      [h.hypothesis_id],
      input.plannedExperiments,
    );
    return computeInvestigationPriority({
      item_kind: "hypothesis",
      item_id: h.hypothesis_id,
      severity: h.contradicting_evidence_ids.length > 0 ? "high" : "medium",
      contradiction_present:
        h.contradicting_evidence_ids.length > 0 ||
        input.activeContradictedHypIds.has(h.hypothesis_id),
      blocking_dependent_unknown_ids:
        h.linked_unknown_ids.length === 0 ? "not_applicable" : Array.from(deps),
      coverage_or_experiment_gap: exps.length === 0,
      has_executable_probe: exps.length > 0,
      recommended_experiments: exps,
      provenance: {
        evidence_ids: [
          ...h.supporting_evidence_ids,
          ...h.contradicting_evidence_ids,
        ],
        unknown_ids: h.linked_unknown_ids,
        hypothesis_ids: [h.hypothesis_id],
        module_sha256: h.module_sha256,
      },
    });
  }
}
