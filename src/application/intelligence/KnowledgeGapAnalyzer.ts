import type { Evidence } from "../../domain/evidence.js";
import {
  createKnowledgeGap,
  type KnowledgeGap,
} from "../../domain/intelligence/knowledgeGap.js";
import type { Hypothesis } from "../../domain/knowledge/hypothesis.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../../domain/knowledge/moduleCoordinates.js";
import { evidenceTargetSha256 } from "../../domain/knowledge/semanticUnknownBinding.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { isRecord } from "../../kernel/isRecord.js";

/**
 * Deterministic analyzer producing `KnowledgeGap` projections from open unknowns,
 * incomplete relationship coverage, missing pseudocode, unmapped runtime modules,
 * untested hypotheses, and stale build coverage.
 */
export class KnowledgeGapAnalyzer {
  analyze(input: {
    readonly targetSha256: string;
    readonly modules: readonly ModuleIdentity[];
    readonly instances: readonly ModuleInstance[];
    readonly evidence: readonly Evidence[];
    readonly unknowns: readonly ResidualUnknown[];
    readonly hypotheses: readonly Hypothesis[];
    readonly diagnosticGaps?: readonly KnowledgeGap[];
  }): readonly KnowledgeGap[] {
    const gaps = new Map<string, KnowledgeGap>();

    for (const dg of input.diagnosticGaps ?? []) gaps.set(dg.gap_id, dg);

    const modSet = new Set(input.modules.map((m) => m.module_sha256));
    const hypsByUnknown = new Map<string, string[]>();
    for (const h of input.hypotheses) {
      for (const uid of h.linked_unknown_ids) {
        const list = hypsByUnknown.get(uid) ?? [];
        list.push(h.hypothesis_id);
        hypsByUnknown.set(uid, list);
      }
    }

    for (const unk of input.unknowns) {
      if (unk.status === "resolved") continue;
      const g = createKnowledgeGap({
        target_sha256: input.targetSha256,
        module_sha256: unk.scope_digest,
        rva_or_coordinate: null,
        gap_kind: "unresolved_unknown",
        severity: unk.severity,
        summary: `Unresolved ${unk.severity} unknown: ${unk.question}`,
        provenance_evidence_ids: unk.supporting_evidence_ids,
        linked_unknown_ids: [unk.unknown_id],
        linked_hypothesis_ids: hypsByUnknown.get(unk.unknown_id) ?? [],
        recommended_probe_kinds: ["static_ghidra", "dynamic_frida"],
      });
      gaps.set(g.gap_id, g);
    }

    this.#collectEvidenceGaps(input.targetSha256, input.evidence, gaps);
    this.#collectRuntimeAndHypothesisGaps({
      targetSha256: input.targetSha256,
      modules: input.modules,
      modSet,
      instances: input.instances,
      hypotheses: input.hypotheses,
      gaps,
    });

    return Array.from(gaps.values());
  }

  #collectEvidenceGaps(
    targetSha256: string,
    evidence: readonly Evidence[],
    gaps: Map<string, KnowledgeGap>,
  ): void {
    for (const ev of evidence) {
      const modSha = evidenceTargetSha256(ev) ?? null;
      if (
        ev.relationship_coverage !== null &&
        ev.relationship_coverage.status !== "complete"
      ) {
        const g = createKnowledgeGap({
          target_sha256: targetSha256,
          module_sha256: modSha,
          rva_or_coordinate: null,
          gap_kind: "partial_relationship_coverage",
          severity: "medium",
          summary: `Operation '${ev.operation}' has '${ev.relationship_coverage.status}' relationship coverage.`,
          provenance_evidence_ids: [ev.evidence_id],
          recommended_probe_kinds: ["static_ghidra", "dynamic_frida"],
        });
        gaps.set(g.gap_id, g);
      }
      if (
        isRecord(ev.normalized_result) &&
        isRecord(ev.normalized_result.pseudocodeAbsence)
      ) {
        const g = createKnowledgeGap({
          target_sha256: targetSha256,
          module_sha256: modSha,
          rva_or_coordinate: null,
          gap_kind: "missing_pseudocode",
          severity: "high",
          summary: `Missing pseudocode in '${ev.operation}' (${String(ev.normalized_result.pseudocodeAbsence.reason ?? "unknown")}).`,
          provenance_evidence_ids: [ev.evidence_id],
          recommended_probe_kinds: ["static_ghidra"],
        });
        gaps.set(g.gap_id, g);
      }
    }
  }

  #collectRuntimeAndHypothesisGaps(input: {
    readonly targetSha256: string;
    readonly modules: readonly ModuleIdentity[];
    readonly modSet: ReadonlySet<string>;
    readonly instances: readonly ModuleInstance[];
    readonly hypotheses: readonly Hypothesis[];
    readonly gaps: Map<string, KnowledgeGap>;
  }): void {
    for (const inst of input.instances) {
      if (!input.modSet.has(inst.module_sha256)) {
        const g = createKnowledgeGap({
          target_sha256: input.targetSha256,
          module_sha256: inst.module_sha256,
          rva_or_coordinate: inst.base_address,
          gap_kind: "unmapped_runtime_module",
          severity: "high",
          summary: `Runtime ModuleInstance '${inst.instance_id}' (pid ${String(inst.pid)}) lacks static ModuleIdentity.`,
          recommended_probe_kinds: ["static_ghidra"],
        });
        input.gaps.set(g.gap_id, g);
      }
    }

    for (const h of input.hypotheses) {
      if (
        h.status === "proposed" &&
        h.supporting_evidence_ids.length === 0 &&
        h.contradicting_evidence_ids.length === 0
      ) {
        const g = createKnowledgeGap({
          target_sha256: h.target_sha256,
          module_sha256: h.module_sha256,
          rva_or_coordinate: null,
          gap_kind: "untested_hypothesis",
          severity: "medium",
          summary: `Proposed hypothesis '${h.hypothesis_id}' has no linked evidence yet.`,
          linked_unknown_ids: h.linked_unknown_ids,
          linked_hypothesis_ids: [h.hypothesis_id],
          recommended_probe_kinds: ["static_ghidra", "dynamic_frida"],
        });
        input.gaps.set(g.gap_id, g);
      }
    }

    if (
      input.modules.length > 0 &&
      !input.modules.some((m) => m.module_sha256 === input.targetSha256)
    ) {
      const g = createKnowledgeGap({
        target_sha256: input.targetSha256,
        module_sha256: input.targetSha256,
        rva_or_coordinate: null,
        gap_kind: "stale_build_coverage",
        severity: "high",
        summary: `Active target SHA-256 '${input.targetSha256}' has no static ModuleIdentity in project yet.`,
        recommended_probe_kinds: ["static_ghidra"],
      });
      input.gaps.set(g.gap_id, g);
    }
  }
}
