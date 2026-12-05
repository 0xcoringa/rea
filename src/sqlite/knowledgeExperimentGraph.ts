import type { DatabaseSync } from "node:sqlite";
import {
  experimentRunSchema,
  type ExperimentRun,
} from "../domain/knowledge/experiment.js";
import type { Hypothesis } from "../domain/knowledge/hypothesis.js";
import {
  createKnowledgeGraphEdgeId,
  createKnowledgeGraphNodeId,
  knowledgeGraphEdgeSchema,
  knowledgeGraphNodeSchema,
  type KnowledgeGraphEdge,
  type KnowledgeGraphNode,
} from "../domain/knowledge/knowledgeGraph.js";
import {
  semanticUnknownBindingSchema,
  type SemanticUnknownBinding,
} from "../domain/knowledge/semanticUnknownBinding.js";
import {
  residualUnknownSchema,
  type ResidualUnknown,
} from "../domain/residualUnknown.js";

const readVerifiedUnknownBinding = (
  db: DatabaseSync,
  unknownId: string,
):
  | {
      readonly unknown: ResidualUnknown;
      readonly binding: SemanticUnknownBinding;
    }
  | undefined => {
  const headRow = db
    .prepare("SELECT canonical_json FROM unknown_heads WHERE unknown_id = ?")
    .get(unknownId) as { readonly canonical_json: string } | undefined;
  if (headRow === undefined) return undefined;
  const unknown = residualUnknownSchema.parse(
    JSON.parse(headRow.canonical_json),
  );
  if (
    unknown.status !== "resolved" ||
    unknown.resolution?.disposition !== "verified"
  )
    return undefined;

  const bindingRow = db
    .prepare(
      "SELECT verification_mode, semantic_binding_status, computational_truth_verified, predicate_kind, bound_evidence_ids_json, bound_entities_json, rationale, unknown_id, revision, valid FROM unknown_resolution_bindings WHERE unknown_id = ? ORDER BY revision DESC LIMIT 1",
    )
    .get(unknownId) as Record<string, unknown> | undefined;
  if (bindingRow === undefined) return undefined;
  const binding = semanticUnknownBindingSchema.parse({
    unknown_id: String(bindingRow.unknown_id),
    revision: Number(bindingRow.revision),
    valid: Number(bindingRow.valid) === 1,
    verification_mode: bindingRow.verification_mode,
    semantic_binding_status: bindingRow.semantic_binding_status,
    computational_truth_verified:
      Number(bindingRow.computational_truth_verified) === 1,
    predicate_kind:
      bindingRow.predicate_kind === null
        ? null
        : String(bindingRow.predicate_kind),
    bound_evidence_ids: JSON.parse(String(bindingRow.bound_evidence_ids_json)),
    bound_entities: JSON.parse(String(bindingRow.bound_entities_json)),
    rationale: String(bindingRow.rationale),
  });
  if (
    !binding.computational_truth_verified ||
    binding.verification_mode !== "predicate_verified"
  )
    return undefined;
  return { unknown, binding };
};

/**
 * Project an `ExperimentRun` into the graph (`tests -> Hypothesis`).
 * `resolves -> Unknown` is projected ONLY when all 5 canonical conditions hold:
 * 1) `unknown_heads.status === "resolved"`,
 * 2) `resolution.disposition === "verified"`,
 * 3) `SemanticUnknownBinding.computational_truth_verified === true`,
 * 4) `verification_mode === "predicate_verified"`,
 * 5) non-empty intersection between `experiment.result_evidence_ids` and `binding.bound_evidence_ids`.
 */
export const projectExperimentToGraphWithWriter = (
  db: DatabaseSync,
  experiment: ExperimentRun,
  writeGraph: (
    db: DatabaseSync,
    nodes: readonly KnowledgeGraphNode[],
    edges: readonly KnowledgeGraphEdge[],
  ) => void,
): void => {
  const expNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("Experiment", experiment.experiment_id),
    node_type: "Experiment",
    module_sha256: experiment.plan_metadata?.module_sha256 ?? null,
    rva_or_offset: null,
    label: `${experiment.probe_kind}:${experiment.operation} (${experiment.status})`,
    epistemic_tier: "hypothesis",
    attributes: {
      experiment_id: experiment.experiment_id,
      hypothesis_id: experiment.hypothesis_id,
      probe_kind: experiment.probe_kind,
      operation: experiment.operation,
      status: experiment.status,
      contradiction_detected: experiment.contradiction_detected,
    },
    provenance_evidence_ids: experiment.result_evidence_ids,
  });

  const hypNodeId = createKnowledgeGraphNodeId(
    "Hypothesis",
    experiment.hypothesis_id,
  );
  const edges: KnowledgeGraphEdge[] = [
    knowledgeGraphEdgeSchema.parse({
      edge_id: createKnowledgeGraphEdgeId({
        source_node_id: expNode.node_id,
        target_node_id: hypNodeId,
        edge_type: "tests",
        epistemic_tier: "hypothesis",
      }),
      source_node_id: expNode.node_id,
      target_node_id: hypNodeId,
      edge_type: "tests",
      epistemic_tier: "hypothesis",
      confidence: "inferred",
      weight_or_count: 1,
      provenance_evidence_ids: experiment.result_evidence_ids,
      session_id: experiment.session_id,
    }),
  ];

  if (experiment.result_evidence_ids.length > 0) {
    const hypRow = db
      .prepare("SELECT canonical_json FROM hypotheses WHERE hypothesis_id = ?")
      .get(experiment.hypothesis_id) as
      | { readonly canonical_json: string }
      | undefined;
    const hypUnknownIds =
      hypRow === undefined
        ? []
        : (JSON.parse(hypRow.canonical_json) as Hypothesis).linked_unknown_ids;
    const candidateUnknownIds = Array.from(
      new Set([
        ...hypUnknownIds,
        ...(experiment.plan_metadata?.linked_unknown_ids ?? []),
      ]),
    );
    const resultEvSet = new Set(experiment.result_evidence_ids);

    for (const unknownId of candidateUnknownIds) {
      const verified = readVerifiedUnknownBinding(db, unknownId);
      if (verified === undefined) continue;
      const sharedEvidence = verified.binding.bound_evidence_ids.filter((id) =>
        resultEvSet.has(id),
      );
      if (sharedEvidence.length === 0) continue;

      const unkNodeId = createKnowledgeGraphNodeId("Unknown", unknownId);
      edges.push(
        knowledgeGraphEdgeSchema.parse({
          edge_id: createKnowledgeGraphEdgeId({
            source_node_id: expNode.node_id,
            target_node_id: unkNodeId,
            edge_type: "resolves",
            epistemic_tier: "derived_fact",
          }),
          source_node_id: expNode.node_id,
          target_node_id: unkNodeId,
          edge_type: "resolves",
          epistemic_tier: "derived_fact",
          confidence: "derived",
          weight_or_count: sharedEvidence.length,
          provenance_evidence_ids: sharedEvidence,
          session_id: experiment.session_id,
        }),
      );
    }
  }

  writeGraph(db, [expNode], edges);
};

export const rebuildExperimentGraphProjections = (
  db: DatabaseSync,
  writeGraph: (
    db: DatabaseSync,
    nodes: readonly KnowledgeGraphNode[],
    edges: readonly KnowledgeGraphEdge[],
  ) => void,
): void => {
  const rows = db
    .prepare("SELECT canonical_json FROM experiments")
    .all() as unknown as readonly { readonly canonical_json: string }[];
  for (const row of rows)
    projectExperimentToGraphWithWriter(
      db,
      experimentRunSchema.parse(JSON.parse(row.canonical_json)),
      writeGraph,
    );
};
