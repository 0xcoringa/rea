import type { DatabaseSync } from "node:sqlite";
import type { Evidence } from "../domain/evidence.js";
import { epistemicTierForEvidence } from "../domain/knowledge/epistemicTier.js";
import type { Hypothesis } from "../domain/knowledge/hypothesis.js";
import {
  createKnowledgeGraphEdgeId,
  createKnowledgeGraphNodeId,
  knowledgeGraphEdgeSchema,
  knowledgeGraphNodeSchema,
  type KnowledgeGraphEdge,
  type KnowledgeGraphNode,
} from "../domain/knowledge/knowledgeGraph.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../domain/knowledge/moduleCoordinates.js";
import type { PortableAnnotation } from "../domain/knowledge/portableAnnotation.js";
import type { ResidualUnknown } from "../domain/residualUnknown.js";
import { rebuildExperimentGraphProjections } from "./knowledgeExperimentGraph.js";

/** Read the monotonic graph snapshot revision persisted in `project_meta`. */
export const readGraphRevision = (db: DatabaseSync): number => {
  const row = db
    .prepare("SELECT graph_revision FROM project_meta WHERE id = 1")
    .get() as { readonly graph_revision?: unknown } | undefined;
  return typeof row?.graph_revision === "number" ? row.graph_revision : 0;
};

/** Upsert nodes and edges inside the caller's active SQLite transaction. */
export const writeGraphProjectionInTx = (
  db: DatabaseSync,
  nodes: readonly KnowledgeGraphNode[],
  edges: readonly KnowledgeGraphEdge[],
): void => {
  if (nodes.length > 0 || edges.length > 0) {
    db.prepare(
      "UPDATE project_meta SET graph_revision = graph_revision + 1 WHERE id = 1",
    ).run();
  }
  const upsertNode = db.prepare(`
    INSERT INTO graph_nodes (
      node_id, node_type, module_sha256, rva_or_offset, label, epistemic_tier, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(node_id) DO UPDATE SET
      label = excluded.label,
      epistemic_tier = excluded.epistemic_tier,
      canonical_json = excluded.canonical_json
  `);
  for (const rawNode of nodes) {
    const node = knowledgeGraphNodeSchema.parse(rawNode);
    upsertNode.run(
      node.node_id,
      node.node_type,
      node.module_sha256,
      node.rva_or_offset,
      node.label,
      node.epistemic_tier,
      JSON.stringify(node),
    );
  }

  const upsertEdge = db.prepare(`
    INSERT INTO graph_edges (
      edge_id, source_node_id, target_node_id, edge_type, epistemic_tier, confidence, weight_or_count, session_id, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(edge_id) DO UPDATE SET
      weight_or_count = excluded.weight_or_count,
      canonical_json = excluded.canonical_json
  `);
  for (const rawEdge of edges) {
    const edge = knowledgeGraphEdgeSchema.parse(rawEdge);
    upsertEdge.run(
      edge.edge_id,
      edge.source_node_id,
      edge.target_node_id,
      edge.edge_type,
      edge.epistemic_tier,
      edge.confidence,
      edge.weight_or_count,
      edge.session_id,
      JSON.stringify(edge),
    );
  }
};

export const projectModuleToGraph = (
  db: DatabaseSync,
  mod: ModuleIdentity,
): void => {
  const node = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("Module", mod.module_sha256),
    node_type: "Module",
    module_sha256: mod.module_sha256,
    rva_or_offset: null,
    label: `${mod.name} (${mod.role})`,
    epistemic_tier: "observed_fact",
    attributes: {
      role: mod.role,
      format: mod.format,
      architecture: mod.architecture,
      declared_image_base: mod.declared_image_base,
      size_of_image: mod.size_of_image,
    },
    provenance_evidence_ids: [],
  });
  writeGraphProjectionInTx(db, [node], []);
};

export const projectModuleInstanceToGraph = (
  db: DatabaseSync,
  instance: ModuleInstance,
): void => {
  const modNodeId = createKnowledgeGraphNodeId(
    "Module",
    instance.module_sha256,
  );
  const instNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("ModuleInstance", instance.instance_id),
    node_type: "ModuleInstance",
    module_sha256: instance.module_sha256,
    rva_or_offset: instance.base_address,
    label: `${instance.base_address} (pid ${String(instance.pid)})`,
    epistemic_tier: "observed_fact",
    attributes: {
      pid: instance.pid,
      base_address: instance.base_address,
      mapped_size: instance.mapped_size,
      lifecycle_state: instance.lifecycle_state,
      hash_status: instance.hash_status,
    },
    provenance_evidence_ids: [],
  });
  const edge = knowledgeGraphEdgeSchema.parse({
    edge_id: createKnowledgeGraphEdgeId({
      source_node_id: modNodeId,
      target_node_id: instNode.node_id,
      edge_type: "loaded_as_instance",
      epistemic_tier: "observed_fact",
    }),
    source_node_id: modNodeId,
    target_node_id: instNode.node_id,
    edge_type: "loaded_as_instance",
    epistemic_tier: "observed_fact",
    confidence: "observed",
    weight_or_count: 1,
    provenance_evidence_ids: [],
    session_id: instance.session_id,
  });
  writeGraphProjectionInTx(db, [instNode], [edge]);
};

export const projectEvidenceToGraph = (
  db: DatabaseSync,
  evidence: Evidence,
  sessionId: string,
  moduleSha256: string | null,
): void => {
  const tier = epistemicTierForEvidence(evidence);
  const evNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("Evidence", evidence.evidence_id),
    node_type: "Evidence",
    module_sha256: moduleSha256,
    rva_or_offset: null,
    label: `${evidence.operation} (${evidence.provider.id})`,
    epistemic_tier: tier,
    attributes: {
      evidence_id: evidence.evidence_id,
      predicate_type: evidence.predicate_type,
      operation: evidence.operation,
      authority: evidence.authority,
      confidence: evidence.confidence,
    },
    provenance_evidence_ids: [evidence.evidence_id],
  });
  writeGraphProjectionInTx(db, [evNode], []);
};

export const projectUnknownToGraph = (
  db: DatabaseSync,
  unknown: ResidualUnknown,
): void => {
  const unkNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("Unknown", unknown.unknown_id),
    node_type: "Unknown",
    module_sha256: unknown.scope_digest,
    rva_or_offset: null,
    label: unknown.question,
    epistemic_tier: "unknown",
    attributes: {
      unknown_id: unknown.unknown_id,
      revision: unknown.revision,
      status: unknown.status,
      severity: unknown.severity,
    },
    provenance_evidence_ids: unknown.supporting_evidence_ids,
  });
  writeGraphProjectionInTx(db, [unkNode], []);
};

export const projectHypothesisToGraph = (
  db: DatabaseSync,
  hypothesis: Hypothesis,
): void => {
  const hypNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId("Hypothesis", hypothesis.hypothesis_id),
    node_type: "Hypothesis",
    module_sha256: hypothesis.module_sha256 ?? hypothesis.target_sha256,
    rva_or_offset: null,
    label: hypothesis.statement,
    epistemic_tier: "hypothesis",
    attributes: {
      hypothesis_id: hypothesis.hypothesis_id,
      revision: hypothesis.revision,
      status: hypothesis.status,
    },
    provenance_evidence_ids: hypothesis.supporting_evidence_ids,
  });
  const edges: KnowledgeGraphEdge[] = [];
  for (const evId of hypothesis.supporting_evidence_ids) {
    const evNodeId = createKnowledgeGraphNodeId("Evidence", evId);
    edges.push(
      knowledgeGraphEdgeSchema.parse({
        edge_id: createKnowledgeGraphEdgeId({
          source_node_id: evNodeId,
          target_node_id: hypNode.node_id,
          edge_type: "supports",
          epistemic_tier: "hypothesis",
        }),
        source_node_id: evNodeId,
        target_node_id: hypNode.node_id,
        edge_type: "supports",
        epistemic_tier: "hypothesis",
        confidence: "inferred",
        weight_or_count: 1,
        provenance_evidence_ids: [evId],
        session_id: hypothesis.session_id,
      }),
    );
  }
  for (const evId of hypothesis.contradicting_evidence_ids) {
    const evNodeId = createKnowledgeGraphNodeId("Evidence", evId);
    edges.push(
      knowledgeGraphEdgeSchema.parse({
        edge_id: createKnowledgeGraphEdgeId({
          source_node_id: evNodeId,
          target_node_id: hypNode.node_id,
          edge_type: "contradicts",
          epistemic_tier: "hypothesis",
        }),
        source_node_id: evNodeId,
        target_node_id: hypNode.node_id,
        edge_type: "contradicts",
        epistemic_tier: "hypothesis",
        confidence: "observed",
        weight_or_count: 1,
        provenance_evidence_ids: [evId],
        session_id: hypothesis.session_id,
      }),
    );
  }
  writeGraphProjectionInTx(db, [hypNode], edges);
};

export const projectAnnotationToGraph = (
  db: DatabaseSync,
  annotation: PortableAnnotation,
): void => {
  const annNode = knowledgeGraphNodeSchema.parse({
    node_id: createKnowledgeGraphNodeId(
      "PortableAnnotation",
      annotation.annotation_id,
    ),
    node_type: "PortableAnnotation",
    module_sha256: annotation.module_sha256,
    rva_or_offset: annotation.rva,
    label: `${annotation.kind}@${annotation.rva}`,
    epistemic_tier: "analyst_annotation",
    attributes: {
      annotation_id: annotation.annotation_id,
      revision: annotation.revision,
      kind: annotation.kind,
      status: annotation.status,
    },
    provenance_evidence_ids: annotation.source_evidence_ids,
  });
  const modNodeId = createKnowledgeGraphNodeId(
    "Module",
    annotation.module_sha256,
  );
  const edge = knowledgeGraphEdgeSchema.parse({
    edge_id: createKnowledgeGraphEdgeId({
      source_node_id: annNode.node_id,
      target_node_id: modNodeId,
      edge_type: "annotates",
      epistemic_tier: "analyst_annotation",
    }),
    source_node_id: annNode.node_id,
    target_node_id: modNodeId,
    edge_type: "annotates",
    epistemic_tier: "analyst_annotation",
    confidence: "inferred",
    weight_or_count: 1,
    provenance_evidence_ids: annotation.source_evidence_ids,
    session_id: annotation.session_id,
  });
  writeGraphProjectionInTx(db, [annNode], [edge]);
};

/**
 * Deterministically rebuild `graph_nodes` and `graph_edges` from canonical tables
 * inside a single transaction, proving that the graph is a derived projection.
 */
export const rebuildGraphProjectionFromCanonical = (db: DatabaseSync): void => {
  db.exec("DELETE FROM graph_edges; DELETE FROM graph_nodes;");
  const modules = db.prepare("SELECT * FROM modules").all() as readonly Record<
    string,
    unknown
  >[];
  for (const row of modules)
    projectModuleToGraph(db, {
      module_sha256: String(row.module_sha256),
      role: row.role as ModuleIdentity["role"],
      name: String(row.name),
      format: String(row.format),
      architecture: String(row.architecture),
      declared_image_base: String(row.declared_image_base),
      size_of_image: Number(row.size_of_image),
      ...(typeof row.sections_json === "string"
        ? { sections: JSON.parse(row.sections_json) }
        : {}),
    });

  const instances = db
    .prepare("SELECT * FROM module_instances")
    .all() as readonly Record<string, unknown>[];
  for (const row of instances)
    projectModuleInstanceToGraph(db, {
      instance_id: String(row.instance_id),
      module_sha256: String(row.module_sha256),
      session_id: String(row.session_id),
      pid: Number(row.pid),
      base_address: String(row.base_address),
      mapped_size: Number(row.mapped_size),
      load_sequence:
        row.load_sequence === null ? null : Number(row.load_sequence),
      loaded_at_monotonic_ms:
        row.loaded_at_monotonic_ms === null
          ? null
          : Number(row.loaded_at_monotonic_ms),
      unloaded_at_monotonic_ms:
        row.unloaded_at_monotonic_ms === null
          ? null
          : Number(row.unloaded_at_monotonic_ms),
      lifecycle_state: row.lifecycle_state as ModuleInstance["lifecycle_state"],
      hash_status: row.hash_status as ModuleInstance["hash_status"],
    });

  const evidenceRows = db
    .prepare(
      "SELECT session_id, module_sha256, canonical_json FROM evidence_records",
    )
    .all() as unknown as readonly {
    readonly session_id: string;
    readonly module_sha256: string | null;
    readonly canonical_json: string;
  }[];
  for (const row of evidenceRows)
    projectEvidenceToGraph(
      db,
      JSON.parse(row.canonical_json) as Evidence,
      row.session_id,
      row.module_sha256,
    );

  const unknownRows = db
    .prepare("SELECT canonical_json FROM unknown_heads")
    .all() as unknown as readonly { readonly canonical_json: string }[];
  for (const row of unknownRows)
    projectUnknownToGraph(
      db,
      JSON.parse(row.canonical_json) as ResidualUnknown,
    );

  const hypothesisRows = db
    .prepare("SELECT canonical_json FROM hypotheses")
    .all() as unknown as readonly { readonly canonical_json: string }[];
  for (const row of hypothesisRows)
    projectHypothesisToGraph(db, JSON.parse(row.canonical_json) as Hypothesis);

  const annotationRows = db
    .prepare("SELECT canonical_json FROM portable_annotations")
    .all() as unknown as readonly { readonly canonical_json: string }[];
  for (const row of annotationRows)
    projectAnnotationToGraph(
      db,
      JSON.parse(row.canonical_json) as PortableAnnotation,
    );

  rebuildExperimentGraphProjections(db, writeGraphProjectionInTx);
};
