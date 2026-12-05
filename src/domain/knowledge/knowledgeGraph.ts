import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { jsonObjectSchema } from "../jsonValue.js";
import {
  epistemicTierSchema,
  meetsMinimumEpistemicTier,
  type EpistemicTier,
} from "./epistemicTier.js";

export const GRAPH_NODE_TYPES = [
  "Binary",
  "Module",
  "ModuleInstance",
  "Function",
  "Address",
  "DataType",
  "RuntimeCall",
  "MemoryRegion",
  "FileEvent",
  "NetworkEvent",
  "PortableAnnotation",
  "Evidence",
  "Hypothesis",
  "Experiment",
  "Unknown",
] as const;

export type GraphNodeType = (typeof GRAPH_NODE_TYPES)[number];

export const GRAPH_EDGE_TYPES = [
  "contains_module",
  "loaded_as_instance",
  "defines_function",
  "static_calls",
  "observed_execution_of",
  "runtime_calls",
  "passes_argument",
  "mutates_memory",
  "performs_io",
  "supports",
  "contradicts",
  "tests",
  "resolves",
  "annotates",
] as const;

export type GraphEdgeType = (typeof GRAPH_EDGE_TYPES)[number];

const nodeIdSchema = prefixedDigestSchema("node");
const edgeIdSchema = prefixedDigestSchema("edge");
const evidenceIdSchema = prefixedDigestSchema("ev");

export const knowledgeGraphNodeSchema = z.strictObject({
  node_id: nodeIdSchema,
  node_type: z.enum(GRAPH_NODE_TYPES),
  module_sha256: digestSchema.nullable(),
  rva_or_offset: z.string().min(1).nullable(),
  label: z.string().min(1),
  epistemic_tier: epistemicTierSchema,
  attributes: jsonObjectSchema,
  provenance_evidence_ids: z.array(evidenceIdSchema),
});

export type KnowledgeGraphNode = z.infer<typeof knowledgeGraphNodeSchema>;

export const knowledgeGraphEdgeSchema = z.strictObject({
  edge_id: edgeIdSchema,
  source_node_id: nodeIdSchema,
  target_node_id: nodeIdSchema,
  edge_type: z.enum(GRAPH_EDGE_TYPES),
  epistemic_tier: epistemicTierSchema,
  confidence: z.enum(["observed", "derived", "inferred"]),
  weight_or_count: z.int().positive(),
  provenance_evidence_ids: z.array(evidenceIdSchema),
  session_id: z.string().min(1),
});

export type KnowledgeGraphEdge = z.infer<typeof knowledgeGraphEdgeSchema>;

export interface KnowledgeGraphQuery {
  readonly module_sha256?: string;
  readonly node_type?: GraphNodeType;
  readonly edge_type?: GraphEdgeType;
  readonly minimum_epistemic_tier?: EpistemicTier;
  readonly entity_kind?: "nodes" | "edges" | "both";
  readonly offset?: number;
  readonly limit?: number;
  readonly node_offset?: number;
  readonly edge_offset?: number;
  readonly node_limit?: number;
  readonly edge_limit?: number;
}

export interface KnowledgeGraphPage {
  readonly nodes: readonly KnowledgeGraphNode[];
  readonly edges: readonly KnowledgeGraphEdge[];
  readonly total_nodes: number;
  readonly total_edges: number;
  readonly graph_revision?: number;
}

/** Deterministic query fingerprint binding project identity and all result-affecting filters. */
export const computeGraphQueryFingerprint = (
  projectId: string,
  query: KnowledgeGraphQuery = {},
  detail: "summary" | "complete" = "summary",
): string =>
  digestCanonicalValue(
    {
      project_id: projectId,
      module_sha256: query.module_sha256 ?? null,
      node_type: query.node_type ?? null,
      edge_type: query.edge_type ?? null,
      minimum_epistemic_tier: query.minimum_epistemic_tier ?? null,
      entity_kind: query.entity_kind ?? "both",
      detail,
    },
    "KnowledgeGraphQueryFingerprint",
  );

/** Deterministic node ID derived from its canonical kind and coordinate key. */
export const createKnowledgeGraphNodeId = (
  nodeType: GraphNodeType,
  key: string,
): string =>
  `node_${digestCanonicalValue({ node_type: nodeType, key }, "KnowledgeGraphNode")}`;

/** Deterministic edge ID derived from endpoints, type, and epistemic tier. */
export const createKnowledgeGraphEdgeId = (input: {
  readonly source_node_id: string;
  readonly target_node_id: string;
  readonly edge_type: GraphEdgeType;
  readonly epistemic_tier: EpistemicTier;
}): string => `edge_${digestCanonicalValue(input, "KnowledgeGraphEdge")}`;

/**
 * Filter nodes and edges so callers (such as Reconstruction or Intelligence)
 * never accidentally consume hypotheses or annotations as observed facts.
 */
export const filterGraphByMinimumTier = (
  nodes: readonly KnowledgeGraphNode[],
  edges: readonly KnowledgeGraphEdge[],
  minimumTier: EpistemicTier,
): {
  readonly nodes: readonly KnowledgeGraphNode[];
  readonly edges: readonly KnowledgeGraphEdge[];
} => {
  const admittedNodes = nodes.filter((node) =>
    meetsMinimumEpistemicTier(node.epistemic_tier, minimumTier),
  );
  const admittedNodeIds = new Set(admittedNodes.map((node) => node.node_id));
  const admittedEdges = edges.filter(
    (edge) =>
      meetsMinimumEpistemicTier(edge.epistemic_tier, minimumTier) &&
      admittedNodeIds.has(edge.source_node_id) &&
      admittedNodeIds.has(edge.target_node_id),
  );
  return { nodes: admittedNodes, edges: admittedEdges };
};
