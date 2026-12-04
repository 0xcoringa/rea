import { DEFAULT_AGENT_RESULT_BUDGET_BYTES } from "../../domain/analysisResourceLimits.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import { jsonValueByteLength } from "../../domain/jsonValueByteLength.js";
import {
  computeGraphQueryFingerprint,
  type KnowledgeGraphEdge,
  type KnowledgeGraphNode,
  type KnowledgeGraphQuery,
} from "../../domain/knowledge/knowledgeGraph.js";
import { err, ok, type Result } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

export interface GraphQueryCursor {
  readonly graph_revision: number;
  readonly query_fingerprint: string;
  readonly node_offset: number;
  readonly edge_offset: number;
}

export interface BudgetedKnowledgeGraphPage {
  readonly nodes: readonly KnowledgeGraphNode[];
  readonly edges: readonly KnowledgeGraphEdge[];
  readonly total_nodes: number;
  readonly total_edges: number;
  readonly graph_revision: number;
  readonly query_fingerprint: string;
  readonly node_offset: number;
  readonly edge_offset: number;
  readonly next_node_offset: number | null;
  readonly next_edge_offset: number | null;
  readonly next_cursor: GraphQueryCursor | null;
  readonly budget_bytes: number;
  readonly serialized_bytes: number;
  readonly budget_exceeded: boolean;
  readonly note?: string;
}

const buildPageEnvelope = (input: {
  readonly nodes: readonly KnowledgeGraphNode[];
  readonly edges: readonly KnowledgeGraphEdge[];
  readonly total_nodes: number;
  readonly total_edges: number;
  readonly graph_revision: number;
  readonly query_fingerprint: string;
  readonly node_offset: number;
  readonly edge_offset: number;
  readonly next_node_offset: number | null;
  readonly next_edge_offset: number | null;
  readonly budget_bytes: number;
  readonly budget_exceeded: boolean;
  readonly note?: string;
}): BudgetedKnowledgeGraphPage => {
  const next_cursor =
    input.next_node_offset === null && input.next_edge_offset === null
      ? null
      : {
          graph_revision: input.graph_revision,
          query_fingerprint: input.query_fingerprint,
          node_offset: input.next_node_offset ?? input.total_nodes,
          edge_offset: input.next_edge_offset ?? input.total_edges,
        };
  const base = {
    nodes: input.nodes,
    edges: input.edges,
    total_nodes: input.total_nodes,
    total_edges: input.total_edges,
    graph_revision: input.graph_revision,
    query_fingerprint: input.query_fingerprint,
    node_offset: input.node_offset,
    edge_offset: input.edge_offset,
    next_node_offset: input.next_node_offset,
    next_edge_offset: input.next_edge_offset,
    next_cursor,
    budget_bytes: input.budget_bytes,
    budget_exceeded: input.budget_exceeded,
    ...(input.note === undefined ? {} : { note: input.note }),
  };
  return {
    ...base,
    serialized_bytes: jsonValueByteLength(base as unknown as JsonValue),
  };
};

const packGraphPageWithinBudget = (input: {
  readonly raw: {
    readonly nodes: readonly KnowledgeGraphNode[];
    readonly edges: readonly KnowledgeGraphEdge[];
    readonly total_nodes: number;
    readonly total_edges: number;
  };
  readonly graphRevision: number;
  readonly fingerprint: string;
  readonly nodeOffset: number;
  readonly edgeOffset: number;
  readonly budgetBytes: number;
}): BudgetedKnowledgeGraphPage => {
  const {
    raw,
    graphRevision,
    fingerprint,
    nodeOffset,
    edgeOffset,
    budgetBytes,
  } = input;
  const packedNodes: KnowledgeGraphNode[] = [];
  const packedEdges: KnowledgeGraphEdge[] = [];
  const baseFields = {
    total_nodes: raw.total_nodes,
    total_edges: raw.total_edges,
    graph_revision: graphRevision,
    query_fingerprint: fingerprint,
    node_offset: nodeOffset,
    edge_offset: edgeOffset,
    next_node_offset: null,
    next_edge_offset: null,
    budget_bytes: budgetBytes,
    budget_exceeded: false,
  };

  for (const node of raw.nodes) {
    const candidate = buildPageEnvelope({
      ...baseFields,
      nodes: [...packedNodes, node],
      edges: packedEdges,
    });
    if (candidate.serialized_bytes > budgetBytes) break;
    packedNodes.push(node);
  }

  if (
    nodeOffset + packedNodes.length >= raw.total_nodes ||
    raw.nodes.length === 0
  ) {
    for (const edge of raw.edges) {
      const candidate = buildPageEnvelope({
        ...baseFields,
        nodes: packedNodes,
        edges: [...packedEdges, edge],
      });
      if (candidate.serialized_bytes > budgetBytes) break;
      packedEdges.push(edge);
    }
  }

  const hasMoreNodes = nodeOffset + packedNodes.length < raw.total_nodes;
  const hasMoreEdges = edgeOffset + packedEdges.length < raw.total_edges;
  const stalled =
    packedNodes.length === 0 &&
    packedEdges.length === 0 &&
    (raw.nodes.length > 0 || raw.edges.length > 0);

  return buildPageEnvelope({
    ...baseFields,
    nodes: packedNodes,
    edges: packedEdges,
    next_node_offset: hasMoreNodes ? nodeOffset + packedNodes.length : null,
    next_edge_offset: hasMoreEdges ? edgeOffset + packedEdges.length : null,
    budget_exceeded: stalled,
    ...(stalled
      ? {
          note: "Single graph element exceeds delivery.agent_result_budget_bytes; rerun with detail: 'complete' or raise delivery.agent_result_budget_bytes via update_analysis_settings.",
        }
      : {}),
  });
};

export const queryKnowledgeGraphWithBudget = (
  store: InvestigationProjectStorePort,
  query: KnowledgeGraphQuery = {},
  options: {
    readonly detail?: "summary" | "complete";
    readonly budgetBytes?: number;
    readonly cursor?: GraphQueryCursor;
  } = {},
): Result<BudgetedKnowledgeGraphPage, AnalysisError> => {
  const meta = store.projectMeta();
  if (!meta.ok) return meta;
  const detail = options.detail ?? "summary";
  const budgetBytes = options.budgetBytes ?? DEFAULT_AGENT_RESULT_BUDGET_BYTES;
  const fingerprint = computeGraphQueryFingerprint(
    meta.value.project_id,
    query,
    detail,
  );
  if (
    options.cursor !== undefined &&
    options.cursor.query_fingerprint !== fingerprint
  ) {
    return err(
      new AnalysisInputError("query_investigation_graph", undefined, [
        {
          path: ["cursor", "query_fingerprint"],
          reason: "invalid_value",
          message:
            "GraphCursorMismatchError: cursor query_fingerprint does not match the active filters; restart the query from offset 0 without a cursor.",
        },
      ]),
    );
  }

  const nodeOffset = options.cursor?.node_offset ?? query.node_offset ?? 0;
  const edgeOffset = options.cursor?.edge_offset ?? query.edge_offset ?? 0;
  const raw = store.queryGraph({
    ...query,
    node_offset: nodeOffset,
    edge_offset: edgeOffset,
  });
  if (!raw.ok) return raw;

  const currentRevision = raw.value.graph_revision ?? 0;
  if (
    options.cursor !== undefined &&
    options.cursor.graph_revision !== currentRevision
  ) {
    return err(
      new AnalysisInputError("query_investigation_graph", undefined, [
        {
          path: ["cursor", "graph_revision"],
          reason: "invalid_value",
          message: `GraphSnapshotStaleError: expected graph_revision ${String(options.cursor.graph_revision)}, but current revision is ${String(currentRevision)}; restart from offset 0.`,
        },
      ]),
    );
  }

  if (detail === "complete") {
    return ok(
      buildPageEnvelope({
        nodes: raw.value.nodes,
        edges: raw.value.edges,
        total_nodes: raw.value.total_nodes,
        total_edges: raw.value.total_edges,
        graph_revision: currentRevision,
        query_fingerprint: fingerprint,
        node_offset: nodeOffset,
        edge_offset: edgeOffset,
        next_node_offset: null,
        next_edge_offset: null,
        budget_bytes: budgetBytes,
        budget_exceeded: false,
      }),
    );
  }

  return ok(
    packGraphPageWithinBudget({
      raw: raw.value,
      graphRevision: currentRevision,
      fingerprint,
      nodeOffset,
      edgeOffset,
      budgetBytes,
    }),
  );
};
