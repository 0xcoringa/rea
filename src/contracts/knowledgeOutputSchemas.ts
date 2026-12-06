import { z } from "zod";

export const knowledgeOutputSchemas = {
  open_investigation_project: z.object({
    mcp_client_id: z.string(),
    session_id: z.string(),
    project_id: z.string(),
  }),
  close_investigation_project: z.object({
    closed_session_id: z.string(),
  }),
  annotate_module_location: z.object({
    annotation_id: z.string(),
    module_sha256: z.string(),
    rva: z.string(),
    kind: z.string(),
  }),
  list_portable_annotations: z.object({
    annotations: z.array(z.looseObject({})),
  }),
  query_investigation_graph: z.object({
    graph_revision: z.int().nonnegative(),
    nodes: z.array(z.looseObject({})),
    edges: z.array(z.looseObject({})),
  }),
  export_investigation_project: z.object({
    project_format: z.literal(1),
  }),
  import_investigation_project: z.object({
    imported: z.boolean(),
  }),
  assess_investigation: z.object({
    target_sha256: z.string(),
    hypotheses: z.array(z.looseObject({})),
    contradictions: z.array(z.looseObject({})),
    knowledge_gaps: z.array(z.looseObject({})),
    planned_experiments: z.array(z.looseObject({})),
    prioritized_items: z.array(z.looseObject({})),
    advisory_notes: z.array(
      z.object({ item_id: z.string(), rationale: z.string() }),
    ),
    unpersisted_hypothesis_ids: z.array(z.string()),
    warnings: z.array(z.string()),
    used_reasoning_fallback: z.boolean(),
  }),
} as const satisfies Readonly<Record<string, z.ZodObject>>;
