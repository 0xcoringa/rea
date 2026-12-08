import { z } from "zod";
import { digestSchema } from "../domain/digests.js";
import { staticDynamicCorrelationSchema } from "../domain/knowledge/staticDynamicCorrelation.js";
import { lifecycleResultOf } from "./toolOutputSchemaPrimitives.js";

const correlationCursorOutputSchema = z.strictObject({
  query_fingerprint: digestSchema,
  graph_revision: z.int().nonnegative(),
  offset: z.int().nonnegative(),
  snapshot_fingerprint: digestSchema,
});

export const knowledgeOutputSchemas = {
  open_investigation_project: lifecycleResultOf(
    z.object({
      mcp_client_id: z.string(),
      session_id: z.string(),
      project_id: z.string(),
    }),
  ),
  close_investigation_project: lifecycleResultOf(
    z.object({
      closed_session_id: z.string(),
    }),
  ),
  annotate_module_location: lifecycleResultOf(
    z.object({
      annotation_id: z.string(),
      module_sha256: z.string(),
      rva: z.string(),
      kind: z.string(),
    }),
  ),
  list_portable_annotations: lifecycleResultOf(
    z.object({
      annotations: z.array(z.looseObject({})),
    }),
  ),
  query_investigation_graph: lifecycleResultOf(
    z.object({
      graph_revision: z.int().nonnegative(),
      nodes: z.array(z.looseObject({})),
      edges: z.array(z.looseObject({})),
    }),
  ),
  correlate_module_observations: lifecycleResultOf(
    z.object({
      correlations: z.array(staticDynamicCorrelationSchema),
      counts_by_status: z.strictObject({
        confirmed: z.int().nonnegative(),
        probable: z.int().nonnegative(),
        ambiguous: z.int().nonnegative(),
        unresolved: z.int().nonnegative(),
      }),
      total_correlations: z.int().nonnegative(),
      examined_evidence_count: z.int().nonnegative(),
      examined_instance_count: z.int().nonnegative(),
      truncated_by_scan_limit: z.boolean(),
      scan_limit_note: z.string().exactOptional(),
      graph_revision: z.int().nonnegative(),
      query_fingerprint: digestSchema,
      snapshot_fingerprint: digestSchema,
      offset: z.int().nonnegative(),
      next_cursor: correlationCursorOutputSchema.nullable(),
      budget_bytes: z.int().positive(),
      serialized_bytes: z.int().nonnegative(),
      budget_exceeded: z.boolean(),
    }),
  ),
  export_investigation_project: lifecycleResultOf(
    z.object({
      project_format: z.literal(1),
    }),
  ),
  import_investigation_project: lifecycleResultOf(
    z.object({
      imported: z.boolean(),
    }),
  ),
  assess_investigation: lifecycleResultOf(
    z.object({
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
  ),
} as const satisfies Readonly<Record<string, z.ZodObject>>;
