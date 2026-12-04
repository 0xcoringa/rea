import { z } from "zod";
import { digestSchema, prefixedDigestSchema } from "../domain/digests.js";
import { jsonValueSchema } from "../domain/jsonValue.js";
import { EPISTEMIC_TIERS } from "../domain/knowledge/epistemicTier.js";
import {
  GRAPH_EDGE_TYPES,
  GRAPH_NODE_TYPES,
} from "../domain/knowledge/knowledgeGraph.js";
import { PORTABLE_ANNOTATION_KINDS } from "../domain/knowledge/portableAnnotation.js";

export const openInvestigationProjectInputSchema = z.strictObject({
  db_path: z.string().min(1),
  project_id: z.string().min(1).exactOptional(),
});

export const closeInvestigationProjectInputSchema = z.strictObject({
  session_id: z.string().min(1).exactOptional(),
});

export const annotateModuleLocationInputSchema = z.strictObject({
  module_sha256: digestSchema,
  rva: z.string().min(1),
  kind: z.enum(PORTABLE_ANNOTATION_KINDS),
  payload: z.record(z.string(), jsonValueSchema),
  source_evidence_ids: z.array(prefixedDigestSchema("ev")),
  existing_annotation_id: prefixedDigestSchema("ann").exactOptional(),
  reason: z.string().min(1).exactOptional(),
});

export const listPortableAnnotationsInputSchema = z.strictObject({
  module_sha256: digestSchema,
  rva: z.string().min(1).exactOptional(),
  kind: z.enum(PORTABLE_ANNOTATION_KINDS).exactOptional(),
});

export const graphQueryCursorSchema = z.strictObject({
  graph_revision: z.int().nonnegative(),
  query_fingerprint: digestSchema,
  node_offset: z.int().nonnegative(),
  edge_offset: z.int().nonnegative(),
});

export const queryInvestigationGraphInputSchema = z.strictObject({
  module_sha256: digestSchema.exactOptional(),
  node_type: z.enum(GRAPH_NODE_TYPES).exactOptional(),
  edge_type: z.enum(GRAPH_EDGE_TYPES).exactOptional(),
  minimum_epistemic_tier: z.enum(EPISTEMIC_TIERS).exactOptional(),
  entity_kind: z.enum(["nodes", "edges", "both"]).exactOptional(),
  detail: z.enum(["summary", "complete"]).exactOptional(),
  node_offset: z.int().nonnegative().exactOptional(),
  edge_offset: z.int().nonnegative().exactOptional(),
  cursor: graphQueryCursorSchema.exactOptional(),
});

export const exportInvestigationProjectInputSchema = z.strictObject({
  exported_at_utc: z.string().min(1).exactOptional(),
});

export const importInvestigationProjectInputSchema = z.strictObject({
  archive: z.looseObject({
    project_format: z.literal(1),
  }),
});
