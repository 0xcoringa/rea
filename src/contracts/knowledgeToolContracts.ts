import { z } from "zod";
import { digestSchema, prefixedDigestSchema } from "../domain/digests.js";
import { jsonValueSchema } from "../domain/jsonValue.js";
import { EPISTEMIC_TIERS } from "../domain/knowledge/epistemicTier.js";
import {
  GRAPH_EDGE_TYPES,
  GRAPH_NODE_TYPES,
} from "../domain/knowledge/knowledgeGraph.js";
import { PORTABLE_ANNOTATION_KINDS } from "../domain/knowledge/portableAnnotation.js";
import { correlationStatusSchema } from "../domain/knowledge/staticDynamicCorrelation.js";
import { knowledgeOutputSchemas } from "./knowledgeOutputSchemas.js";
import { requireOutputSchema } from "./toolOutputSchemaPrimitives.js";
import { examplesFor } from "./toolContractHelpers.js";
import type { ToolContract } from "./toolContractTypes.js";
import {
  toolContractMetadata,
  artifactInspectionEffects,
  evidenceEffects,
  toolEffects,
} from "./toolEffects.js";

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

export const correlationCursorSchema = z.strictObject({
  query_fingerprint: digestSchema,
  graph_revision: z.int().nonnegative(),
  offset: z.int().nonnegative(),
  snapshot_fingerprint: digestSchema,
});

export const correlateModuleObservationsInputSchema = z
  .strictObject({
    module_sha256: digestSchema.exactOptional(),
    session_id: z.string().min(1).exactOptional(),
    instance_id: prefixedDigestSchema("modinst").exactOptional(),
    evidence_id: prefixedDigestSchema("ev").exactOptional(),
    status: correlationStatusSchema.exactOptional(),
    pid: z.int().positive().exactOptional(),
    target_sha256: digestSchema.exactOptional(),
    limit: z.int().min(1).max(200).exactOptional(),
    detail: z.enum(["summary", "complete"]).exactOptional(),
    cursor: correlationCursorSchema.exactOptional(),
  })
  .superRefine((value, context) => {
    if (
      value.module_sha256 === undefined &&
      value.session_id === undefined &&
      value.instance_id === undefined &&
      value.evidence_id === undefined
    ) {
      context.addIssue({
        code: "custom",
        path: [],
        message:
          "At least one selector (module_sha256, session_id, instance_id, or evidence_id) is required; global scans are not permitted.",
      });
    }
  });

export const exportInvestigationProjectInputSchema = z.strictObject({
  exported_at_utc: z.string().min(1).exactOptional(),
});

export const importInvestigationProjectInputSchema = z.strictObject({
  archive: z.looseObject({
    project_format: z.literal(1),
  }),
});

export const assessInvestigationInputSchema = z.strictObject({
  target_sha256: digestSchema,
  now_utc: z.string().min(1).exactOptional(),
  persist_hypothesis_revisions: z.boolean().exactOptional(),
  persist_synthesized_hypotheses: z.boolean().exactOptional(),
  persist_planned_experiments: z.boolean().exactOptional(),
});

const knowledgeContract = <
  Name extends keyof typeof knowledgeOutputSchemas,
  Schema extends z.ZodObject<z.ZodRawShape>,
>(
  name: Name,
  effects: ReturnType<typeof toolEffects>,
  description: string,
  inputSchema: Schema,
) =>
  ({
    name,
    ...toolContractMetadata(name, effects),
    description,
    kind: "session" as const,
    requiresActiveTarget: false,
    inputSchema,
    outputSchema: requireOutputSchema(knowledgeOutputSchemas, name),
    examples: examplesFor(name, inputSchema),
  }) satisfies ToolContract<Name, Schema>;

const cliKnowledgeContract = <
  Name extends keyof typeof knowledgeOutputSchemas,
  Schema extends z.ZodObject<z.ZodRawShape>,
>(
  name: Name,
  effects: ReturnType<typeof toolEffects>,
  description: string,
  inputSchema: Schema,
) => ({
  ...knowledgeContract(name, effects, description, inputSchema),
  cli: true as const,
});

export const KNOWLEDGE_TOOL_CONTRACTS = [
  knowledgeContract(
    "open_investigation_project",
    toolEffects({ launchesProcess: false, writesFilesystem: true }),
    "Open or attach a persistent SQLite WAL investigation project for the current client connection.",
    openInvestigationProjectInputSchema,
  ),
  knowledgeContract(
    "close_investigation_project",
    toolEffects({}),
    "Close the active investigation project session for the current client connection.",
    closeInvestigationProjectInputSchema,
  ),
  cliKnowledgeContract(
    "annotate_module_location",
    toolEffects({ writesFilesystem: true }),
    "Record an immutable portable annotation revision bound to observed Evidence in the active investigation project.",
    annotateModuleLocationInputSchema,
  ),
  cliKnowledgeContract(
    "list_portable_annotations",
    artifactInspectionEffects,
    "List portable annotations in the active investigation project for a module SHA-256.",
    listPortableAnnotationsInputSchema,
  ),
  cliKnowledgeContract(
    "query_investigation_graph",
    evidenceEffects,
    "Query the budgeted Knowledge Graph projection (nodes, edges, and graph_revision) for the active investigation project.",
    queryInvestigationGraphInputSchema,
  ),
  cliKnowledgeContract(
    "correlate_module_observations",
    evidenceEffects,
    "Deterministically correlate dynamic Evidence observations with static ModuleIdentities and runtime ModuleInstances (read-only, ASLR-aware).",
    correlateModuleObservationsInputSchema,
  ),
  cliKnowledgeContract(
    "export_investigation_project",
    evidenceEffects,
    "Export the active investigation project as a versioned ReaInvestigationProjectArchive.",
    exportInvestigationProjectInputSchema,
  ),
  cliKnowledgeContract(
    "import_investigation_project",
    toolEffects({ writesFilesystem: true }),
    "Import a versioned ReaInvestigationProjectArchive into the active investigation project.",
    importInvestigationProjectInputSchema,
  ),
  cliKnowledgeContract(
    "assess_investigation",
    evidenceEffects,
    "Run deterministic Intelligence Engine assessment (hypotheses, contradictions, knowledge gaps, planned experiments, and priority queue) with optional fail-closed ReasoningModelPort.",
    assessInvestigationInputSchema,
  ),
] as const;
