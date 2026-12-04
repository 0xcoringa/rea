import type { KnowledgeClientSessionManager } from "../application/knowledge/KnowledgeClientSessionManager.js";
import type { ReaInvestigationProjectArchive } from "../domain/knowledge/projectArchive.js";
import {
  annotateModuleLocationInputSchema,
  closeInvestigationProjectInputSchema,
  exportInvestigationProjectInputSchema,
  importInvestigationProjectInputSchema,
  listPortableAnnotationsInputSchema,
  openInvestigationProjectInputSchema,
  queryInvestigationGraphInputSchema,
} from "../contracts/knowledgeToolContracts.js";

/**
 * Provider-neutral bindings for Knowledge Engine MCP/CLI operations.
 * Server assigns `mcp_client_id` from `connectionRef` and never accepts forged
 * caller identities or exposes `session_capability_token` in responses.
 */
export const createKnowledgeToolBindings = (
  manager: KnowledgeClientSessionManager,
  connectionRef: object,
) => ({
  open_investigation_project: async (rawInput: unknown) => {
    const input = openInvestigationProjectInputSchema.parse(rawInput);
    return manager.openForConnection(connectionRef, {
      dbPath: input.db_path,
      ...(input.project_id === undefined
        ? {}
        : { projectId: input.project_id }),
    });
  },
  close_investigation_project: async (rawInput: unknown) => {
    const input = closeInvestigationProjectInputSchema.parse(rawInput ?? {});
    return manager.closeForConnection(connectionRef, input.session_id);
  },
  annotate_module_location: async (rawInput: unknown) => {
    const input = annotateModuleLocationInputSchema.parse(rawInput);
    return manager.annotateForConnection(connectionRef, {
      module_sha256: input.module_sha256,
      rva: input.rva,
      kind: input.kind,
      payload: input.payload,
      source_evidence_ids: input.source_evidence_ids,
      ...(input.existing_annotation_id === undefined
        ? {}
        : { existing_annotation_id: input.existing_annotation_id }),
      ...(input.reason === undefined ? {} : { reason: input.reason }),
    });
  },
  list_portable_annotations: async (rawInput: unknown) => {
    const input = listPortableAnnotationsInputSchema.parse(rawInput);
    return manager.listAnnotationsForConnection(connectionRef, {
      module_sha256: input.module_sha256,
      ...(input.rva === undefined ? {} : { rva: input.rva }),
      ...(input.kind === undefined ? {} : { kind: input.kind }),
    });
  },
  query_investigation_graph: async (rawInput: unknown) => {
    const input = queryInvestigationGraphInputSchema.parse(rawInput ?? {});
    return manager.queryGraphForConnection(
      connectionRef,
      {
        ...(input.module_sha256 === undefined
          ? {}
          : { module_sha256: input.module_sha256 }),
        ...(input.node_type === undefined
          ? {}
          : { node_type: input.node_type }),
        ...(input.edge_type === undefined
          ? {}
          : { edge_type: input.edge_type }),
        ...(input.minimum_epistemic_tier === undefined
          ? {}
          : { minimum_epistemic_tier: input.minimum_epistemic_tier }),
        ...(input.entity_kind === undefined
          ? {}
          : { entity_kind: input.entity_kind }),
        ...(input.node_offset === undefined
          ? {}
          : { node_offset: input.node_offset }),
        ...(input.edge_offset === undefined
          ? {}
          : { edge_offset: input.edge_offset }),
      },
      {
        ...(input.detail === undefined ? {} : { detail: input.detail }),
        ...(input.cursor === undefined ? {} : { cursor: input.cursor }),
      },
    );
  },
  export_investigation_project: async (rawInput: unknown) => {
    const input = exportInvestigationProjectInputSchema.parse(rawInput ?? {});
    return manager.exportArchiveForConnection(
      connectionRef,
      input.exported_at_utc,
    );
  },
  import_investigation_project: async (rawInput: unknown) => {
    const input = importInvestigationProjectInputSchema.parse(rawInput);
    return manager.importArchiveForConnection(
      connectionRef,
      input.archive as unknown as ReaInvestigationProjectArchive,
    );
  },
});
