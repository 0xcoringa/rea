import type { KnowledgeClientSessionManager } from "../application/knowledge/KnowledgeClientSessionManager.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type { ReaInvestigationProjectArchive } from "../domain/knowledge/projectArchive.js";
import { ok, type Result } from "../domain/result.js";
import {
  annotateModuleLocationInputSchema,
  assessInvestigationInputSchema,
  closeInvestigationProjectInputSchema,
  correlateModuleObservationsInputSchema,
  exportInvestigationProjectInputSchema,
  importInvestigationProjectInputSchema,
  listPortableAnnotationsInputSchema,
  openInvestigationProjectInputSchema,
  queryInvestigationGraphInputSchema,
} from "../contracts/knowledgeToolContracts.js";
import type { ContractToolBindings } from "./contractToolBindings.js";

const bindAssessInvestigation =
  (manager: KnowledgeClientSessionManager, connectionRef: object) =>
  async (rawInput: unknown) => {
    const input = assessInvestigationInputSchema.parse(rawInput);
    return manager.assessForConnection(connectionRef, {
      targetSha256: input.target_sha256,
      ...(input.now_utc === undefined ? {} : { nowUtc: input.now_utc }),
      ...(input.persist_hypothesis_revisions === undefined
        ? {}
        : {
            persistHypothesisRevisions: input.persist_hypothesis_revisions,
          }),
      ...(input.persist_synthesized_hypotheses === undefined
        ? {}
        : {
            persistSynthesizedHypotheses: input.persist_synthesized_hypotheses,
          }),
      ...(input.persist_planned_experiments === undefined
        ? {}
        : {
            persistPlannedExperiments: input.persist_planned_experiments,
          }),
    });
  };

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
  correlate_module_observations: async (rawInput: unknown) => {
    const input = correlateModuleObservationsInputSchema.parse(rawInput ?? {});
    return manager.correlateModuleObservationsForConnection(connectionRef, {
      ...(input.module_sha256 === undefined
        ? {}
        : { module_sha256: input.module_sha256 }),
      ...(input.session_id === undefined
        ? {}
        : { session_id: input.session_id }),
      ...(input.instance_id === undefined
        ? {}
        : { instance_id: input.instance_id }),
      ...(input.evidence_id === undefined
        ? {}
        : { evidence_id: input.evidence_id }),
      ...(input.status === undefined ? {} : { status: input.status }),
      ...(input.pid === undefined ? {} : { pid: input.pid }),
      ...(input.target_sha256 === undefined
        ? {}
        : { target_sha256: input.target_sha256 }),
      ...(input.limit === undefined ? {} : { limit: input.limit }),
      ...(input.detail === undefined ? {} : { detail: input.detail }),
      ...(input.cursor === undefined ? {} : { cursor: input.cursor }),
    });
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
  assess_investigation: bindAssessInvestigation(manager, connectionRef),
});

export interface KnowledgeServiceOptions {
  readonly manager: KnowledgeClientSessionManager;
  readonly connectionRef: object;
}

const asJsonResult = async <T>(
  promise: Promise<Result<T, AnalysisError>>,
): Promise<Result<JsonValue, AnalysisError>> => {
  const res = await promise;
  return res.ok ? ok(res.value as unknown as JsonValue) : res;
};

export const createKnowledgeServiceBindings = ({
  manager,
  connectionRef,
}: KnowledgeServiceOptions): ContractToolBindings => {
  const bindings = createKnowledgeToolBindings(manager, connectionRef);
  return {
    open_investigation_project: {
      admission: "application",
      value: (input) =>
        asJsonResult(bindings.open_investigation_project(input)),
    },
    close_investigation_project: {
      admission: "application",
      value: (input) =>
        asJsonResult(bindings.close_investigation_project(input)),
    },
    annotate_module_location: {
      admission: "application",
      value: (input) => asJsonResult(bindings.annotate_module_location(input)),
    },
    list_portable_annotations: {
      admission: "application",
      value: async (input) => {
        const res = await bindings.list_portable_annotations(input);
        return res.ok
          ? ok({ annotations: res.value } as unknown as JsonValue)
          : res;
      },
    },
    query_investigation_graph: {
      admission: "application",
      value: (input) => asJsonResult(bindings.query_investigation_graph(input)),
    },
    correlate_module_observations: {
      admission: "application",
      value: (input) =>
        asJsonResult(bindings.correlate_module_observations(input)),
    },
    export_investigation_project: {
      admission: "application",
      value: (input) =>
        asJsonResult(bindings.export_investigation_project(input)),
    },
    import_investigation_project: {
      admission: "application",
      value: async (input) => {
        const res = await bindings.import_investigation_project(input);
        return res.ok ? ok({ imported: true } as JsonValue) : res;
      },
    },
    assess_investigation: {
      admission: "application",
      value: (input) => asJsonResult(bindings.assess_investigation(input)),
    },
  };
};
