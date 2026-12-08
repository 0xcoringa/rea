import { writeFile } from "node:fs/promises";
import type { Logger } from "pino";
import { z } from "zod";
import { createKnowledgeClientSessionManager } from "../composition/knowledgeProject.js";
import {
  KNOWLEDGE_TOOL_CONTRACTS,
  openInvestigationProjectInputSchema,
} from "../contracts/knowledgeToolContracts.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { projectAnalysisError } from "../domain/analysisErrorProjection.js";
import { analysisInputErrorFromIssues } from "../domain/inputIssueProjection.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type { ReaInvestigationProjectArchive } from "../domain/knowledge/projectArchive.js";
import { localPathStringSchema } from "../domain/localPath.js";
import { contractNamed } from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import type { CliInstance } from "./types.js";

const cliError = (error: AnalysisError): JsonValue => ({
  error: "Analysis failed",
  ...projectAnalysisError(error),
});

const dbOption = localPathStringSchema
  .optional()
  .describe("SQLite investigation project path");

const withScopedProject = async <T>(
  dbPath: string | undefined,
  projectId: string | undefined,
  fn: (
    manager: ReturnType<typeof createKnowledgeClientSessionManager>,
    connectionRef: object,
  ) => Promise<T> | T,
): Promise<T | JsonValue> => {
  if (dbPath === undefined) {
    return cliError(
      analysisInputErrorFromIssues(
        "open_investigation_project",
        [
          {
            code: "custom",
            path: ["db"],
            message: "Required --db SQLite investigation project path",
          },
        ],
        {},
      ),
    );
  }
  const openParsed = openInvestigationProjectInputSchema.safeParse({
    db_path: dbPath,
    ...(projectId === undefined ? {} : { project_id: projectId }),
  });
  if (!openParsed.success) {
    return cliError(
      analysisInputErrorFromIssues(
        "open_investigation_project",
        openParsed.error.issues,
        { db_path: dbPath },
      ),
    );
  }
  const manager = createKnowledgeClientSessionManager("cli");
  const connectionRef = {};
  const opened = await manager.openForConnection(connectionRef, {
    dbPath: openParsed.data.db_path,
    ...(openParsed.data.project_id === undefined
      ? {}
      : { projectId: openParsed.data.project_id }),
  });
  if (!opened.ok) return cliError(opened.error);
  try {
    return await fn(manager, connectionRef);
  } finally {
    manager.closeForConnection(connectionRef);
  }
};

const registerAssessCommand = (cli: CliInstance, logger: Logger): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "assess_investigation"),
    {
      description:
        "Run deterministic Intelligence Engine assessment on a persistent investigation project",
      fields: {
        target_sha256: {
          name: "target",
          description: "Target SHA-256",
        },
        now_utc: { name: "now_utc", description: "Optional ISO timestamp" },
        persist_hypothesis_revisions: {
          name: "persist_revisions",
          description: "Persist hypothesis revisions into SQLite.",
        },
        persist_synthesized_hypotheses: {
          name: "persist_synthesized",
          description: "Persist synthesized hypotheses into SQLite.",
        },
        persist_planned_experiments: {
          name: "persist_experiments",
          description: "Persist planned experiments into SQLite.",
        },
      },
      cliOptions: {
        db: dbOption,
        project_id: z
          .string()
          .min(1)
          .optional()
          .describe("Optional project ID"),
      },
    },
    (input, { cliOptions }) =>
      withScopedProject(
        cliOptions.db,
        cliOptions.project_id,
        async (manager, ref) => {
          const res = await manager.assessForConnection(ref, {
            targetSha256: input.target_sha256,
            ...(input.now_utc === undefined ? {} : { nowUtc: input.now_utc }),
            persistHypothesisRevisions:
              input.persist_hypothesis_revisions === true,
            persistSynthesizedHypotheses:
              input.persist_synthesized_hypotheses === true,
            persistPlannedExperiments:
              input.persist_planned_experiments === true,
          });
          return res.ok
            ? (res.value as unknown as JsonValue)
            : cliError(res.error);
        },
      ),
  );
};

const registerQueryGraphCommand = (cli: CliInstance, logger: Logger): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "query_investigation_graph"),
    {
      description:
        "Query nodes and edges from a persistent SQLite investigation project",
      jsonText: ["cursor"],
      fields: {
        module_sha256: {
          name: "module",
          description: "Filter by module SHA-256",
        },
        node_type: { description: "Filter by graph node type" },
        edge_type: { description: "Filter by graph edge type" },
        minimum_epistemic_tier: {
          description: "Filter by minimum epistemic tier.",
        },
        entity_kind: {
          description: "Filter by entity kind: nodes, edges, or both.",
        },
        detail: {
          description: "Projection detail level: summary or complete.",
        },
        node_offset: { description: "Pagination offset for graph nodes." },
        edge_offset: { description: "Pagination offset for graph edges." },
        cursor: { description: "Optional pagination cursor JSON." },
      },
      cliOptions: { db: dbOption },
    },
    (input, { cliOptions }) =>
      withScopedProject(cliOptions.db, undefined, (manager, ref) => {
        const res = manager.queryGraphForConnection(
          ref,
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
            ...(input.cursor === undefined ? {} : { cursor: input.cursor }),
          },
          input.detail === undefined ? {} : { detail: input.detail },
        );
        return res.ok
          ? (res.value as unknown as JsonValue)
          : cliError(res.error);
      }),
  );
};

const registerCorrelateObservationsCommand = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "correlate_module_observations"),
    {
      description:
        "Correlate dynamic Evidence observations with static ModuleIdentities and runtime ModuleInstances",
      jsonText: ["cursor"],
      fields: {
        module_sha256: {
          name: "module",
          description: "Filter by static module SHA-256.",
        },
        session_id: { description: "Filter by knowledge session ID." },
        instance_id: { description: "Filter by ModuleInstance ID." },
        evidence_id: { description: "Target a single Evidence ID." },
        status: {
          description:
            "Filter by correlation status: confirmed, probable, ambiguous, or unresolved.",
        },
        pid: { description: "Filter by process ID." },
        target_sha256: {
          description: "Optional project target SHA-256 scope filter.",
        },
        limit: { description: "Maximum correlations per page (1..200)." },
        detail: {
          description: "Projection detail level: summary or complete.",
        },
        cursor: { description: "Optional pagination cursor JSON." },
      },
      cliOptions: { db: dbOption },
    },
    (input, { cliOptions }) =>
      withScopedProject(cliOptions.db, undefined, (manager, ref) => {
        const res = manager.correlateModuleObservationsForConnection(ref, {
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
        return res.ok
          ? (res.value as unknown as JsonValue)
          : cliError(res.error);
      }),
  );
};

const registerListAnnotationsCommand = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "list_portable_annotations"),
    {
      description:
        "List portable annotations for a module in an investigation project",
      fields: {
        module_sha256: {
          name: "module",
          description: "Module SHA-256",
        },
        rva: { description: "Filter by RVA" },
        kind: { description: "Filter by annotation kind" },
      },
      cliOptions: { db: dbOption },
    },
    (input, { cliOptions }) =>
      withScopedProject(cliOptions.db, undefined, (manager, ref) => {
        const res = manager.listAnnotationsForConnection(ref, {
          module_sha256: input.module_sha256,
          ...(input.rva === undefined ? {} : { rva: input.rva }),
          ...(input.kind === undefined ? {} : { kind: input.kind }),
        });
        return res.ok
          ? ({ annotations: res.value } as unknown as JsonValue)
          : cliError(res.error);
      }),
  );
};

const registerAnnotateCommand = (cli: CliInstance, logger: Logger): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "annotate_module_location"),
    {
      description:
        "Record an immutable portable annotation bound to observed Evidence",
      jsonText: ["payload"],
      fields: {
        module_sha256: {
          name: "module",
          description: "Module SHA-256",
        },
        rva: { description: "Target RVA" },
        kind: { description: "Annotation kind" },
        payload: { description: "JSON payload object" },
        source_evidence_ids: {
          name: "evidence",
          description: "Source Evidence IDs",
        },
        existing_annotation_id: {
          description: "Optional existing annotation ID to supersede",
        },
        reason: {
          description: "Optional human-readable rationale for the annotation.",
        },
      },
      cliOptions: { db: dbOption },
    },
    (input, { cliOptions, parsed }) => {
      if (parsed === undefined) {
        throw new Error(
          "annotate_module_location expected parsed contract input",
        );
      }
      return withScopedProject(cliOptions.db, undefined, (manager, ref) => {
        const res = manager.annotateForConnection(ref, {
          module_sha256: input.module_sha256,
          rva: input.rva,
          kind: input.kind,
          payload: parsed.payload,
          source_evidence_ids: input.source_evidence_ids,
          ...(input.existing_annotation_id === undefined
            ? {}
            : { existing_annotation_id: input.existing_annotation_id }),
          ...(input.reason === undefined ? {} : { reason: input.reason }),
        });
        return res.ok
          ? (res.value as unknown as JsonValue)
          : cliError(res.error);
      });
    },
  );
};

const registerArchiveCommands = (cli: CliInstance, logger: Logger): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "export_investigation_project"),
    {
      description: "Export a persistent investigation project archive",
      fields: {
        exported_at_utc: {
          description: "Optional explicit UTC export timestamp.",
        },
      },
      cliOptions: {
        db: dbOption,
        output: localPathStringSchema.optional().describe("Output JSON path"),
      },
    },
    (input, { cliOptions }) =>
      withScopedProject(cliOptions.db, undefined, async (manager, ref) => {
        const res = manager.exportArchiveForConnection(
          ref,
          input.exported_at_utc,
        );
        if (!res.ok) return cliError(res.error);
        if (cliOptions.output !== undefined) {
          await writeFile(
            cliOptions.output,
            JSON.stringify(res.value, null, 2),
            "utf8",
          );
        }
        return res.value as unknown as JsonValue;
      }),
  );

  registerContractCommand(
    cli,
    logger,
    contractNamed(KNOWLEDGE_TOOL_CONTRACTS, "import_investigation_project"),
    {
      description: "Import an investigation project archive JSON into SQLite",
      jsonInputs: {
        archive: "input must be inline JSON or a JSON file path",
      },
      fields: {
        archive: {
          name: "input",
          description: "Archive JSON path or inline JSON",
        },
      },
      cliOptions: {
        db: dbOption,
      },
    },
    (input, { cliOptions }) =>
      withScopedProject(cliOptions.db, undefined, (manager, ref) => {
        const res = manager.importArchiveForConnection(
          ref,
          input.archive as unknown as ReaInvestigationProjectArchive,
        );
        return res.ok ? ({ imported: true } as JsonValue) : cliError(res.error);
      }),
  );
};

/** Register Knowledge Engine and Intelligence Engine CLI commands. */
export const registerKnowledgeCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerAssessCommand(cli, logger);
  registerQueryGraphCommand(cli, logger);
  registerCorrelateObservationsCommand(cli, logger);
  registerListAnnotationsCommand(cli, logger);
  registerAnnotateCommand(cli, logger);
  registerArchiveCommands(cli, logger);
};
