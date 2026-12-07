import { readFile, writeFile } from "node:fs/promises";
import type { Logger } from "pino";
import { z } from "zod";
import { logCliCommand } from "../cliLogging.js";
import { createKnowledgeClientSessionManager } from "../composition/knowledgeProject.js";
import { CLI_COMMANDS } from "../contracts/cliCommandNames.js";
import {
  annotateModuleLocationInputSchema,
  assessInvestigationInputSchema,
  exportInvestigationProjectInputSchema,
  importInvestigationProjectInputSchema,
  listPortableAnnotationsInputSchema,
  openInvestigationProjectInputSchema,
  queryInvestigationGraphInputSchema,
} from "../contracts/knowledgeToolContracts.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { projectAnalysisError } from "../domain/analysisErrorProjection.js";
import { analysisInputErrorFromIssues } from "../domain/inputIssueProjection.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type { ReaInvestigationProjectArchive } from "../domain/knowledge/projectArchive.js";
import { localPathStringSchema } from "../domain/localPath.js";
import { registerCliCommand } from "./commandRegistry.js";
import type { CliInstance } from "./types.js";

const cliError = (error: AnalysisError): JsonValue => ({
  error: "Analysis failed",
  ...projectAnalysisError(error),
});

const withScopedProject = async <T>(
  dbPath: string,
  projectId: string | undefined,
  fn: (
    manager: ReturnType<typeof createKnowledgeClientSessionManager>,
    connectionRef: object,
  ) => Promise<T> | T,
): Promise<T | JsonValue> => {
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
  registerCliCommand(cli, CLI_COMMANDS.assessInvestigation, {
    description:
      "Run deterministic Intelligence Engine assessment on a persistent investigation project",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      target: z.string().min(1).describe("Target SHA-256"),
      project_id: z.string().min(1).optional().describe("Optional project ID"),
      now_utc: z.string().min(1).optional().describe("Optional ISO timestamp"),
      persist_revisions: z
        .boolean()
        .default(false)
        .describe("Persist hypothesis revisions into SQLite."),
      persist_synthesized: z
        .boolean()
        .default(false)
        .describe("Persist synthesized hypotheses into SQLite."),
      persist_experiments: z
        .boolean()
        .default(false)
        .describe("Persist planned experiments into SQLite."),
    }),
    run: ({ options }) =>
      logCliCommand(logger, CLI_COMMANDS.assessInvestigation, async () => {
        const rawInput = {
          target_sha256: options.target,
          ...(options.now_utc === undefined
            ? {}
            : { now_utc: options.now_utc }),
          persist_hypothesis_revisions: options.persist_revisions,
          persist_synthesized_hypotheses: options.persist_synthesized,
          persist_planned_experiments: options.persist_experiments,
        };
        const parsed = assessInvestigationInputSchema.safeParse(rawInput);
        if (!parsed.success) {
          return cliError(
            analysisInputErrorFromIssues(
              "assess_investigation",
              parsed.error.issues,
              rawInput,
            ),
          );
        }
        return withScopedProject(
          options.db,
          options.project_id,
          async (manager, ref) => {
            const res = await manager.assessForConnection(ref, {
              targetSha256: parsed.data.target_sha256,
              ...(parsed.data.now_utc === undefined
                ? {}
                : { nowUtc: parsed.data.now_utc }),
              persistHypothesisRevisions:
                parsed.data.persist_hypothesis_revisions === true,
              persistSynthesizedHypotheses:
                parsed.data.persist_synthesized_hypotheses === true,
              persistPlannedExperiments:
                parsed.data.persist_planned_experiments === true,
            });
            return res.ok
              ? (res.value as unknown as JsonValue)
              : cliError(res.error);
          },
        );
      }),
  });
};

const registerQueryGraphCommand = (cli: CliInstance, logger: Logger): void => {
  registerCliCommand(cli, CLI_COMMANDS.queryInvestigationGraph, {
    description:
      "Query nodes and edges from a persistent SQLite investigation project",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      module: z.string().optional().describe("Filter by module SHA-256"),
      node_type: z.string().optional().describe("Filter by graph node type"),
      edge_type: z.string().optional().describe("Filter by graph edge type"),
      detail: z
        .enum(["summary", "complete"])
        .optional()
        .describe("Projection detail level: summary or complete."),
      node_offset: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe("Pagination offset for graph nodes."),
      edge_offset: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe("Pagination offset for graph edges."),
    }),
    run: ({ options }) =>
      logCliCommand(logger, CLI_COMMANDS.queryInvestigationGraph, async () => {
        const rawInput = {
          ...(options.module === undefined
            ? {}
            : { module_sha256: options.module }),
          ...(options.node_type === undefined
            ? {}
            : { node_type: options.node_type }),
          ...(options.edge_type === undefined
            ? {}
            : { edge_type: options.edge_type }),
          ...(options.detail === undefined ? {} : { detail: options.detail }),
          ...(options.node_offset === undefined
            ? {}
            : { node_offset: options.node_offset }),
          ...(options.edge_offset === undefined
            ? {}
            : { edge_offset: options.edge_offset }),
        };
        const parsed = queryInvestigationGraphInputSchema.safeParse(rawInput);
        if (!parsed.success) {
          return cliError(
            analysisInputErrorFromIssues(
              "query_investigation_graph",
              parsed.error.issues,
              rawInput,
            ),
          );
        }
        return withScopedProject(options.db, undefined, (manager, ref) => {
          const res = manager.queryGraphForConnection(
            ref,
            {
              ...(parsed.data.module_sha256 === undefined
                ? {}
                : { module_sha256: parsed.data.module_sha256 }),
              ...(parsed.data.node_type === undefined
                ? {}
                : { node_type: parsed.data.node_type }),
              ...(parsed.data.edge_type === undefined
                ? {}
                : { edge_type: parsed.data.edge_type }),
              ...(parsed.data.node_offset === undefined
                ? {}
                : { node_offset: parsed.data.node_offset }),
              ...(parsed.data.edge_offset === undefined
                ? {}
                : { edge_offset: parsed.data.edge_offset }),
            },
            parsed.data.detail === undefined
              ? {}
              : { detail: parsed.data.detail },
          );
          return res.ok
            ? (res.value as unknown as JsonValue)
            : cliError(res.error);
        });
      }),
  });
};

const registerListAnnotationsCommand = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerCliCommand(cli, CLI_COMMANDS.listPortableAnnotations, {
    description:
      "List portable annotations for a module in an investigation project",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      module: z.string().min(1).describe("Module SHA-256"),
      rva: z.string().optional().describe("Filter by RVA"),
      kind: z.string().optional().describe("Filter by annotation kind"),
    }),
    run: ({ options }) =>
      logCliCommand(logger, CLI_COMMANDS.listPortableAnnotations, async () => {
        const rawInput = {
          module_sha256: options.module,
          ...(options.rva === undefined ? {} : { rva: options.rva }),
          ...(options.kind === undefined ? {} : { kind: options.kind }),
        };
        const parsed = listPortableAnnotationsInputSchema.safeParse(rawInput);
        if (!parsed.success) {
          return cliError(
            analysisInputErrorFromIssues(
              "list_portable_annotations",
              parsed.error.issues,
              rawInput,
            ),
          );
        }
        return withScopedProject(options.db, undefined, (manager, ref) => {
          const res = manager.listAnnotationsForConnection(ref, {
            module_sha256: parsed.data.module_sha256,
            ...(parsed.data.rva === undefined ? {} : { rva: parsed.data.rva }),
            ...(parsed.data.kind === undefined
              ? {}
              : { kind: parsed.data.kind }),
          });
          return res.ok
            ? ({ annotations: res.value } as unknown as JsonValue)
            : cliError(res.error);
        });
      }),
  });
};

const registerAnnotateCommand = (cli: CliInstance, logger: Logger): void => {
  registerCliCommand(cli, CLI_COMMANDS.annotateModuleLocation, {
    description:
      "Record an immutable portable annotation bound to observed Evidence",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      module: z.string().min(1).describe("Module SHA-256"),
      rva: z.string().min(1).describe("Target RVA"),
      kind: z.string().min(1).describe("Annotation kind"),
      payload: z.string().min(1).describe("JSON payload object"),
      evidence: z.array(z.string()).min(1).describe("Source Evidence IDs"),
      reason: z
        .string()
        .optional()
        .describe("Optional human-readable rationale for the annotation."),
    }),
    run: ({ options }) =>
      logCliCommand(logger, CLI_COMMANDS.annotateModuleLocation, async () => {
        let parsedPayload: unknown;
        try {
          parsedPayload = JSON.parse(options.payload);
        } catch {
          return cliError(
            analysisInputErrorFromIssues(
              "annotate_module_location",
              [
                {
                  code: "custom",
                  path: ["payload"],
                  message: "Expected valid JSON object for --payload",
                },
              ],
              { payload: options.payload },
            ),
          );
        }
        const rawInput = {
          module_sha256: options.module,
          rva: options.rva,
          kind: options.kind,
          payload: parsedPayload,
          source_evidence_ids: options.evidence,
          ...(options.reason === undefined ? {} : { reason: options.reason }),
        };
        const parsed = annotateModuleLocationInputSchema.safeParse(rawInput);
        if (!parsed.success) {
          return cliError(
            analysisInputErrorFromIssues(
              "annotate_module_location",
              parsed.error.issues,
              rawInput,
            ),
          );
        }
        return withScopedProject(options.db, undefined, (manager, ref) => {
          const res = manager.annotateForConnection(ref, {
            module_sha256: parsed.data.module_sha256,
            rva: parsed.data.rva,
            kind: parsed.data.kind,
            payload: parsed.data.payload,
            source_evidence_ids: parsed.data.source_evidence_ids,
            ...(parsed.data.reason === undefined
              ? {}
              : { reason: parsed.data.reason }),
          });
          return res.ok
            ? (res.value as unknown as JsonValue)
            : cliError(res.error);
        });
      }),
  });
};

const registerArchiveCommands = (cli: CliInstance, logger: Logger): void => {
  registerCliCommand(cli, CLI_COMMANDS.exportInvestigationProject, {
    description: "Export a persistent investigation project archive",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      output: localPathStringSchema.optional().describe("Output JSON path"),
      exported_at_utc: z
        .string()
        .optional()
        .describe("Optional explicit UTC export timestamp."),
    }),
    run: ({ options }) =>
      logCliCommand(
        logger,
        CLI_COMMANDS.exportInvestigationProject,
        async () => {
          const parsed = exportInvestigationProjectInputSchema.safeParse(
            options.exported_at_utc === undefined
              ? {}
              : { exported_at_utc: options.exported_at_utc },
          );
          if (!parsed.success) {
            return cliError(
              analysisInputErrorFromIssues(
                "export_investigation_project",
                parsed.error.issues,
                options,
              ),
            );
          }
          return withScopedProject(
            options.db,
            undefined,
            async (manager, ref) => {
              const res = manager.exportArchiveForConnection(
                ref,
                parsed.data.exported_at_utc,
              );
              if (!res.ok) return cliError(res.error);
              if (options.output !== undefined) {
                await writeFile(
                  options.output,
                  JSON.stringify(res.value, null, 2),
                  "utf8",
                );
              }
              return res.value as unknown as JsonValue;
            },
          );
        },
      ),
  });

  registerCliCommand(cli, CLI_COMMANDS.importInvestigationProject, {
    description: "Import an investigation project archive JSON into SQLite",
    options: z.object({
      db: localPathStringSchema.describe("SQLite investigation project path"),
      input: localPathStringSchema.describe("Archive JSON path"),
    }),
    run: ({ options }) =>
      logCliCommand(
        logger,
        CLI_COMMANDS.importInvestigationProject,
        async () => {
          const archive = JSON.parse(
            await readFile(options.input, "utf8"),
          ) as unknown;
          const parsed = importInvestigationProjectInputSchema.safeParse({
            archive,
          });
          if (!parsed.success) {
            return cliError(
              analysisInputErrorFromIssues(
                "import_investigation_project",
                parsed.error.issues,
                { input: options.input },
              ),
            );
          }
          return withScopedProject(options.db, undefined, (manager, ref) => {
            const res = manager.importArchiveForConnection(
              ref,
              parsed.data.archive as unknown as ReaInvestigationProjectArchive,
            );
            return res.ok
              ? ({ imported: true } as JsonValue)
              : cliError(res.error);
          });
        },
      ),
  });
};

/** Register Knowledge Engine and Intelligence Engine CLI commands. */
export const registerKnowledgeCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerAssessCommand(cli, logger);
  registerQueryGraphCommand(cli, logger);
  registerListAnnotationsCommand(cli, logger);
  registerAnnotateCommand(cli, logger);
  registerArchiveCommands(cli, logger);
};
