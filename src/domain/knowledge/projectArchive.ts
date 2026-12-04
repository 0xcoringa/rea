import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema } from "../digests.js";
import {
  detachedEvidenceBundleSchema,
  evidenceBundleSchema,
  type EvidenceBundle,
} from "../evidenceBundle.js";
import { err, ok, type Result } from "../result.js";
import { experimentRunSchema } from "./experiment.js";
import { hypothesisRevisionSchema, hypothesisSchema } from "./hypothesis.js";
import {
  knowledgeGraphEdgeSchema,
  knowledgeGraphNodeSchema,
} from "./knowledgeGraph.js";
import {
  moduleIdentitySchema,
  moduleInstanceSchema,
} from "./moduleCoordinates.js";
import {
  portableAnnotationRevisionSchema,
  portableAnnotationSchema,
} from "./portableAnnotation.js";
import { semanticUnknownBindingSchema } from "./semanticUnknownBinding.js";

export const PROJECT_ARCHIVE_FORMAT_VERSION = 1;
export const PROJECT_ARCHIVE_KIND = "rea.investigation-project.v1";

export const projectMetaSchema = z.strictObject({
  schema_version: z.int().positive(),
  project_id: z.string().min(1),
  created_at_monotonic_ms: z.int().nonnegative(),
  created_at_utc: z.string().min(1),
  primary_target_sha256: digestSchema.nullable(),
  rea_package_version: z.string().min(1),
  notes: z.string().nullable(),
});

export type ProjectMeta = z.infer<typeof projectMetaSchema>;

export const sessionRecordSchema = z.strictObject({
  session_id: z.string().min(1),
  started_at_utc: z.string().min(1),
  closed_at_utc: z.string().nullable(),
  adapter: z.enum(["cli", "mcp"]),
  target_sha256: digestSchema.nullable(),
  provider_id: z.string().min(1).nullable(),
  provider_version: z.string().min(1).nullable(),
  profile_digest: digestSchema.nullable(),
  owner_pid: z.int().positive(),
  owner_process_start_token: z.string().min(1),
  lease_heartbeat_utc: z.string().min(1),
  lease_ttl_ms: z.int().positive(),
  status: z.enum(["active", "closed", "interrupted"]),
});

export type SessionRecord = z.infer<typeof sessionRecordSchema>;

const projectArchivePayloadSchema = z.strictObject({
  project_format: z.literal(PROJECT_ARCHIVE_FORMAT_VERSION),
  archive_kind: z.literal(PROJECT_ARCHIVE_KIND),
  rea_package_version: z.string().min(1),
  exported_at_utc: z.string().min(1),
  project_meta: projectMetaSchema,
  evidence_bundle: detachedEvidenceBundleSchema,
  sessions: z.array(sessionRecordSchema),
  modules: z.array(moduleIdentitySchema),
  module_instances: z.array(moduleInstanceSchema),
  hypotheses: z.array(hypothesisSchema),
  hypothesis_revisions: z.array(hypothesisRevisionSchema),
  experiments: z.array(experimentRunSchema),
  portable_annotations: z.array(portableAnnotationSchema),
  portable_annotation_revisions: z.array(portableAnnotationRevisionSchema),
  unknown_resolution_bindings: z.array(semanticUnknownBindingSchema),
  graph_nodes: z.array(knowledgeGraphNodeSchema),
  graph_edges: z.array(knowledgeGraphEdgeSchema),
});

export const reaInvestigationProjectArchiveSchema =
  projectArchivePayloadSchema.extend({
    archive_digest: digestSchema,
  });

export type ReaInvestigationProjectArchive = z.infer<
  typeof reaInvestigationProjectArchiveSchema
>;

export type ProjectArchivePayload = Omit<
  ReaInvestigationProjectArchive,
  "archive_digest"
>;

/** Create a canonical, integrity-sealed full project archive wrapping an EvidenceBundle v2. */
export const createProjectArchive = (
  payload: Omit<
    ProjectArchivePayload,
    "project_format" | "archive_kind" | "evidence_bundle"
  > & {
    readonly evidence_bundle: EvidenceBundle;
  },
): ReaInvestigationProjectArchive => {
  const normalizedBundle = evidenceBundleSchema.parse(payload.evidence_bundle);
  const fullPayload = projectArchivePayloadSchema.parse({
    ...payload,
    project_format: PROJECT_ARCHIVE_FORMAT_VERSION,
    archive_kind: PROJECT_ARCHIVE_KIND,
    evidence_bundle: normalizedBundle,
  });
  return reaInvestigationProjectArchiveSchema.parse({
    ...fullPayload,
    archive_digest: digestCanonicalValue(
      fullPayload,
      "ReaInvestigationProjectArchive",
    ),
  });
};

/** Parse and verify a versioned full project archive fail-closed. */
export const parseProjectArchive = (
  input: unknown,
): Result<
  ReaInvestigationProjectArchive,
  "invalid_project_archive" | "unsupported_project_format" | "digest_mismatch"
> => {
  if (
    typeof input === "object" &&
    input !== null &&
    "project_format" in input &&
    input.project_format !== PROJECT_ARCHIVE_FORMAT_VERSION
  )
    return err("unsupported_project_format");

  const parsed = reaInvestigationProjectArchiveSchema.safeParse(input);
  if (!parsed.success) return err("invalid_project_archive");
  const { archive_digest, ...payload } = parsed.data;
  const expectedDigest = digestCanonicalValue(
    payload,
    "ReaInvestigationProjectArchive",
  );
  if (archive_digest !== expectedDigest) return err("digest_mismatch");
  return ok(parsed.data);
};
