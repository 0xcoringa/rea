import type { DatabaseSync } from "node:sqlite";
import { parseEvidence, type Evidence } from "../domain/evidence.js";
import {
  experimentRunSchema,
  type ExperimentProbeKind,
  type ExperimentRun,
  type ExperimentStatus,
} from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
  HypothesisStatus,
} from "../domain/knowledge/hypothesis.js";
import type { PortableAnnotationRevision } from "../domain/knowledge/portableAnnotation.js";
import type { ModuleIdentity } from "../domain/knowledge/moduleCoordinates.js";
import {
  residualUnknownSchema,
  type ResidualUnknown,
  type UnknownStatus,
} from "../domain/residualUnknown.js";

export const listModulesFromDb = (
  db: DatabaseSync,
  filters?: { readonly module_sha256?: string },
): readonly ModuleIdentity[] => {
  const where =
    filters?.module_sha256 === undefined ? "" : "WHERE module_sha256 = ?";
  const params =
    filters?.module_sha256 === undefined ? [] : [filters.module_sha256];
  const rows = db
    .prepare(`SELECT * FROM modules ${where} ORDER BY module_sha256 ASC`)
    .all(...params) as readonly Record<string, unknown>[];
  return rows.map((row) => ({
    module_sha256: String(row.module_sha256),
    role: row.role as ModuleIdentity["role"],
    name: String(row.name),
    format: String(row.format),
    architecture: String(row.architecture),
    declared_image_base: String(row.declared_image_base),
    size_of_image: Number(row.size_of_image),
    ...(typeof row.sections_json === "string"
      ? { sections: JSON.parse(row.sections_json) }
      : {}),
  }));
};

export const getEvidenceFromDb = (
  db: DatabaseSync,
  evidenceId: string,
): Evidence | undefined => {
  const row = db
    .prepare(
      "SELECT canonical_json FROM evidence_records WHERE evidence_id = ?",
    )
    .get(evidenceId) as { readonly canonical_json: string } | undefined;
  return row === undefined
    ? undefined
    : parseEvidence(JSON.parse(row.canonical_json));
};

export const getUnknownHeadFromDb = (
  db: DatabaseSync,
  unknownId: string,
): ResidualUnknown | undefined => {
  const row = db
    .prepare("SELECT canonical_json FROM unknown_heads WHERE unknown_id = ?")
    .get(unknownId) as { readonly canonical_json: string } | undefined;
  return row === undefined
    ? undefined
    : residualUnknownSchema.parse(JSON.parse(row.canonical_json));
};

export const getHypothesisFromDb = (
  db: DatabaseSync,
  hypothesisId: string,
): Hypothesis | undefined => {
  const row = db
    .prepare("SELECT canonical_json FROM hypotheses WHERE hypothesis_id = ?")
    .get(hypothesisId) as { readonly canonical_json: string } | undefined;
  return row === undefined
    ? undefined
    : (JSON.parse(row.canonical_json) as Hypothesis);
};

export const listHypothesisRevisionsFromDb = (
  db: DatabaseSync,
  hypothesisId: string,
): readonly HypothesisRevision[] => {
  const rows = db
    .prepare(
      "SELECT canonical_json FROM hypothesis_revisions WHERE hypothesis_id = ? ORDER BY revision ASC",
    )
    .all(hypothesisId) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) => JSON.parse(r.canonical_json) as HypothesisRevision);
};

export const listPortableAnnotationRevisionsFromDb = (
  db: DatabaseSync,
  annotationId: string,
): readonly PortableAnnotationRevision[] => {
  const rows = db
    .prepare(
      "SELECT canonical_json FROM portable_annotation_revisions WHERE annotation_id = ? ORDER BY revision ASC",
    )
    .all(annotationId) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map(
    (r) => JSON.parse(r.canonical_json) as PortableAnnotationRevision,
  );
};

export const listEvidenceFromDb = (
  db: DatabaseSync,
  filters?: {
    readonly module_sha256?: string;
    readonly session_id?: string;
    readonly operation?: string;
  },
): readonly Evidence[] => {
  const clauses: string[] = [];
  const params: string[] = [];
  if (filters?.module_sha256 !== undefined) {
    clauses.push("module_sha256 = ?");
    params.push(filters.module_sha256);
  }
  if (filters?.session_id !== undefined) {
    clauses.push("session_id = ?");
    params.push(filters.session_id);
  }
  if (filters?.operation !== undefined) {
    clauses.push("operation = ?");
    params.push(filters.operation);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(
      `SELECT canonical_json FROM evidence_records ${where} ORDER BY rowid ASC`,
    )
    .all(...params) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) => parseEvidence(JSON.parse(r.canonical_json)));
};

export const listUnknownsFromDb = (
  db: DatabaseSync,
  filters?: {
    readonly status?: UnknownStatus;
    readonly scope_digest?: string;
  },
): readonly ResidualUnknown[] => {
  const clauses: string[] = [];
  const params: string[] = [];
  if (filters?.status !== undefined) {
    clauses.push("status = ?");
    params.push(filters.status);
  }
  if (filters?.scope_digest !== undefined) {
    clauses.push("scope_digest = ?");
    params.push(filters.scope_digest);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(
      `SELECT canonical_json FROM unknown_heads ${where} ORDER BY unknown_id ASC`,
    )
    .all(...params) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) =>
    residualUnknownSchema.parse(JSON.parse(r.canonical_json)),
  );
};

export const listHypothesesFromDb = (
  db: DatabaseSync,
  filters?: {
    readonly target_sha256?: string;
    readonly module_sha256?: string;
    readonly status?: HypothesisStatus;
  },
): readonly Hypothesis[] => {
  const clauses: string[] = [];
  const params: string[] = [];
  if (filters?.target_sha256 !== undefined) {
    clauses.push("target_sha256 = ?");
    params.push(filters.target_sha256);
  }
  if (filters?.module_sha256 !== undefined) {
    clauses.push("module_sha256 = ?");
    params.push(filters.module_sha256);
  }
  if (filters?.status !== undefined) {
    clauses.push("status = ?");
    params.push(filters.status);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(
      `SELECT canonical_json FROM hypotheses ${where} ORDER BY hypothesis_id ASC`,
    )
    .all(...params) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) => JSON.parse(r.canonical_json) as Hypothesis);
};

export const getExperimentFromDb = (
  db: DatabaseSync,
  experimentId: string,
): ExperimentRun | undefined => {
  const row = db
    .prepare("SELECT canonical_json FROM experiments WHERE experiment_id = ?")
    .get(experimentId) as { readonly canonical_json: string } | undefined;
  return row === undefined
    ? undefined
    : experimentRunSchema.parse(JSON.parse(row.canonical_json));
};

export const listExperimentsFromDb = (
  db: DatabaseSync,
  filters?: {
    readonly hypothesis_id?: string;
    readonly status?: ExperimentStatus;
    readonly probe_kind?: ExperimentProbeKind;
    readonly session_id?: string;
  },
): readonly ExperimentRun[] => {
  const clauses: string[] = [];
  const params: string[] = [];
  if (filters?.hypothesis_id !== undefined) {
    clauses.push("hypothesis_id = ?");
    params.push(filters.hypothesis_id);
  }
  if (filters?.status !== undefined) {
    clauses.push("status = ?");
    params.push(filters.status);
  }
  if (filters?.probe_kind !== undefined) {
    clauses.push("probe_kind = ?");
    params.push(filters.probe_kind);
  }
  if (filters?.session_id !== undefined) {
    clauses.push("session_id = ?");
    params.push(filters.session_id);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(
      `SELECT canonical_json FROM experiments ${where} ORDER BY experiment_id ASC`,
    )
    .all(...params) as unknown as readonly {
    readonly canonical_json: string;
  }[];
  return rows.map((r) =>
    experimentRunSchema.parse(JSON.parse(r.canonical_json)),
  );
};
