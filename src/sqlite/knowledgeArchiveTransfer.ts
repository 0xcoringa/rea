import type { DatabaseSync } from "node:sqlite";
import { serializeCanonicalValue } from "../domain/canonicalDigest.js";
import { parseEvidence, type Evidence } from "../domain/evidence.js";
import {
  createEvidenceBundle,
  type EvidenceBundle,
} from "../domain/evidenceBundle.js";
import { epistemicTierForEvidence } from "../domain/knowledge/epistemicTier.js";
import type { ExperimentRun } from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
} from "../domain/knowledge/hypothesis.js";
import type {
  KnowledgeGraphEdge,
  KnowledgeGraphNode,
} from "../domain/knowledge/knowledgeGraph.js";
import type { ModuleIdentity } from "../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationRevision,
} from "../domain/knowledge/portableAnnotation.js";
import {
  createProjectArchive,
  type ProjectMeta,
  type ReaInvestigationProjectArchive,
  type SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import type { SemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";
import {
  residualUnknownSchema,
  type ResidualUnknown,
} from "../domain/residualUnknown.js";
import {
  projectEvidenceToGraph,
  projectUnknownToGraph,
  rebuildGraphProjectionFromCanonical,
} from "./knowledgeGraphProjection.js";
import {
  assertNoCanonicalConflict,
  checkJsonEntityConflict,
  insertModuleChecked,
  insertModuleInstanceChecked,
  insertSessionChecked,
} from "./knowledgeArchiveConflict.js";

const evidenceTargetSha = (evidence: Evidence): string | null => {
  if (evidence.subject.identity.kind === "file")
    return evidence.subject.identity.sha256;
  if (
    evidence.subject.identity.kind === "session" &&
    evidence.subject.identity.target.kind === "file"
  )
    return evidence.subject.identity.target.sha256;
  return null;
};

export const writeEvidenceInTx = (
  db: DatabaseSync,
  evidence: Evidence,
  sessionId: string,
  moduleSha256: string | null,
): "added" | "duplicate" => {
  const existing = db
    .prepare(
      "SELECT canonical_json FROM evidence_records WHERE evidence_id = ?",
    )
    .get(evidence.evidence_id) as
    | { readonly canonical_json: string }
    | undefined;
  if (existing !== undefined) {
    assertNoCanonicalConflict(
      "evidence",
      evidence.evidence_id,
      JSON.parse(existing.canonical_json),
      evidence,
    );
    return "duplicate";
  }

  const canonical = serializeCanonicalValue(evidence);
  if (canonical === undefined)
    throw new Error("Failed to canonicalize Evidence");
  const resolvedTargetSha = evidenceTargetSha(evidence);
  const effectiveModuleSha = moduleSha256 ?? resolvedTargetSha;
  db.prepare(
    `INSERT INTO evidence_records (
      evidence_id, evidence_format, session_id, subject_kind, target_sha256,
      module_sha256, provider_id, predicate_type, operation, confidence,
      authority, epistemic_tier, scope_digest, canonical_json, byte_size
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    evidence.evidence_id,
    evidence.evidence_format,
    sessionId,
    evidence.subject.identity.kind,
    resolvedTargetSha,
    effectiveModuleSha,
    evidence.provider.id,
    evidence.predicate_type,
    evidence.operation,
    evidence.confidence,
    evidence.authority,
    epistemicTierForEvidence(evidence),
    resolvedTargetSha,
    canonical,
    Buffer.byteLength(canonical, "utf8"),
  );
  const insertLink = db.prepare(
    "INSERT OR IGNORE INTO evidence_links (source_evidence_id, target_evidence_id, link_role) VALUES (?, ?, ?)",
  );
  for (const linked of evidence.evidence_links)
    insertLink.run(evidence.evidence_id, linked, "links");
  projectEvidenceToGraph(db, evidence, sessionId, effectiveModuleSha);
  return "added";
};

export const writeUnknownInTx = (
  db: DatabaseSync,
  unknown: ResidualUnknown,
  binding?: SemanticUnknownBinding,
): void => {
  const validated = residualUnknownSchema.parse(unknown);
  const existingRev = db
    .prepare(
      "SELECT canonical_json FROM unknown_revisions WHERE unknown_id = ? AND revision = ?",
    )
    .get(validated.unknown_id, validated.revision) as
    | { readonly canonical_json: string }
    | undefined;
  if (existingRev !== undefined) {
    assertNoCanonicalConflict(
      "unknown_revision",
      `${validated.unknown_id}@r${String(validated.revision)}`,
      JSON.parse(existingRev.canonical_json),
      validated,
    );
    return;
  }
  const canonical = serializeCanonicalValue(validated);
  if (canonical === undefined)
    throw new Error("Failed to canonicalize ResidualUnknown");
  db.prepare(
    `INSERT INTO unknown_revisions (
      unknown_id, revision, previous_revision_digest, revision_digest,
      scope_digest, status, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    validated.unknown_id,
    validated.revision,
    validated.previous_revision_digest,
    validated.revision_digest,
    validated.scope_digest,
    validated.status,
    canonical,
  );
  db.prepare(
    `INSERT INTO unknown_heads (
      unknown_id, revision, revision_digest, scope_digest, status, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(unknown_id) DO UPDATE SET
      revision = excluded.revision,
      revision_digest = excluded.revision_digest,
      scope_digest = excluded.scope_digest,
      status = excluded.status,
      canonical_json = excluded.canonical_json`,
  ).run(
    validated.unknown_id,
    validated.revision,
    validated.revision_digest,
    validated.scope_digest,
    validated.status,
    canonical,
  );
  if (binding !== undefined) {
    db.prepare(
      `INSERT INTO unknown_resolution_bindings (
        unknown_id, revision, valid, verification_mode, semantic_binding_status,
        computational_truth_verified, predicate_kind, bound_evidence_ids_json,
        bound_entities_json, rationale
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(unknown_id) DO UPDATE SET
        revision = excluded.revision,
        valid = excluded.valid,
        verification_mode = excluded.verification_mode,
        semantic_binding_status = excluded.semantic_binding_status,
        computational_truth_verified = excluded.computational_truth_verified,
        predicate_kind = excluded.predicate_kind,
        bound_evidence_ids_json = excluded.bound_evidence_ids_json,
        bound_entities_json = excluded.bound_entities_json,
        rationale = excluded.rationale`,
    ).run(
      binding.unknown_id,
      binding.revision,
      binding.valid ? 1 : 0,
      binding.verification_mode,
      binding.semantic_binding_status,
      binding.computational_truth_verified ? 1 : 0,
      binding.predicate_kind,
      JSON.stringify(binding.bound_evidence_ids),
      JSON.stringify(binding.bound_entities),
      binding.rationale,
    );
  }
  projectUnknownToGraph(db, validated);
};

export const buildEvidenceBundleFromDb = (db: DatabaseSync): EvidenceBundle => {
  const records = (
    db
      .prepare("SELECT canonical_json FROM evidence_records")
      .all() as unknown as readonly { readonly canonical_json: string }[]
  ).map((r) => parseEvidence(JSON.parse(r.canonical_json)));
  const unknowns = (
    db
      .prepare("SELECT canonical_json FROM unknown_revisions")
      .all() as unknown as readonly { readonly canonical_json: string }[]
  ).map((r) => residualUnknownSchema.parse(JSON.parse(r.canonical_json)));
  return createEvidenceBundle(records, unknowns);
};

const parseJsonColumn = <T>(db: DatabaseSync, table: string): T[] =>
  (
    db
      .prepare(`SELECT canonical_json FROM ${table}`)
      .all() as unknown as readonly {
      readonly canonical_json: string;
    }[]
  ).map((r) => JSON.parse(r.canonical_json) as T);

export interface ProjectArchiveExportContext {
  readonly meta: ProjectMeta;
  readonly sessions: readonly SessionRecord[];
  readonly instances: ReaInvestigationProjectArchive["module_instances"];
  readonly exportedAtUtc: string;
}

export const exportProjectArchiveFromDb = (
  db: DatabaseSync,
  context: ProjectArchiveExportContext,
): ReaInvestigationProjectArchive => {
  const { meta, sessions, instances, exportedAtUtc } = context;
  const modules = (
    db.prepare("SELECT * FROM modules").all() as readonly Record<
      string,
      unknown
    >[]
  ).map((row) => ({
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
  const bindings = (
    db
      .prepare("SELECT * FROM unknown_resolution_bindings")
      .all() as readonly Record<string, unknown>[]
  ).map((row) => ({
    unknown_id: String(row.unknown_id),
    revision: Number(row.revision),
    valid: Number(row.valid) === 1,
    verification_mode:
      row.verification_mode as SemanticUnknownBinding["verification_mode"],
    semantic_binding_status:
      row.semantic_binding_status as SemanticUnknownBinding["semantic_binding_status"],
    computational_truth_verified:
      Number(row.computational_truth_verified) === 1,
    predicate_kind:
      row.predicate_kind === null ? null : String(row.predicate_kind),
    bound_evidence_ids: JSON.parse(String(row.bound_evidence_ids_json)),
    bound_entities: JSON.parse(String(row.bound_entities_json)),
    rationale: String(row.rationale),
  }));

  return createProjectArchive({
    rea_package_version: meta.rea_package_version,
    exported_at_utc: exportedAtUtc,
    project_meta: meta,
    evidence_bundle: buildEvidenceBundleFromDb(db),
    sessions: [...sessions],
    modules,
    module_instances: [...instances],
    hypotheses: parseJsonColumn<Hypothesis>(db, "hypotheses"),
    hypothesis_revisions: parseJsonColumn<HypothesisRevision>(
      db,
      "hypothesis_revisions",
    ),
    experiments: parseJsonColumn<ExperimentRun>(db, "experiments"),
    portable_annotations: parseJsonColumn<PortableAnnotation>(
      db,
      "portable_annotations",
    ),
    portable_annotation_revisions: parseJsonColumn<PortableAnnotationRevision>(
      db,
      "portable_annotation_revisions",
    ),
    unknown_resolution_bindings: bindings,
    graph_nodes: parseJsonColumn<KnowledgeGraphNode>(db, "graph_nodes"),
    graph_edges: parseJsonColumn<KnowledgeGraphEdge>(db, "graph_edges"),
  });
};

const importSessionsAndModulesInTx = (
  db: DatabaseSync,
  data: ReaInvestigationProjectArchive,
  fallbackSession: string,
): void => {
  for (const s of data.sessions) insertSessionChecked(db, s);
  for (const m of data.modules) insertModuleChecked(db, m, fallbackSession);
  for (const inst of data.module_instances)
    insertModuleInstanceChecked(db, inst);
};

const importHypothesesAndExperimentsInTx = (
  db: DatabaseSync,
  data: ReaInvestigationProjectArchive,
): void => {
  for (const rev of data.hypothesis_revisions) {
    if (
      checkJsonEntityConflict(db, {
        table: "hypothesis_revisions",
        whereSql: "hypothesis_id = ? AND revision = ?",
        params: [rev.hypothesis_id, rev.revision],
        entityKind: "hypothesis_revision",
        entityId: `${rev.hypothesis_id}@r${String(rev.revision)}`,
        incoming: rev,
      })
    )
      continue;
    db.prepare(
      `INSERT INTO hypothesis_revisions (
        hypothesis_id, revision, previous_revision_digest, revision_digest,
        status, changed_by, reason, session_id, recorded_at_utc, canonical_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      rev.hypothesis_id,
      rev.revision,
      rev.previous_revision_digest,
      rev.revision_digest,
      rev.status,
      rev.changed_by,
      rev.reason,
      rev.session_id,
      rev.recorded_at_utc,
      JSON.stringify(rev),
    );
  }
  for (const hyp of data.hypotheses) {
    if (
      checkJsonEntityConflict(db, {
        table: "hypotheses",
        whereSql: "hypothesis_id = ?",
        params: [hyp.hypothesis_id],
        entityKind: "hypothesis",
        entityId: hyp.hypothesis_id,
        incoming: hyp,
      })
    )
      continue;
    db.prepare(
      `INSERT INTO hypotheses (
        hypothesis_id, revision, previous_revision_digest, revision_digest,
        target_sha256, module_sha256, statement, status, epistemic_tier,
        canonical_json, session_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      hyp.hypothesis_id,
      hyp.revision,
      hyp.previous_revision_digest,
      hyp.revision_digest,
      hyp.target_sha256,
      hyp.module_sha256,
      hyp.statement,
      hyp.status,
      hyp.epistemic_tier,
      JSON.stringify(hyp),
      hyp.session_id,
    );
  }
  for (const exp of data.experiments) {
    if (
      checkJsonEntityConflict(db, {
        table: "experiments",
        whereSql: "experiment_id = ?",
        params: [exp.experiment_id],
        entityKind: "experiment",
        entityId: exp.experiment_id,
        incoming: exp,
      })
    )
      continue;
    db.prepare(
      `INSERT INTO experiments (
        experiment_id, hypothesis_id, session_id, probe_kind, operation,
        status, contradiction_detected, canonical_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      exp.experiment_id,
      exp.hypothesis_id,
      exp.session_id,
      exp.probe_kind,
      exp.operation,
      exp.status,
      exp.contradiction_detected ? 1 : 0,
      JSON.stringify(exp),
    );
  }
};

const importPortableAnnotationsInTx = (
  db: DatabaseSync,
  data: ReaInvestigationProjectArchive,
): void => {
  for (const rev of data.portable_annotation_revisions) {
    if (
      checkJsonEntityConflict(db, {
        table: "portable_annotation_revisions",
        whereSql: "annotation_id = ? AND revision = ?",
        params: [rev.annotation_id, rev.revision],
        entityKind: "portable_annotation_revision",
        entityId: `${rev.annotation_id}@r${String(rev.revision)}`,
        incoming: rev,
      })
    )
      continue;
    db.prepare(
      `INSERT INTO portable_annotation_revisions (
        annotation_id, revision, previous_revision_digest, revision_digest,
        status, reason, session_id, recorded_at_utc, canonical_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      rev.annotation_id,
      rev.revision,
      rev.previous_revision_digest,
      rev.revision_digest,
      rev.status,
      rev.reason,
      rev.session_id,
      rev.recorded_at_utc,
      JSON.stringify(rev),
    );
  }
  for (const ann of data.portable_annotations) {
    if (
      checkJsonEntityConflict(db, {
        table: "portable_annotations",
        whereSql: "annotation_id = ?",
        params: [ann.annotation_id],
        entityKind: "portable_annotation",
        entityId: ann.annotation_id,
        incoming: ann,
      })
    )
      continue;
    db.prepare(
      `INSERT INTO portable_annotations (
        annotation_id, revision, previous_revision_digest, revision_digest,
        module_sha256, rva, kind, status, epistemic_tier, canonical_json,
        session_id, updated_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      ann.annotation_id,
      ann.revision,
      ann.previous_revision_digest,
      ann.revision_digest,
      ann.module_sha256,
      ann.rva,
      ann.kind,
      ann.status,
      ann.epistemic_tier,
      JSON.stringify(ann),
      ann.session_id,
      ann.updated_at_utc,
    );
  }
};

const importKnowledgeEntitiesInTx = (
  db: DatabaseSync,
  data: ReaInvestigationProjectArchive,
): void => {
  importHypothesesAndExperimentsInTx(db, data);
  importPortableAnnotationsInTx(db, data);
};

export const importProjectArchiveInTx = (
  db: DatabaseSync,
  data: ReaInvestigationProjectArchive,
): void => {
  const fallbackSession = data.sessions[0]?.session_id ?? "imported-archive";
  importSessionsAndModulesInTx(db, data, fallbackSession);
  for (const rec of data.evidence_bundle.records)
    writeEvidenceInTx(db, rec, fallbackSession, null);
  const bindingsByUnknown = new Map(
    data.unknown_resolution_bindings.map((b) => [b.unknown_id, b]),
  );
  for (const unk of data.evidence_bundle.unknowns)
    writeUnknownInTx(db, unk, bindingsByUnknown.get(unk.unknown_id));
  importKnowledgeEntitiesInTx(db, data);
  rebuildGraphProjectionFromCanonical(db);
};
