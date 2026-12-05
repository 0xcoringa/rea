import type { DatabaseSync } from "node:sqlite";
import {
  createEvidenceBundle,
  parseEvidenceBundle,
  type EvidenceBundle,
} from "../domain/evidenceBundle.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type {
  Hypothesis,
  HypothesisRevision,
} from "../domain/knowledge/hypothesis.js";
import {
  filterGraphByMinimumTier,
  type KnowledgeGraphEdge,
  type KnowledgeGraphNode,
  type KnowledgeGraphPage,
  type KnowledgeGraphQuery,
} from "../domain/knowledge/knowledgeGraph.js";
import type { ModuleInstance } from "../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationRevision,
} from "../domain/knowledge/portableAnnotation.js";
import {
  projectMetaSchema,
  sessionRecordSchema,
  type ProjectMeta,
  type SessionRecord,
} from "../domain/knowledge/projectArchive.js";
import { parseEvidence } from "../domain/evidence.js";
import { residualUnknownSchema } from "../domain/residualUnknown.js";
import type { StaticProjectionCacheKey } from "../domain/knowledge/staticProjectionCacheKey.js";
import type {
  ReconcileStaleSessionsResult,
  StaticProjectionCacheEntry,
} from "../ports/InvestigationProjectStorePort.js";
import {
  writeEvidenceInTx,
  writeUnknownInTx,
} from "./knowledgeArchiveTransfer.js";
import {
  projectAnnotationToGraph,
  projectHypothesisToGraph,
  readGraphRevision,
} from "./knowledgeGraphProjection.js";

export const toSessionRow = (row: Record<string, unknown>): SessionRecord =>
  sessionRecordSchema.parse({
    session_id: row.session_id,
    started_at_utc: row.started_at_utc,
    closed_at_utc: row.closed_at_utc ?? null,
    adapter: row.adapter,
    target_sha256: row.target_sha256 ?? null,
    provider_id: row.provider_id ?? null,
    provider_version: row.provider_version ?? null,
    profile_digest: row.profile_digest ?? null,
    owner_pid: Number(row.owner_pid),
    owner_process_start_token: row.owner_process_start_token,
    lease_heartbeat_utc: row.lease_heartbeat_utc,
    lease_ttl_ms: Number(row.lease_ttl_ms),
    status: row.status,
  });

export const readProjectMetaFromDb = (db: DatabaseSync): ProjectMeta => {
  const row = db.prepare("SELECT * FROM project_meta WHERE id = 1").get() as
    | Record<string, unknown>
    | undefined;
  if (row === undefined) throw new Error("Missing project_meta row");
  return projectMetaSchema.parse({
    schema_version: Number(row.schema_version),
    project_id: row.project_id,
    created_at_monotonic_ms: Number(row.created_at_monotonic_ms),
    created_at_utc: row.created_at_utc,
    primary_target_sha256: row.primary_target_sha256 ?? null,
    rea_package_version: row.rea_package_version,
    notes: row.notes ?? null,
  });
};

export const reconcileStaleSessionsInTx = (
  db: DatabaseSync,
  isOwnerProcessAlive: (session: SessionRecord) => boolean,
  nowUtc: string,
): ReconcileStaleSessionsResult => {
  const nowMs = Date.parse(nowUtc);
  const rows = db
    .prepare("SELECT * FROM sessions WHERE status = 'active'")
    .all() as readonly Record<string, unknown>[];
  const reconciled: string[] = [];
  const active: string[] = [];
  const markInterrupted = db.prepare(
    "UPDATE sessions SET status = 'interrupted' WHERE session_id = ? AND status = 'active'",
  );
  for (const row of rows) {
    const session = toSessionRow(row);
    const expiresAtMs =
      Date.parse(session.lease_heartbeat_utc) + session.lease_ttl_ms;
    const leaseExpired =
      Number.isFinite(nowMs) &&
      Number.isFinite(expiresAtMs) &&
      expiresAtMs <= nowMs;
    if (leaseExpired && !isOwnerProcessAlive(session)) {
      markInterrupted.run(session.session_id);
      reconciled.push(session.session_id);
    } else {
      active.push(session.session_id);
    }
  }
  return {
    reconciled_session_ids: reconciled,
    active_session_ids: active,
  };
};

export const listModuleInstancesFromDb = (
  db: DatabaseSync,
  filters?: {
    readonly session_id?: string;
    readonly module_sha256?: string;
    readonly pid?: number;
  },
): readonly ModuleInstance[] => {
  const clauses: string[] = [];
  const params: (string | number)[] = [];
  if (filters?.session_id !== undefined) {
    clauses.push("session_id = ?");
    params.push(filters.session_id);
  }
  if (filters?.module_sha256 !== undefined) {
    clauses.push("module_sha256 = ?");
    params.push(filters.module_sha256);
  }
  if (filters?.pid !== undefined) {
    clauses.push("pid = ?");
    params.push(filters.pid);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(`SELECT * FROM module_instances ${where}`)
    .all(...params) as readonly Record<string, unknown>[];
  return rows.map((row) => ({
    instance_id: String(row.instance_id),
    module_sha256: String(row.module_sha256),
    session_id: String(row.session_id),
    pid: Number(row.pid),
    base_address: String(row.base_address),
    mapped_size: Number(row.mapped_size),
    load_sequence:
      row.load_sequence === null ? null : Number(row.load_sequence),
    loaded_at_monotonic_ms:
      row.loaded_at_monotonic_ms === null
        ? null
        : Number(row.loaded_at_monotonic_ms),
    unloaded_at_monotonic_ms:
      row.unloaded_at_monotonic_ms === null
        ? null
        : Number(row.unloaded_at_monotonic_ms),
    lifecycle_state: row.lifecycle_state as ModuleInstance["lifecycle_state"],
    hash_status: row.hash_status as ModuleInstance["hash_status"],
  }));
};

export const getUnknownBindingFromDb = (
  db: DatabaseSync,
  unknownId: string,
): SemanticUnknownBinding | undefined => {
  const row = db
    .prepare("SELECT * FROM unknown_resolution_bindings WHERE unknown_id = ?")
    .get(unknownId) as Record<string, unknown> | undefined;
  if (row === undefined) return undefined;
  return {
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
  };
};

export const saveHypothesisRevisionInTx = (
  db: DatabaseSync,
  hypothesis: Hypothesis,
  revision: HypothesisRevision,
): void => {
  db.prepare(
    `INSERT INTO hypothesis_revisions (
      hypothesis_id, revision, previous_revision_digest, revision_digest,
      status, changed_by, reason, session_id, recorded_at_utc, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    revision.hypothesis_id,
    revision.revision,
    revision.previous_revision_digest,
    revision.revision_digest,
    revision.status,
    revision.changed_by,
    revision.reason,
    revision.session_id,
    revision.recorded_at_utc,
    JSON.stringify(revision),
  );
  db.prepare(
    `INSERT INTO hypotheses (
      hypothesis_id, revision, previous_revision_digest, revision_digest,
      target_sha256, module_sha256, statement, status, epistemic_tier,
      canonical_json, session_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(hypothesis_id) DO UPDATE SET
      revision = excluded.revision,
      previous_revision_digest = excluded.previous_revision_digest,
      revision_digest = excluded.revision_digest,
      status = excluded.status,
      canonical_json = excluded.canonical_json,
      session_id = excluded.session_id`,
  ).run(
    hypothesis.hypothesis_id,
    hypothesis.revision,
    hypothesis.previous_revision_digest,
    hypothesis.revision_digest,
    hypothesis.target_sha256,
    hypothesis.module_sha256,
    hypothesis.statement,
    hypothesis.status,
    hypothesis.epistemic_tier,
    JSON.stringify(hypothesis),
    hypothesis.session_id,
  );
  projectHypothesisToGraph(db, hypothesis);
};

export const savePortableAnnotationRevisionInTx = (
  db: DatabaseSync,
  annotation: PortableAnnotation,
  revision: PortableAnnotationRevision,
): void => {
  db.prepare(
    `INSERT INTO portable_annotation_revisions (
      annotation_id, revision, previous_revision_digest, revision_digest,
      status, reason, session_id, recorded_at_utc, canonical_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    revision.annotation_id,
    revision.revision,
    revision.previous_revision_digest,
    revision.revision_digest,
    revision.status,
    revision.reason,
    revision.session_id,
    revision.recorded_at_utc,
    JSON.stringify(revision),
  );
  db.prepare(
    `INSERT INTO portable_annotations (
      annotation_id, revision, previous_revision_digest, revision_digest,
      module_sha256, rva, kind, status, epistemic_tier, canonical_json,
      session_id, updated_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(annotation_id) DO UPDATE SET
      revision = excluded.revision,
      previous_revision_digest = excluded.previous_revision_digest,
      revision_digest = excluded.revision_digest,
      status = excluded.status,
      canonical_json = excluded.canonical_json,
      session_id = excluded.session_id,
      updated_at_utc = excluded.updated_at_utc`,
  ).run(
    annotation.annotation_id,
    annotation.revision,
    annotation.previous_revision_digest,
    annotation.revision_digest,
    annotation.module_sha256,
    annotation.rva,
    annotation.kind,
    annotation.status,
    annotation.epistemic_tier,
    JSON.stringify(annotation),
    annotation.session_id,
    annotation.updated_at_utc,
  );
  projectAnnotationToGraph(db, annotation);
};

export const queryGraphFromDb = (
  db: DatabaseSync,
  query: KnowledgeGraphQuery,
): KnowledgeGraphPage => {
  const allNodes = (
    db
      .prepare("SELECT canonical_json FROM graph_nodes ORDER BY node_id ASC")
      .all() as unknown as readonly { readonly canonical_json: string }[]
  ).map((r) => JSON.parse(r.canonical_json) as KnowledgeGraphNode);
  const allEdges = (
    db
      .prepare("SELECT canonical_json FROM graph_edges ORDER BY edge_id ASC")
      .all() as unknown as readonly { readonly canonical_json: string }[]
  ).map((r) => JSON.parse(r.canonical_json) as KnowledgeGraphEdge);

  const tierFiltered =
    query.minimum_epistemic_tier === undefined
      ? { nodes: allNodes, edges: allEdges }
      : filterGraphByMinimumTier(
          allNodes,
          allEdges,
          query.minimum_epistemic_tier,
        );

  const filteredNodes = tierFiltered.nodes.filter(
    (n) =>
      (query.module_sha256 === undefined ||
        n.module_sha256 === query.module_sha256) &&
      (query.node_type === undefined || n.node_type === query.node_type),
  );
  const nodeIds = new Set(filteredNodes.map((n) => n.node_id));
  const filteredEdges = tierFiltered.edges.filter(
    (e) =>
      nodeIds.has(e.source_node_id) &&
      nodeIds.has(e.target_node_id) &&
      (query.edge_type === undefined || e.edge_type === query.edge_type),
  );
  const entityKind = query.entity_kind ?? "both";
  const nodeOffset = query.node_offset ?? query.offset ?? 0;
  const nodeLimit = query.node_limit ?? query.limit ?? filteredNodes.length;
  const edgeOffset = query.edge_offset ?? 0;
  const edgeLimit = query.edge_limit ?? filteredEdges.length;

  return {
    nodes:
      entityKind === "edges"
        ? []
        : filteredNodes.slice(nodeOffset, nodeOffset + nodeLimit),
    edges:
      entityKind === "nodes"
        ? []
        : filteredEdges.slice(edgeOffset, edgeOffset + edgeLimit),
    total_nodes: filteredNodes.length,
    total_edges: filteredEdges.length,
    graph_revision: readGraphRevision(db),
  };
};

export const listKnownModuleSha256sFromDb = (
  db: DatabaseSync,
): ReadonlySet<string> => {
  const rows = db
    .prepare("SELECT module_sha256 FROM modules")
    .all() as unknown as readonly { readonly module_sha256: string }[];
  return new Set(rows.map((r) => r.module_sha256));
};

export const getStaticProjectionCacheFromDb = (
  db: DatabaseSync,
  key: StaticProjectionCacheKey,
): StaticProjectionCacheEntry | undefined => {
  const row = db
    .prepare(
      `SELECT * FROM static_projection_cache WHERE
        module_sha256 = ? AND provider_id = ? AND provider_version = ? AND
        engine_version = ? AND profile_digest = ? AND operation = ? AND
        parameters_digest = ? AND result_format_version = ?`,
    )
    .get(
      key.module_sha256,
      key.provider_id,
      key.provider_version,
      key.engine_version ?? "",
      key.profile_digest,
      key.operation,
      key.parameters_digest,
      key.result_format_version,
    ) as Record<string, unknown> | undefined;
  if (row === undefined) return undefined;
  return {
    key,
    evidence_id: String(row.evidence_id),
    result: JSON.parse(String(row.result_json)) as JsonValue,
    created_at_utc: String(row.created_at_utc),
  };
};

export const putStaticProjectionCacheInDb = (
  db: DatabaseSync,
  entry: StaticProjectionCacheEntry,
): void => {
  db.prepare(
    `INSERT INTO static_projection_cache (
      module_sha256, provider_id, provider_version, engine_version,
      profile_digest, operation, parameters_digest, result_format_version,
      evidence_id, result_json, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT DO UPDATE SET
      evidence_id = excluded.evidence_id,
      result_json = excluded.result_json,
      created_at_utc = excluded.created_at_utc`,
  ).run(
    entry.key.module_sha256,
    entry.key.provider_id,
    entry.key.provider_version,
    entry.key.engine_version ?? "",
    entry.key.profile_digest,
    entry.key.operation,
    entry.key.parameters_digest,
    entry.key.result_format_version,
    entry.evidence_id,
    JSON.stringify(entry.result),
    entry.created_at_utc,
  );
};

export const importEvidenceBundleInTx = (
  db: DatabaseSync,
  validated: ReturnType<typeof parseEvidenceBundle>,
  sessionId: string,
): { readonly records_added: number; readonly unknowns_added: number } => {
  let recordsAdded = 0;
  let unknownsAdded = 0;
  for (const record of validated.records) {
    if (writeEvidenceInTx(db, record, sessionId, null) === "added")
      recordsAdded += 1;
  }
  for (const unknown of validated.unknowns) {
    const exists = db
      .prepare(
        "SELECT 1 FROM unknown_revisions WHERE unknown_id = ? AND revision = ?",
      )
      .get(unknown.unknown_id, unknown.revision);
    if (exists === undefined) {
      writeUnknownInTx(db, unknown);
      unknownsAdded += 1;
    }
  }
  return { records_added: recordsAdded, unknowns_added: unknownsAdded };
};

import type { SemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";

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

export type { EvidenceBundle };
