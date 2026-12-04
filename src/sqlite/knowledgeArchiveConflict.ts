import type { DatabaseSync } from "node:sqlite";
import { digestCanonicalValue } from "../domain/canonicalDigest.js";
import type { ExperimentRun } from "../domain/knowledge/experiment.js";
import type {
  Hypothesis,
  HypothesisRevision,
} from "../domain/knowledge/hypothesis.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../domain/knowledge/moduleCoordinates.js";
import type {
  PortableAnnotation,
  PortableAnnotationRevision,
} from "../domain/knowledge/portableAnnotation.js";
import type { SessionRecord } from "../domain/knowledge/projectArchive.js";
import type { SemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";

const canonicalDigest = (value: unknown): string =>
  digestCanonicalValue(value, "ArchiveImportEntity");

export const assertNoCanonicalConflict = (
  entityKind: string,
  entityId: string,
  existing: unknown,
  incoming: unknown,
): void => {
  if (canonicalDigest(existing) !== canonicalDigest(incoming)) {
    throw new Error(
      `Archive import conflict for ${entityKind} '${entityId}': canonical content differs from existing record`,
    );
  }
};

export const insertSessionChecked = (
  db: DatabaseSync,
  s: SessionRecord,
): void => {
  const existing = db
    .prepare("SELECT * FROM sessions WHERE session_id = ?")
    .get(s.session_id) as Record<string, unknown> | undefined;
  if (existing !== undefined) {
    const existingRecord: SessionRecord = {
      session_id: String(existing.session_id),
      started_at_utc: String(existing.started_at_utc),
      closed_at_utc:
        existing.closed_at_utc === null ? null : String(existing.closed_at_utc),
      adapter: existing.adapter as SessionRecord["adapter"],
      target_sha256:
        existing.target_sha256 === null ? null : String(existing.target_sha256),
      provider_id:
        existing.provider_id === null ? null : String(existing.provider_id),
      provider_version:
        existing.provider_version === null
          ? null
          : String(existing.provider_version),
      profile_digest:
        existing.profile_digest === null
          ? null
          : String(existing.profile_digest),
      owner_pid: Number(existing.owner_pid),
      owner_process_start_token: String(existing.owner_process_start_token),
      lease_heartbeat_utc: String(existing.lease_heartbeat_utc),
      lease_ttl_ms: Number(existing.lease_ttl_ms),
      status: existing.status as SessionRecord["status"],
    };
    assertNoCanonicalConflict("session", s.session_id, existingRecord, s);
    return;
  }
  db.prepare(
    `INSERT INTO sessions (
      session_id, started_at_utc, closed_at_utc, adapter, target_sha256,
      provider_id, provider_version, profile_digest, owner_pid,
      owner_process_start_token, lease_heartbeat_utc, lease_ttl_ms, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    s.session_id,
    s.started_at_utc,
    s.closed_at_utc,
    s.adapter,
    s.target_sha256,
    s.provider_id,
    s.provider_version,
    s.profile_digest,
    s.owner_pid,
    s.owner_process_start_token,
    s.lease_heartbeat_utc,
    s.lease_ttl_ms,
    s.status,
  );
};

export const insertModuleChecked = (
  db: DatabaseSync,
  m: ModuleIdentity,
  fallbackSession: string,
): void => {
  const existing = db
    .prepare("SELECT * FROM modules WHERE module_sha256 = ?")
    .get(m.module_sha256) as Record<string, unknown> | undefined;
  if (existing !== undefined) {
    const existingMod: ModuleIdentity = {
      module_sha256: String(existing.module_sha256),
      role: existing.role as ModuleIdentity["role"],
      name: String(existing.name),
      format: String(existing.format),
      architecture: String(existing.architecture),
      declared_image_base: String(existing.declared_image_base),
      size_of_image: Number(existing.size_of_image),
      ...(typeof existing.sections_json === "string"
        ? { sections: JSON.parse(existing.sections_json) }
        : {}),
    };
    assertNoCanonicalConflict("module", m.module_sha256, existingMod, m);
    return;
  }
  db.prepare(
    `INSERT INTO modules (
      module_sha256, role, name, format, architecture, declared_image_base,
      size_of_image, sections_json, first_seen_session_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    m.module_sha256,
    m.role,
    m.name,
    m.format,
    m.architecture,
    m.declared_image_base,
    m.size_of_image,
    m.sections === undefined ? null : JSON.stringify(m.sections),
    fallbackSession,
  );
};

export const insertModuleInstanceChecked = (
  db: DatabaseSync,
  inst: ModuleInstance,
): void => {
  const existing = db
    .prepare("SELECT * FROM module_instances WHERE instance_id = ?")
    .get(inst.instance_id) as Record<string, unknown> | undefined;
  if (existing !== undefined) {
    const existingInst: ModuleInstance = {
      instance_id: String(existing.instance_id),
      module_sha256: String(existing.module_sha256),
      session_id: String(existing.session_id),
      pid: Number(existing.pid),
      base_address: String(existing.base_address),
      mapped_size: Number(existing.mapped_size),
      load_sequence:
        existing.load_sequence === null ? null : Number(existing.load_sequence),
      loaded_at_monotonic_ms:
        existing.loaded_at_monotonic_ms === null
          ? null
          : Number(existing.loaded_at_monotonic_ms),
      unloaded_at_monotonic_ms:
        existing.unloaded_at_monotonic_ms === null
          ? null
          : Number(existing.unloaded_at_monotonic_ms),
      lifecycle_state:
        existing.lifecycle_state as ModuleInstance["lifecycle_state"],
      hash_status: existing.hash_status as ModuleInstance["hash_status"],
    };
    assertNoCanonicalConflict(
      "module_instance",
      inst.instance_id,
      existingInst,
      inst,
    );
    return;
  }
  db.prepare(
    `INSERT INTO module_instances (
      instance_id, module_sha256, session_id, pid, base_address, mapped_size,
      load_sequence, loaded_at_monotonic_ms, unloaded_at_monotonic_ms,
      lifecycle_state, hash_status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    inst.instance_id,
    inst.module_sha256,
    inst.session_id,
    inst.pid,
    inst.base_address,
    inst.mapped_size,
    inst.load_sequence,
    inst.loaded_at_monotonic_ms,
    inst.unloaded_at_monotonic_ms,
    inst.lifecycle_state,
    inst.hash_status,
  );
};

export const checkJsonEntityConflict = (
  db: DatabaseSync,
  spec: {
    readonly table: string;
    readonly whereSql: string;
    readonly params: readonly (string | number)[];
    readonly entityKind: string;
    readonly entityId: string;
    readonly incoming:
      | HypothesisRevision
      | Hypothesis
      | ExperimentRun
      | PortableAnnotationRevision
      | PortableAnnotation
      | SemanticUnknownBinding;
  },
): boolean => {
  const existing = db
    .prepare(`SELECT canonical_json FROM ${spec.table} WHERE ${spec.whereSql}`)
    .get(...spec.params) as { readonly canonical_json: string } | undefined;
  if (existing === undefined) return false;
  assertNoCanonicalConflict(
    spec.entityKind,
    spec.entityId,
    JSON.parse(existing.canonical_json),
    spec.incoming,
  );
  return true;
};
