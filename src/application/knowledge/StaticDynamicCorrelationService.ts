import { DEFAULT_AGENT_RESULT_BUDGET_BYTES } from "../../domain/analysisResourceLimits.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import {
  AnalysisInputError,
  AnalysisResourceConstraintError,
  sessionSettingConstraint,
} from "../../domain/analysisErrorCore.js";
import { analysisSettingLimit } from "../../domain/analysisSettingDefinitions.js";
import { digestCanonicalValue } from "../../domain/canonicalDigest.js";
import type { Evidence } from "../../domain/evidence.js";
import { ellipsisExcerpt } from "../../domain/excerpt.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import { jsonValueByteLength } from "../../domain/jsonValueByteLength.js";
import type {
  ModuleIdentity,
  ModuleInstance,
} from "../../domain/knowledge/moduleCoordinates.js";
import {
  correlateObservations,
  extractDynamicCorrelationObservations,
  parseDynamicProvenance,
  type CorrelationObservationInput,
  type CorrelationStatus,
  type StaticDynamicCorrelation,
} from "../../domain/knowledge/staticDynamicCorrelation.js";
import { err, ok, type Result } from "../../domain/result.js";
import { compareUnicodeCodePoints } from "../../domain/unicodeCodePointOrder.js";
import { isRecord } from "../../kernel/isRecord.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

export const MAX_CORRELATION_EXAMINED_RECORDS = 2_000;
export const DEFAULT_CORRELATION_LIMIT_SUMMARY = 25;
export const DEFAULT_CORRELATION_LIMIT_COMPLETE = 50;
export const MAX_CORRELATION_LIMIT = 200;

export type CorrelationDetailLevel = "summary" | "complete";

export interface CorrelationCursor {
  readonly query_fingerprint: string;
  readonly graph_revision: number;
  readonly offset: number;
  readonly snapshot_fingerprint: string;
}

export interface CorrelateModuleObservationsQuery {
  readonly module_sha256?: string;
  readonly session_id?: string;
  readonly instance_id?: string;
  readonly evidence_id?: string;
  readonly status?: CorrelationStatus;
  readonly pid?: number;
  readonly target_sha256?: string;
  readonly limit?: number;
  readonly detail?: CorrelationDetailLevel;
  readonly budgetBytes?: number;
  readonly maxExaminedRecords?: number;
  readonly cursor?: CorrelationCursor;
}

export interface CorrelateModuleObservationsPage {
  readonly correlations: readonly StaticDynamicCorrelation[];
  readonly counts_by_status: Readonly<Record<CorrelationStatus, number>>;
  readonly total_correlations: number;
  readonly examined_evidence_count: number;
  readonly examined_instance_count: number;
  readonly truncated_by_scan_limit: boolean;
  readonly scan_limit_note?: string;
  readonly graph_revision: number;
  readonly query_fingerprint: string;
  readonly snapshot_fingerprint: string;
  readonly offset: number;
  readonly next_cursor: CorrelationCursor | null;
  readonly budget_bytes: number;
  readonly serialized_bytes: number;
  readonly budget_exceeded: false;
}

const OP_NAME = "correlate_module_observations";

const inputError = (
  path: readonly (string | number)[],
  reason: "missing_argument" | "invalid_value",
  message: string,
): AnalysisInputError =>
  new AnalysisInputError(OP_NAME, undefined, [{ path, reason, message }]);

const hasAnySelector = (query: CorrelateModuleObservationsQuery): boolean =>
  query.module_sha256 !== undefined ||
  query.session_id !== undefined ||
  query.instance_id !== undefined ||
  query.evidence_id !== undefined;

const computeQueryFingerprint = (
  projectId: string,
  query: CorrelateModuleObservationsQuery,
  detail: CorrelationDetailLevel,
  limit: number,
): string =>
  digestCanonicalValue(
    {
      project_id: projectId,
      module_sha256: query.module_sha256 ?? null,
      session_id: query.session_id ?? null,
      instance_id: query.instance_id ?? null,
      evidence_id: query.evidence_id ?? null,
      status: query.status ?? null,
      pid: query.pid ?? null,
      target_sha256: query.target_sha256 ?? null,
      detail,
      limit,
    },
    "CorrelateModuleObservationsQuery",
  );

const extractRelevantAddressFields = (evidence: Evidence): JsonValue | null => {
  const keys = [
    "address",
    "va",
    "pc",
    "ip",
    "target_address",
    "pid",
    "instance_id",
    "observed_at_monotonic_ms",
  ] as const;
  const out: Record<string, JsonValue> = {};
  for (const [prefix, src] of [
    ["norm", evidence.normalized_result],
    ["raw", evidence.raw_result],
  ] as const) {
    if (!isRecord(src)) continue;
    for (const k of keys) {
      if (src[k] !== undefined) {
        out[`${prefix}_${k}`] = src[k];
      }
    }
  }
  return Object.keys(out).length === 0 ? null : out;
};

const computeSnapshotFingerprint = (input: {
  readonly modules: readonly ModuleIdentity[];
  readonly instances: readonly ModuleInstance[];
  readonly evidences: readonly {
    readonly evidence: Evidence;
    readonly sessionId: string | null;
  }[];
}): string => {
  const modulesMaterial = [...input.modules]
    .sort((a, b) => compareUnicodeCodePoints(a.module_sha256, b.module_sha256))
    .map((m) => ({
      module_sha256: m.module_sha256,
      role: m.role,
      format: m.format,
      architecture: m.architecture,
      declared_image_base: m.declared_image_base,
      size_of_image: m.size_of_image,
      sections: m.sections ?? null,
    }));

  const instancesMaterial = [...input.instances]
    .sort((a, b) => compareUnicodeCodePoints(a.instance_id, b.instance_id))
    .map((inst) => ({
      instance_id: inst.instance_id,
      module_sha256: inst.module_sha256,
      session_id: inst.session_id,
      pid: inst.pid,
      base_address: inst.base_address,
      mapped_size: inst.mapped_size,
      load_sequence: inst.load_sequence,
      lifecycle_state: inst.lifecycle_state,
      hash_status: inst.hash_status,
      loaded_at_monotonic_ms: inst.loaded_at_monotonic_ms,
      unloaded_at_monotonic_ms: inst.unloaded_at_monotonic_ms,
    }));

  const evidencesMaterial = [...input.evidences]
    .sort((a, b) =>
      compareUnicodeCodePoints(a.evidence.evidence_id, b.evidence.evidence_id),
    )
    .map(({ evidence, sessionId }) => ({
      evidence_id: evidence.evidence_id,
      session_id: sessionId,
      predicate_type: evidence.predicate_type,
      operation: evidence.operation,
      provider_id: evidence.provider.id,
      subject_identity: evidence.subject.identity as JsonValue,
      locations: evidence.locations as unknown as JsonValue,
      dynamic_provenance:
        (parseDynamicProvenance(evidence.raw_result) as unknown as JsonValue) ??
        null,
      address_fields: extractRelevantAddressFields(evidence),
    }));

  return digestCanonicalValue(
    {
      modules: modulesMaterial,
      instances: instancesMaterial,
      evidences: evidencesMaterial,
    },
    "CorrelationSnapshotMaterial",
  );
};

interface CollectedEvidenceScope {
  readonly evidences: readonly {
    readonly evidence: Evidence;
    readonly sessionId: string | null;
  }[];
  readonly instances: readonly ModuleInstance[];
  readonly truncated: boolean;
  readonly scanLimitNote?: string;
}

const collectEvidenceAndInstances = (
  store: InvestigationProjectStorePort,
  query: CorrelateModuleObservationsQuery,
  maxExamined: number,
): Result<CollectedEvidenceScope, AnalysisError> => {
  const seen = new Map<
    string,
    { readonly evidence: Evidence; readonly sessionId: string | null }
  >();
  let truncated = false;

  const pushBatch = (
    items: readonly Evidence[],
    sessionId: string | null,
  ): void => {
    for (const ev of items) {
      if (seen.has(ev.evidence_id)) continue;
      if (seen.size >= maxExamined) {
        truncated = true;
        return;
      }
      seen.set(ev.evidence_id, { evidence: ev, sessionId });
    }
  };

  if (query.evidence_id !== undefined) {
    const single = store.getEvidence(query.evidence_id);
    if (!single.ok) return single;
    let resolvedSessionId: string | null = query.session_id ?? null;
    if (single.value !== undefined && resolvedSessionId === null) {
      const sessionsRes = store.listSessions();
      if (!sessionsRes.ok) return sessionsRes;
      let checked = 0;
      for (const s of [...sessionsRes.value].sort((a, b) =>
        compareUnicodeCodePoints(a.session_id, b.session_id),
      )) {
        if (checked >= maxExamined) {
          truncated = true;
          break;
        }
        const sessEv = store.listEvidence({ session_id: s.session_id });
        if (!sessEv.ok) return sessEv;
        checked += sessEv.value.length;
        if (sessEv.value.some((e) => e.evidence_id === query.evidence_id)) {
          resolvedSessionId = s.session_id;
          break;
        }
      }
    }
    if (single.value !== undefined) {
      pushBatch([single.value], resolvedSessionId);
    }
    const instFilter =
      resolvedSessionId !== null
        ? { session_id: resolvedSessionId }
        : query.module_sha256 !== undefined
          ? { module_sha256: query.module_sha256 }
          : undefined;
    const instRes = store.listModuleInstances(instFilter);
    if (!instRes.ok) return instRes;
    return ok({
      evidences: [...seen.values()],
      instances: instRes.value,
      truncated,
      ...(truncated
        ? {
            scanLimitNote: `Evidence examination stopped at maxExaminedRecords=${maxExamined}.`,
          }
        : {}),
    });
  }

  if (query.instance_id !== undefined) {
    const instRes = store.listModuleInstances({
      ...(query.session_id === undefined
        ? {}
        : { session_id: query.session_id }),
      ...(query.module_sha256 === undefined
        ? {}
        : { module_sha256: query.module_sha256 }),
      ...(query.pid === undefined ? {} : { pid: query.pid }),
    });
    if (!instRes.ok) return instRes;
    const matchedInst = instRes.value.find(
      (i) => i.instance_id === query.instance_id,
    );
    if (matchedInst === undefined) {
      return ok({ evidences: [], instances: [], truncated: false });
    }
    const evRes = store.listEvidence({ session_id: matchedInst.session_id });
    if (!evRes.ok) return evRes;
    pushBatch(evRes.value, matchedInst.session_id);
    return ok({
      evidences: [...seen.values()],
      instances: instRes.value.filter(
        (i) => i.session_id === matchedInst.session_id,
      ),
      truncated,
      ...(truncated
        ? {
            scanLimitNote: `Evidence examination stopped at maxExaminedRecords=${maxExamined}; filter by evidence_id for targeted inspection.`,
          }
        : {}),
    });
  }

  if (query.session_id !== undefined) {
    const instRes = store.listModuleInstances({
      session_id: query.session_id,
      ...(query.module_sha256 === undefined
        ? {}
        : { module_sha256: query.module_sha256 }),
      ...(query.pid === undefined ? {} : { pid: query.pid }),
    });
    if (!instRes.ok) return instRes;
    const evRes = store.listEvidence({ session_id: query.session_id });
    if (!evRes.ok) return evRes;
    pushBatch(evRes.value, query.session_id);
    return ok({
      evidences: [...seen.values()],
      instances: instRes.value,
      truncated,
      ...(truncated
        ? {
            scanLimitNote: `Evidence examination stopped at maxExaminedRecords=${maxExamined}; filter by evidence_id for targeted inspection.`,
          }
        : {}),
    });
  }

  // Selector is module_sha256 only: never perform an unbounded global table scan.
  const moduleSha = query.module_sha256;
  if (moduleSha === undefined) {
    return err(
      inputError(
        [],
        "missing_argument",
        "At least one selector (module_sha256, session_id, instance_id, or evidence_id) is required.",
      ),
    );
  }
  const instRes = store.listModuleInstances({
    module_sha256: moduleSha,
    ...(query.pid === undefined ? {} : { pid: query.pid }),
  });
  if (!instRes.ok) return instRes;

  const discoveredSessions = [
    ...new Set(instRes.value.map((i) => i.session_id)),
  ].sort();

  for (const sessId of discoveredSessions) {
    if (seen.size >= maxExamined) {
      truncated = true;
      break;
    }
    const sessEvRes = store.listEvidence({ session_id: sessId });
    if (!sessEvRes.ok) return sessEvRes;
    pushBatch(sessEvRes.value, sessId);
  }

  if (!truncated && seen.size < maxExamined) {
    const directModEvRes = store.listEvidence({ module_sha256: moduleSha });
    if (!directModEvRes.ok) return directModEvRes;
    pushBatch(directModEvRes.value, null);
  }

  const scanLimitNote = truncated
    ? `Evidence examination stopped at maxExaminedRecords=${maxExamined}; narrow by session_id or evidence_id.`
    : discoveredSessions.length === 0 && seen.size === 0
      ? "No ModuleInstances or module-linked Evidence found for module_sha256; pass session_id or evidence_id to inspect unlinked observations."
      : undefined;

  return ok({
    evidences: [...seen.values()],
    instances: instRes.value,
    truncated,
    ...(scanLimitNote === undefined ? {} : { scanLimitNote }),
  });
};

const toMinimalCorrelation = (
  item: StaticDynamicCorrelation,
): StaticDynamicCorrelation => ({
  ...item,
  explanation: item.reason_code,
  candidate_instance_ids: [],
  candidate_module_sha256s: [],
});

const toSummaryCorrelation = (
  item: StaticDynamicCorrelation,
): StaticDynamicCorrelation => ({
  ...item,
  explanation: ellipsisExcerpt(item.explanation, 140),
});

const measureEnvelopeBytes = (
  envelopeWithoutBytes: Omit<
    CorrelateModuleObservationsPage,
    "serialized_bytes"
  >,
): number => {
  // Measure with realistic numeric placeholder first, then exact final object.
  const draft = {
    ...envelopeWithoutBytes,
    serialized_bytes: 0,
  };
  const approx = jsonValueByteLength(draft as unknown as JsonValue);
  const finalEnvelope = {
    ...envelopeWithoutBytes,
    serialized_bytes: approx,
  };
  return jsonValueByteLength(finalEnvelope as unknown as JsonValue);
};

const buildBudgetExceededError = (
  budgetBytes: number,
  requiredBytes: number,
  source: "default" | "request",
): AnalysisResourceConstraintError =>
  sessionSettingConstraint(
    OP_NAME,
    "capacity",
    `Minimum correlation response (${requiredBytes} bytes) exceeds delivery.agent_result_budget_bytes (${budgetBytes} bytes).`,
    {
      budget_bytes: budgetBytes,
      required_bytes: requiredBytes,
      setting_id: "delivery.agent_result_budget_bytes",
    },
    {
      remediationAction:
        "Increase delivery.agent_result_budget_bytes via update_analysis_settings or request fewer fields/items.",
      limit: analysisSettingLimit(
        "delivery.agent_result_budget_bytes",
        budgetBytes,
        source,
      ),
    },
  );

/**
 * Application-layer read-only service correlating dynamic Evidence observations
 * with static ModuleIdentities and runtime ModuleInstances from `InvestigationProjectStorePort`.
 */
export const correlateModuleObservations = (
  store: InvestigationProjectStorePort,
  query: CorrelateModuleObservationsQuery,
): Result<CorrelateModuleObservationsPage, AnalysisError> => {
  if (!hasAnySelector(query)) {
    return err(
      inputError(
        [],
        "missing_argument",
        "At least one selector (module_sha256, session_id, instance_id, or evidence_id) is required; global scans are not permitted.",
      ),
    );
  }

  const detail: CorrelationDetailLevel = query.detail ?? "summary";
  const defaultLimit =
    detail === "summary"
      ? DEFAULT_CORRELATION_LIMIT_SUMMARY
      : DEFAULT_CORRELATION_LIMIT_COMPLETE;
  const limit = query.limit ?? defaultLimit;
  if (!Number.isInteger(limit) || limit <= 0 || limit > MAX_CORRELATION_LIMIT) {
    return err(
      inputError(
        ["limit"],
        "invalid_value",
        `limit must be an integer between 1 and ${MAX_CORRELATION_LIMIT}.`,
      ),
    );
  }

  const maxExamined = Math.min(
    query.maxExaminedRecords ?? MAX_CORRELATION_EXAMINED_RECORDS,
    MAX_CORRELATION_EXAMINED_RECORDS,
  );
  if (!Number.isInteger(maxExamined) || maxExamined <= 0) {
    return err(
      inputError(
        ["maxExaminedRecords"],
        "invalid_value",
        "maxExaminedRecords must be a positive integer.",
      ),
    );
  }

  const budgetBytes = query.budgetBytes ?? DEFAULT_AGENT_RESULT_BUDGET_BYTES;
  if (!Number.isInteger(budgetBytes) || budgetBytes <= 0) {
    return err(
      inputError(
        ["budgetBytes"],
        "invalid_value",
        "budgetBytes must be a positive integer.",
      ),
    );
  }

  const metaRes = store.projectMeta();
  if (!metaRes.ok) return metaRes;
  const graphRes = store.queryGraph({ node_offset: 0, edge_offset: 0 });
  if (!graphRes.ok) return graphRes;
  const graphRevision = graphRes.value.graph_revision ?? 0;
  const queryFingerprint = computeQueryFingerprint(
    metaRes.value.project_id,
    query,
    detail,
    limit,
  );

  if (
    query.cursor !== undefined &&
    query.cursor.query_fingerprint !== queryFingerprint
  ) {
    return err(
      inputError(
        ["cursor", "query_fingerprint"],
        "invalid_value",
        "CorrelationCursorMismatchError: cursor query_fingerprint does not match active filters; restart from offset 0.",
      ),
    );
  }

  if (
    query.cursor !== undefined &&
    (!Number.isInteger(query.cursor.offset) || query.cursor.offset < 0)
  ) {
    return err(
      inputError(
        ["cursor", "offset"],
        "invalid_value",
        "CorrelationCursorMismatchError: cursor offset must be a non-negative integer.",
      ),
    );
  }

  const modulesRes = store.listModules(
    query.module_sha256 !== undefined &&
      query.session_id === undefined &&
      query.instance_id === undefined &&
      query.evidence_id === undefined
      ? { module_sha256: query.module_sha256 }
      : undefined,
  );
  if (!modulesRes.ok) return modulesRes;

  const scopeRes = collectEvidenceAndInstances(store, query, maxExamined);
  if (!scopeRes.ok) return scopeRes;
  const { evidences, instances, truncated, scanLimitNote } = scopeRes.value;

  const snapshotFingerprint = computeSnapshotFingerprint({
    modules: modulesRes.value,
    instances,
    evidences,
  });

  if (query.cursor !== undefined) {
    if (query.cursor.graph_revision !== graphRevision) {
      return err(
        inputError(
          ["cursor", "graph_revision"],
          "invalid_value",
          `CorrelationSnapshotStaleError: expected graph_revision ${query.cursor.graph_revision}, but current revision is ${graphRevision}; restart from offset 0.`,
        ),
      );
    }
    if (query.cursor.snapshot_fingerprint !== snapshotFingerprint) {
      return err(
        inputError(
          ["cursor", "snapshot_fingerprint"],
          "invalid_value",
          "CorrelationSnapshotStaleError: underlying canonical data changed since cursor was issued; restart from offset 0.",
        ),
      );
    }
  }

  const observations: CorrelationObservationInput[] = [];
  for (const { evidence, sessionId } of evidences) {
    if (query.target_sha256 !== undefined) {
      const subjectSha =
        evidence.subject.identity.kind === "file"
          ? evidence.subject.identity.sha256
          : null;
      if (
        subjectSha !== query.target_sha256 &&
        query.module_sha256 !== query.target_sha256
      ) {
        continue;
      }
    }
    observations.push(
      ...extractDynamicCorrelationObservations(evidence, sessionId),
    );
  }

  const allCorrelations = correlateObservations({
    observations,
    modules: modulesRes.value,
    instances,
  });

  const filtered = allCorrelations.filter((corr) => {
    if (
      query.module_sha256 !== undefined &&
      corr.coordinate.module_sha256 !== query.module_sha256 &&
      !corr.candidate_module_sha256s.includes(query.module_sha256)
    ) {
      return false;
    }
    if (
      query.instance_id !== undefined &&
      corr.coordinate.instance_id !== query.instance_id &&
      !corr.candidate_instance_ids.includes(query.instance_id)
    ) {
      return false;
    }
    if (query.status !== undefined && corr.status !== query.status) {
      return false;
    }
    if (query.pid !== undefined && corr.pid !== query.pid) {
      return false;
    }
    return true;
  });

  const countsByStatus: Record<CorrelationStatus, number> = {
    confirmed: 0,
    probable: 0,
    ambiguous: 0,
    unresolved: 0,
  };
  for (const corr of filtered) {
    countsByStatus[corr.status]++;
  }

  const offset = query.cursor?.offset ?? 0;
  const pageSlice = filtered.slice(offset, offset + limit);

  const baseEnvelope = {
    counts_by_status: countsByStatus,
    total_correlations: filtered.length,
    examined_evidence_count: evidences.length,
    examined_instance_count: instances.length,
    truncated_by_scan_limit: truncated,
    ...(scanLimitNote === undefined ? {} : { scan_limit_note: scanLimitNote }),
    graph_revision: graphRevision,
    query_fingerprint: queryFingerprint,
    snapshot_fingerprint: snapshotFingerprint,
    offset,
    budget_bytes: budgetBytes,
    budget_exceeded: false as const,
  };

  const budgetSource = query.budgetBytes !== undefined ? "request" : "default";
  const emptyBytes = measureEnvelopeBytes({
    ...baseEnvelope,
    correlations: [],
    next_cursor: null,
  });
  if (emptyBytes > budgetBytes) {
    return err(buildBudgetExceededError(budgetBytes, emptyBytes, budgetSource));
  }

  const packed: StaticDynamicCorrelation[] = [];
  for (const rawItem of pageSlice) {
    const formatted =
      detail === "summary" ? toSummaryCorrelation(rawItem) : rawItem;
    const candidateNextOffset = offset + packed.length + 1;
    const candidateNextCursor: CorrelationCursor | null =
      candidateNextOffset < filtered.length
        ? {
            query_fingerprint: queryFingerprint,
            graph_revision: graphRevision,
            offset: candidateNextOffset,
            snapshot_fingerprint: snapshotFingerprint,
          }
        : null;
    const candidateBytes = measureEnvelopeBytes({
      ...baseEnvelope,
      correlations: [...packed, formatted],
      next_cursor: candidateNextCursor,
    });
    if (candidateBytes <= budgetBytes) {
      packed.push(formatted);
      continue;
    }
    if (packed.length === 0) {
      const minimalItem = toMinimalCorrelation(rawItem);
      const minimalBytes = measureEnvelopeBytes({
        ...baseEnvelope,
        correlations: [minimalItem],
        next_cursor: candidateNextCursor,
      });
      if (minimalBytes <= budgetBytes) {
        packed.push(minimalItem);
        continue;
      }
      return err(
        buildBudgetExceededError(budgetBytes, minimalBytes, budgetSource),
      );
    }
    break;
  }

  const nextOffset = offset + packed.length;
  const nextCursor: CorrelationCursor | null =
    nextOffset < filtered.length
      ? {
          query_fingerprint: queryFingerprint,
          graph_revision: graphRevision,
          offset: nextOffset,
          snapshot_fingerprint: snapshotFingerprint,
        }
      : null;

  const finalWithoutBytes = {
    ...baseEnvelope,
    correlations: packed,
    next_cursor: nextCursor,
  };
  const serializedBytes = measureEnvelopeBytes(finalWithoutBytes);

  return ok({
    ...finalWithoutBytes,
    serialized_bytes: serializedBytes,
  });
};
