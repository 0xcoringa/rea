import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import {
  createEvidence,
  type Evidence,
  type EvidenceSubjectInput,
} from "../../domain/evidence.js";
import {
  createModuleInstance,
  type ModuleInstance,
} from "../../domain/knowledge/moduleCoordinates.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import { ok, type Result } from "../../domain/result.js";
import { isRecord } from "../../kernel/isRecord.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";
import type {
  DynamicModuleIdentityStatus,
  DynamicObservationPersistOutcome,
  DynamicObservationRecordInput,
  DynamicReportedModule,
} from "../../ports/knowledge/DynamicObservationSink.js";

const SHA256_HEX = /^[0-9a-f]{64}$/iu;

export type ClassifiedDynamicModule =
  | {
      readonly status: "verified_loaded_module";
      readonly sha256: string;
    }
  | {
      readonly status: "disk_file_verified_only";
      readonly diskFileSha256: string;
    }
  | {
      readonly status: "declared_unverified";
      readonly declaredSha256: string;
    }
  | { readonly status: "unknown" };

/**
 * Classify a single reported dynamic module without inheriting hashes from
 * any other module or promoting unverified disk/script hashes.
 */
export const classifyDynamicModuleIdentity = (
  mod: DynamicReportedModule,
): ClassifiedDynamicModule => {
  const disk =
    typeof mod.disk_file_sha256 === "string" &&
    SHA256_HEX.test(mod.disk_file_sha256)
      ? mod.disk_file_sha256.toLowerCase()
      : undefined;
  if (disk !== undefined && mod.load_correspondence === "verified") {
    return { status: "verified_loaded_module", sha256: disk };
  }
  if (disk !== undefined) {
    return { status: "disk_file_verified_only", diskFileSha256: disk };
  }
  const declared =
    typeof mod.declared_sha256 === "string" &&
    SHA256_HEX.test(mod.declared_sha256)
      ? mod.declared_sha256.toLowerCase()
      : undefined;
  if (declared !== undefined) {
    return { status: "declared_unverified", declaredSha256: declared };
  }
  return { status: "unknown" };
};

const toEvidenceSubjectInput = (
  subject: Evidence["subject"],
): EvidenceSubjectInput => {
  if (subject.identity.kind === "file") {
    return {
      path: subject.local_path ?? subject.name ?? "unknown",
      format: subject.identity.format,
      sha256: subject.identity.sha256,
      ...(subject.identity.architecture === null
        ? {}
        : { architecture: subject.identity.architecture }),
    };
  }
  return subject.identity as EvidenceSubjectInput;
};

const enrichEvidenceProvenance = (
  evidence: Evidence,
  input: DynamicObservationRecordInput,
  classifications: readonly {
    readonly module: DynamicReportedModule;
    readonly classification: ClassifiedDynamicModule;
  }[],
): Evidence => {
  const existingRaw = isRecord(evidence.raw_result) ? evidence.raw_result : {};
  const moduleProvenance: JsonValue[] = classifications.map(
    ({ module: mod, classification }) => ({
      ...(mod.name === undefined ? {} : { name: mod.name }),
      ...(mod.path === undefined ? {} : { path: mod.path }),
      base_address: mod.base_address,
      mapped_size: mod.mapped_size,
      identity_status: classification.status as DynamicModuleIdentityStatus,
      ...(classification.status === "verified_loaded_module"
        ? { verified_module_sha256: classification.sha256 }
        : classification.status === "disk_file_verified_only"
          ? { disk_file_sha256: classification.diskFileSha256 }
          : classification.status === "declared_unverified"
            ? { declared_sha256: classification.declaredSha256 }
            : {}),
    }),
  );
  return createEvidence(
    toEvidenceSubjectInput(evidence.subject),
    evidence.provider,
    {
      predicateType: evidence.predicate_type,
      operation: evidence.operation,
      parameters: evidence.parameters,
      result: evidence.normalized_result,
      rawResult: {
        ...existingRaw,
        dynamic_provenance: {
          provider_id: input.providerId,
          provider_session_id: input.providerSessionId,
          ...(input.pid === undefined ? {} : { pid: input.pid }),
          ...(input.isPartial === undefined
            ? {}
            : { is_partial: input.isPartial }),
          ...(input.capturedAtUtc === undefined
            ? {}
            : { captured_at_utc: input.capturedAtUtc }),
          modules: moduleProvenance,
        },
      },
      confidence: evidence.confidence,
      authority: evidence.authority,
      environment: evidence.environment,
      limitations: evidence.limitations,
      locations: evidence.locations,
      evidenceLinks: evidence.evidence_links,
      ...(evidence.analysis_profile === null
        ? {}
        : { analysisProfile: evidence.analysis_profile }),
      ...(evidence.relationship_coverage === null
        ? {}
        : { relationshipCoverage: evidence.relationship_coverage }),
    },
  );
};

const tryCreateVerifiedInstance = (options: {
  readonly store: InvestigationProjectStorePort;
  readonly knowledgeSessionId: string;
  readonly providerSessionId: string;
  readonly pid: number;
  readonly mod: DynamicReportedModule;
  readonly sha256: string;
  readonly loadSequences: Map<string, number>;
  readonly warnings: string[];
}): ModuleInstance | undefined => {
  const {
    store,
    knowledgeSessionId,
    providerSessionId,
    pid,
    mod,
    sha256,
    loadSequences,
    warnings,
  } = options;
  const known = store.listModules({ module_sha256: sha256 });
  if (!known.ok || known.value.length === 0) {
    warnings.push(
      `Skipped ModuleInstance for verified module ${sha256}: no ModuleIdentity registered in store.`,
    );
    return undefined;
  }
  const seqKey = `${providerSessionId}::${String(pid)}`;
  const nextSeq = loadSequences.get(seqKey) ?? 0;
  const created = createModuleInstance({
    module_sha256: sha256,
    session_id: knowledgeSessionId,
    provider_session_id: providerSessionId,
    pid,
    base_address: mod.base_address,
    mapped_size: mod.mapped_size,
    load_sequence: nextSeq,
    hash_status: "computed",
  });
  if (!created.ok) {
    warnings.push(
      `Failed to construct ModuleInstance for ${sha256} at ${mod.base_address}: ${created.error}.`,
    );
    return undefined;
  }
  loadSequences.set(seqKey, nextSeq + 1);
  return created.value;
};

const selectAssignedModuleSha256 = (
  classifications: readonly {
    readonly module: DynamicReportedModule;
    readonly classification: ClassifiedDynamicModule;
  }[],
): string | null => {
  const verifiedMain = classifications.find(
    (item) =>
      item.classification.status === "verified_loaded_module" &&
      item.module.is_main_executable === true,
  );
  if (verifiedMain?.classification.status === "verified_loaded_module") {
    return verifiedMain.classification.sha256;
  }
  const verifiedOnly = classifications.filter(
    (item) => item.classification.status === "verified_loaded_module",
  );
  if (
    verifiedOnly.length === 1 &&
    verifiedOnly[0]?.classification.status === "verified_loaded_module"
  ) {
    return verifiedOnly[0].classification.sha256;
  }
  return null;
};

const persistClassifiedModuleInstances = (options: {
  readonly store: InvestigationProjectStorePort;
  readonly knowledgeSessionId: string;
  readonly input: DynamicObservationRecordInput;
  readonly classifications: readonly {
    readonly module: DynamicReportedModule;
    readonly classification: ClassifiedDynamicModule;
  }[];
  readonly loadSequences: Map<string, number>;
  readonly warnings: string[];
}): { readonly persisted: number; readonly skipped: number } => {
  const {
    store,
    knowledgeSessionId,
    input,
    classifications,
    loadSequences,
    warnings,
  } = options;
  let persisted = 0;
  let skipped = 0;
  for (const { module: mod, classification } of classifications) {
    if (classification.status !== "verified_loaded_module") {
      skipped++;
      if (classification.status === "disk_file_verified_only") {
        warnings.push(
          `Module at ${mod.base_address} has disk_file_sha256 without verified load correspondence; retained in Evidence only.`,
        );
      } else if (classification.status === "declared_unverified") {
        warnings.push(
          `Module at ${mod.base_address} has unverified declared_sha256; retained in Evidence only.`,
        );
      }
      continue;
    }
    if (
      input.pid === undefined ||
      !Number.isInteger(input.pid) ||
      input.pid <= 0
    ) {
      skipped++;
      warnings.push(
        `Verified module ${classification.sha256} has no positive PID; ModuleInstance skipped.`,
      );
      continue;
    }
    const instance = tryCreateVerifiedInstance({
      store,
      knowledgeSessionId,
      providerSessionId: input.providerSessionId,
      pid: input.pid,
      mod,
      sha256: classification.sha256,
      loadSequences,
      warnings,
    });
    if (instance === undefined) {
      skipped++;
      continue;
    }
    const instRes = store.recordModuleInstance(instance);
    if (!instRes.ok) {
      skipped++;
      warnings.push(
        `ModuleInstance persistence failed for ${classification.sha256}: ${instRes.error.message}`,
      );
      continue;
    }
    persisted++;
  }
  return { persisted, skipped };
};

export const persistDynamicObservationToStore = (options: {
  readonly store: InvestigationProjectStorePort;
  readonly knowledgeSessionId: string;
  readonly input: DynamicObservationRecordInput;
  readonly loadSequences: Map<string, number>;
  readonly onAddedEvidence?: (
    evidence: Evidence,
    moduleSha256: string | null,
  ) => void;
}): Result<DynamicObservationPersistOutcome, AnalysisError> => {
  const { store, knowledgeSessionId, input, loadSequences, onAddedEvidence } =
    options;
  const warnings: string[] = [];
  const classifications = (input.modules ?? []).map((mod) => ({
    module: mod,
    classification: classifyDynamicModuleIdentity(mod),
  }));
  const assignedModuleSha256 = selectAssignedModuleSha256(classifications);
  const enrichedEvidence = enrichEvidenceProvenance(
    input.evidence,
    input,
    classifications,
  );
  const evRes = store.recordEvidence(
    enrichedEvidence,
    knowledgeSessionId,
    assignedModuleSha256,
  );
  if (!evRes.ok) return evRes;

  let persistedModuleInstances = 0;
  let skippedModuleInstances = 0;
  if (evRes.value === "added") {
    if (onAddedEvidence !== undefined) {
      onAddedEvidence(enrichedEvidence, assignedModuleSha256);
    }
    const counts = persistClassifiedModuleInstances({
      store,
      knowledgeSessionId,
      input,
      classifications,
      loadSequences,
      warnings,
    });
    persistedModuleInstances = counts.persisted;
    skippedModuleInstances = counts.skipped;
  }

  return ok({
    persisted: true,
    disposition: evRes.value,
    evidenceId: enrichedEvidence.evidence_id,
    assignedModuleSha256,
    persistedModuleInstances,
    skippedModuleInstances,
    warnings,
  });
};
