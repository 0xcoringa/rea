import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import type { JsonValue } from "../../domain/jsonValue.js";
import {
  createPortableAnnotation,
  updatePortableAnnotation,
  type PortableAnnotation,
  type PortableAnnotationKind,
} from "../../domain/knowledge/portableAnnotation.js";
import { err, ok, type Result } from "../../domain/result.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

export interface AnnotateModuleLocationInput {
  readonly module_sha256: string;
  readonly rva: string;
  readonly kind: PortableAnnotationKind;
  readonly payload: Readonly<Record<string, JsonValue>>;
  readonly source_evidence_ids: readonly string[];
  readonly session_id: string;
  readonly existing_annotation_id?: string;
  readonly reason?: string;
  readonly nowUtc?: string;
}

/**
 * Manage `PortableAnnotation` revisions (`epistemic_tier: "analyst_annotation"`)
 * without mutating read-only Ghidra Windows P0 databases or promoting annotations to facts.
 */
export const annotateModuleLocation = (
  store: InvestigationProjectStorePort,
  input: AnnotateModuleLocationInput,
): Result<PortableAnnotation, AnalysisError> => {
  const nowUtc = input.nowUtc ?? new Date().toISOString();
  if (input.existing_annotation_id !== undefined) {
    const existingList = store.listPortableAnnotations({
      module_sha256: input.module_sha256,
      rva: input.rva,
      kind: input.kind,
    });
    if (!existingList.ok) return existingList;
    const current = existingList.value.find(
      (a) => a.annotation_id === input.existing_annotation_id,
    );
    if (current === undefined) {
      return err(
        new AnalysisInputError("annotate_module_location", undefined, [
          {
            path: ["existing_annotation_id"],
            reason: "invalid_value",
            message: `Portable annotation '${input.existing_annotation_id}' not found`,
          },
        ]),
      );
    }
    const updated = updatePortableAnnotation(current, {
      payload: input.payload,
      session_id: input.session_id,
      updated_at_utc: nowUtc,
      reason: input.reason ?? "Updated portable annotation",
      source_evidence_ids: input.source_evidence_ids,
    });
    const saved = store.savePortableAnnotationRevision(
      updated.annotation,
      updated.revision,
    );
    return saved.ok ? ok(updated.annotation) : saved;
  }

  const created = createPortableAnnotation({
    module_sha256: input.module_sha256,
    rva: input.rva,
    kind: input.kind,
    payload: input.payload,
    source_evidence_ids: input.source_evidence_ids,
    session_id: input.session_id,
    updated_at_utc: nowUtc,
  });
  const saved = store.savePortableAnnotationRevision(
    created.annotation,
    created.revision,
  );
  return saved.ok ? ok(created.annotation) : saved;
};
