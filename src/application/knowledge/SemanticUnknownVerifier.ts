import type { Evidence } from "../../domain/evidence.js";
import {
  evaluateSemanticUnknownBinding,
  type SemanticUnknownBinding,
  type UnknownPredicateInput,
} from "../../domain/knowledge/semanticUnknownBinding.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { err, ok, type Result } from "../../domain/result.js";
import { UnknownRegistryError } from "../../domain/unknownRegistryError.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

export interface SemanticUnknownVerificationInput {
  readonly unknownId: string;
  readonly predicate?: UnknownPredicateInput;
  readonly analystAttestation?: {
    readonly rationale: string;
    readonly evidence_ids: readonly string[];
  };
  readonly getUnknownHead: (unknownId: string) => ResidualUnknown | undefined;
  readonly getEvidence: (evidenceId: string) => Evidence | undefined;
  readonly store?: InvestigationProjectStorePort;
}

export interface SemanticUnknownVerificationResult {
  readonly valid: boolean;
  readonly truthVerified: boolean;
  readonly unknown: ResidualUnknown;
  readonly semantic_binding: SemanticUnknownBinding;
}

/**
 * Evaluate `verify_unknown_resolution` deterministically with semantic scope and
 * entity binding. Never returns `truthVerified: true` without `predicate_verified`.
 */
export const verifySemanticUnknownResolution = (
  input: SemanticUnknownVerificationInput,
): Result<SemanticUnknownVerificationResult, UnknownRegistryError> => {
  const storeHead = input.store?.getUnknownHead(input.unknownId);
  const unknown =
    input.getUnknownHead(input.unknownId) ??
    (storeHead?.ok ? storeHead.value : undefined);
  if (unknown === undefined) return err(new UnknownRegistryError("not-found"));

  const projectModulesRes = input.store?.listKnownModuleSha256s?.();
  const projectModuleSha256s =
    projectModulesRes?.ok === true ? projectModulesRes.value : undefined;

  const evidenceMap = {
    get: (evidenceId: string): Evidence | undefined => {
      const mem = input.getEvidence(evidenceId);
      if (mem !== undefined) return mem;
      const persisted = input.store?.getEvidence(evidenceId);
      return persisted?.ok === true ? persisted.value : undefined;
    },
  };

  const binding = evaluateSemanticUnknownBinding({
    unknown,
    evidenceById: evidenceMap,
    ...(input.predicate === undefined ? {} : { predicate: input.predicate }),
    ...(projectModuleSha256s === undefined ? {} : { projectModuleSha256s }),
    ...(input.analystAttestation === undefined
      ? {}
      : { analystAttestation: input.analystAttestation }),
  });

  if (input.store !== undefined) {
    const existingStoreHead = input.store.getUnknownHead(unknown.unknown_id);
    if (
      existingStoreHead.ok &&
      (existingStoreHead.value === undefined ||
        existingStoreHead.value.revision < unknown.revision)
    ) {
      input.store.appendUnknownRevision(unknown, binding);
    }
  }

  return ok({
    valid: binding.valid,
    truthVerified:
      binding.verification_mode === "predicate_verified" &&
      binding.computational_truth_verified,
    unknown: structuredClone(unknown),
    semantic_binding: binding,
  });
};
