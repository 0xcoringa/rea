import { serializeCanonicalValue } from "../../domain/canonicalDigest.js";
import type { KnowledgeGap } from "../../domain/intelligence/knowledgeGap.js";
import {
  createHypothesis,
  structuredPredicateSchema,
  type Hypothesis,
  type StructuredPredicate,
} from "../../domain/knowledge/hypothesis.js";
import { normalizeHexAddress } from "../../domain/knowledge/moduleCoordinates.js";
import type { ResidualUnknown } from "../../domain/residualUnknown.js";
import { compareUnicodeCodePoints } from "../../domain/unicodeCodePointOrder.js";
import type { InvestigationProjectStorePort } from "../../ports/InvestigationProjectStorePort.js";

const normalizePredicateBySchema = (
  raw: StructuredPredicate,
): StructuredPredicate => {
  const parsed = structuredPredicateSchema.parse(raw);
  switch (parsed.kind) {
    case "scope_match":
      return parsed;
    case "address_or_rva_observed": {
      const normAddr =
        parsed.address === undefined
          ? undefined
          : normalizeHexAddress(parsed.address);
      const normRva =
        parsed.rva === undefined ? undefined : normalizeHexAddress(parsed.rva);
      return structuredPredicateSchema.parse({
        kind: "address_or_rva_observed",
        ...(parsed.module_sha256 === undefined
          ? {}
          : { module_sha256: parsed.module_sha256 }),
        ...(normAddr?.ok === true ? { address: normAddr.value } : {}),
        ...(normRva?.ok === true ? { rva: normRva.value } : {}),
        ...(parsed.file_offset === undefined
          ? {}
          : { file_offset: parsed.file_offset }),
      });
    }
    case "runtime_call_observed": {
      const normRva = normalizeHexAddress(parsed.rva);
      return structuredPredicateSchema.parse({
        kind: "runtime_call_observed",
        module_sha256: parsed.module_sha256,
        rva: normRva.ok ? normRva.value : parsed.rva,
      });
    }
    case "function_decompiled_or_disassembled":
      return structuredPredicateSchema.parse({
        kind: "function_decompiled_or_disassembled",
        ...(parsed.module_sha256 === undefined
          ? {}
          : { module_sha256: parsed.module_sha256 }),
        target_coordinate: parsed.target_coordinate.trim(),
      });
    case "symbol_or_import_observed":
      return structuredPredicateSchema.parse({
        kind: "symbol_or_import_observed",
        symbol: parsed.symbol.trim(),
        ...(parsed.module_sha256 === undefined
          ? {}
          : { module_sha256: parsed.module_sha256 }),
      });
    case "memory_or_io_effect_observed":
      return structuredPredicateSchema.parse({
        kind: "memory_or_io_effect_observed",
        effect_kind: parsed.effect_kind,
        summary_token: parsed.summary_token.trim(),
      });
    case "differential_check_passed":
      return structuredPredicateSchema.parse({
        kind: "differential_check_passed",
        ...(parsed.target_operation === undefined
          ? {}
          : { target_operation: parsed.target_operation.trim() }),
      });
  }
};

export const canonicalizeStructuredPredicates = (
  predicates: readonly StructuredPredicate[],
): readonly StructuredPredicate[] =>
  predicates.map(normalizePredicateBySchema).sort((a, b) => {
    const kindCmp = compareUnicodeCodePoints(a.kind, b.kind);
    if (kindCmp !== 0) return kindCmp;
    return compareUnicodeCodePoints(
      serializeCanonicalValue(a) ?? "",
      serializeCanonicalValue(b) ?? "",
    );
  });

export const buildCanonicalHypothesisStatement = (input: {
  readonly scopeDigest: string | null;
  readonly linkedUnknownIds: readonly string[];
  readonly predicates: readonly StructuredPredicate[];
}): string => {
  const orderedPredicates = canonicalizeStructuredPredicates(input.predicates);
  const sortedUnknownIds = Array.from(new Set(input.linkedUnknownIds)).sort(
    compareUnicodeCodePoints,
  );
  const scopeLabel = input.scopeDigest ?? "global";
  return `[scope:${scopeLabel}] ${serializeCanonicalValue({
    linked_unknown_ids: sortedUnknownIds,
    predicates: orderedPredicates,
  })}`;
};

const derivePredicateFromUnknown = (
  unknown: ResidualUnknown,
): StructuredPredicate | undefined => {
  for (const probe of unknown.recommended_probes) {
    const coordMatch = /0x[0-9a-fA-F]+/u.exec(unknown.question);
    if (
      probe.operation === "procedure_pseudo_code" ||
      probe.operation === "procedure_assembly" ||
      probe.operation === "analyze_function"
    ) {
      if (coordMatch !== null) {
        const norm = normalizeHexAddress(coordMatch[0]);
        return {
          kind: "function_decompiled_or_disassembled",
          ...(unknown.scope_digest === null
            ? {}
            : { module_sha256: unknown.scope_digest }),
          target_coordinate: norm.ok ? norm.value : coordMatch[0],
        };
      }
    }
    if (probe.operation === "differential_replay") {
      return {
        kind: "differential_check_passed",
        target_operation: probe.operation,
      };
    }
  }
  const hexInQuestion = /0x[0-9a-fA-F]+/u.exec(unknown.question);
  if (hexInQuestion !== null && unknown.scope_digest !== null) {
    const norm = normalizeHexAddress(hexInQuestion[0]);
    if (norm.ok) {
      return {
        kind: "address_or_rva_observed",
        module_sha256: unknown.scope_digest,
        rva: norm.value,
      };
    }
  }
  return undefined;
};

export interface HypothesisSynthesisResult {
  readonly hypotheses: readonly {
    readonly hypothesis: Hypothesis;
    readonly persisted: boolean;
  }[];
  readonly unpersisted_hypothesis_ids: readonly string[];
  readonly warnings: readonly string[];
}

/**
 * Deterministic hypothesis synthesizer creating falsifiable `Hypothesis` records
 * strictly when target, scope, falsifiable predicate, and non-equivalence criteria hold.
 */
export class HypothesisSynthesisService {
  synthesize(input: {
    readonly store?: InvestigationProjectStorePort;
    readonly targetSha256: string;
    readonly unknowns: readonly ResidualUnknown[];
    readonly gaps: readonly KnowledgeGap[];
    readonly existingHypotheses: readonly Hypothesis[];
    readonly sessionId: string;
    readonly nowUtc?: string;
    readonly persistSynthesizedHypotheses?: boolean;
  }): HypothesisSynthesisResult {
    const nowUtc = input.nowUtc ?? new Date().toISOString();
    const persist = input.persistSynthesizedHypotheses ?? true;
    const resultHypotheses: {
      readonly hypothesis: Hypothesis;
      readonly persisted: boolean;
    }[] = input.existingHypotheses.map((h) => ({
      hypothesis: h,
      persisted: true,
    }));
    const knownById = new Set(
      input.existingHypotheses.map((h) => h.hypothesis_id),
    );
    const unpersistedIds: string[] = [];
    const warnings: string[] = [];

    for (const unk of input.unknowns) {
      if (unk.status === "resolved") continue;
      const predicate = derivePredicateFromUnknown(unk);
      if (predicate === undefined) continue;

      const orderedPredicates = canonicalizeStructuredPredicates([predicate]);
      const statement = buildCanonicalHypothesisStatement({
        scopeDigest: unk.scope_digest,
        linkedUnknownIds: [unk.unknown_id],
        predicates: orderedPredicates,
      });

      const created = createHypothesis({
        target_sha256: input.targetSha256,
        module_sha256: unk.scope_digest,
        statement,
        structured_predicates: [...orderedPredicates],
        supporting_evidence_ids: unk.supporting_evidence_ids,
        linked_unknown_ids: [unk.unknown_id],
        session_id: input.sessionId,
        changed_by: "agent",
        reason: `Synthesized deterministically from unknown '${unk.unknown_id}'`,
        recorded_at_utc: nowUtc,
      });

      if (knownById.has(created.hypothesis.hypothesis_id)) continue;
      if (input.store !== undefined) {
        const existingInStore = input.store.getHypothesis(
          created.hypothesis.hypothesis_id,
        );
        if (existingInStore.ok && existingInStore.value !== undefined) {
          knownById.add(existingInStore.value.hypothesis_id);
          continue;
        }
      }

      let isPersisted = false;
      if (persist && input.store !== undefined) {
        const saved = input.store.saveHypothesisRevision(
          created.hypothesis,
          created.revision,
        );
        if (!saved.ok) {
          warnings.push(
            `hypothesis_synthesis_persist_failed(${created.hypothesis.hypothesis_id}): ${saved.error.message}`,
          );
          unpersistedIds.push(created.hypothesis.hypothesis_id);
        } else {
          isPersisted = true;
        }
      } else if (!persist) {
        unpersistedIds.push(created.hypothesis.hypothesis_id);
      }

      knownById.add(created.hypothesis.hypothesis_id);
      resultHypotheses.push({
        hypothesis: created.hypothesis,
        persisted: isPersisted,
      });
    }

    return {
      hypotheses: resultHypotheses,
      unpersisted_hypothesis_ids: unpersistedIds,
      warnings,
    };
  }
}
