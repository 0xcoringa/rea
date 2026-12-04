import { z } from "zod";
import type { Evidence } from "../evidence.js";

/**
 * Epistemic layers separating direct observations and deterministic derivations
 * from human annotations, heuristic inferences, falsifiable hypotheses, and open questions.
 */
export const EPISTEMIC_TIERS = [
  "observed_fact",
  "derived_fact",
  "analyst_annotation",
  "inference",
  "hypothesis",
  "unknown",
] as const;

export type EpistemicTier = (typeof EPISTEMIC_TIERS)[number];

export const epistemicTierSchema = z.enum(EPISTEMIC_TIERS);

/** Strict ordering from highest factual grounding to unresolved uncertainty. */
export const EPISTEMIC_TIER_RANK: Readonly<Record<EpistemicTier, number>> = {
  observed_fact: 6,
  derived_fact: 5,
  analyst_annotation: 4,
  inference: 3,
  hypothesis: 2,
  unknown: 1,
};

/** True when `tier` meets or exceeds the requested epistemic threshold. */
export const meetsMinimumEpistemicTier = (
  tier: EpistemicTier,
  minimum: EpistemicTier,
): boolean => EPISTEMIC_TIER_RANK[tier] >= EPISTEMIC_TIER_RANK[minimum];

/**
 * Only direct observations and deterministic derivations may satisfy
 * computational verification predicates.
 */
export const isComputationallyVerifiableTier = (tier: EpistemicTier): boolean =>
  tier === "observed_fact" || tier === "derived_fact";

/** Derive the epistemic tier of an authenticated Evidence record without upgrading inferences. */
export const epistemicTierForEvidence = (
  evidence: Pick<Evidence, "confidence" | "authority">,
): Extract<EpistemicTier, "observed_fact" | "derived_fact" | "inference"> => {
  if (
    evidence.authority === "analyst-inference" ||
    evidence.confidence === "inferred"
  )
    return "inference";
  if (evidence.confidence === "derived") return "derived_fact";
  return "observed_fact";
};
