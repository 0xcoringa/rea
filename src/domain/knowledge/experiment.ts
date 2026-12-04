import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { prefixedDigestSchema } from "../digests.js";
import { jsonObjectSchema, type JsonValue } from "../jsonValue.js";

export const EXPERIMENT_PROBE_KINDS = [
  "static_ghidra",
  "dynamic_frida",
  "process_capture",
  "differential_replay",
] as const;

export type ExperimentProbeKind = (typeof EXPERIMENT_PROBE_KINDS)[number];

export const EXPERIMENT_STATUSES = [
  "planned",
  "running",
  "completed",
  "failed",
  "cancelled",
] as const;

export type ExperimentStatus = (typeof EXPERIMENT_STATUSES)[number];

export const experimentRunSchema = z.strictObject({
  experiment_id: prefixedDigestSchema("exp"),
  hypothesis_id: prefixedDigestSchema("hyp"),
  session_id: z.string().min(1),
  probe_kind: z.enum(EXPERIMENT_PROBE_KINDS),
  operation: z.string().min(1),
  parameters: jsonObjectSchema,
  status: z.enum(EXPERIMENT_STATUSES),
  result_evidence_ids: z.array(prefixedDigestSchema("ev")),
  outcome_summary: z.string().nullable(),
  contradiction_detected: z.boolean(),
});

export type ExperimentRun = z.infer<typeof experimentRunSchema>;

/** Create a deterministic experiment run bound to a Hypothesis and session. */
export const createExperimentRun = (input: {
  readonly hypothesis_id: string;
  readonly session_id: string;
  readonly probe_kind: ExperimentProbeKind;
  readonly operation: string;
  readonly parameters: Readonly<Record<string, JsonValue>>;
  readonly status?: ExperimentStatus;
}): ExperimentRun => {
  const identityMaterial = {
    hypothesis_id: input.hypothesis_id,
    session_id: input.session_id,
    probe_kind: input.probe_kind,
    operation: input.operation,
    parameters: input.parameters,
  };
  return experimentRunSchema.parse({
    experiment_id: `exp_${digestCanonicalValue(identityMaterial, "ExperimentRun")}`,
    hypothesis_id: input.hypothesis_id,
    session_id: input.session_id,
    probe_kind: input.probe_kind,
    operation: input.operation,
    parameters: input.parameters,
    status: input.status ?? "planned",
    result_evidence_ids: [],
    outcome_summary: null,
    contradiction_detected: false,
  });
};

/** Record the completion or failure of an ExperimentRun without mutating its identity. */
export const finishExperimentRun = (
  current: ExperimentRun,
  outcome: {
    readonly status: Extract<
      ExperimentStatus,
      "completed" | "failed" | "cancelled"
    >;
    readonly result_evidence_ids: readonly string[];
    readonly outcome_summary: string;
    readonly contradiction_detected: boolean;
  },
): ExperimentRun =>
  experimentRunSchema.parse({
    ...current,
    status: outcome.status,
    result_evidence_ids: [...outcome.result_evidence_ids],
    outcome_summary: outcome.outcome_summary,
    contradiction_detected: outcome.contradiction_detected,
  });
