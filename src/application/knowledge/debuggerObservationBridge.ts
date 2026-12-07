import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type { Evidence } from "../../domain/evidence.js";
import { recognizeEvidence } from "../../domain/evidenceValidation.js";
import type { Result } from "../../domain/result.js";
import { errorMessage } from "../../kernel/errorMessage.js";
import { isRecord } from "../../kernel/isRecord.js";
import type { DynamicObservationSink } from "../../ports/knowledge/DynamicObservationSink.js";

/** Minimal logger surface for non-fatal knowledge persistence warnings. */
export interface DebuggerObservationLogger {
  warn(object: unknown, message?: string): void;
}

/** Shape of a successful debugger command execution carrying Evidence. */
export interface DebuggerCommandExecutionLike {
  readonly result: {
    readonly completion_status?: "complete" | "unknown";
    readonly output_truncated?: boolean;
    readonly pid?: number;
  };
  readonly evidence: Evidence;
}

/** Inputs for persisting a GDB or Rizin command observation. */
export interface PersistDebuggerObservationInput {
  readonly sink?: (() => DynamicObservationSink | undefined) | undefined;
  readonly providerId: "gdb" | "rizin";
  readonly sessionId: string;
  readonly executed: Result<DebuggerCommandExecutionLike, AnalysisError>;
  readonly pid?: number | undefined;
  readonly logger?: DebuggerObservationLogger | undefined;
}

const isPositiveSafeInteger = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

const extractValidPid = (
  explicitPid: number | undefined,
  executedResult: DebuggerCommandExecutionLike["result"] | undefined,
  evidence: Evidence,
): number | undefined => {
  if (isPositiveSafeInteger(explicitPid)) return explicitPid;
  if (executedResult !== undefined && isPositiveSafeInteger(executedResult.pid))
    return executedResult.pid;
  if (
    isRecord(evidence.normalized_result) &&
    isPositiveSafeInteger(evidence.normalized_result.pid)
  )
    return evidence.normalized_result.pid;
  return undefined;
};

const isPartialExecution = (
  executedResult: DebuggerCommandExecutionLike["result"],
  evidence: Evidence,
): boolean => {
  if (
    executedResult.output_truncated === true ||
    executedResult.completion_status === "unknown"
  ) {
    return true;
  }
  if (isRecord(evidence.normalized_result)) {
    return (
      evidence.normalized_result.output_truncated === true ||
      evidence.normalized_result.completion_status === "unknown"
    );
  }
  return false;
};

const extractObservationFromExecution = (
  input: PersistDebuggerObservationInput,
): { readonly evidence: Evidence; readonly isPartial: boolean } | undefined => {
  if (input.executed.ok) {
    const { evidence, result } = input.executed.value;
    return {
      evidence,
      isPartial: isPartialExecution(result, evidence),
    };
  }
  const partial = input.executed.error.partialObservation;
  if (partial === undefined) return undefined;
  const recognized = recognizeEvidence(partial);
  if (!recognized.ok) {
    input.logger?.warn(
      {
        providerId: input.providerId,
        sessionId: input.sessionId,
        error: recognized.error.message,
      },
      "Skipped persisting partial debugger observation that failed Evidence recognition",
    );
    return undefined;
  }
  if (recognized.value === undefined) return undefined;
  return {
    evidence: recognized.value,
    isPartial: true,
  };
};

/**
 * Persist a debugger command's Evidence (complete, truncated, timeout, or
 * partialObservation) to the scoped `DynamicObservationSink` without creating
 * synthetic modules or mutating the original debugger result.
 */
export const persistDebuggerObservation = async (
  input: PersistDebuggerObservationInput,
): Promise<void> => {
  const sink = input.sink?.();
  if (sink === undefined) return;

  const observation = extractObservationFromExecution(input);
  if (observation === undefined) return;

  const pid = extractValidPid(
    input.pid,
    input.executed.ok ? input.executed.value.result : undefined,
    observation.evidence,
  );

  try {
    const persisted = await sink.recordDynamicObservation({
      evidence: observation.evidence,
      providerId: input.providerId,
      providerSessionId: input.sessionId,
      ...(pid === undefined ? {} : { pid }),
      modules: [],
      isPartial: observation.isPartial,
    });
    if (!persisted.ok) {
      input.logger?.warn(
        {
          providerId: input.providerId,
          sessionId: input.sessionId,
          error: persisted.error.message,
        },
        "Failed to persist debugger observation to knowledge store",
      );
    }
  } catch (cause) {
    input.logger?.warn(
      {
        providerId: input.providerId,
        sessionId: input.sessionId,
        error: errorMessage(cause),
      },
      "Unexpected error persisting debugger observation to knowledge store",
    );
  }
};
