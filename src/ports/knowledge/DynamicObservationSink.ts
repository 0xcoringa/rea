import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type { Evidence } from "../../domain/evidence.js";
import type { Result } from "../../domain/result.js";

/**
 * Epistemic classification of a dynamic module's identity:
 * - `verified_loaded_module`: disk file SHA-256 computed AND correspondence to the loaded image proven.
 * - `disk_file_verified_only`: disk file SHA-256 computed (`verified_on_disk`), but correspondence NOT proven.
 * - `declared_unverified`: hash reported by script/provider without verified disk+load proof.
 * - `unknown`: no verifiable hash or correspondence.
 */
export type DynamicModuleIdentityStatus =
  | "verified_loaded_module"
  | "disk_file_verified_only"
  | "declared_unverified"
  | "unknown";

export interface DynamicReportedModule {
  readonly name?: string;
  readonly path?: string;
  readonly base_address: string;
  readonly mapped_size: number;
  /** SHA-256 computed by REA on the regular file on disk (`verified_on_disk`). */
  readonly disk_file_sha256?: string;
  /** Unverified hash reported by a script or provider; never promoted to verified identity. */
  readonly declared_sha256?: string;
  /** Only `"verified"` authorizes binding `disk_file_sha256` to a loaded module. */
  readonly load_correspondence?: "verified" | "unverified";
  readonly is_main_executable?: boolean;
}

export interface DynamicObservationRecordInput {
  readonly evidence: Evidence;
  readonly providerId: "frida" | "gdb" | "rizin";
  readonly providerSessionId: string;
  readonly pid?: number;
  readonly modules?: readonly DynamicReportedModule[];
  readonly isPartial?: boolean;
  readonly capturedAtUtc?: string;
}

export interface DynamicObservationPersistOutcome {
  readonly persisted: boolean;
  readonly disposition?: "added" | "duplicate";
  readonly evidenceId: string;
  readonly assignedModuleSha256: string | null;
  readonly persistedModuleInstances: number;
  readonly skippedModuleInstances: number;
  readonly warnings: readonly string[];
}

/**
 * Opt-in sink forwarding dynamic instrumentation/debugger observations into
 * a scoped Knowledge Engine project without speculative identity attribution.
 */
export interface DynamicObservationSink {
  recordDynamicObservation(
    input: DynamicObservationRecordInput,
  ): Promise<Result<DynamicObservationPersistOutcome, AnalysisError>>;
}
