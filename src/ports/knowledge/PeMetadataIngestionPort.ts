import type { BinaryTarget } from "../../domain/binaryTargetTypes.js";
import type { Evidence } from "../../domain/evidence.js";
import type { ModuleIdentity } from "../../domain/knowledge/moduleCoordinates.js";

export interface PeMetadataIngestionRequest {
  readonly target: BinaryTarget;
  readonly includeModuleIdentity: boolean;
  readonly includeImports: boolean;
  readonly includeExports: boolean;
  readonly signal?: AbortSignal;
}

export interface PeMetadataIngestionOutcome {
  readonly moduleIdentity?: ModuleIdentity;
  readonly evidence: readonly Evidence[];
  readonly warnings: readonly string[];
}

/**
 * Port for extracting observed PE layout, import, and export metadata
 * for a verified PE `BinaryTarget` into the Knowledge Engine.
 */
export interface PeMetadataIngestionPort {
  ingestPeMetadata(
    request: PeMetadataIngestionRequest,
  ): Promise<PeMetadataIngestionOutcome>;
}
