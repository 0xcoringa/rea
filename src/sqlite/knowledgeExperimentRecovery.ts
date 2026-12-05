import type { DatabaseSync } from "node:sqlite";
import { digestCanonicalValue } from "../domain/canonicalDigest.js";
import {
  experimentRunSchema,
  type ExperimentRun,
} from "../domain/knowledge/experiment.js";
import {
  hypothesisRevisionSchema,
  hypothesisSchema,
  type Hypothesis,
  type HypothesisRevision,
} from "../domain/knowledge/hypothesis.js";
import {
  createKnowledgeGraphEdgeId,
  createKnowledgeGraphNodeId,
} from "../domain/knowledge/knowledgeGraph.js";
import { projectExperimentToGraphWithWriter } from "./knowledgeExperimentGraph.js";
import { writeGraphProjectionInTx } from "./knowledgeGraphProjection.js";
import { saveExperimentInDb } from "./knowledgeStoreMutations.js";
import { saveHypothesisRevisionInTx } from "./knowledgeStoreQueries.js";

export interface AuxiliaryHypothesisInput {
  readonly hypothesis: Hypothesis;
  readonly revision: HypothesisRevision;
}

const verifyGraphProjectionMatches = (
  db: DatabaseSync,
  experiment: ExperimentRun,
): boolean => {
  const metaRow = db
    .prepare("SELECT graph_revision FROM project_meta WHERE id = 1")
    .get() as { readonly graph_revision: number } | undefined;
  if (metaRow === undefined || metaRow.graph_revision < 1) return false;

  const expNodeId = createKnowledgeGraphNodeId(
    "Experiment",
    experiment.experiment_id,
  );
  const hypNodeId = createKnowledgeGraphNodeId(
    "Hypothesis",
    experiment.hypothesis_id,
  );
  const expNodeRow = db
    .prepare(
      "SELECT node_type, canonical_json FROM graph_nodes WHERE node_id = ?",
    )
    .get(expNodeId) as
    | { readonly node_type: string; readonly canonical_json: string }
    | undefined;
  if (expNodeRow === undefined || expNodeRow.node_type !== "Experiment") {
    return false;
  }
  const parsedNode = JSON.parse(expNodeRow.canonical_json) as {
    readonly attributes?: {
      readonly experiment_id?: string;
      readonly hypothesis_id?: string;
      readonly status?: string;
    };
  };
  if (
    parsedNode.attributes?.experiment_id !== experiment.experiment_id ||
    parsedNode.attributes?.hypothesis_id !== experiment.hypothesis_id ||
    parsedNode.attributes?.status !== experiment.status
  ) {
    return false;
  }

  const hypNodeRow = db
    .prepare("SELECT node_type FROM graph_nodes WHERE node_id = ?")
    .get(hypNodeId) as { readonly node_type: string } | undefined;
  if (hypNodeRow === undefined || hypNodeRow.node_type !== "Hypothesis") {
    return false;
  }

  const edgeId = createKnowledgeGraphEdgeId({
    source_node_id: expNodeId,
    target_node_id: hypNodeId,
    edge_type: "tests",
    epistemic_tier: "hypothesis",
  });
  const edgeRow = db
    .prepare(
      "SELECT source_node_id, target_node_id, edge_type FROM graph_edges WHERE edge_id = ?",
    )
    .get(edgeId) as
    | {
        readonly source_node_id: string;
        readonly target_node_id: string;
        readonly edge_type: string;
      }
    | undefined;
  return (
    edgeRow !== undefined &&
    edgeRow.source_node_id === expNodeId &&
    edgeRow.target_node_id === hypNodeId &&
    edgeRow.edge_type === "tests"
  );
};

const verifyExistingHypothesisMatches = (
  db: DatabaseSync,
  auxiliary: AuxiliaryHypothesisInput,
): "exact_match" | "missing" => {
  const hypRow = db
    .prepare("SELECT canonical_json FROM hypotheses WHERE hypothesis_id = ?")
    .get(auxiliary.hypothesis.hypothesis_id) as
    | { readonly canonical_json: string }
    | undefined;
  if (hypRow === undefined) return "missing";
  const existingHyp = hypothesisSchema.parse(JSON.parse(hypRow.canonical_json));
  if (
    digestCanonicalValue(existingHyp, "Hypothesis") !==
    digestCanonicalValue(auxiliary.hypothesis, "Hypothesis")
  ) {
    throw new Error(
      `canonical_state_conflict: existing hypothesis '${auxiliary.hypothesis.hypothesis_id}' has divergent or newer canonical content`,
    );
  }
  const revRow = db
    .prepare(
      "SELECT canonical_json FROM hypothesis_revisions WHERE hypothesis_id = ? AND revision = ?",
    )
    .get(auxiliary.hypothesis.hypothesis_id, auxiliary.revision.revision) as
    | { readonly canonical_json: string }
    | undefined;
  if (revRow === undefined) {
    throw new Error(
      `canonical_state_conflict: hypothesis '${auxiliary.hypothesis.hypothesis_id}' exists without expected revision ${String(auxiliary.revision.revision)}`,
    );
  }
  const existingRev = hypothesisRevisionSchema.parse(
    JSON.parse(revRow.canonical_json),
  );
  if (
    digestCanonicalValue(existingRev, "HypothesisRevision") !==
    digestCanonicalValue(auxiliary.revision, "HypothesisRevision")
  ) {
    throw new Error(
      `canonical_state_conflict: hypothesis '${auxiliary.hypothesis.hypothesis_id}' revision ${String(auxiliary.revision.revision)} has divergent canonical content`,
    );
  }
  return "exact_match";
};

/**
 * Atomic persistence & indeterminate-COMMIT recovery for a planned experiment
 * and optional auxiliary hypothesis.
 * Strict order: (1) read -> (2) validate canonical identity -> (3) validate
 * state & graph projections -> (4) write in single transaction.
 */
export const savePlannedExperimentWithHypothesisInTx = (
  db: DatabaseSync,
  experiment: ExperimentRun,
  auxiliaryHypothesis?: AuxiliaryHypothesisInput,
): void => {
  const validatedExp = experimentRunSchema.parse(experiment);
  if (validatedExp.status !== "planned") {
    throw new Error(
      `savePlannedExperimentWithHypothesis requires status='planned', got '${validatedExp.status}'`,
    );
  }
  const validatedAux =
    auxiliaryHypothesis === undefined
      ? undefined
      : {
          hypothesis: hypothesisSchema.parse(auxiliaryHypothesis.hypothesis),
          revision: hypothesisRevisionSchema.parse(
            auxiliaryHypothesis.revision,
          ),
        };
  if (validatedAux !== undefined) {
    if (
      validatedAux.hypothesis.hypothesis_id !== validatedExp.hypothesis_id ||
      validatedAux.revision.hypothesis_id !== validatedExp.hypothesis_id
    ) {
      throw new Error(
        `auxiliary hypothesis '${validatedAux.hypothesis.hypothesis_id}' does not match experiment.hypothesis_id '${validatedExp.hypothesis_id}'`,
      );
    }
  }

  // (1) Read current state
  const existingExpRow = db
    .prepare("SELECT canonical_json FROM experiments WHERE experiment_id = ?")
    .get(validatedExp.experiment_id) as
    | { readonly canonical_json: string }
    | undefined;

  if (existingExpRow !== undefined) {
    // (2) Validate canonical identity & state
    const existingExp = experimentRunSchema.parse(
      JSON.parse(existingExpRow.canonical_json),
    );
    if (existingExp.status !== "planned") {
      throw new Error(
        `canonical_state_conflict: experiment '${validatedExp.experiment_id}' already advanced to '${existingExp.status}'`,
      );
    }
    if (
      digestCanonicalValue(existingExp, "ExperimentRun") !==
      digestCanonicalValue(validatedExp, "ExperimentRun")
    ) {
      throw new Error(
        `canonical_state_conflict: experiment '${validatedExp.experiment_id}' has divergent canonical content`,
      );
    }
    if (validatedAux !== undefined) {
      const hypMatch = verifyExistingHypothesisMatches(db, validatedAux);
      if (hypMatch === "missing") {
        throw new Error(
          `canonical_state_conflict: experiment '${validatedExp.experiment_id}' exists without auxiliary hypothesis '${validatedAux.hypothesis.hypothesis_id}'`,
        );
      }
    }
    // (3) Validate graph projections & graph_revision
    if (verifyGraphProjectionMatches(db, validatedExp)) {
      return;
    }
    // Repair incomplete graph projection idempotently inside transaction
    projectExperimentToGraphWithWriter(
      db,
      validatedExp,
      writeGraphProjectionInTx,
    );
    return;
  }

  // (4) Write in single transaction
  if (validatedAux !== undefined) {
    const hypState = verifyExistingHypothesisMatches(db, validatedAux);
    if (hypState === "missing") {
      saveHypothesisRevisionInTx(
        db,
        validatedAux.hypothesis,
        validatedAux.revision,
      );
    }
  } else {
    const hypExists = db
      .prepare("SELECT 1 FROM hypotheses WHERE hypothesis_id = ?")
      .get(validatedExp.hypothesis_id);
    if (hypExists === undefined) {
      throw new Error(
        `missing_hypothesis: cannot persist planned experiment '${validatedExp.experiment_id}' for unknown hypothesis '${validatedExp.hypothesis_id}'`,
      );
    }
  }
  saveExperimentInDb(db, validatedExp);
};
