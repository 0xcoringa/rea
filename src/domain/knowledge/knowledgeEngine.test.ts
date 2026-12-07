import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { createEvidence, type Evidence } from "../evidence.js";
import { createEvidenceBundle } from "../evidenceBundle.js";
import {
  createResidualUnknown,
  updateResidualUnknown,
} from "../residualUnknown.js";
import {
  epistemicTierForEvidence,
  isComputationallyVerifiableTier,
  meetsMinimumEpistemicTier,
} from "./epistemicTier.js";
import { createExperimentRun, finishExperimentRun } from "./experiment.js";
import { createHypothesis, updateHypothesis } from "./hypothesis.js";
import {
  createKnowledgeGraphEdgeId,
  createKnowledgeGraphNodeId,
  filterGraphByMinimumTier,
} from "./knowledgeGraph.js";
import {
  createModuleInstance,
  rvaToFileOffset,
  rvaToStaticVa,
  runtimeVaToRva,
} from "./moduleCoordinates.js";
import {
  createPortableAnnotation,
  updatePortableAnnotation,
} from "./portableAnnotation.js";
import { createProjectArchive, parseProjectArchive } from "./projectArchive.js";
import { evaluateSemanticUnknownBinding } from "./semanticUnknownBinding.js";
import {
  createStaticProjectionCacheKey,
  staticProjectionCacheKeyDigest,
} from "./staticProjectionCacheKey.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const EXE_SHA = sha("app.exe");
const DLL_SHA = sha("helper.dll");
const OTHER_EXE_SHA = sha("other.exe");
const PROFILE_DIGEST = sha("profile-v1");

const makeEvidence = (overrides: {
  readonly targetSha256?: string;
  readonly operation?: string;
  readonly parameters?: Record<string, string>;
  readonly normalized_result?: string;
  readonly confidence?: "observed" | "derived" | "inferred";
  readonly authority?:
    | "shipped-artifact"
    | "controlled-replay"
    | "historical-reference"
    | "external-service"
    | "analyst-inference";
  readonly locations?: readonly {
    readonly kind: "address";
    readonly address: string;
  }[];
}): Evidence =>
  createEvidence(
    {
      format: "pe",
      architecture: "x86_64",
      sha256: overrides.targetSha256 ?? EXE_SHA,
      path: "C:\\fixtures\\app.exe",
    },
    { id: "ghidra", name: "Ghidra", version: "12.2" },
    {
      predicateType: "rea.analysis",
      operation: overrides.operation ?? "procedure_pseudo_code",
      parameters: overrides.parameters ?? { procedure: "0x140001010" },
      rawResult: null,
      result:
        overrides.normalized_result ??
        "undefined8 FUN_140001010(void) { return 0x2a; }",
      confidence: overrides.confidence ?? "observed",
      authority: overrides.authority ?? "shipped-artifact",
      environment: null,
      limitations: [],
      locations: overrides.locations ?? [
        { kind: "address", address: "0x140001010" },
      ],
      evidenceLinks: [],
    },
  );

it("enforces epistemic tier ordering and never promotes annotations or inferences", () => {
  expect(isComputationallyVerifiableTier("observed_fact")).toBe(true);
  expect(isComputationallyVerifiableTier("derived_fact")).toBe(true);
  expect(isComputationallyVerifiableTier("analyst_annotation")).toBe(false);
  expect(isComputationallyVerifiableTier("inference")).toBe(false);
  expect(isComputationallyVerifiableTier("hypothesis")).toBe(false);
  expect(isComputationallyVerifiableTier("unknown")).toBe(false);

  expect(meetsMinimumEpistemicTier("observed_fact", "derived_fact")).toBe(true);
  expect(meetsMinimumEpistemicTier("analyst_annotation", "derived_fact")).toBe(
    false,
  );

  const inferred = makeEvidence({
    confidence: "inferred",
    authority: "analyst-inference",
  });
  expect(epistemicTierForEvidence(inferred)).toBe("inference");

  const derived = makeEvidence({ confidence: "derived" });
  expect(epistemicTierForEvidence(derived)).toBe("derived_fact");
});

it("separates module identity from ASLR runtime instances and converts VA, RVA, and file offset", () => {
  const inst = createModuleInstance({
    module_sha256: DLL_SHA,
    session_id: "sess-1",
    pid: 4242,
    base_address: "0x7FFAE1B80000",
    mapped_size: 0x3000,
    load_sequence: 2,
  });
  expect(inst.ok).toBe(true);
  if (!inst.ok) return;
  expect(inst.value.base_address).toBe("0x7ffae1b80000");

  const rva = runtimeVaToRva("0x7ffae1b81050", inst.value);
  expect(rva).toEqual({
    ok: true,
    value: {
      rva: "0x1050",
      rva_offset: 0x1050n,
      module_sha256: DLL_SHA,
      instance_id: inst.value.instance_id,
    },
  });

  expect(runtimeVaToRva("0x7ffae1b90000", inst.value)).toEqual({
    ok: false,
    error: "out_of_module_bounds",
  });

  expect(rvaToStaticVa("0x1050", "0x180000000")).toEqual({
    ok: true,
    value: "0x180001050",
  });

  const sections = [
    {
      name: ".text",
      virtual_address: "0x1000",
      virtual_size: 0x1000,
      pointer_to_raw_data: 0x200,
      size_of_raw_data: 0x200,
    },
    {
      name: ".bss",
      virtual_address: "0x2000",
      virtual_size: 0x1000,
      pointer_to_raw_data: 0,
      size_of_raw_data: 0,
    },
  ];
  expect(rvaToFileOffset("0x1050", sections)).toEqual({
    ok: true,
    value: { status: "mapped", file_offset: 0x250, section_name: ".text" },
  });
  expect(rvaToFileOffset("0x2010", sections)).toEqual({
    ok: true,
    value: { status: "unmapped", reason: "no_file_backing" },
  });
  expect(rvaToFileOffset("0x5000", sections)).toEqual({
    ok: true,
    value: { status: "unmapped", reason: "outside_sections" },
  });
});

it("invalidates static projection cache keys across engine version, profile, parameters, or format version", () => {
  const base = createStaticProjectionCacheKey({
    module_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    engine_version: "12.2",
    profile_digest: PROFILE_DIGEST,
    operation: "analyze_function",
    parameters: { procedure: "0x140001010" },
    result_format_version: 1,
  });
  const bumpedEngine = createStaticProjectionCacheKey({
    module_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    engine_version: "12.3",
    profile_digest: PROFILE_DIGEST,
    operation: "analyze_function",
    parameters: { procedure: "0x140001010" },
    result_format_version: 1,
  });
  const bumpedFormat = createStaticProjectionCacheKey({
    module_sha256: EXE_SHA,
    provider_id: "ghidra",
    provider_version: "12.2",
    engine_version: "12.2",
    profile_digest: PROFILE_DIGEST,
    operation: "analyze_function",
    parameters: { procedure: "0x140001010" },
    result_format_version: 2,
  });

  expect(staticProjectionCacheKeyDigest(base)).not.toBe(
    staticProjectionCacheKeyDigest(bumpedEngine),
  );
  expect(staticProjectionCacheKeyDigest(base)).not.toBe(
    staticProjectionCacheKeyDigest(bumpedFormat),
  );
});

it("tracks immutable revisions for hypotheses, experiments, and portable annotations", () => {
  const ev = makeEvidence({});
  const { hypothesis: h1, revision: hr1 } = createHypothesis({
    target_sha256: EXE_SHA,
    module_sha256: DLL_SHA,
    statement: "FUN_140001010 returns constant 42",
    structured_predicates: [
      {
        kind: "function_decompiled_or_disassembled",
        target_coordinate: "0x140001010",
      },
    ],
    supporting_evidence_ids: [ev.evidence_id],
    session_id: "sess-1",
    recorded_at_utc: "2026-12-04T15:00:00Z",
  });
  expect(h1.revision).toBe(1);
  expect(hr1.previous_revision_digest).toBeNull();

  const { hypothesis: h2, revision: hr2 } = updateHypothesis(h1, {
    status: "supported",
    session_id: "sess-1",
    changed_by: "agent",
    reason: "Decompilation confirmed return 0x2a",
    mutation_evidence_ids: [ev.evidence_id],
    recorded_at_utc: "2026-12-04T15:01:00Z",
  });
  expect(h2.revision).toBe(2);
  expect(h2.previous_revision_digest).toBe(h1.revision_digest);
  expect(hr2.status).toBe("supported");

  const exp = finishExperimentRun(
    createExperimentRun({
      hypothesis_id: h1.hypothesis_id,
      session_id: "sess-1",
      probe_kind: "static_ghidra",
      operation: "procedure_pseudo_code",
      parameters: { procedure: "0x140001010" },
    }),
    {
      status: "completed",
      result_evidence_ids: [ev.evidence_id],
      outcome_summary: "Observed return 0x2a",
      contradiction_detected: false,
    },
  );
  expect(exp.status).toBe("completed");
  expect(exp.result_evidence_ids).toEqual([ev.evidence_id]);

  const { annotation: ann1 } = createPortableAnnotation({
    module_sha256: DLL_SHA,
    rva: "0x1010",
    kind: "function_name",
    payload: { name: "get_answer" },
    source_evidence_ids: [ev.evidence_id],
    session_id: "sess-1",
    updated_at_utc: "2026-12-04T15:02:00Z",
  });
  expect(ann1.epistemic_tier).toBe("analyst_annotation");

  const { annotation: ann2 } = updatePortableAnnotation(ann1, {
    payload: { name: "get_magic_answer" },
    session_id: "sess-1",
    updated_at_utc: "2026-12-04T15:03:00Z",
    reason: "Refined naming after caller inspection",
  });
  expect(ann2.revision).toBe(2);
  expect(ann2.previous_revision_digest).toBe(ann1.revision_digest);
  expect(ann2.epistemic_tier).toBe("analyst_annotation");
});

it("filters knowledge graph queries by minimum epistemic tier without leaking hypotheses", () => {
  const fnNode = {
    node_id: createKnowledgeGraphNodeId("Function", `${EXE_SHA}:0x1010`),
    node_type: "Function" as const,
    module_sha256: EXE_SHA,
    rva_or_offset: "0x1010",
    label: "FUN_140001010",
    epistemic_tier: "observed_fact" as const,
    attributes: {},
    provenance_evidence_ids: [],
  };
  const hypNode = {
    node_id: createKnowledgeGraphNodeId("Hypothesis", "hyp-1"),
    node_type: "Hypothesis" as const,
    module_sha256: EXE_SHA,
    rva_or_offset: null,
    label: "Returns magic constant",
    epistemic_tier: "hypothesis" as const,
    attributes: {},
    provenance_evidence_ids: [],
  };
  const edge = {
    edge_id: createKnowledgeGraphEdgeId({
      source_node_id: hypNode.node_id,
      target_node_id: fnNode.node_id,
      edge_type: "supports",
      epistemic_tier: "hypothesis",
    }),
    source_node_id: hypNode.node_id,
    target_node_id: fnNode.node_id,
    edge_type: "supports" as const,
    epistemic_tier: "hypothesis" as const,
    confidence: "inferred" as const,
    weight_or_count: 1,
    provenance_evidence_ids: [],
    session_id: "sess-1",
  };

  const factualOnly = filterGraphByMinimumTier(
    [fnNode, hypNode],
    [edge],
    "derived_fact",
  );
  expect(factualOnly.nodes).toEqual([fnNode]);
  expect(factualOnly.edges).toEqual([]);
});

const makeResolvedUnknown = (
  question: string,
  targetSha256: string,
  evidenceId: string,
) => {
  const open = createResidualUnknown(
    {
      question,
      domain: "native",
      severity: "medium",
      supporting_evidence_ids: [],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
    },
    evidenceId,
    targetSha256,
  );
  return updateResidualUnknown(
    open,
    {
      unknown_id: open.unknown_id,
      expected_revision: 1,
      status: "resolved",
      severity: "medium",
      supporting_evidence_ids: [evidenceId],
      contradicting_evidence_ids: [],
      required_authority: "shipped-artifact",
      required_confidence: "observed",
      required_environment: null,
      recommended_probes: [],
      relationships: [],
      resolution: {
        disposition: "verified",
        rationale: "Verified against observation",
        evidence_ids: [evidenceId],
      },
    },
    evidenceId,
  );
};

it("evaluates semantic unknown bindings deterministically and stays fail-closed on unsupported predicates", () => {
  const ev = makeEvidence({});
  const wrongTargetEv = makeEvidence({ targetSha256: OTHER_EXE_SHA });
  const unknown = makeResolvedUnknown(
    "What does 0x140001010 return?",
    EXE_SHA,
    ev.evidence_id,
  );

  const verified = evaluateSemanticUnknownBinding({
    unknown,
    evidenceById: new Map([[ev.evidence_id, ev]]),
    predicate: {
      kind: "function_decompiled_or_disassembled",
      target_coordinate: "0x140001010",
    },
  });
  expect(verified.valid).toBe(true);
  expect(verified.computational_truth_verified).toBe(true);
  expect(verified.semantic_binding_status).toBe("verified_match");

  const attestedOnly = evaluateSemanticUnknownBinding({
    unknown,
    evidenceById: new Map([[ev.evidence_id, ev]]),
  });
  expect(attestedOnly.valid).toBe(true);
  expect(attestedOnly.verification_mode).toBe("analyst_attested_with_evidence");
  expect(attestedOnly.computational_truth_verified).toBe(false);
  expect(attestedOnly.semantic_binding_status).toBe(
    "attested_unverified_predicate",
  );

  const unsupported = evaluateSemanticUnknownBinding({
    unknown,
    evidenceById: new Map([[ev.evidence_id, ev]]),
    predicate: { kind: "free_form_guess", text: "looks like crypto" },
  });
  expect(unsupported.computational_truth_verified).toBe(false);
  expect(unsupported.semantic_binding_status).toBe("unsupported_predicate");

  const wrongScopeUnknown = makeResolvedUnknown(
    "Cross-target check",
    EXE_SHA,
    wrongTargetEv.evidence_id,
  );
  const scopeMismatch = evaluateSemanticUnknownBinding({
    unknown: wrongScopeUnknown,
    evidenceById: new Map([[wrongTargetEv.evidence_id, wrongTargetEv]]),
    predicate: {
      kind: "function_decompiled_or_disassembled",
      target_coordinate: "0x140001010",
    },
  });
  expect(scopeMismatch.valid).toBe(false);
  expect(scopeMismatch.computational_truth_verified).toBe(false);
  expect(scopeMismatch.semantic_binding_status).toBe("scope_mismatch");
});

it("treats resolved out-of-scope and withdrawn without contradictions as valid with truthVerified=false, while rejecting contradictions and unbacked verified dispositions", () => {
  const ev = makeEvidence({});
  const makeDispositionUnknown = (
    question: string,
    disposition: "out-of-scope" | "withdrawn",
    contradictingIds: readonly string[] = [],
  ) => {
    const open = createResidualUnknown(
      {
        question,
        domain: "native",
        severity: "medium",
        supporting_evidence_ids: [],
        contradicting_evidence_ids: [],
        required_authority: "shipped-artifact",
        required_confidence: "observed",
        required_environment: null,
        recommended_probes: [],
        relationships: [],
      },
      ev.evidence_id,
      EXE_SHA,
    );
    return updateResidualUnknown(
      open,
      {
        unknown_id: open.unknown_id,
        expected_revision: 1,
        status: "resolved",
        severity: "medium",
        supporting_evidence_ids: [],
        contradicting_evidence_ids: [...contradictingIds],
        required_authority: "shipped-artifact",
        required_confidence: "observed",
        required_environment: null,
        recommended_probes: [],
        relationships: [],
        resolution: {
          disposition,
          rationale: `Disposition ${disposition} explicitly recorded.`,
          evidence_ids: [],
        },
      },
      ev.evidence_id,
    );
  };

  for (const disposition of ["out-of-scope", "withdrawn"] as const) {
    const clean = makeDispositionUnknown(`Clean ${disposition}`, disposition);
    const cleanBinding = evaluateSemanticUnknownBinding({
      unknown: clean,
      evidenceById: new Map(),
    });
    expect(cleanBinding.valid).toBe(true);
    expect(cleanBinding.computational_truth_verified).toBe(false);

    const contradicted = makeDispositionUnknown(
      `Contradicted ${disposition}`,
      disposition,
      [ev.evidence_id],
    );
    const contradictedBinding = evaluateSemanticUnknownBinding({
      unknown: contradicted,
      evidenceById: new Map(),
    });
    expect(contradictedBinding.valid).toBe(false);
    expect(contradictedBinding.computational_truth_verified).toBe(false);
    expect(contradictedBinding.semantic_binding_status).toBe(
      "predicate_failed",
    );
  }

  const verifiedMissingEvidence = makeResolvedUnknown(
    "Verified disposition missing evidence lookup",
    EXE_SHA,
    ev.evidence_id,
  );
  const missingBinding = evaluateSemanticUnknownBinding({
    unknown: verifiedMissingEvidence,
    evidenceById: new Map(),
  });
  expect(missingBinding.valid).toBe(false);
  expect(missingBinding.computational_truth_verified).toBe(false);
});

it("creates, parses, and integrity-checks versioned ReaInvestigationProjectArchive wrapping EvidenceBundle v2", () => {
  const archive = createProjectArchive({
    rea_package_version: "7.0.0",
    exported_at_utc: "2026-12-04T15:10:00Z",
    project_meta: {
      schema_version: 1,
      project_id: "proj-win-pe",
      created_at_monotonic_ms: 100,
      created_at_utc: "2026-12-04T15:00:00Z",
      primary_target_sha256: EXE_SHA,
      rea_package_version: "7.0.0",
      notes: null,
    },
    evidence_bundle: createEvidenceBundle([], []),
    sessions: [
      {
        session_id: "sess-1",
        started_at_utc: "2026-12-04T15:00:00Z",
        closed_at_utc: "2026-12-04T15:05:00Z",
        adapter: "mcp",
        target_sha256: EXE_SHA,
        provider_id: "ghidra",
        provider_version: "12.2",
        profile_digest: PROFILE_DIGEST,
        owner_pid: 1234,
        owner_process_start_token: "win32-start-1234",
        lease_heartbeat_utc: "2026-12-04T15:05:00Z",
        lease_ttl_ms: 30_000,
        status: "closed",
      },
    ],
    modules: [
      {
        module_sha256: EXE_SHA,
        role: "main_executable",
        name: "app.exe",
        format: "pe",
        architecture: "x86_64",
        declared_image_base: "0x140000000",
        size_of_image: 0x4000,
      },
    ],
    module_instances: [],
    hypotheses: [],
    hypothesis_revisions: [],
    experiments: [],
    portable_annotations: [],
    portable_annotation_revisions: [],
    unknown_resolution_bindings: [],
    graph_nodes: [],
    graph_edges: [],
  });

  const parsed = parseProjectArchive(archive);
  expect(parsed.ok).toBe(true);

  const tampered = parseProjectArchive({
    ...archive,
    rea_package_version: "7.0.1",
  });
  expect(tampered).toEqual({ ok: false, error: "digest_mismatch" });

  const future = parseProjectArchive({
    ...archive,
    project_format: 99,
  });
  expect(future).toEqual({ ok: false, error: "unsupported_project_format" });
});
