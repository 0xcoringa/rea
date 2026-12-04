import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createEvidence } from "../domain/evidence.js";
import {
  createExperimentRun,
  finishExperimentRun,
} from "../domain/knowledge/experiment.js";
import {
  createHypothesis,
  updateHypothesis,
} from "../domain/knowledge/hypothesis.js";
import { createModuleInstance } from "../domain/knowledge/moduleCoordinates.js";
import {
  createPortableAnnotation,
  updatePortableAnnotation,
} from "../domain/knowledge/portableAnnotation.js";
import { evaluateSemanticUnknownBinding } from "../domain/knowledge/semanticUnknownBinding.js";
import {
  createResidualUnknown,
  updateResidualUnknown,
} from "../domain/residualUnknown.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { SqliteInvestigationProjectStore } from "./SqliteInvestigationProjectStore.js";

const EXE_SHA = "1".repeat(64);
const DLL_SHA = "2".repeat(64);
const PROFILE_DIGEST = "3".repeat(64);

const openTestStore = async (dbPath: string, projectId: string) => {
  const res = await SqliteInvestigationProjectStore.open({
    dbPath,
    projectId,
    reaPackageVersion: "7.0.0",
    primaryTargetSha256: EXE_SHA,
    nowUtc: "2026-12-04T16:00:00.000Z",
  });
  if (!res.ok) throw res.error;
  return res.value;
};

const seedArchiveProject = (srcStore: SqliteInvestigationProjectStore) => {
  expect(
    srcStore.startSession({
      session_id: "sess-arch-1",
      started_at_utc: "2026-12-04T16:00:00.000Z",
      closed_at_utc: null,
      adapter: "cli",
      target_sha256: EXE_SHA,
      provider_id: "ghidra",
      provider_version: "12.2",
      profile_digest: PROFILE_DIGEST,
      owner_pid: process.pid,
      owner_process_start_token: "native:test-token",
      lease_heartbeat_utc: "2026-12-04T16:00:00.000Z",
      lease_ttl_ms: 30_000,
      status: "active",
    }).ok,
  ).toBe(true);

  expect(
    srcStore.upsertModule(
      {
        module_sha256: DLL_SHA,
        role: "dll",
        name: "worker.dll",
        format: "pe",
        architecture: "x86_64",
        declared_image_base: "0x180000000",
        size_of_image: 0x6000,
      },
      "sess-arch-1",
    ).ok,
  ).toBe(true);

  const inst = createModuleInstance({
    module_sha256: DLL_SHA,
    session_id: "sess-arch-1",
    pid: 7777,
    base_address: "0x7ff910000000",
    mapped_size: 0x6000,
    load_sequence: 1,
  });
  if (!inst.ok) throw new Error(inst.error);
  expect(srcStore.recordModuleInstance(inst.value).ok).toBe(true);

  const ev = createEvidence(
    {
      path: "C:\\lab\\worker.dll",
      sha256: DLL_SHA,
      format: "pe",
      architecture: "x86_64",
    },
    { id: "ghidra", name: "Ghidra", version: "12.2" },
    {
      predicateType: "rea.analysis",
      operation: "list_procedures",
      parameters: { limit: 10 },
      rawResult: null,
      result: {
        count: 1,
        procedures: [{ name: "entry", address: "0x180001000" }],
      },
      authority: "shipped-artifact",
      confidence: "observed",
      environment: null,
      limitations: [],
      relationshipCoverage: null,
      locations: [{ kind: "address", address: "0x180001000" }],
      evidenceLinks: [],
    },
  );
  expect(srcStore.recordEvidence(ev, "sess-arch-1", DLL_SHA).ok).toBe(true);
  return ev;
};

describe("ReaInvestigationProjectArchive (M2.2 complementary validation B)", () => {
  it("round-trips a full project archive preserving IDs, revisions, relations, graph, and digest", async () => {
    const dir = await createTestTempDirectory("rea-m23-archive-");
    const srcStore = await openTestStore(
      join(dir, "src.sqlite"),
      "proj-archive",
    );
    const ev = seedArchiveProject(srcStore);

    const u1 = createResidualUnknown(
      {
        question: "Does entry call VirtualAlloc?",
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
    const u2 = updateResidualUnknown(
      u1,
      {
        unknown_id: u1.unknown_id,
        expected_revision: 1,
        status: "resolved",
        severity: "medium",
        supporting_evidence_ids: [ev.evidence_id],
        contradicting_evidence_ids: [],
        required_authority: "shipped-artifact",
        required_confidence: "observed",
        required_environment: null,
        recommended_probes: [],
        relationships: [],
        resolution: {
          disposition: "verified",
          rationale: "Verified by analyst",
          evidence_ids: [ev.evidence_id],
        },
      },
      ev.evidence_id,
    );
    const binding = evaluateSemanticUnknownBinding({
      unknown: u2,
      evidenceById: new Map([[ev.evidence_id, ev]]),
    });
    expect(srcStore.appendUnknownRevision(u1).ok).toBe(true);
    expect(srcStore.appendUnknownRevision(u2, binding).ok).toBe(true);

    const { hypothesis: h1, revision: hr1 } = createHypothesis({
      target_sha256: EXE_SHA,
      module_sha256: DLL_SHA,
      statement: "entry allocates RWX buffer",
      supporting_evidence_ids: [ev.evidence_id],
      session_id: "sess-arch-1",
      recorded_at_utc: "2026-12-04T16:00:05.000Z",
    });
    const { hypothesis: h2, revision: hr2 } = updateHypothesis(h1, {
      status: "supported",
      session_id: "sess-arch-1",
      changed_by: "analyst",
      reason: "Confirmed in disassembly",
      mutation_evidence_ids: [ev.evidence_id],
      recorded_at_utc: "2026-12-04T16:00:06.000Z",
    });
    expect(srcStore.saveHypothesisRevision(h1, hr1).ok).toBe(true);
    expect(srcStore.saveHypothesisRevision(h2, hr2).ok).toBe(true);

    const exp = finishExperimentRun(
      createExperimentRun({
        hypothesis_id: h1.hypothesis_id,
        session_id: "sess-arch-1",
        probe_kind: "static_ghidra",
        operation: "procedure_assembly",
        parameters: { procedure: "0x180001000" },
      }),
      {
        status: "completed",
        result_evidence_ids: [ev.evidence_id],
        outcome_summary: "Observed call",
        contradiction_detected: false,
      },
    );
    expect(srcStore.saveExperiment(exp).ok).toBe(true);

    const { annotation: a1, revision: ar1 } = createPortableAnnotation({
      module_sha256: DLL_SHA,
      rva: "0x1000",
      kind: "function_name",
      payload: { name: "alloc_stub" },
      source_evidence_ids: [ev.evidence_id],
      session_id: "sess-arch-1",
      updated_at_utc: "2026-12-04T16:00:07.000Z",
    });
    const { annotation: a2, revision: ar2 } = updatePortableAnnotation(a1, {
      payload: { name: "alloc_rwx_stub" },
      session_id: "sess-arch-1",
      updated_at_utc: "2026-12-04T16:00:08.000Z",
      reason: "More specific name",
    });
    expect(srcStore.savePortableAnnotationRevision(a1, ar1).ok).toBe(true);
    expect(srcStore.savePortableAnnotationRevision(a2, ar2).ok).toBe(true);

    const exported = srcStore.exportProjectArchive("2026-12-04T16:00:10.000Z");
    if (!exported.ok) throw exported.error;
    expect(exported.value.archive_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(exported.value.sessions).toHaveLength(1);
    expect(exported.value.modules).toHaveLength(1);
    expect(exported.value.module_instances).toHaveLength(1);
    expect(exported.value.evidence_bundle.records).toHaveLength(1);
    expect(exported.value.evidence_bundle.unknowns).toHaveLength(2);
    expect(exported.value.hypothesis_revisions).toHaveLength(2);
    expect(exported.value.experiments).toHaveLength(1);
    expect(exported.value.portable_annotation_revisions).toHaveLength(2);
    expect(exported.value.graph_nodes.length).toBeGreaterThan(0);

    const dstStore = await openTestStore(
      join(dir, "dst.sqlite"),
      "proj-archive",
    );
    expect(dstStore.importProjectArchive(exported.value).ok).toBe(true);

    const reExported = dstStore.exportProjectArchive(
      "2026-12-04T16:00:10.000Z",
    );
    if (!reExported.ok) throw reExported.error;
    expect(reExported.value.archive_digest).toBe(exported.value.archive_digest);
    expect(dstStore.listHypothesisRevisions(h1.hypothesis_id)).toEqual(
      srcStore.listHypothesisRevisions(h1.hypothesis_id),
    );
    expect(dstStore.listPortableAnnotationRevisions(a1.annotation_id)).toEqual(
      srcStore.listPortableAnnotationRevisions(a1.annotation_id),
    );

    // Corrupted digest must fail closed.
    const corrupted = {
      ...exported.value,
      archive_digest: "0".repeat(64),
    };
    const rejected = dstStore.importProjectArchive(corrupted);
    expect(rejected.ok).toBe(false);

    expect(srcStore.close().ok).toBe(true);
    expect(dstStore.close().ok).toBe(true);
  });
});
