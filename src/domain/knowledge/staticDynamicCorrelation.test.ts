import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createEvidence } from "../evidence.js";
import {
  createModuleInstance,
  moduleIdentitySchema,
  type ModuleIdentity,
  type ModuleInstance,
} from "./moduleCoordinates.js";
import {
  correlateObservation,
  correlateObservations,
  correlationObservationInputSchema,
  dynamicProvenanceSchema,
  extractDynamicCorrelationObservations,
  staticDynamicCorrelationSchema,
} from "./staticDynamicCorrelation.js";

const sha = (seed: string): string =>
  createHash("sha256").update(seed).digest("hex");

const APP_SHA = sha("app.exe");
const DLL_SHA = sha("helper.dll");
const OTHER_SHA = sha("other.dll");

const makeStaticModule = (
  moduleSha: string,
  name = "app.exe",
  declaredBase = "0x140000000",
): ModuleIdentity =>
  moduleIdentitySchema.parse({
    module_sha256: moduleSha,
    role: "main_executable",
    name,
    format: "pe",
    architecture: "x86_64",
    declared_image_base: declaredBase,
    size_of_image: 0x10000,
    sections: [
      {
        name: ".text",
        virtual_address: "0x1000",
        virtual_size: 0x2000,
        pointer_to_raw_data: 0x400,
        size_of_raw_data: 0x2000,
      },
      {
        name: ".bss",
        virtual_address: "0x4000",
        virtual_size: 0x2000,
        pointer_to_raw_data: 0,
        size_of_raw_data: 0,
      },
    ],
  });

const makeInstance = (overrides: {
  readonly module_sha256?: string;
  readonly session_id?: string;
  readonly pid?: number;
  readonly base_address?: string;
  readonly mapped_size?: number;
  readonly load_sequence?: number | null;
  readonly loaded_at_monotonic_ms?: number | null;
  readonly unloaded_at_monotonic_ms?: number | null;
  readonly lifecycle_state?:
    | "loaded"
    | "unloaded"
    | "session_ended"
    | "unknown";
  readonly hash_status?: "computed" | "unreadable" | "in_memory_only";
}): ModuleInstance => {
  const res = createModuleInstance({
    module_sha256: overrides.module_sha256 ?? APP_SHA,
    session_id: overrides.session_id ?? "sess-1",
    pid: overrides.pid ?? 4242,
    base_address: overrides.base_address ?? "0x7ff700000000",
    mapped_size: overrides.mapped_size ?? 0x10000,
    load_sequence: overrides.load_sequence ?? 0,
    loaded_at_monotonic_ms: overrides.loaded_at_monotonic_ms ?? 100,
    unloaded_at_monotonic_ms: overrides.unloaded_at_monotonic_ms ?? null,
    lifecycle_state: overrides.lifecycle_state ?? "loaded",
    hash_status: overrides.hash_status ?? "computed",
  });
  if (!res.ok) throw new Error(`Unexpected instance error: ${res.error}`);
  return res.value;
};

const makeDynamicEvidence = (options: {
  readonly moduleSha?: string;
  readonly address?: string;
  readonly pid?: number;
  readonly observedAtMs?: number;
  readonly modules?: readonly Record<string, unknown>[];
}) =>
  createEvidence(
    {
      path: "C:\\targets\\app.exe",
      format: "pe",
      sha256: options.moduleSha ?? APP_SHA,
      architecture: "x86_64",
    },
    { id: "frida", name: "Frida", version: "16.0.0" },
    {
      predicateType: "rea.dynamic.hook",
      operation: "hook_hit",
      parameters: {},
      result: {
        pid: options.pid ?? 4242,
        ...(options.observedAtMs === undefined
          ? {}
          : { observed_at_monotonic_ms: options.observedAtMs }),
      },
      rawResult: {
        dynamic_provenance: {
          provider_id: "frida",
          provider_session_id: "frida-1",
          ...(options.pid === undefined ? {} : { pid: options.pid }),
          modules: options.modules ?? [],
        },
      },
      confidence: "observed",
      authority: "controlled-replay",
      environment: null,
      limitations: [],
      locations:
        options.address === undefined
          ? []
          : [{ kind: "address", address: options.address }],
      evidenceLinks: [],
    },
  );

describe("staticDynamicCorrelation (Grupo 1)", () => {
  it("confirms verified provenance entry + single eligible ModuleInstance + ASLR normalization", () => {
    const mod = makeStaticModule(APP_SHA, "app.exe", "0x140000000");
    const inst = makeInstance({
      module_sha256: APP_SHA,
      session_id: "sess-1",
      pid: 4242,
      base_address: "0x7ff700000000",
      mapped_size: 0x10000,
    });
    const ev = makeDynamicEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });

    const [obs] = extractDynamicCorrelationObservations(ev, "sess-1");
    expect(obs).toBeDefined();
    const corr = correlateObservation({
      observation: obs!,
      modulesBySha: new Map([[APP_SHA, mod]]),
      instances: [inst],
    });

    expect(corr.status).toBe("confirmed");
    expect(corr.epistemic_tier).toBe("derived_fact");
    expect(corr.reason_code).toBe("verified_instance_rva");
    expect(corr.coordinate).toEqual({
      module_sha256: APP_SHA,
      instance_id: inst.instance_id,
      base_address: "0x7ff700000000",
      raw_va: "0x7ff700001234",
      rva: "0x1234",
      static_va: "0x140001234",
      file_offset: "0x634",
      file_offset_status: "mapped",
    });
  });

  it("keeps confirmed when RVA lies in a virtual-only no_file_backing section (.bss)", () => {
    const mod = makeStaticModule(APP_SHA);
    const inst = makeInstance({ base_address: "0x7ff700000000" });
    const ev = makeDynamicEvidence({
      address: "0x7ff700004500",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });

    const [obs] = extractDynamicCorrelationObservations(ev, "sess-1");
    const corr = correlateObservation({
      observation: obs!,
      modulesBySha: new Map([[APP_SHA, mod]]),
      instances: [inst],
    });

    expect(corr.status).toBe("confirmed");
    expect(corr.epistemic_tier).toBe("derived_fact");
    expect(corr.coordinate.rva).toBe("0x4500");
    expect(corr.coordinate.file_offset).toBeNull();
    expect(corr.coordinate.file_offset_status).toBe("no_file_backing");
  });

  it("never confirms without load proof even when ModuleInstance has hash_status === computed", () => {
    const mod = makeStaticModule(APP_SHA);
    const inst = makeInstance({
      module_sha256: APP_SHA,
      hash_status: "computed",
    });
    const ev = makeDynamicEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "disk_file_verified_only",
          disk_file_sha256: APP_SHA,
        },
      ],
    });

    const [obs] = extractDynamicCorrelationObservations(ev, "sess-1");
    const corr = correlateObservation({
      observation: obs!,
      modulesBySha: new Map([[APP_SHA, mod]]),
      instances: [inst],
    });

    expect(corr.status).toBe("probable");
    expect(corr.epistemic_tier).toBe("hypothesis");
    expect(corr.reason_code).toBe("disk_sha_without_load_proof");
    expect(corr.coordinate.instance_id).toBeNull();
  });

  it("does not allow a verified module whose interval does not contain raw_va to confirm", () => {
    const appMod = makeStaticModule(APP_SHA, "app.exe");
    const dllMod = makeStaticModule(DLL_SHA, "helper.dll");
    const appInst = makeInstance({
      module_sha256: APP_SHA,
      base_address: "0x7ff700000000",
    });
    const ev = makeDynamicEvidence({
      address: "0x7ff800001200", // inside helper.dll, NOT app.exe
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
        {
          name: "helper.dll",
          base_address: "0x7ff800000000",
          mapped_size: 0x10000,
          identity_status: "declared_unverified",
          declared_sha256: DLL_SHA,
        },
      ],
    });

    const [obs] = extractDynamicCorrelationObservations(ev, "sess-1");
    const corr = correlateObservation({
      observation: obs!,
      modulesBySha: new Map([
        [APP_SHA, appMod],
        [DLL_SHA, dllMod],
      ]),
      instances: [appInst],
    });

    expect(corr.status).toBe("probable");
    expect(corr.reason_code).toBe("declared_sha_without_load_proof");
    expect(corr.coordinate.module_sha256).toBe(DLL_SHA);
  });

  it("returns ambiguous when multiple dynamic_provenance module intervals overlap raw_va", () => {
    const appMod = makeStaticModule(APP_SHA, "app.exe");
    const dllMod = makeStaticModule(DLL_SHA, "helper.dll");
    const ev = makeDynamicEvidence({
      address: "0x7ff700001500",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
        {
          base_address: "0x7ff700001000",
          mapped_size: 0x5000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: DLL_SHA,
        },
      ],
    });

    const [obs] = extractDynamicCorrelationObservations(ev, "sess-1");
    const corr = correlateObservation({
      observation: obs!,
      modulesBySha: new Map([
        [APP_SHA, appMod],
        [DLL_SHA, dllMod],
      ]),
      instances: [],
    });

    expect(corr.status).toBe("ambiguous");
    expect(corr.epistemic_tier).toBe("unknown");
    expect(corr.reason_code).toBe("overlapping_provenance_modules");
    expect(corr.candidate_module_sha256s).toEqual([APP_SHA, DLL_SHA].sort());
  });

  it("handles zero, one, and multiple eligible instances including unload/reload temporal windows", () => {
    const mod = makeStaticModule(APP_SHA);
    const evNoTime = makeDynamicEvidence({
      address: "0x7ff700001100",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const evAt250 = makeDynamicEvidence({
      address: "0x7ff700001100",
      pid: 4242,
      observedAtMs: 250,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });

    const inst1 = makeInstance({
      load_sequence: 0,
      loaded_at_monotonic_ms: 100,
      unloaded_at_monotonic_ms: 200,
      lifecycle_state: "unloaded",
    });
    const inst2 = makeInstance({
      load_sequence: 1,
      loaded_at_monotonic_ms: 220,
      unloaded_at_monotonic_ms: null,
      lifecycle_state: "loaded",
    });
    const modulesBySha = new Map([[APP_SHA, mod]]);

    // 0 eligible instances (in_memory_only is not eligible for confirmed)
    const inMemOnly = makeInstance({ hash_status: "in_memory_only" });
    const zeroCorr = correlateObservation({
      observation: extractDynamicCorrelationObservations(
        evNoTime,
        "sess-1",
      )[0]!,
      modulesBySha,
      instances: [inMemOnly],
    });
    expect(zeroCorr.status).toBe("unresolved");
    expect(zeroCorr.reason_code).toBe("no_eligible_module_instance");

    // 2 eligible instances without temporal disambiguator -> ambiguous
    const multiCorr = correlateObservation({
      observation: extractDynamicCorrelationObservations(
        evNoTime,
        "sess-1",
      )[0]!,
      modulesBySha,
      instances: [inst1, inst2],
    });
    expect(multiCorr.status).toBe("ambiguous");
    expect(multiCorr.reason_code).toBe("ambiguous_module_instances");
    expect(multiCorr.candidate_instance_ids).toHaveLength(2);

    // Temporal window disambiguates unload/reload to inst2 -> confirmed
    const timedCorr = correlateObservation({
      observation: extractDynamicCorrelationObservations(evAt250, "sess-1")[0]!,
      modulesBySha,
      instances: [inst1, inst2],
    });
    expect(timedCorr.status).toBe("confirmed");
    expect(timedCorr.coordinate.instance_id).toBe(inst2.instance_id);
  });

  it("rejects name-only association and returns unresolved for GDB/Rizin empty modules", () => {
    const mod = makeStaticModule(APP_SHA, "app.exe");
    const inst = makeInstance({ module_sha256: APP_SHA });

    const gdbLike = makeDynamicEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [],
    });
    const unknownNameOnly = makeDynamicEvidence({
      address: "0x7ff700001234",
      pid: 4242,
      modules: [
        {
          name: "app.exe",
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "unknown",
        },
      ],
    });

    const gdbCorr = correlateObservation({
      observation: extractDynamicCorrelationObservations(gdbLike, "sess-1")[0]!,
      modulesBySha: new Map([[APP_SHA, mod]]),
      instances: [inst],
    });
    expect(gdbCorr.status).toBe("unresolved");
    expect(gdbCorr.reason_code).toBe("missing_load_provenance");

    const nameOnlyCorr = correlateObservation({
      observation: extractDynamicCorrelationObservations(
        unknownNameOnly,
        "sess-1",
      )[0]!,
      modulesBySha: new Map([[APP_SHA, mod]]),
      instances: [inst],
    });
    expect(nameOnlyCorr.status).toBe("unresolved");
    expect(nameOnlyCorr.reason_code).toBe("unverified_module_identity");
  });

  it("produces deterministic correlation_id and canonical ordering across runs", () => {
    const modA = makeStaticModule(APP_SHA, "app.exe");
    const modB = makeStaticModule(OTHER_SHA, "other.dll");
    const instA = makeInstance({
      module_sha256: APP_SHA,
      base_address: "0x7ff700000000",
    });

    const evConfirmed = makeDynamicEvidence({
      address: "0x7ff700001200",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff700000000",
          mapped_size: 0x10000,
          identity_status: "verified_loaded_module",
          verified_module_sha256: APP_SHA,
        },
      ],
    });
    const evProbable = makeDynamicEvidence({
      moduleSha: OTHER_SHA,
      address: "0x7ff800001200",
      pid: 4242,
      modules: [
        {
          base_address: "0x7ff800000000",
          mapped_size: 0x10000,
          identity_status: "disk_file_verified_only",
          disk_file_sha256: OTHER_SHA,
        },
      ],
    });
    const evUnresolved = makeDynamicEvidence({
      address: "0x7ff900001000",
      pid: 4242,
      modules: [],
    });

    const obsList = [
      ...extractDynamicCorrelationObservations(evUnresolved, "sess-1"),
      ...extractDynamicCorrelationObservations(evProbable, "sess-1"),
      ...extractDynamicCorrelationObservations(evConfirmed, "sess-1"),
    ];
    const run1 = correlateObservations({
      observations: obsList,
      modules: [modA, modB],
      instances: [instA],
    });
    const run2 = correlateObservations({
      observations: [...obsList].reverse(),
      modules: [modB, modA],
      instances: [instA],
    });

    expect(run1).toEqual(run2);
    expect(run1.map((c) => c.status)).toEqual([
      "confirmed",
      "probable",
      "unresolved",
    ]);
  });

  it("enforces strict Zod schemas on provenance, observations, and correlation output", () => {
    expect(() =>
      dynamicProvenanceSchema.parse({
        provider_id: "frida",
        provider_session_id: "s1",
        modules: [],
        extra_field: true,
      }),
    ).toThrow();

    expect(() =>
      correlationObservationInputSchema.parse({
        evidence_id: `ev_${APP_SHA}`,
        operation: "hook",
        provider_id: "frida",
        session_id: "sess-1",
        pid: 1,
        raw_va: "0x1000",
        extra: 1,
      }),
    ).toThrow();

    expect(() =>
      staticDynamicCorrelationSchema.parse({
        correlation_id: `corr_${APP_SHA}`,
        status: "confirmed",
        epistemic_tier: "derived_fact",
        reason_code: "verified_instance_rva",
        explanation: "ok",
        session_id: "sess-1",
        pid: 1,
        coordinate: {
          module_sha256: APP_SHA,
          instance_id: `modinst_${APP_SHA}`,
          base_address: "0x1000",
          raw_va: "0x1010",
          rva: "0x10",
          static_va: "0x140000010",
          file_offset: null,
          file_offset_status: "no_file_backing",
        },
        provenance_evidence_ids: [`ev_${APP_SHA}`],
        candidate_instance_ids: [],
        candidate_module_sha256s: [],
        unexpected: "fail",
      }),
    ).toThrow();
  });
});
