import { z } from "zod";
import { digestCanonicalValue } from "../canonicalDigest.js";
import { digestSchema, prefixedDigestSchema } from "../digests.js";
import { jsonObjectSchema, type JsonValue } from "../jsonValue.js";
import {
  canonicalHexAddressSchema,
  normalizeHexAddress,
} from "./moduleCoordinates.js";

export const PORTABLE_ANNOTATION_KINDS = [
  "function_name",
  "comment",
  "inline_comment",
  "signature",
  "struct_layout",
] as const;

export type PortableAnnotationKind = (typeof PORTABLE_ANNOTATION_KINDS)[number];

export const PORTABLE_ANNOTATION_STATUSES = [
  "active",
  "superseded",
  "retracted",
] as const;

export type PortableAnnotationStatus =
  (typeof PORTABLE_ANNOTATION_STATUSES)[number];

const annotationIdSchema = prefixedDigestSchema("ann");
const evidenceIdSchema = prefixedDigestSchema("ev");

const stableAnnotationId = (
  moduleSha256: string,
  rva: string,
  kind: PortableAnnotationKind,
): string =>
  `ann_${digestCanonicalValue(
    { module_sha256: moduleSha256, rva, kind },
    "PortableAnnotationIdentity",
  )}`;

const portableAnnotationObjectSchema = z.strictObject({
  annotation_id: annotationIdSchema,
  revision: z.int().min(1),
  previous_revision_digest: digestSchema.nullable(),
  revision_digest: digestSchema,
  module_sha256: digestSchema,
  rva: canonicalHexAddressSchema,
  kind: z.enum(PORTABLE_ANNOTATION_KINDS),
  status: z.enum(PORTABLE_ANNOTATION_STATUSES),
  payload: jsonObjectSchema,
  source_evidence_ids: z.array(evidenceIdSchema),
  /** Epistemic barrier: annotations stay interpretive metadata and never auto-promote to facts. */
  epistemic_tier: z.literal("analyst_annotation"),
  session_id: z.string().min(1),
  updated_at_utc: z.string().min(1),
});

export const portableAnnotationSchema =
  portableAnnotationObjectSchema.superRefine((value, context) => {
    if (
      value.annotation_id !==
      stableAnnotationId(value.module_sha256, value.rva, value.kind)
    )
      context.addIssue({
        code: "custom",
        path: ["annotation_id"],
        message:
          "Portable annotation ID does not match (module_sha256, rva, kind)",
      });
    if ((value.revision === 1) !== (value.previous_revision_digest === null))
      context.addIssue({
        code: "custom",
        path: ["previous_revision_digest"],
        message: "Only revision 1 may omit previous_revision_digest",
      });
  });

export type PortableAnnotation = z.infer<typeof portableAnnotationSchema>;

export const portableAnnotationRevisionSchema = z.strictObject({
  annotation_id: annotationIdSchema,
  revision: z.int().min(1),
  previous_revision_digest: digestSchema.nullable(),
  revision_digest: digestSchema,
  status: z.enum(PORTABLE_ANNOTATION_STATUSES),
  reason: z.string().trim().min(1),
  session_id: z.string().min(1),
  recorded_at_utc: z.string().min(1),
  snapshot: portableAnnotationSchema,
});

export type PortableAnnotationRevision = z.infer<
  typeof portableAnnotationRevisionSchema
>;

const computeAnnotationRevisionDigest = (
  fields: Omit<PortableAnnotation, "revision_digest">,
): string => digestCanonicalValue(fields, "PortableAnnotationRevision");

/** Create revision 1 of a PortableAnnotation bound to `(module_sha256, rva, kind)`. */
export const createPortableAnnotation = (input: {
  readonly module_sha256: string;
  readonly rva: string;
  readonly kind: PortableAnnotationKind;
  readonly payload: Readonly<Record<string, JsonValue>>;
  readonly source_evidence_ids?: readonly string[];
  readonly session_id: string;
  readonly updated_at_utc: string;
  readonly reason?: string;
}): {
  readonly annotation: PortableAnnotation;
  readonly revision: PortableAnnotationRevision;
} => {
  const normalizedRva = normalizeHexAddress(input.rva);
  if (!normalizedRva.ok)
    throw new TypeError(`Invalid annotation RVA: ${input.rva}`);
  const baseFields: Omit<PortableAnnotation, "revision_digest"> = {
    annotation_id: stableAnnotationId(
      input.module_sha256,
      normalizedRva.value,
      input.kind,
    ),
    revision: 1,
    previous_revision_digest: null,
    module_sha256: input.module_sha256,
    rva: normalizedRva.value,
    kind: input.kind,
    status: "active",
    payload: input.payload,
    source_evidence_ids: [...(input.source_evidence_ids ?? [])],
    epistemic_tier: "analyst_annotation",
    session_id: input.session_id,
    updated_at_utc: input.updated_at_utc,
  };
  const annotation = portableAnnotationSchema.parse({
    ...baseFields,
    revision_digest: computeAnnotationRevisionDigest(baseFields),
  });
  const revision = portableAnnotationRevisionSchema.parse({
    annotation_id: annotation.annotation_id,
    revision: annotation.revision,
    previous_revision_digest: annotation.previous_revision_digest,
    revision_digest: annotation.revision_digest,
    status: annotation.status,
    reason: input.reason ?? "Initial portable annotation",
    session_id: input.session_id,
    recorded_at_utc: input.updated_at_utc,
    snapshot: annotation,
  });
  return { annotation, revision };
};

/** Append a new immutable revision to an existing PortableAnnotation. */
export const updatePortableAnnotation = (
  current: PortableAnnotation,
  input: {
    readonly status?: PortableAnnotationStatus;
    readonly payload?: Readonly<Record<string, JsonValue>>;
    readonly source_evidence_ids?: readonly string[];
    readonly session_id: string;
    readonly updated_at_utc: string;
    readonly reason: string;
  },
): {
  readonly annotation: PortableAnnotation;
  readonly revision: PortableAnnotationRevision;
} => {
  const baseFields: Omit<PortableAnnotation, "revision_digest"> = {
    annotation_id: current.annotation_id,
    revision: current.revision + 1,
    previous_revision_digest: current.revision_digest,
    module_sha256: current.module_sha256,
    rva: current.rva,
    kind: current.kind,
    status: input.status ?? current.status,
    payload: input.payload ?? current.payload,
    source_evidence_ids: [
      ...(input.source_evidence_ids ?? current.source_evidence_ids),
    ],
    epistemic_tier: "analyst_annotation",
    session_id: input.session_id,
    updated_at_utc: input.updated_at_utc,
  };
  const annotation = portableAnnotationSchema.parse({
    ...baseFields,
    revision_digest: computeAnnotationRevisionDigest(baseFields),
  });
  const revision = portableAnnotationRevisionSchema.parse({
    annotation_id: annotation.annotation_id,
    revision: annotation.revision,
    previous_revision_digest: annotation.previous_revision_digest,
    revision_digest: annotation.revision_digest,
    status: annotation.status,
    reason: input.reason,
    session_id: input.session_id,
    recorded_at_utc: input.updated_at_utc,
    snapshot: annotation,
  });
  return { annotation, revision };
};
