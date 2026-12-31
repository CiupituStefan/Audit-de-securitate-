/**
 * Sprint 06 — audit reporting types (mirror of apps/api/app/schemas/reports.py).
 * The API is the authority for every rule (four-eyes, states, visibility); these types and
 * the `allowed_actions` hints only decide which controls are shown.
 */

export const REPORT_KINDS = ["executive", "technical", "compliance", "evidence_annex", "risk_register"] as const;
export type ReportKind = (typeof REPORT_KINDS)[number];

export const VERSION_STATUSES = [
  "DRAFT",
  "AUDITOR_REVIEW",
  "REVIEWER_APPROVAL",
  "APPROVED",
  "SIGNATURE_PENDING",
  "SIGNED",
  "SIGNATURE_FAILED",
  "PUBLISHED",
  "SUPERSEDED",
  "INVALIDATED",
] as const;
export type VersionStatus = (typeof VERSION_STATUSES)[number];

export const ITEM_DECISIONS = ["CONFIRM", "REJECT", "INSUFFICIENT_EVIDENCE"] as const;
export type ItemDecision = (typeof ITEM_DECISIONS)[number];

export const COMPLIANCE_STATUSES = [
  "COMPLIANT",
  "PARTIALLY_COMPLIANT",
  "NON_COMPLIANT",
  "NOT_ASSESSED",
  "NOT_APPLICABLE",
  "INSUFFICIENT_EVIDENCE",
] as const;
export type ComplianceStatus = (typeof COMPLIANCE_STATUSES)[number];

export type ReportAction = "edit" | "decide" | "submit" | "complete_review" | "return" | "approve" | "sign" | "upload_signed" | "cancel_signature" | "publish";

export interface UserRefLite {
  id: string;
  full_name: string;
}

export interface VersionSummary {
  id: string;
  report_id: string;
  number: number;
  status: VersionStatus;
  language: "ro" | "en";
  template_key: string;
  template_version: number;
  risk_model_version: number | null;
  snapshot_sha256: string;
  generated_at: string;
  generated_by: UserRefLite | null;
  previous_version_id: string | null;
  reason: string | null;
  approved_by: UserRefLite | null;
  approved_at: string | null;
  published_at: string | null;
  artifact_pdf_sha256: string | null;
  artifact_html_sha256: string | null;
  artifact_pdf_size: number | null;
  /** Sprint 06.1: "pdfa-2b/1" for versions approved since; null for older versions. */
  artifact_profile: string | null;
  artifact_validation: PdfaValidation | null;
}

export interface PdfaValidation {
  status: "PASSED" | "FAILED" | "NOT_EXECUTED" | "ERROR";
  profile: string;
  flavour: string;
  validator: string | null;
  validator_version?: string;
  failed_rules?: { clause: string; test: number; failed_checks: number; description: string }[];
  pdf_ua: "NOT_CLAIMED";
}

export type RenderJobStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED";

export interface RenderJob {
  id: string;
  version_id: string;
  kind: "approval" | "draft";
  output_format: "pdf" | "html" | "both";
  status: RenderJobStatus;
  attempts: number;
  max_attempts: number;
  error_code: string | null;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  cancel_requested_at: string | null;
  result_pdf_sha256: string | null;
  result_html_sha256: string | null;
  artifact_profile: string | null;
  pdfa_validation: PdfaValidation | null;
  expires_at: string | null;
  purged_at: string | null;
}

export interface VersionEvent {
  id: string;
  kind: string;
  from_status: string | null;
  to_status: string | null;
  actor: UserRefLite | null;
  note: string | null;
  details: Record<string, unknown>;
  at: string;
}

export interface Decision {
  id: string;
  item_type: string;
  item_id: string;
  decision: ItemDecision;
  justification: string;
  source_status: string;
  decided_by: UserRefLite | null;
  decided_at: string;
}

export interface Signature {
  id: string;
  provider: string;
  provider_version: string;
  status: "PENDING" | "SIGNED" | "FAILED";
  artifact_sha256: string;
  signature_algorithm: string | null;
  certificate: Record<string, unknown>;
  qualified: boolean;
  legal_effect: string;
  error_code: string | null;
  requested_at: string;
  completed_at: string | null;
  policy: string | null;
  provider_status: string | null;
  /** The platform's own validation of the signed document (never the provider's word). */
  validation: { result?: string; qualified?: boolean; checks?: Record<string, boolean | string | null>; reason?: string };
  validated_at: string | null;
  signed_document_sha256: string | null;
  stage: string | null;
}

/** The auditor signs on their own computer and uploads the signed copy. */
export const OWN_CERTIFICATE = "own_certificate";

const SIGNATURE_ERRORS = ["signer_mismatch", "not_qualified", "validation_failed", "expired_pending", "cancelled", "no_trusted_list", "provider_error"] as const;
export type SignatureError = (typeof SIGNATURE_ERRORS)[number] | "independent_validation";

/** The error of a failed signature that has a text for people, if any. */
export function signatureError(code: string | null): SignatureError | null {
  if (code?.startsWith("independent_validation:")) return "independent_validation";
  return SIGNATURE_ERRORS.find((e) => e === code) ?? null;
}

const SIGNATURE_CHECKS = ["only_signature_added", "stamp_clear_of_text", "intact", "covers_whole_file", "chain_trusted_and_not_revoked", "revocation_source_present", "timestamp_trusted"] as const;
export type SignatureCheck = (typeof SIGNATURE_CHECKS)[number];

/** What the platform's own validation found wrong. */
export function failedChecks(s: Signature): SignatureCheck[] {
  const checks = s.validation?.checks;
  return checks && s.status === "FAILED" ? SIGNATURE_CHECKS.filter((c) => checks[c] === false) : [];
}

/** The signature whose file (the PDF with the signature inside) can be downloaded. */
export function signedCopy(signatures: Signature[]): Signature | null {
  return signatures.find((s) => s.status === "SIGNED" && s.signature_algorithm === "PAdES") ?? null;
}

export interface VersionDetail extends VersionSummary {
  sections: string[];
  available_sections: string[];
  mandatory_sections: string[];
  dataset: {
    as_of: string;
    assets: number;
    evidence: number;
    documents: number;
    findings: Record<"confirmed" | "unconfirmed" | "false_positive", number>;
    vulnerabilities: Record<"confirmed" | "unconfirmed" | "false_positive", number>;
    risk_model_version: number | null;
    compliance_frameworks: string[];
  };
  executive_summary: string | null;
  auditor_conclusion: string | null;
  recommendations: string | null;
  limitations_note: string | null;
  submitted_by: UserRefLite | null;
  auditor_reviewed_by: UserRefLite | null;
  undecided_items: number;
  allowed_actions: ReportAction[];
  events: VersionEvent[];
  decisions: Decision[];
  signatures: Signature[];
  render_jobs: RenderJob[];
}

export interface Report {
  id: string;
  audit_id: string;
  kind: ReportKind;
  created_at: string;
  created_by: UserRefLite | null;
  latest: VersionSummary | null;
  versions: number;
  available_sections: string[];
  mandatory_sections: string[];
}

export interface ReviewItem {
  item_type: "finding" | "vulnerability" | "evidence";
  id: string;
  label: string;
  status: string;
  category: "confirmed" | "unconfirmed" | "false_positive";
  detail: Record<string, string | number | null>;
  decision: { decision: ItemDecision; justification: string; by: string | null; at: string } | null;
}

export interface VerifyResult {
  snapshot_hash_ok: boolean;
  final: boolean;
  artifacts_stored_ok: boolean | null;
  reproducible: boolean | null;
  signature_ok: boolean | null;
  artifact_profile: string | null;
  pdfa_status: string | null;
}

export interface SignatureProviderStatus {
  available: boolean;
  provider: string | null;
  qualified: boolean;
  legal_effect: string | null;
}

export interface ReportsDashboard {
  in_work: number;
  in_review: number;
  approved: number;
  signed: number;
  published: number;
  signature: SignatureProviderStatus;
}

export interface CatalogFramework {
  key: string;
  name: string;
  version: string;
  source: string;
  completeness: "COMPLETE" | "INCOMPLETE";
  completeness_note: Record<"ro" | "en", string>;
  requires_human_interpretation: boolean;
  controls: { id: string; title: Record<"ro" | "en", string> | string | null }[];
}

export interface ComplianceCatalog {
  version: string;
  verified_at: string;
  notice: Record<"ro" | "en", string>;
  frameworks: CatalogFramework[];
}

export interface Assessment {
  id: string;
  catalog_version: string;
  framework: string;
  framework_version: string;
  control_id: string;
  applicable: boolean;
  status: ComplianceStatus;
  justification: string;
  recommendation: string | null;
  evidence_refs: { type: string; id: string }[];
  finding_refs: { type: string; id: string }[];
  assessed_by: UserRefLite | null;
  assessed_at: string;
}

/** Only UUIDs are forwarded to API paths. */
export const isUuid = (v: string) => /^[0-9a-f-]{36}$/i.test(v);

export const reportBase = (auditId: string) => `/audits/${auditId}/reports`;
