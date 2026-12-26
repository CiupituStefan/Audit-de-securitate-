/**
 * Sprint 05 — vulnerability intelligence types (mirror of apps/api/app/schemas/vulnerabilities.py).
 * Decimal values arrive as strings and are displayed exactly as received; a missing CVSS or
 * EPSS value is `null` and is shown as "unknown", never as 0.
 */

export const VULN_STATUSES = [
  "DETECTED",
  "POTENTIAL_MATCH",
  "REQUIRES_REVIEW",
  "CONFIRMED",
  "FALSE_POSITIVE",
  "RISK_ASSESSED",
  "REMEDIATION_REQUIRED",
  "REMEDIATION_IN_PROGRESS",
  "READY_FOR_RETEST",
  "RETESTED",
  "CLOSED",
] as const;
export type VulnStatus = (typeof VULN_STATUSES)[number];

export const MATCH_CLASSES = ["CONFIRMED_MATCH", "POTENTIAL_MATCH", "VERSION_AMBIGUOUS", "NOT_AFFECTED", "INSUFFICIENT_EVIDENCE", "REQUIRES_REVIEW"] as const;
export type MatchClass = (typeof MATCH_CLASSES)[number];

export const RISK_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN", "INSUFFICIENT_DATA"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const EXPOSURES = ["internet_facing", "internal", "isolated", "unknown"] as const;
export type Exposure = (typeof EXPOSURES)[number];
export const IMPACT_LEVELS = ["unknown", "low", "medium", "high", "critical"] as const;
export type ImpactLevel = (typeof IMPACT_LEVELS)[number];
export const IMPACT_FIELDS = [
  "operational_impact",
  "financial_impact",
  "availability_impact",
  "data_sensitivity",
  "confidentiality_impact",
  "integrity_impact",
  "continuity_importance",
] as const;
export type ImpactField = (typeof IMPACT_FIELDS)[number];

export const SOFTWARE_SOURCES = ["client_declared", "client_document", "auditor_verified", "scanner_banner", "agent_collected"] as const;
/** Sources a person may declare by hand; `agent_collected` is set only by the platform from a signed agent task. */
export const MANUAL_SOFTWARE_SOURCES = ["client_declared", "client_document", "auditor_verified", "scanner_banner"] as const;
export type SoftwareSource = (typeof SOFTWARE_SOURCES)[number];
export const CLIENT_SOFTWARE_SOURCES: SoftwareSource[] = ["client_declared", "client_document"];

export const EXCEPTION_KINDS = ["risk_acceptance", "compensating_control", "temporary_exception"] as const;
export type ExceptionKind = (typeof EXCEPTION_KINDS)[number];
export type ExceptionStatus = "PENDING" | "ACTIVE" | "REJECTED" | "EXPIRED" | "REVOKED";
export const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
export type Priority = (typeof PRIORITIES)[number] | "UNSET";
export type RemediationStatus = "OPEN" | "IN_PROGRESS" | "DECLARED_FIXED" | "VERIFIED_FIXED" | "NOT_FIXED";
export const RETEST_RESULTS = ["FIXED", "NOT_FIXED", "INCONCLUSIVE"] as const;
export type RetestResult = (typeof RETEST_RESULTS)[number];
export const RETEST_METHODS = ["manual_verification", "technical_evidence", "document_review"] as const;
export type RetestMethod = (typeof RETEST_METHODS)[number];
export type CvssValidation = "valid" | "score_mismatch" | "invalid_vector" | "version_mismatch" | "unsupported_version" | "missing";
export type FeedSource = "nvd" | "cisa_kev" | "first_epss";
export type SyncStatus = "running" | "succeeded" | "partial" | "failed" | "skipped";
export type Freshness = "fresh" | "stale" | "never_synced";

export type DecisionTarget = "CONFIRMED" | "FALSE_POSITIVE" | "REQUIRES_REVIEW";
/** Auditor decisions offered per status — mirror of REVIEW_TRANSITIONS in app/core/vuln.py (the API enforces it). */
export const REVIEW_TRANSITIONS: Partial<Record<VulnStatus, DecisionTarget[]>> = {
  DETECTED: ["CONFIRMED", "FALSE_POSITIVE", "REQUIRES_REVIEW"],
  POTENTIAL_MATCH: ["CONFIRMED", "FALSE_POSITIVE", "REQUIRES_REVIEW"],
  REQUIRES_REVIEW: ["CONFIRMED", "FALSE_POSITIVE"],
  CONFIRMED: ["FALSE_POSITIVE"],
  RISK_ASSESSED: ["FALSE_POSITIVE"],
  FALSE_POSITIVE: ["REQUIRES_REVIEW"],
  CLOSED: ["REQUIRES_REVIEW"],
};
/** Statuses in which an exception may be requested. */
export const EXCEPTION_ELIGIBLE: VulnStatus[] = ["CONFIRMED", "RISK_ASSESSED", "REMEDIATION_REQUIRED", "REMEDIATION_IN_PROGRESS"];

export interface VulnerabilitySummary {
  id: string;
  cve_id: string;
  description: string | null;
  nvd_status: string | null;
  published_at: string | null;
  nvd_last_modified: string | null;
  cvss_version: string | null;
  cvss_base_score: string | null;
  cvss_severity: string | null;
  cvss_vector: string | null;
  cvss_source: string | null;
  cvss_validation: CvssValidation;
  kev_listed: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_ransomware_use: string | null;
  kev_removed_at: string | null;
  epss_score: string | null;
  epss_percentile: string | null;
  epss_date: string | null;
  nvd_checked_at: string | null;
  kev_checked_at: string | null;
  epss_checked_at: string | null;
}

export interface CvssMetric {
  version: string;
  source: string;
  metric_type: string | null;
  vector: string | null;
  source_base_score: string | null;
  source_severity: string | null;
  computed_base_score: string | null;
  validation: CvssValidation;
  validation_detail: string | null;
  calculator: string | null;
}

export interface CpeRange {
  configuration_index: number;
  has_conditions: boolean;
  vulnerable: boolean;
  criteria: string;
  vendor: string;
  product: string;
  version: string;
  version_start_including: string | null;
  version_start_excluding: string | null;
  version_end_including: string | null;
  version_end_excluding: string | null;
}

export interface VulnerabilityDetail extends VulnerabilitySummary {
  nvd_source_identifier: string | null;
  cwes: string[];
  references: { url?: string; source?: string; tags?: string[] }[];
  kev_required_action: string | null;
  kev_notes: string | null;
  kev_catalog_version: string | null;
  epss_model_version: string | null;
  nvd_raw_sha256: string | null;
  nvd_imported_at: string | null;
  has_nvd_record: boolean;
  metrics: CvssMetric[];
  cpe_ranges: CpeRange[];
  cpe_ranges_total: number;
  history: { at: string; source: FeedSource; change: string; previous: Record<string, unknown>; current: Record<string, unknown> }[];
}

export interface FeedStatus {
  source: FeedSource;
  freshness: Freshness;
  last_success_at: string | null;
  dataset_version: string | null;
  last_run_status: SyncStatus | null;
  last_run_at: string | null;
  last_error_code: string | null;
  scheduled_sync_enabled: boolean;
}

export interface MatchSummary {
  id: string;
  audit_id: string;
  asset_id: string;
  asset_name: string;
  software_id: string;
  cve_id: string;
  vulnerability_id: string;
  match_class: MatchClass;
  status: VulnStatus;
  product: string;
  version: string | null;
  version_source: SoftwareSource;
  method: string;
  confidence: string;
  rule_version: string;
  needs_review: boolean;
  needs_review_reason: string | null;
  matched_at: string;
  cvss_base_score: string | null;
  cvss_version: string | null;
  epss_score: string | null;
  kev_listed: boolean;
  risk_level: RiskLevel | null;
  risk_score: string | null;
  exception_status: ExceptionStatus | null;
  /** Sprint 11: the open contestation, and whether this user may open one (hint). */
  contestation_id?: string | null;
  contestation_label?: string | null;
  can_contest?: boolean;
}

export interface Justification {
  code: string;
  params: Record<string, unknown>;
}

export interface Assessment {
  id: string;
  engine_version: string;
  risk_model_version: number;
  inputs: Record<string, unknown>;
  missing: string[];
  factors: Record<string, unknown>[];
  score: string | null;
  level: RiskLevel;
  confidence: string;
  justification: Justification[];
  inputs_sha256: string;
  created_at: string;
  created_by_user_id: string | null;
  auditor_note: string | null;
}

export interface RiskPreview extends Omit<Assessment, "id" | "inputs_sha256" | "created_at" | "created_by_user_id" | "auditor_note"> {
  provisional_score: string | null;
  priority: Priority;
  suggested_due_date: string | null;
}

export interface MatchEvent {
  id: string;
  at: string;
  kind: string;
  from_status: string | null;
  to_status: string | null;
  actor_user_id: string | null;
  actor_side: string | null;
  note: string | null;
  details: Record<string, unknown>;
}

export interface Remediation {
  id: string;
  recommendation: string;
  priority: Priority;
  priority_basis: Record<string, unknown>;
  owner_name: string | null;
  owner_email: string | null;
  due_date: string | null;
  status: RemediationStatus;
  declared_fixed_at: string | null;
  verified_at: string | null;
  updated_at: string;
}

export interface Retest {
  id: string;
  method: RetestMethod;
  result: RetestResult;
  note: string;
  technical_evidence_id: string | null;
  document_ids: string[];
  performed_by_user_id: string | null;
  performed_at: string;
}

export interface VulnException {
  id: string;
  match_id: string;
  kind: ExceptionKind;
  status: ExceptionStatus;
  reason: string;
  compensating_controls: string | null;
  responsible_name: string;
  responsible_email: string | null;
  starts_on: string;
  expires_on: string;
  review_every_days: number;
  next_review_on: string;
  requested_by_user_id: string | null;
  requested_side: string;
  approved_by_user_id: string | null;
  approved_at: string | null;
  decision_note: string | null;
  closed_at: string | null;
  created_at: string;
  cve_id?: string | null;
  asset_name?: string | null;
}

export interface VulnDocument {
  id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  description: string | null;
  uploaded_side: string;
  uploaded_at: string;
  scan_status: "pending" | "clean" | "infected" | "error";
  disposed_at?: string | null;
}

export interface LinkedFinding {
  id: string;
  title: string;
  status: string;
  severity: string;
  cve: string | null;
  method?: string | null;
}

export interface MatchDetail extends MatchSummary {
  evidence: Record<string, unknown>;
  decision_note: string | null;
  decided_at: string | null;
  vulnerability: VulnerabilitySummary;
  events: MatchEvent[];
  assessments: Assessment[];
  remediation: Remediation | null;
  retests: Retest[];
  exceptions: VulnException[];
  documents: VulnDocument[];
  findings: LinkedFinding[];
  suggested_findings: LinkedFinding[];
  permissions: { review: boolean; remediate: boolean; approve_exception: boolean };
}

export interface VulnDashboard {
  scope: "audit" | "organization";
  organization_id: string;
  audits: number;
  total_matches: number;
  by_status: Partial<Record<VulnStatus, number>>;
  by_risk_level: Partial<Record<RiskLevel, number>>;
  kev_confirmed: number;
  review_queue: number;
  needs_review: number;
  unassessed_confirmed: number;
  overdue_remediations: number;
  active_exceptions: number;
  expiring_exceptions_30d: number;
  feeds: FeedStatus[];
  complete: boolean;
  incomplete_reasons: string[];
}

export interface BusinessContext {
  asset_id: string;
  criticality: string;
  owner_name: string | null;
  exposure: Exposure;
  operational_impact: ImpactLevel;
  financial_impact: ImpactLevel;
  availability_impact: ImpactLevel;
  data_sensitivity: ImpactLevel;
  confidentiality_impact: ImpactLevel;
  integrity_impact: ImpactLevel;
  continuity_importance: ImpactLevel;
  business_context_note: string | null;
}

export interface Software {
  id: string;
  asset_id: string;
  vendor: string | null;
  product: string;
  version: string | null;
  cpe: string | null;
  cpe_vendor: string | null;
  cpe_product: string | null;
  cpe_verified: boolean;
  source: SoftwareSource;
  evidence: Record<string, unknown>;
  technical_evidence_id: string | null;
  observed_at: string | null;
  verified_at: string | null;
  retired_at: string | null;
  created_at: string;
  // Sprint 05.1 — agent-collected inventory (null for manual entries).
  package_manager?: string | null;
  architecture?: string | null;
  distributor?: string | null;
  source_package?: string | null;
  inventory_collection_id?: string | null;
  retired_reason?: string | null;
}

export type InventoryStatus = "complete" | "partial" | "unknown" | "failed" | "interrupted";
export interface InventoryCollection {
  id: string;
  organization_id: string;
  asset_id: string;
  audit_id: string;
  task_id: string;
  agent_id: string | null;
  agent_version: string | null;
  scope_version_id: string;
  authorization_id: string;
  status: InventoryStatus;
  sources: Record<string, unknown>[];
  os_release: Record<string, string>;
  total_packages: number;
  received_packages: number;
  batches_expected: number;
  batches_received: number;
  evidence_ids: string[];
  sha256: string;
  error_codes: string[];
  collected_at: string | null;
  received_at: string;
  created_count: number;
  updated_count: number;
  unchanged_count: number;
  retired_count: number;
}

export interface RiskResultView {
  level: RiskLevel;
  score: string | null;
  provisional_score: string | null;
  confidence: string;
  priority: Priority;
  provisional: boolean;
  saturated: boolean;
  missing: string[];
  codes: string[];
}
/** Scenario text in both interface languages (Sprint 05.2); values do not depend on it. */
export interface LocalizedText<T = string> {
  en: T;
  ro: T;
}
export interface RiskValidationScenario {
  id: string;
  title: LocalizedText;
  inputs: Record<string, unknown>;
  justification: LocalizedText;
  factors: string[];
  missing_information: LocalizedText<string[]>;
  results: Record<string, { engine: string; expected: RiskResultView | null; actual: RiskResultView; matches: boolean | null }>;
}
export interface RiskValidation {
  scenario_set: string;
  activity: "methodological_validation";
  calibrated: false;
  all_match: boolean;
  models: { version: number; engine: string; name: string; is_active: boolean }[];
  scenarios: RiskValidationScenario[];
  limits: string[];
}

export interface CriticalityHistory {
  changed_at: string;
  changed_by_user_id: string | null;
  previous: Record<string, unknown>;
  current: Record<string, unknown>;
  justification: string | null;
}

const CVE = /^CVE-\d{4}-\d{4,}$/;
export function isCveId(v: string | undefined): v is string {
  return !!v && CVE.test(v);
}

/** Score as published ("9.8"), or null: callers render null as "unknown", never as 0. */
export function scoreText(v: string | null | undefined): string | null {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(1) : null;
}

/** EPSS probability as a percentage with two decimals, or null when unknown. */
export function epssText(v: string | null | undefined): string | null {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? `${(n * 100).toFixed(2)}%` : null;
}

/** Display value of a justification parameter (arrays joined, objects as JSON). */
export function paramText(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (Array.isArray(v)) return v.map(paramText).join(", ");
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** One feed run (admin view); file imports carry their provenance in params/cursor. */
export interface FeedRun {
  id: string;
  source: FeedSource;
  trigger: string;
  mode: string;
  status: SyncStatus;
  started_at: string;
  finished_at: string | null;
  fetched: number;
  created: number;
  updated: number;
  unchanged: number;
  dataset_version: string | null;
  error_code: string | null;
  params: Record<string, unknown>;
  cursor: Record<string, unknown>;
  triggered_by_user_id?: string | null;
}
