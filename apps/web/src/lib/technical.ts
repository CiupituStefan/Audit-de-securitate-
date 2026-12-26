import type { UserRef } from "./types";

/** Sprint 04 — technical audit engine types (mirror of app/schemas/technical.py). */

export const TASK_STATUSES = ["QUEUED", "CLAIMED", "RUNNING", "COMPLETED", "PARTIAL", "FAILED", "BLOCKED", "STOPPED", "EXPIRED"] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];
export const ACTIVE_TASK_STATUSES: TaskStatus[] = ["QUEUED", "CLAIMED", "RUNNING"];
export type ExecutionLocation = "cloud" | "agent";
export type CheckOutcome = "success" | "failed" | "incomplete" | "unavailable" | "unknown";
export type EvidenceValidation = "received" | "reviewed" | "rejected";
export const FINDING_STATUSES = ["DETECTED", "NEEDS_REVIEW", "CONFIRMED", "REJECTED", "REMEDIATION_IN_PROGRESS", "RESOLVED", "REOPENED"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export type StopScope = "task" | "audit" | "agent" | "organization" | "platform";

export interface Profile {
  key: string;
  version: number;
  operations: string[];
  impact: "passive" | "low";
  asset_types: string[];
  locations: ExecutionLocation[];
  limits: Record<string, unknown>;
  requires_additional_approval: boolean;
  network_target: boolean;
  needs_hostname: boolean;
  enabled: boolean;
  permissions: string[];
}

export interface RegistrationToken {
  id: string;
  kind: ExecutionLocation;
  name: string;
  audit_id: string | null;
  allowed_profiles: string[];
  expires_at: string;
  used_at: string | null;
  revoked_at: string | null;
  agent_id: string | null;
  created_at: string;
}

export interface RegistrationTokenCreated extends RegistrationToken {
  token: string;
}

export interface Agent {
  id: string;
  kind: ExecutionLocation;
  organization_id: string | null;
  audit_id: string | null;
  name: string;
  allowed_profiles: string[];
  status: "active" | "revoked";
  online: boolean;
  version: string | null;
  hostname: string | null;
  os_info: string | null;
  last_heartbeat_at: string | null;
  last_seen_ip: string | null;
  cert_not_after: string | null;
  created_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
}

export interface Eligibility {
  allowed: boolean;
  checks: { code: string; passed: boolean }[];
  scope_version_id: string | null;
  authorization_id: string | null;
}

export interface TaskEvent {
  id: string;
  at: string;
  kind: string;
  actor: UserRef | null;
  executor_id: string | null;
  details: Record<string, unknown>;
}

export interface Task {
  id: string;
  audit_id: string;
  asset_id: string | null;
  asset_name: string | null;
  target_network: string | null;
  profile_key: string;
  profile_version: number;
  location: ExecutionLocation;
  executor_id: string | null;
  executor_name: string | null;
  status: TaskStatus;
  progress: number;
  requested_by: UserRef | null;
  created_at: string;
  expires_at: string;
  claimed_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  block_reasons: string[];
  stop_reason: string | null;
  stopped_at: string | null;
  result_summary: Record<string, unknown>;
  /** Whether the executor confirmed that its work really stopped (Sprint 04.2). */
  halt_state:
    | "not_applicable"
    | "nothing_started"
    | "awaiting_executor"
    | "executor_confirmed"
    | "operation_abandoned"
    | "unconfirmed";
  scope_version_id: string;
  authorization_id: string;
  payload_sha256: string | null;
}

export interface TaskDetail extends Task {
  events: TaskEvent[];
}

export interface Evidence {
  id: string;
  audit_id: string;
  organization_id: string;
  asset_id: string | null;
  task_id: string;
  source: ExecutionLocation;
  check_type: string;
  target: string;
  collected_at: string;
  received_at: string;
  scanner_name: string;
  scanner_version: string;
  profile_key: string;
  profile_version: number;
  outcome: CheckOutcome;
  sha256: string;
  size_bytes: number;
  validation: EvidenceValidation;
  disposed_at?: string | null;
  provenance: Record<string, unknown>;
  error_code: string | null;
  reviewed_at: string | null;
  review_note: string | null;
}

export interface Finding {
  id: string;
  audit_id: string;
  asset_id: string | null;
  asset_name: string | null;
  target: string;
  rule_id: string;
  title: string;
  recommendation: string;
  external_title: string | null;
  category: string;
  severity: Severity;
  confidence: "low" | "medium" | "high";
  status: FindingStatus;
  source: ExecutionLocation;
  scanner: string;
  params: Record<string, unknown>;
  references: string[];
  cve: string | null;
  first_seen_at: string;
  last_seen_at: string;
  occurrences: number;
  evidence_ids: string[];
  reviewed_by: UserRef | null;
  reviewed_at: string | null;
  review_note: string | null;
  allowed_transitions: FindingStatus[];
  /** Sprint 11: the open contestation, and whether this user may open one (hint). */
  contestation_id?: string | null;
  contestation_label?: string | null;
  can_contest?: boolean;
}

export interface EmergencyStop {
  id: string;
  scope: StopScope;
  target_id: string | null;
  reason: string;
  created_by: UserRef | null;
  created_at: string;
  lifted_at: string | null;
  lifted_by: UserRef | null;
  lift_reason: string | null;
  stopped_tasks?: number | null;
}

export interface Consent {
  id: string;
  audit_id: string;
  profile_key: string;
  note: string | null;
  approved_by: UserRef | null;
  approved_at: string;
  revoked_at: string | null;
}

/** next-intl keys cannot contain dots: "tls.self_signed" -> "tls_self_signed". */
export const ruleKey = (ruleId: string) => ruleId.replace(/\./g, "_");
export const UUID_RE = /^[0-9a-f-]{36}$/i;

type DynamicTranslator = ((key: string, values?: Record<string, string | number>) => string) & { has: (key: string) => boolean };

/**
 * Translate a key built at runtime from an API value (profile key, gate check code,
 * rule id...). Unknown values fall back to the raw code instead of throwing.
 */
export function tx(t: unknown, key: string, fallback?: string): string {
  const tr = t as DynamicTranslator;
  return tr.has(key) ? tr(key) : (fallback ?? key.slice(key.indexOf(".") + 1));
}
