import type { HistoryEntry, OperationFile } from "./operations";
import { SEVERITIES, type Severity } from "./technical";
import type { UserRef } from "./types";

/** Formal contestation of findings (Sprint 11). Mirrors app/core/contestations.py. */
export const GROUNDS = ["false_positive", "out_of_scope", "compensating_control", "severity", "already_fixed", "other"] as const;
export type Grounds = (typeof GROUNDS)[number];

export const CONTEST_STATUSES = ["OPEN", "MORE_INFO", "RESPONDED", "UPHELD", "PARTIALLY_UPHELD", "DISMISSED", "WITHDRAWN"] as const;
export type ContestStatus = (typeof CONTEST_STATUSES)[number];
export const OPEN_STATUSES: ContestStatus[] = ["OPEN", "MORE_INFO", "RESPONDED"];

export const OUTCOMES = ["UPHELD", "PARTIALLY_UPHELD", "DISMISSED"] as const;
export type Outcome = (typeof OUTCOMES)[number];

export type ChangeKind = "false_positive" | "out_of_scope" | "severity" | "priority" | "exception";
export type TargetKind = "finding" | "vulnerability";

export const STATEMENT_MIN = 20;
export const REASON_MIN = 10;
export const TEXT_MAX = 4000;

export const CONTEST_VARIANT: Record<ContestStatus, "neutral" | "success" | "warning" | "danger"> = {
  OPEN: "warning",
  MORE_INFO: "warning",
  RESPONDED: "warning",
  UPHELD: "success",
  PARTIALLY_UPHELD: "success",
  DISMISSED: "neutral",
  WITHDRAWN: "neutral",
};

export interface Contestation {
  id: string;
  audit_id: string;
  label: string;
  target_kind: TargetKind;
  target_id: string;
  target_label: string;
  target_status: string;
  grounds: Grounds;
  status: ContestStatus;
  created_by: UserRef | null;
  created_at: string;
  response_due_on: string;
  decision_due_on: string | null;
  overdue: boolean;
  decided_at: string | null;
  withdrawn_at: string | null;
  version: number;
}

export interface ContestationDocument {
  id: string;
  share_id: string;
  reference: string;
  title: string;
  version: number;
  filename: string;
  sha256: string;
  classification: string;
  share_status: string;
  added_at: string;
}

export type ContestAction = "withdraw" | "add_evidence" | "reply" | "respond" | "request_info" | "decide" | "extend";

export interface AppliedChange {
  kind: ChangeKind;
  from?: string | null;
  to?: string | null;
}

export interface ContestationDetail extends Contestation {
  statement: string;
  proposed_outcome: string | null;
  response_extended: boolean;
  decision_extended: boolean;
  info_note: string | null;
  info_requested_at: string | null;
  info_reply: string | null;
  info_replied_at: string | null;
  response: string | null;
  responded_at: string | null;
  decision_note: string | null;
  change: AppliedChange | null;
  withdraw_note: string | null;
  responded_by: UserRef | null;
  decided_by: UserRef | null;
  response_internal_note: string | null;
  decision_internal_note: string | null;
  current_status: string | null;
  current_level: string | null;
  files: OperationFile[];
  documents: ContestationDocument[];
  history: HistoryEntry[];
  allowed_actions: ContestAction[];
  changes: ChangeKind[];
}

/** The date somebody must act by: the response while the team owes one, then the decision. */
export function dueDate(c: Pick<Contestation, "status" | "response_due_on" | "decision_due_on">): string | null {
  if (c.status === "OPEN" || c.status === "MORE_INFO") return c.response_due_on;
  if (c.status === "RESPONDED") return c.decision_due_on;
  return null;
}

/** Severities below the current one (an upheld contestation can only lower it). */
export function lowerSeverities(current: string | null): Severity[] {
  const i = SEVERITIES.indexOf(current as Severity);
  return i <= 0 ? [] : [...SEVERITIES.slice(0, i)].reverse();
}

const PRIORITY_ORDER = ["P1", "P2", "P3", "P4"];

/** Priorities below the current one; an unset priority may be set to any level. */
export function lowerPriorities(current: string | null): string[] {
  if (current === null) return [];
  if (current === "UNSET") return PRIORITY_ORDER;
  return PRIORITY_ORDER.slice(PRIORITY_ORDER.indexOf(current) + 1);
}

export interface DecisionInput {
  outcome: Outcome;
  note: string;
  internalNote: string;
  kind: ChangeKind | "";
  severity: string;
  priority: string;
  controls: string;
  responsibleName: string;
  responsibleEmail: string;
  startsOn: string;
  expiresOn: string;
}

export type DecisionErrors = Partial<Record<"note" | "kind" | "severity" | "priority" | "controls" | "responsibleName" | "dates", true>>;

/** Client-side checks; the API validates everything again. */
export function validateDecision(v: DecisionInput): DecisionErrors {
  const e: DecisionErrors = {};
  if (v.note.trim().length < REASON_MIN) e.note = true;
  if (v.outcome === "DISMISSED") return e;
  if (!v.kind) e.kind = true;
  if (v.kind === "severity" && !v.severity) e.severity = true;
  if (v.kind === "priority" && !v.priority) e.priority = true;
  if (v.kind === "exception") {
    if (v.controls.trim().length < 10) e.controls = true;
    if (v.responsibleName.trim().length < 2) e.responsibleName = true;
    if (!v.startsOn || !v.expiresOn || v.expiresOn <= v.startsOn) e.dates = true;
  }
  return e;
}

/** Request body of POST …/decide. A dismissed contestation never carries a change. */
export function decisionBody(version: number, v: DecisionInput): Record<string, unknown> {
  const body: Record<string, unknown> = { version, outcome: v.outcome, note: v.note.trim(), internal_note: v.internalNote.trim() || null };
  if (v.outcome === "DISMISSED") return body;
  const change: Record<string, unknown> = { kind: v.kind };
  if (v.kind === "severity") change.severity = v.severity;
  if (v.kind === "priority") change.priority = v.priority;
  if (v.kind === "exception")
    change.exception = {
      compensating_controls: v.controls.trim(),
      responsible_name: v.responsibleName.trim(),
      responsible_email: v.responsibleEmail.trim() || null,
      starts_on: v.startsOn,
      expires_on: v.expiresOn,
    };
  return { ...body, change };
}

/** Where the contested item lives in the audit. */
export function targetHref(auditId: string, c: Pick<Contestation, "target_kind" | "target_id">): string {
  return c.target_kind === "finding" ? `/app/audits/${auditId}/technical/findings#finding-${c.target_id}` : `/app/audits/${auditId}/vulnerabilities/${c.target_id}`;
}
