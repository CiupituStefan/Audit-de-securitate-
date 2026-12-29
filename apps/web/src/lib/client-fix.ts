/**
 * Sprint 16 — a client's problems to fix across audits. Mirrors app/core/client_fixes.py.
 *
 * Severities and verifications come from audit teams only; the client records what it
 * did. Nothing here verifies anything, and the API checks every call again.
 */
import type { AuditRef } from "./client-risk";
import type { ComplianceStatus } from "./reports";
import type { HistoryEntry, OperationFile } from "./operations";
import { ruleKey, tx, type Evidence, type Severity } from "./technical";
import type { UserRef } from "./types";

export const FIX_STATUSES = ["OPEN", "IN_PROGRESS", "DECLARED_FIXED", "ACCEPTED", "VERIFIED"] as const;
export type FixStatus = (typeof FIX_STATUSES)[number];
export type FixKind = "finding" | "vulnerability" | "compliance";
export type FixUpdateKind = "progress" | "due_date" | "done" | "reopen";
export type FixShareStatus = "SHARED" | "CHECKED" | "WITHDRAWN" | "UNUSED";
export const FIX_RESULTS = ["FIXED", "NOT_FIXED", "NOT_VERIFIED"] as const;
export type FixResult = (typeof FIX_RESULTS)[number];
type UpdateStatus = "OPEN" | "APPLIED" | "DECLINED" | "NOTED";

export const NOTE_MIN = 5;
export const NOTE_MAX = 5000;

type Variant = "neutral" | "info" | "success" | "warning" | "danger";
/** "Declared fixed" is a statement of the client, so it is not shown as a success. */
export const FIX_VARIANT: Record<FixStatus, Variant> = { OPEN: "danger", IN_PROGRESS: "warning", DECLARED_FIXED: "info", ACCEPTED: "neutral", VERIFIED: "success" };
export const RESULT_VARIANT: Record<FixResult, Variant> = { FIXED: "success", NOT_FIXED: "danger", NOT_VERIFIED: "warning" };
export const SHARE_VARIANT: Record<FixShareStatus, Variant> = { SHARED: "warning", CHECKED: "success", WITHDRAWN: "neutral", UNUSED: "neutral" };

export interface ClientFix {
  id: string;
  label: string;
  kind: FixKind;
  title: string;
  rule_id: string | null;
  cve: string | null;
  kev: boolean;
  /** Of a non-compliance (Sprint 17); null for the other kinds. */
  framework: string | null;
  control_id: string | null;
  conclusion: ComplianceStatus | null;
  target: string;
  asset: string | null;
  status: FixStatus;
  severity: Severity | null;
  found_at: string;
  owner: UserRef | null;
  owner_active: boolean;
  due_date: string | null;
  overdue: boolean;
  accepted_until: string | null;
  declared_fixed_at: string | null;
  verified_at: string | null;
  proposal_open: boolean;
  version: number;
}

export interface ClientFixList {
  organization: { id: string; name: string };
  manage: boolean;
  entries: ClientFix[];
  importable: { audit: AuditRef; completed_at: string | null; problems: number }[];
  running_audits: AuditRef[];
}

export interface ClientFixDetail extends ClientFix {
  recommendation: string | null;
  plan: string | null;
  cvss_now: string | null;
  kev_since: string | null;
  manage: boolean;
  work: boolean;
  owners: UserRef[];
  risk: { id: string; label: string; title: string } | null;
  risks: { id: string; label: string; title: string }[];
  occurrences: {
    audit: AuditRef;
    severity: Severity | null;
    conclusion: ComplianceStatus | null;
    priority: string | null;
    cvss_score: string | null;
    kev_listed: boolean | null;
    owner_name: string | null;
    left_as: FixStatus;
    concluded_at: string;
    match_id: string | null;
    finding_id: string | null;
  }[];
  updates: {
    id: string;
    kind: FixUpdateKind;
    body: string;
    proposed_due_date: string | null;
    status: UpdateStatus;
    author: UserRef | null;
    created_at: string;
    reviewed_by: UserRef | null;
    reviewed_at: string | null;
    review_note: string | null;
  }[];
  verifications: { id: string; audit: AuditRef; result: FixResult; note: string; evidence: number; created_at: string }[];
  files: OperationFile[];
  shares: { id: string; audit: AuditRef; status: FixShareStatus; shared_by: UserRef | null; shared_at: string; ended_at: string | null }[];
  history: HistoryEntry[];
}

/** An entry as the team of an audit sees it. */
export interface SeenFix {
  label: string;
  kind: FixKind;
  title: string;
  rule_id: string | null;
  cve: string | null;
  kev: boolean;
  // Absent from what an audit saw before Sprint 17.
  framework?: string | null;
  control_id?: string | null;
  conclusion?: ComplianceStatus | null;
  cvss: string | null;
  target: string;
  asset: string | null;
  severity: Severity | null;
  recommendation: string | null;
  status: FixStatus;
  plan: string | null;
  owner: string | null;
  due_date: string | null;
  found: { severity: Severity | null; conclusion?: ComplianceStatus | null; on: string; audit_reference: string | null }[];
  verifications: { result: FixResult; note: string | null; evidence: number; on: string; audit_reference: string | null }[];
  updates: { kind: FixUpdateKind; body: string; status: UpdateStatus; proposed_due_date: string | null; on: string }[];
  files: { id: string; filename: string; size_bytes: number; scan_status: string; side: string; on: string }[];
  match_id: string | null;
}

export interface TeamFix {
  entry_id: string;
  shared: boolean;
  share_status: FixShareStatus | null;
  shared_at: string | null;
  open: boolean;
  use_retest: boolean;
  entry: SeenFix;
}

export interface FixesBeforeCompletion {
  to_fix: { kind: FixKind; title: string; rule_id: string | null; target: string; severity: Severity | null; status: FixStatus }[];
  unverified: TeamFix[];
}

export const VIEWS = ["active", "mine", "overdue", "no_owner", "declared", "kev", "compliance", "accepted", "verified", "all"] as const;
export type View = (typeof VIEWS)[number];

/** Whether an entry belongs to a view of the list. */
export function inView(e: ClientFix, view: View, meId: string): boolean {
  switch (view) {
    case "all":
      return true;
    case "active":
      // Declared fixed is still open: nobody verified it.
      return e.status !== "VERIFIED" && e.status !== "ACCEPTED";
    case "mine":
      return e.owner?.id === meId && e.status !== "VERIFIED";
    case "overdue":
      return e.overdue;
    case "no_owner":
      return !e.owner_active && e.status !== "VERIFIED";
    case "declared":
      return e.status === "DECLARED_FIXED";
    case "kev":
      return e.kev && e.status !== "VERIFIED";
    case "compliance":
      return e.kind === "compliance" && e.status !== "VERIFIED";
    case "accepted":
      return e.status === "ACCEPTED";
    case "verified":
      return e.status === "VERIFIED";
  }
}

export const shareable = (e: ClientFix) => e.status !== "VERIFIED";

/** What the owner may record now (the same table as the API). */
export function updateKinds(status: FixStatus, proposalOpen: boolean): FixUpdateKind[] {
  switch (status) {
    case "OPEN":
    case "IN_PROGRESS":
      return proposalOpen ? ["progress", "done"] : ["progress", "due_date", "done"];
    case "DECLARED_FIXED":
      return ["progress", "reopen"];
    case "ACCEPTED":
      return ["progress"];
    case "VERIFIED":
      return [];
  }
}

/** The title in the reader's language: findings are known by their rule. */
export function fixTitle(technical: unknown, e: { rule_id: string | null; title: string }): string {
  return e.rule_id ? tx(technical, `rules.${ruleKey(e.rule_id)}.title`, e.title) : e.title;
}

export function fixAdvice(technical: unknown, e: { rule_id: string | null; recommendation: string | null }): string {
  return e.rule_id ? tx(technical, `rules.${ruleKey(e.rule_id)}.recommendation`, e.recommendation ?? "—") : (e.recommendation ?? "—");
}

/** Evidence of this audit that may show a fix; the API checks the rest (its date too). */
export function usableEvidence(all: Evidence[]): Evidence[] {
  return all.filter((e) => e.validation !== "rejected" && !e.disposed_at);
}

/** Roles with client_fix:read (mirrors apps/api/app/core/rbac.py). A hint for the menu only. */
export function clientFixMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => m.organization_kind === "client" && ["client_admin", "client_user", "viewer"].includes(m.role));
}
