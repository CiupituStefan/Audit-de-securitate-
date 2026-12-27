/**
 * Sprint 14 — a client's risks across audits. Mirrors app/core/client_risks.py.
 *
 * Levels come from audit teams only; the client records what it did. Nothing here
 * computes or changes a level, and the API checks every call again.
 */
import type { HistoryEntry } from "./operations";
import type { Localized, RiskLevel, RiskStatus, Treatment } from "./risk";
import type { AuditStatus, UserRef } from "./types";

export const FOLLOW_STATUSES = ["OPEN", "DECLARED_DONE", "ACCEPTED", "CLOSED"] as const;
export type FollowStatus = (typeof FOLLOW_STATUSES)[number];
export type ShareStatus = "SHARED" | "PICKED" | "WITHDRAWN" | "UNUSED";
export type FollowUpdateKind = "progress" | "due_date" | "done" | "reopen";
export type Change = "lower" | "same" | "higher";

export const NOTE_MIN = 5;
export const NOTE_MAX = 5000;

type Variant = "neutral" | "info" | "success" | "warning" | "danger";
/** "Done" is a declaration, so it is not shown as a success. */
export const FOLLOW_VARIANT: Record<FollowStatus, Variant> = { OPEN: "warning", DECLARED_DONE: "info", ACCEPTED: "neutral", CLOSED: "success" };
export const SHARE_VARIANT: Record<ShareStatus, Variant> = { SHARED: "warning", PICKED: "success", WITHDRAWN: "neutral", UNUSED: "neutral" };
export const CHANGE_VARIANT: Record<Change, Variant> = { lower: "success", same: "neutral", higher: "danger" };

export interface AuditRef {
  id: string;
  reference: string;
  title: string;
  status: AuditStatus;
  provider: string;
}

export interface ClientRisk {
  id: string;
  label: string;
  title: string;
  status: FollowStatus;
  level: RiskLevel | null;
  assessed_at: string | null;
  treatment: Treatment | null;
  owner: UserRef | null;
  owner_active: boolean;
  due_date: string | null;
  overdue: boolean;
  accepted_until: string | null;
  acceptance_expired: boolean;
  declared_done_at: string | null;
  proposal_open: boolean;
  merged_into: string | null;
  version: number;
}

export interface ClientRiskList {
  organization: { id: string; name: string };
  manage: boolean;
  entries: ClientRisk[];
  importable: { audit: AuditRef; completed_at: string | null; risks: number }[];
  running_audits: AuditRef[];
}

export interface ClientRiskAssessment {
  entry: string;
  audit: AuditRef;
  risk_id: string;
  risk: string;
  level: RiskLevel;
  inherent_level: RiskLevel;
  residual_level: RiskLevel | null;
  outcome: RiskStatus;
  closed_reason: string | null;
  assessed_at: string;
  methodology_title: Localized;
  methodology_version: number;
  change: Change | null;
  methodology_changed: boolean;
}

export interface ClientRiskDetail extends ClientRisk {
  description: string | null;
  threat: string | null;
  vulnerability: string | null;
  consequence: string | null;
  existing_controls: string | null;
  treatment_plan: string | null;
  manage: boolean;
  respond: boolean;
  merged_into_id: string | null;
  same_as: ClientRisk[];
  owners: UserRef[];
  assessments: ClientRiskAssessment[];
  updates: {
    id: string;
    kind: FollowUpdateKind;
    body: string;
    proposed_due_date: string | null;
    status: "OPEN" | "APPLIED" | "DECLINED" | "NOTED";
    author: UserRef | null;
    created_at: string;
    reviewed_by: UserRef | null;
    reviewed_at: string | null;
    review_note: string | null;
  }[];
  shares: { id: string; audit: AuditRef; status: ShareStatus; shared_by: UserRef | null; shared_at: string; ended_at: string | null }[];
  history: HistoryEntry[];
}

/** An entry as the team of an audit sees it. */
export interface SeenEntry {
  label: string;
  title: string;
  description: string | null;
  threat: string | null;
  vulnerability: string | null;
  consequence: string | null;
  existing_controls: string | null;
  status: FollowStatus;
  treatment: Treatment | null;
  treatment_plan: string | null;
  owner: string | null;
  due_date: string | null;
  accepted_until: string | null;
  assessments: {
    level: RiskLevel;
    outcome: RiskStatus;
    assessed_on: string;
    change: Change | null;
    methodology_changed: boolean;
    audit_reference: string | null;
    methodology: { title: Localized; version: number } | null;
  }[];
  updates: { kind: FollowUpdateKind; body: string; status: string; proposed_due_date: string | null; on: string }[];
}

export interface SharedEntry {
  share_id: string;
  status: ShareStatus;
  shared_at: string;
  risk_id: string | null;
  risk: string | null;
  entry: SeenEntry;
}

export interface OpenRiskRef {
  id: string;
  label: string;
  title: string;
  status: RiskStatus;
  level: RiskLevel | null;
  owner: string | null;
  due_date: string | null;
}

export interface BeforeCompletion {
  register_shared: boolean;
  open_risks: OpenRiskRef[];
  unrated: OpenRiskRef[];
  unused: SharedEntry[];
}

export const VIEWS = ["active", "mine", "overdue", "no_owner", "acceptance_expired", "accepted", "closed", "all"] as const;
export type View = (typeof VIEWS)[number];

/** Whether an entry belongs to a view of the list. An entry marked as the same risk as
 * another one shows only under "all". */
export function inView(e: ClientRisk, view: View, meId: string): boolean {
  if (view === "all") return true;
  if (e.merged_into) return false;
  const active = e.status === "OPEN" || e.status === "DECLARED_DONE";
  switch (view) {
    case "active":
      return active;
    case "mine":
      return e.owner?.id === meId && e.status !== "CLOSED";
    case "overdue":
      return e.overdue;
    case "no_owner":
      return !e.owner_active && e.status !== "CLOSED";
    case "acceptance_expired":
      return e.acceptance_expired;
    case "accepted":
      return e.status === "ACCEPTED";
    case "closed":
      return e.status === "CLOSED";
  }
}

export const shareable = (e: ClientRisk) => e.status !== "CLOSED" && !e.merged_into;

/** What the owner may record now (the same table as the API). */
export function updateKinds(status: FollowStatus, proposalOpen: boolean): FollowUpdateKind[] {
  switch (status) {
    case "OPEN":
      return proposalOpen ? ["progress", "done"] : ["progress", "due_date", "done"];
    case "DECLARED_DONE":
      return ["progress", "reopen"];
    case "ACCEPTED":
      return ["progress"];
    case "CLOSED":
      return [];
  }
}

/** Roles with client_risk:read (mirrors apps/api/app/core/rbac.py). A hint for the menu only. */
export function clientRiskMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => m.organization_kind === "client" && ["client_admin", "client_user", "viewer"].includes(m.role));
}
