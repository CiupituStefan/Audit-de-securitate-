import type { HistoryEntry } from "./operations";
import type { UserRef } from "./types";

/** Data retention, legal hold and disposal (Sprint 12). Mirrors app/core/retention.py. */
export const RETENTION_CLASSES = ["authorization", "operation_file", "library_version", "vulnerability_document", "evidence", "notification"] as const;
export type RetentionClass = (typeof RETENTION_CLASSES)[number];

export type PolicyStatus = "DRAFT" | "APPROVED" | "REPLACED";
export type HoldScope = "audit" | "client";
export type HoldStatus = "ACTIVE" | "RELEASE_REQUESTED" | "RELEASED";

export const LIST_STATUSES = ["DRAFT", "SUBMITTED", "APPROVED", "COMPLETED", "REJECTED", "CANCELLED"] as const;
export type ListStatus = (typeof LIST_STATUSES)[number];
export const ITEM_STATUSES = ["PENDING", "EXCLUDED", "DISPOSED", "SKIPPED", "FAILED"] as const;
export type ItemStatus = (typeof ITEM_STATUSES)[number];

export const REASON_MIN = 10;
export const NOTE_MIN = 5;
export const TEXT_MAX = 2000;

type Variant = "neutral" | "info" | "success" | "warning" | "danger";
export const LIST_VARIANT: Record<ListStatus, Variant> = {
  DRAFT: "warning",
  SUBMITTED: "warning",
  APPROVED: "info",
  COMPLETED: "success",
  REJECTED: "neutral",
  CANCELLED: "neutral",
};
export const ITEM_VARIANT: Record<ItemStatus, Variant> = {
  PENDING: "warning",
  EXCLUDED: "neutral",
  DISPOSED: "success",
  SKIPPED: "neutral",
  FAILED: "danger",
};
export const HOLD_VARIANT: Record<HoldStatus, Variant> = { ACTIVE: "danger", RELEASE_REQUESTED: "warning", RELEASED: "neutral" };

type Periods = Record<RetentionClass, number>;
interface Org {
  id: string;
  name: string;
}

export interface RetentionPolicy {
  id: string;
  number: number;
  status: PolicyStatus;
  periods: Periods;
  note: string | null;
  author: UserRef | null;
  created_at: string;
  approved_by: UserRef | null;
  approved_at: string | null;
  replaced_at: string | null;
  version: number;
  can_approve: boolean;
}

export interface LegalHold {
  id: string;
  label: string;
  scope: HoldScope;
  status: HoldStatus;
  subject: string;
  client: string;
  audit_id: string | null;
  reason: string;
  case_reference: string | null;
  placed_by: UserRef | null;
  placed_at: string;
  release_requested_by: UserRef | null;
  release_requested_at: string | null;
  release_note: string | null;
  released_by: UserRef | null;
  released_at: string | null;
  version: number;
  can_release: boolean;
}

export interface DisposalList {
  id: string;
  label: string;
  status: ListStatus;
  created_at: string;
  created_by: UserRef | null;
  submitted_by: UserRef | null;
  submitted_at: string | null;
  decided_by: UserRef | null;
  decided_at: string | null;
  decision_note: string | null;
  completed_at: string | null;
  counts: Record<ItemStatus, number>;
  version: number;
}

export interface DisposalItem {
  id: string;
  kind: RetentionClass;
  label: string;
  client: string;
  audit_id: string;
  audit_reference: string;
  size_bytes: number;
  sha256: string;
  stored_at: string;
  period_from: string;
  eligible_at: string;
  status: ItemStatus;
  note: string | null;
  error: string | null;
  attempts: number;
  disposed_at: string | null;
  held: boolean;
}

export interface DisposalListDetail extends DisposalList {
  policy_number: number;
  can_decide: boolean;
  items: DisposalItem[];
  history: HistoryEntry[];
}

export interface PeriodRule {
  kind: RetentionClass;
  minimum: number;
  maximum: number;
  example: number;
}

export interface RetentionOverview {
  organization: Org;
  rules: PeriodRule[];
  minimum_days: number;
  approvers: number;
  policies: RetentionPolicy[];
  due: { kind: RetentionClass; eligible: number; held: number }[];
  holds: LegalHold[];
  lists: DisposalList[];
  clients: Org[];
  audits: { id: string; reference: string; title: string; client: string }[];
}

export interface ClientRetention {
  organization: Org;
  policies: { provider: Org; approved_at: string | null; periods: Periods | null }[];
  holds: { label: string; provider: string; scope: HoldScope; subject: string; audit_id: string | null; since: string }[];
  upcoming: {
    provider: string;
    kind: RetentionClass;
    label: string | null;
    audit_id: string;
    audit_reference: string;
    size_bytes: number;
    eligible_at: string;
    held: boolean;
  }[];
  upcoming_total: number;
  disposals: { id: string; label: string; provider: string; approved_at: string | null; files: number }[];
}

/** Organisations with a retention page: a provider's administrators, a client's administrator.
 * A hint for the menu only: the API re-checks every call. */
export function retentionMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => (m.organization_kind === "provider" ? m.role === "org_admin" : m.role === "client_admin"));
}

/** Whole years and remaining months, so that "120" can be read as ten years. */
export function splitMonths(months: number): { years: number; months: number } {
  return { years: Math.floor(months / 12), months: months % 12 };
}

/** Request body of a policy version; an unreadable number becomes 0, which the API refuses. */
export function policyBody(values: Record<string, string>, version?: number): { periods: Periods; note: string | null; version?: number } {
  const periods = Object.fromEntries(RETENTION_CLASSES.map((k) => [k, Number.parseInt(values[k] ?? "", 10) || 0])) as Periods;
  return { periods, note: values.note?.trim() || null, ...(version === undefined ? {} : { version }) };
}

/** "audit:<id>" or "client:<id>", the value of the hold's target selector. */
export function holdTarget(value: string): { scope: HoldScope; target_id: string } {
  const [scope, id] = value.split(":");
  return { scope: scope === "client" ? "client" : "audit", target_id: id ?? "" };
}

export function itemTotal(counts: Record<ItemStatus, number>): number {
  return ITEM_STATUSES.reduce((n, s) => n + (counts[s] ?? 0), 0);
}
