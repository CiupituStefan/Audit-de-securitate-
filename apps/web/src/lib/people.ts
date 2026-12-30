import type { OrgRef, UserRef } from "./types";

/** Sprint 19 — people who leave, and what is held about a person (apps/api/app/schemas/people.py). */

export const WORK_KINDS = ["lead", "places", "tasks", "requests", "questionnaires", "risks", "followed_risks", "remediations", "followed_fixes", "documents", "meetings"] as const;
export type WorkKind = (typeof WORK_KINDS)[number];

export interface OpenWork {
  total: number;
  kinds: { kind: WorkKind; count: number; items: { id: string; label: string; title: string; audit: string | null }[] }[];
  last_admin: boolean;
}

export interface Departure {
  items: { kind: WorkKind; count: number; given: number; successor: UserRef | null }[];
}

export const CATEGORIES = ["account", "sign_in", "sessions", "links", "company_accounts", "notifications", "records", "log", "reports", "fields", "texts", "files", "backups"] as const;
export const AREAS = ["membership", "company_account", "organisation", "audits", "operations", "questionnaires", "technical", "vulnerabilities", "compliance", "reports", "risks", "fixes", "documents", "contestations", "administration"] as const;
export const OUTCOMES = ["deleted", "replaced", "kept"] as const;

export interface Place {
  category: (typeof CATEGORIES)[number];
  outcome: (typeof OUTCOMES)[number];
  count: number | null;
  area: (typeof AREAS)[number] | null;
}

export interface PersonPlaces {
  user: UserRef;
  places: Place[];
}

export const REMOVAL_STATUSES = ["REQUESTED", "PREPARED", "SCHEDULED", "DONE", "REFUSED", "CANCELLED"] as const;
export type RemovalStatus = (typeof REMOVAL_STATUSES)[number];
export const BLOCKERS = ["membership", "open_work", "legal_hold", "platform_admin"] as const;
export const REMOVAL_EVENTS = ["requested", "prepared", "approved", "refused", "cancelled", "blocked", "done"] as const;

export interface Standing {
  blocker: (typeof BLOCKERS)[number];
  organization: OrgRef | null;
  count: number;
}

export interface Removal {
  id: string;
  status: RemovalStatus;
  requested_at: string;
  execute_after: string | null;
  ended_at: string | null;
  can_cancel: boolean;
}

export interface AdminRemoval extends Removal {
  user: UserRef;
  code: string;
  reason: string;
  requested_by: UserRef | null;
  organization: OrgRef | null;
  prepared_by: UserRef | null;
  approved_by: UserRef | null;
  decision_note: string | null;
  standing: Standing[];
  result: Record<string, number> | null;
  events: { kind: (typeof REMOVAL_EVENTS)[number]; occurred_at: string; actor: UserRef | null }[];
}

export interface Removals {
  items: AdminRemoval[];
  administrators: number;
  wait_days: number;
}

export interface OrgRemoval {
  removal: Removal | null;
  standing: Standing[];
}

export interface MyData {
  places: Place[];
  removal: Removal | null;
  standing: Standing[];
  wait_days: number;
}

export const SOURCES = ["assets", "remediations", "vulnerability_exceptions", "audit_authorizations", "ip_range_attestations", "compliance_assessment_sources", "client_fix_occurrences"] as const;

export interface PeopleFound {
  items: { source: (typeof SOURCES)[number]; id: string; organization: string; audit: string | null; names: string[]; changeable: boolean; link: string }[];
  more: string[];
}

export const REMOVAL_VARIANT: Record<RemovalStatus, "info" | "warning" | "success" | "danger" | "neutral"> = {
  REQUESTED: "info",
  PREPARED: "info",
  SCHEDULED: "warning",
  DONE: "success",
  REFUSED: "danger",
  CANCELLED: "neutral",
};

export const isOpen = (r: Removal | null): boolean => r !== null && ["REQUESTED", "PREPARED", "SCHEDULED"].includes(r.status);

/** What may be done with a request now. The API decides; this only hides what it would refuse. */
export function decisions(r: AdminRemoval, me: string, administrators: number): { prepare: boolean; approve: boolean; refuse: boolean; cancel: boolean } {
  const others = r.user.id !== me && administrators > 1;
  return {
    prepare: r.status === "REQUESTED" && others && r.standing.length === 0,
    approve: r.status === "PREPARED" && others && r.standing.length === 0 && r.prepared_by?.id !== me,
    refuse: (r.status === "REQUESTED" || r.status === "PREPARED") && r.user.id !== me,
    cancel: r.can_cancel,
  };
}

/** Successors as the API takes them: one person for everything, or one for each kind. */
export const NOBODY = "";
export const EACH = "each";
export function successors(work: OpenWork, all: string, each: Partial<Record<WorkKind, string>>): Record<string, string | null> {
  return Object.fromEntries(work.kinds.map((k) => [k.kind, (all === EACH ? each[k.kind] : all) || null]));
}
