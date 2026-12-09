import type { AuditStatus, AuthorizationEffectiveStatus, Criticality, Membership, Member, ScopeStatus } from "./types";

type Variant = "neutral" | "info" | "success" | "warning" | "danger";

export const AUDIT_STATUS_VARIANT: Record<AuditStatus, Variant> = {
  DRAFT: "neutral",
  PENDING_APPROVAL: "warning",
  APPROVED: "info",
  IN_PROGRESS: "info",
  EVIDENCE_COLLECTION: "info",
  REVIEW: "warning",
  COMPLETED: "success",
  CANCELLED: "danger",
};

export const SCOPE_STATUS_VARIANT: Record<ScopeStatus, Variant> = {
  DRAFT: "neutral",
  SUBMITTED: "warning",
  APPROVED: "success",
  REJECTED: "danger",
  SUPERSEDED: "neutral",
};

export const AUTHORIZATION_STATUS_VARIANT: Record<AuthorizationEffectiveStatus, Variant> = {
  DRAFT: "neutral",
  NOT_YET_VALID: "warning",
  ACTIVE: "success",
  EXPIRED: "danger",
  REVOKED: "danger",
};

export const CRITICALITY_VARIANT: Record<Criticality, Variant> = {
  low: "neutral",
  medium: "info",
  high: "warning",
  critical: "danger",
};

/** Provider memberships whose role may create audits (mirrors the API's audit:manage). */
export function auditManagerMemberships(memberships: Membership[]): Membership[] {
  return memberships.filter(
    (m) => m.organization_kind === "provider" && (m.role === "org_admin" || m.role === "lead_auditor"),
  );
}

/** Members eligible to lead an audit or be responsible for an authorization. */
export function auditorMembers(members: Member[]): Member[] {
  return members.filter(
    (m) => m.is_active && (m.role === "org_admin" || m.role === "lead_auditor" || m.role === "auditor"),
  );
}

/** Splits a textarea (one entry per line) into a clean list. */
export function linesToList(value: string): string[] {
  return value
    .split(/\r?\n/)
    .map((v) => v.trim())
    .filter(Boolean);
}

/** Builds a query string, omitting empty values. */
export function buildQuery(params: Record<string, string | number | null | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== null && v !== undefined && `${v}` !== "") qs.set(k, `${v}`);
  }
  const s = qs.toString();
  return s ? `?${s}` : "";
}

export function totalPages(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(total / pageSize));
}
