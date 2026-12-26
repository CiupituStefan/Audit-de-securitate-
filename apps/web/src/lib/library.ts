/**
 * Sprint 10 — client document library: types and the small rules shown in the UI.
 *
 * Everything here is a display hint. The API decides who sees, shares, approves,
 * downloads, reviews and links (app/services/library). A shared document informs the
 * auditor; it never sets a compliance status, a risk level or the verdict.
 */
import type { UserRef } from "./types";

export const DOC_TYPES = ["policy", "procedure", "plan", "certificate", "contract", "report", "record", "other"] as const;
export type DocType = (typeof DOC_TYPES)[number];

export const CLASSIFICATIONS = ["public", "internal", "confidential", "restricted"] as const;
export type Classification = (typeof CLASSIFICATIONS)[number];

export const DOC_STATUSES = ["DRAFT", "ACTIVE", "ARCHIVED"] as const;
export type DocStatus = (typeof DOC_STATUSES)[number];

export const SHARE_STATUSES = ["PENDING_APPROVAL", "ACTIVE", "REJECTED", "REVOKED"] as const;
export type ShareStatus = (typeof SHARE_STATUSES)[number];

export const REVIEW_STATUSES = ["accepted", "outdated", "insufficient"] as const;
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];

export const LINK_KINDS = ["compliance", "finding", "vulnerability", "risk"] as const;
export type LinkKind = (typeof LINK_KINDS)[number];

/** Frameworks whose control identifiers the API knows (app/services/questionnaires/templates.py). */
export const LINKABLE_FRAMEWORKS = ["iso_27001", "iso_27002", "nis2", "gdpr", "nist_csf", "cis_controls", "owasp_asvs", "owasp_top10"] as const;

/** Same table as DOC_TRANSITIONS in app/core/library.py. */
export const DOC_TRANSITIONS: Record<DocStatus, readonly DocStatus[]> = {
  DRAFT: ["ACTIVE", "ARCHIVED"],
  ACTIVE: ["ARCHIVED"],
  ARCHIVED: ["ACTIVE"],
};

/** Same limits as app/core/library.py. */
export const TITLE_MIN = 3;
export const TITLE_MAX = 200;
export const NOTE_MIN = 5;
export const TAGS_MAX = 10;
export const TAG_MAX = 40;
export const DUE_WITHIN_DAYS = 30;

export interface LibraryVersion {
  id: string;
  number: number;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  note: string | null;
  uploaded_by: UserRef | null;
  uploaded_at: string;
  scan_status: string;
  disposed_at?: string | null;
}

export interface ShareSummary {
  id: string;
  audit_id: string;
  audit_reference: string;
  version_number: number;
  status: ShareStatus;
  origin: string;
  note: string | null;
  requested_by: UserRef | null;
  requested_at: string;
  decided_by: UserRef | null;
  decided_at: string | null;
  decision_note: string | null;
  shared_at: string | null;
  revoked_at: string | null;
  revoke_note: string | null;
  version: number;
  can_decide: boolean;
  can_revoke: boolean;
}

export interface LibraryDocument {
  id: string;
  organization_id: string;
  reference: string;
  title: string;
  description: string | null;
  doc_type: DocType;
  classification: Classification;
  owner: UserRef | null;
  tags: string[];
  review_date: string | null;
  expiry_date: string | null;
  review_due: boolean;
  expiring: boolean;
  status: DocStatus;
  version: number;
  current_version: LibraryVersion | null;
  latest_version_number: number | null;
  open_shares: number;
  created_by: UserRef | null;
  created_at: string;
  updated_at: string;
}

export interface LibraryDocumentDetail extends LibraryDocument {
  versions: LibraryVersion[];
  shares: ShareSummary[];
  can_share: boolean;
  can_edit: boolean;
}

export interface AuditOption {
  id: string;
  reference: string;
  title: string;
  status: string;
}

export interface PendingApproval {
  share: ShareSummary;
  document_id: string;
  reference: string;
  title: string;
}

export interface Review {
  id: string;
  status: ReviewStatus;
  note: string | null;
  internal_note: string | null;
  reviewed_by: UserRef | null;
  reviewed_at: string;
}

export interface EvidenceLink {
  id: string;
  kind: LinkKind;
  target_id: string | null;
  framework: string | null;
  control_id: string | null;
  label: string;
  note: string | null;
  added_by: UserRef | null;
  added_at: string;
}

export interface SharedDocument {
  id: string;
  document_id: string;
  reference: string;
  title: string;
  description: string | null;
  doc_type: DocType;
  classification: Classification;
  expiry_date: string | null;
  expired: boolean;
  version: LibraryVersion;
  status: ShareStatus;
  origin: string;
  shared_at: string | null;
  requested_at: string;
  revoked_at: string | null;
  revoke_note: string | null;
  decision_note: string | null;
  reviews: Review[];
  latest_review: Review | null;
  links: EvidenceLink[];
  risk_sources: EvidenceLink[];
  can_download: boolean;
}

export interface Reusable {
  version_id: string;
  document_id: string;
  reference: string;
  title: string;
  classification: Classification;
  version_number: number;
  filename: string;
  shared: boolean;
  usable: boolean;
}

export interface HistoryEntry {
  id: string;
  action: string;
  actor: UserRef | null;
  actor_side: string;
  details: Record<string, unknown>;
  created_at: string;
}

/** Client memberships that may use the library (CLIENT_ADMIN, CLIENT_USER; viewers not). */
export function libraryMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => m.organization_kind === "client" && (m.role === "client_admin" || m.role === "client_user"));
}

/** "YYYY-MM-DD" plus n days, in UTC (no time-zone drift on date-only values). */
export function addDays(day: string, n: number): string {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}

export type DateState = "none" | "past" | "soon" | "later";

/** Where a review or expiry date stands against today (soon = within DUE_WITHIN_DAYS). */
export function dateState(day: string | null, today: string): DateState {
  if (!day) return "none";
  if (day < today) return "past";
  return day <= addDays(today, DUE_WITHIN_DAYS) ? "soon" : "later";
}

/** Same normalisation as clean_tags in app/core/library.py (trim, dedupe case-insensitively). */
export function cleanTags(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const tag = part.split(/\s+/).filter(Boolean).join(" ");
    if (!tag || seen.has(tag.toLowerCase())) continue;
    seen.add(tag.toLowerCase());
    out.push(tag);
  }
  return out;
}

export function tagsError(tags: string[]): "tooMany" | "tooLong" | null {
  if (tags.length > TAGS_MAX) return "tooMany";
  if (tags.some((t) => t.length > TAG_MAX)) return "tooLong";
  return null;
}

/** A non-accepted review needs a note (same rule as the API). */
export function reviewNeedsNote(status: ReviewStatus): boolean {
  return status !== "accepted";
}

/** Restricted documents need a second administrator's approval when shared. */
export function needsApproval(classification: Classification): boolean {
  return classification === "restricted";
}

export function sizeLabel(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const SHARE_VARIANT: Record<ShareStatus, "warning" | "success" | "neutral" | "danger"> = {
  PENDING_APPROVAL: "warning",
  ACTIVE: "success",
  REJECTED: "danger",
  REVOKED: "neutral",
};

export const REVIEW_VARIANT: Record<ReviewStatus, "success" | "warning" | "danger"> = {
  accepted: "success",
  outdated: "warning",
  insufficient: "danger",
};
