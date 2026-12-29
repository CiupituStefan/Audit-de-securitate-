import type { UserRef } from "./types";

/** A client's copy of its own data (Sprint 18). Mirrors app/core/data_export.py. */
export const EXPORT_STATUSES = ["QUEUED", "RUNNING", "READY", "FAILED", "EXPIRED", "DELETED"] as const;
export type ExportStatus = (typeof EXPORT_STATUSES)[number];
export const EXPORT_EVENTS = ["requested", "started", "retried", "ready", "failed", "downloaded", "deleted", "replaced", "expired", "erased"] as const;
export type ExportEventKind = (typeof EXPORT_EVENTS)[number];
export const EXPORT_ERRORS = ["timeout", "too_large", "requester_gone", "read_error", "storage_error", "internal_error", "lease_expired"] as const;
export type ExportError = (typeof EXPORT_ERRORS)[number];

type Variant = "neutral" | "info" | "success" | "warning" | "danger";
export const EXPORT_VARIANT: Record<ExportStatus, Variant> = {
  QUEUED: "info",
  RUNNING: "info",
  READY: "success",
  FAILED: "danger",
  EXPIRED: "neutral",
  DELETED: "neutral",
};

export interface DataExport {
  id: string;
  status: ExportStatus;
  lang: "ro" | "en";
  progress: number;
  requested_at: string;
  requested_by: UserRef | null;
  snapshot_at: string | null;
  ready_at: string | null;
  expires_at: string | null;
  ended_at: string | null;
  error_code: string | null;
  size_bytes: number | null;
  records: number | null;
  files_included: number | null;
  files_left_out: number | null;
  parts: { number: number; size_bytes: number; sha256: string }[];
  events: { kind: ExportEventKind; occurred_at: string; actor: UserRef | null; part: number | null }[];
}

export interface DataExports {
  exports: DataExport[];
  kept_days: number;
  access_ends_on: string | null;
}

export const working = (e: Pick<DataExport, "status">): boolean => e.status === "QUEUED" || e.status === "RUNNING";

export const errorKey = (code: string | null): ExportError => EXPORT_ERRORS.find((k) => k === code) ?? "internal_error";

/** Whose data can be asked for: organisations this person administers as a client. */
export function exportMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => m.organization_kind === "client" && (m.role === "client_admin" || m.role === "org_admin"));
}

/** The end of a relationship, as the platform administrator prepares it. */
export interface Ending {
  organization_id: string;
  organization_name: string;
  is_active: boolean;
  plan: { planned_on: string; created_at: string; created_by: UserRef | null } | null;
  export: { ready_at: string | null; downloaded: boolean; in_progress: boolean };
  open_audits: number;
  valid_authorizations: number;
  active_agents: number;
  live_tasks: number;
  active_links: number;
}

export const ENDING_STEPS = ["announced", "export", "audits", "authorizations", "agents", "tests", "links", "deactivated"] as const;
export type EndingStep = (typeof ENDING_STEPS)[number];

/** Which steps are done. A reminder of what is left: nothing here blocks or changes anything. */
export function endingSteps(e: Ending): Record<EndingStep, boolean> {
  return {
    announced: e.plan !== null || !e.is_active,
    export: e.export.downloaded,
    audits: e.open_audits === 0,
    authorizations: e.valid_authorizations === 0,
    agents: e.active_agents === 0,
    tests: e.live_tasks === 0,
    links: e.active_links === 0,
    deactivated: !e.is_active,
  };
}
