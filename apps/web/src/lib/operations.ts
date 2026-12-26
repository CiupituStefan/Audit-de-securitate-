/**
 * Sprint 07 — audit operations: types mirroring the API schemas and pure helpers used
 * by the UI (and unit-tested). The server is authoritative for every rule; these
 * helpers only decide what to show (allowed actions come from the API where it can
 * compute them, e.g. TaskOut.allowed_transitions).
 */
import type { UserRef } from "./types";

export const TASK_STATUSES = ["TODO", "IN_PROGRESS", "BLOCKED", "WAITING_CLIENT", "WAITING_REVIEW", "DONE", "CANCELLED"] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];
export const TASK_PRIORITIES = ["low", "medium", "high", "critical"] as const;
export type TaskPriority = (typeof TASK_PRIORITIES)[number];
/** Statuses that need a reason (mirrors the API's TASK_NOTE_REQUIRED). */
export const TASK_NOTE_REQUIRED: readonly TaskStatus[] = ["BLOCKED", "CANCELLED"];

export const REQUEST_STATUSES = ["OPEN", "CLIENT_RESPONDED", "UNDER_REVIEW", "ACCEPTED", "REJECTED", "EXPIRED"] as const;
export type RequestStatus = (typeof REQUEST_STATUSES)[number];
export const REQUEST_KINDS = ["document", "clarification", "evidence"] as const;
export type RequestKind = (typeof REQUEST_KINDS)[number];
/** Statuses in which the client may answer (mirrors REQUEST_ANSWERABLE). */
export const REQUEST_ANSWERABLE: readonly RequestStatus[] = ["OPEN", "CLIENT_RESPONDED", "REJECTED"];

export const CALENDAR_KINDS = [
  "opening_meeting",
  "technical_meeting",
  "results_meeting",
  "other_meeting",
  "milestone",
  "delivery_deadline",
  "remediation_deadline",
] as const;
export type CalendarKind = (typeof CALENDAR_KINDS)[number];
export const MEETING_KINDS: readonly CalendarKind[] = ["opening_meeting", "technical_meeting", "results_meeting", "other_meeting"];

export const REMEDIATION_LIFECYCLE = [
  "OPEN",
  "PLANNED",
  "IN_PROGRESS",
  "IMPLEMENTED",
  "RETEST_REQUIRED",
  "VERIFIED",
  "ACCEPTED_RISK",
  "REOPENED",
] as const;
export type RemediationLifecycle = (typeof REMEDIATION_LIFECYCLE)[number];

export const TEAM_MEMBER_STATUSES = ["active", "suspended", "withdrawn"] as const;
export type TeamMemberStatus = (typeof TEAM_MEMBER_STATUSES)[number];
export const TECHNICAL_DOMAINS = [
  "network",
  "web_applications",
  "cloud",
  "identity",
  "endpoints",
  "databases",
  "vulnerability_management",
  "governance",
  "compliance",
  "physical",
  "other",
] as const;

export interface HistoryEntry {
  id: string;
  action: string;
  actor: UserRef | null;
  actor_side: string;
  from_status: string | null;
  to_status: string | null;
  note: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditTask {
  id: string;
  audit_id: string;
  audit_reference: string;
  title: string;
  description: string | null;
  assignee: UserRef | null;
  priority: TaskPriority;
  due_date: string | null;
  overdue: boolean;
  status: TaskStatus;
  status_note: string | null;
  client_visible: boolean;
  technical_evidence_id: string | null;
  document_request_id: string | null;
  version: number;
  created_by: UserRef | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  allowed_transitions: TaskStatus[];
}

export interface CalendarFilters {
  auditors: UserRef[];
  clients: { id: string; name: string }[];
}

export interface CalendarEvent {
  id: string;
  audit_id: string;
  audit_reference: string;
  client_organization_id: string;
  kind: CalendarKind;
  title: string;
  description: string | null;
  location: string | null;
  starts_at: string;
  ends_at: string;
  timezone: string;
  visibility: "team" | "engagement";
  status: "scheduled" | "cancelled";
  cancel_reason: string | null;
  remind_minutes: number | null;
  attendees: UserRef[];
  version: number;
  created_at: string;
  updated_at: string;
}

export interface OperationFile {
  id: string;
  filename: string;
  version: number;
  supersedes_id: string | null;
  content_type: string;
  size_bytes: number;
  sha256: string;
  description: string | null;
  uploaded_by: UserRef | null;
  uploaded_side: string;
  uploaded_at: string;
  scan_status: string;
  disposed_at?: string | null;
  attached_message_id: string | null;
}

export interface DocumentRequest {
  id: string;
  audit_id: string;
  audit_reference: string;
  label: string;
  kind: RequestKind;
  title: string;
  description: string | null;
  due_date: string;
  overdue: boolean;
  status: RequestStatus;
  assignee: UserRef | null;
  match_id: string | null;
  response_text: string | null;
  responded_at: string | null;
  responded_by: UserRef | null;
  decision_note: string | null;
  decided_at: string | null;
  decided_by: UserRef | null;
  version: number;
  created_by: UserRef | null;
  created_at: string;
  files: OperationFile[];
}

export interface Conversation {
  id: string;
  audit_id: string;
  subject_type: string;
  subject_id: string;
  title: string;
  internal: boolean;
  created_at: string;
  last_message_at: string | null;
  unread: number;
}

export interface Message {
  id: string;
  author: UserRef | null;
  author_side: string;
  body: string;
  attachments: OperationFile[];
  requires_ack: boolean;
  created_at: string;
  receipts: { user: UserRef | null; kind: "read" | "acknowledged"; created_at: string }[];
}

export interface RemediationLifecycleView {
  id: string;
  match_id: string;
  lifecycle_status: RemediationLifecycle;
  status: string;
  measure: string | null;
  owner: UserRef | null;
  priority: string;
  due_date: string | null;
  overdue: boolean;
  retest_requested_at: string | null;
  history: HistoryEntry[];
}

export interface Dashboard {
  role: "platform" | "lead" | "reviewer" | "client";
  generated_at: string;
  counters: { key: string; value: number }[];
  items: Record<string, Record<string, unknown>[]>;
  limitations: string[];
}

export const OPS_TABS = ["tasks", "calendar", "requests", "questionnaires", "messages"] as const;
export type OpsTab = (typeof OPS_TABS)[number];

export function parseTab(raw: string | string[] | undefined): OpsTab {
  const v = Array.isArray(raw) ? raw[0] : raw;
  return (OPS_TABS as readonly string[]).includes(v ?? "") ? (v as OpsTab) : "tasks";
}

type Tone = "neutral" | "info" | "success" | "warning" | "danger";

export function taskTone(status: TaskStatus): Tone {
  switch (status) {
    case "DONE":
      return "success";
    case "BLOCKED":
      return "danger";
    case "WAITING_CLIENT":
    case "WAITING_REVIEW":
      return "warning";
    case "IN_PROGRESS":
      return "info";
    default:
      return "neutral";
  }
}

export function requestTone(status: RequestStatus): Tone {
  switch (status) {
    case "ACCEPTED":
      return "success";
    case "REJECTED":
    case "EXPIRED":
      return "danger";
    case "CLIENT_RESPONDED":
    case "UNDER_REVIEW":
      return "info";
    default:
      return "warning";
  }
}

export function lifecycleTone(status: RemediationLifecycle): Tone {
  switch (status) {
    case "VERIFIED":
      return "success";
    case "ACCEPTED_RISK":
      return "info";
    case "REOPENED":
      return "danger";
    case "IMPLEMENTED":
    case "RETEST_REQUIRED":
      return "warning";
    default:
      return "neutral";
  }
}

export const needsNote = (to: TaskStatus) => TASK_NOTE_REQUIRED.includes(to);
export const isMeeting = (kind: CalendarKind) => MEETING_KINDS.includes(kind);
export const canAnswer = (status: RequestStatus) => REQUEST_ANSWERABLE.includes(status);

/**
 * `datetime-local` value (wall time, no zone) + IANA time zone → ISO string with the
 * zone's UTC offset at that instant. Returns null for invalid input. The API refuses
 * naive datetimes, so the zone is always explicit.
 */
export function zonedToIso(local: string, timeZone: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(local);
  if (!m) return null;
  const [y, mo, d, h, mi] = m.slice(1).map(Number);
  let guess = Date.UTC(y, mo - 1, d, h, mi);
  try {
    // Two passes handle the offset changing across the guess (DST edges).
    for (let i = 0; i < 2; i++) {
      const offset = tzOffsetMinutes(new Date(guess), timeZone);
      guess = Date.UTC(y, mo - 1, d, h, mi) - offset * 60_000;
    }
  } catch {
    return null;
  }
  const offset = tzOffsetMinutes(new Date(guess), timeZone);
  const sign = offset >= 0 ? "+" : "-";
  const abs = Math.abs(offset);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:00${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** Offset of `timeZone` from UTC at `date`, in minutes (Europe/Bucharest in July: +180). */
export function tzOffsetMinutes(date: Date, timeZone: string): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    hourCycle: "h23",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).formatToParts(date);
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value);
  const asUtc = Date.UTC(get("year"), get("month") - 1, get("day"), get("hour"), get("minute"));
  return Math.round((asUtc - Math.floor(date.getTime() / 60_000) * 60_000) / 60_000);
}

export function isValidTimeZone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return tz.length > 0;
  } catch {
    return false;
  }
}

/** Format an instant in the event's own time zone (the UI always states the zone). */
export function formatInZone(iso: string, timeZone: string, locale: string): string {
  return new Intl.DateTimeFormat(locale === "ro" ? "ro-RO" : "en-GB", {
    timeZone,
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(iso));
}

export type FieldErrors = Partial<Record<string, string>>;

/** Client-side form checks (the server repeats every one of them). Values are i18n keys. */
export function validateTask(v: { title: string; due_date?: string }, today: string): FieldErrors {
  const e: FieldErrors = {};
  const title = v.title.trim();
  if (title.length < 3 || title.length > 200) e.title = "titleLength";
  if (v.due_date && !/^\d{4}-\d{2}-\d{2}$/.test(v.due_date)) e.due_date = "invalidDate";
  void today;
  return e;
}

export function validateRequest(v: { title: string; due_date: string }, today: string): FieldErrors {
  const e: FieldErrors = {};
  if (v.title.trim().length < 3 || v.title.trim().length > 200) e.title = "titleLength";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v.due_date)) e.due_date = "invalidDate";
  else if (v.due_date < today) e.due_date = "dueInPast";
  return e;
}

export function validateEvent(v: {
  title: string;
  kind: CalendarKind;
  starts_local: string;
  ends_local: string;
  timezone: string;
}): FieldErrors {
  const e: FieldErrors = {};
  if (v.title.trim().length < 3 || v.title.trim().length > 200) e.title = "titleLength";
  if (!isValidTimeZone(v.timezone)) e.timezone = "invalidTimezone";
  if (!v.starts_local) e.starts_local = "required";
  if (isMeeting(v.kind)) {
    if (!v.ends_local) e.ends_local = "required";
    else if (v.starts_local && v.ends_local <= v.starts_local) e.ends_local = "endBeforeStart";
  }
  return e;
}

/** Random key for the Idempotency-Key header (one per user action, reused on retry). */
export function newIdempotencyKey(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return `ui-${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export function counterMap(d: Dashboard): Record<string, number> {
  return Object.fromEntries(d.counters.map((c) => [c.key, c.value]));
}
