import { zonedToIso } from "./operations";
import type { Membership, Role } from "./types";

/** The security log (Sprint 20). Mirrors app/schemas/security_log.py. */
export const LOG_CATEGORIES = ["sign_in", "people", "settings", "assets", "audits", "tests", "files", "data", "platform"] as const;
export type LogCategory = (typeof LOG_CATEGORIES)[number];
/** What platform administrators' own log has (PLATFORM in app/core/security_log.py). */
export const PLATFORM_CATEGORIES: readonly LogCategory[] = ["people", "settings", "data", "platform"];
export const LOG_OUTCOMES = ["success", "failure", "denied"] as const;
export type LogOutcome = (typeof LOG_OUTCOMES)[number];
export const LOG_ACTORS = ["person", "platform_admin", "other", "nobody"] as const;
export type LogActor = (typeof LOG_ACTORS)[number];

export interface LogEvent {
  id: number;
  occurred_at: string;
  category: LogCategory;
  action: string;
  /** What happened, in the reader's language. */
  what: string;
  outcome: LogOutcome;
  actor_kind: LogActor;
  /** As it was at that moment. */
  actor_name: string | null;
  /** When it is another one today. */
  actor_name_now?: string | null;
  /** It changed since, before the log kept the old one. */
  actor_name_unsure?: boolean;
  actor_email: string | null;
  actor_organization: string | null;
  organization: { id: string; name: string } | null;
  target_type: string | null;
  target_id: string | null;
  target_name: string | null;
  target_name_now?: string | null;
  audit_id: string | null;
  audit_reference: string | null;
  ip_address: string | null;
  browser: string | null;
  details: Record<string, unknown>;
}

export interface LogChoices {
  people: { id: string; full_name: string; organization: string | null }[];
  audits: { id: string; reference: string; title: string }[];
  categories: LogCategory[];
  complete_since: string;
  file_max_days: number;
}

export const OUTCOME_VARIANT = { success: "success", failure: "danger", denied: "warning" } as const;
export const PAGE_SIZE = 50;
const ZONE = "Europe/Bucharest";
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Roles that may read the log (audit_log:read in the API). */
const READERS: readonly Role[] = ["org_admin", "lead_auditor", "client_admin"];
export function logMemberships(memberships: Membership[]): Membership[] {
  return memberships.filter((m) => READERS.includes(m.role));
}

/** What the address of the page asks for; anything that makes no sense is left out. */
export interface LogFilter {
  from?: string;
  to?: string;
  category?: LogCategory;
  outcome?: LogOutcome;
  person?: string;
  audit?: string;
  organization?: string;
  before?: string;
}

export function readFilter(sp: Record<string, string | string[] | undefined>): LogFilter {
  const one = (k: string, ok: (v: string) => boolean) => {
    const v = [sp[k]].flat()[0];
    return v !== undefined && ok(v) ? v : undefined;
  };
  const day = (v: string) => DAY.test(v) && dayStart(v) !== null;
  const filter: LogFilter = {
    from: one("from", day),
    to: one("to", day),
    category: LOG_CATEGORIES.find((c) => c === one("category", () => true)),
    outcome: LOG_OUTCOMES.find((o) => o === one("outcome", () => true)),
    person: one("person", (v) => UUID.test(v)),
    audit: one("audit", (v) => UUID.test(v)),
    organization: one("organization", (v) => UUID.test(v)),
    before: one("before", (v) => /^[1-9]\d{0,17}$/.test(v)),
  };
  return Object.fromEntries(Object.entries(filter).filter(([, v]) => v !== undefined));
}

/** Midnight in Romania on that day, `plus` days later; null for a day that does not exist. */
export function dayStart(day: string, plus = 0): string | null {
  const date = new Date(`${day}T00:00:00Z`);
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== day) return null;
  date.setUTCDate(date.getUTCDate() + plus);
  return zonedToIso(`${date.toISOString().slice(0, 10)}T00:00`, ZONE);
}

export const today = (now = new Date()): string => new Intl.DateTimeFormat("en-CA", { timeZone: ZONE }).format(now);

/** The filter as the API reads it. The last day is included whole. */
export function toApi(f: LogFilter): Record<string, string> {
  const out = {
    since: f.from && dayStart(f.from),
    until: f.to && dayStart(f.to, 1),
    category: f.category,
    outcome: f.outcome,
    person_id: f.person,
    audit_id: f.audit,
    before_id: f.before,
  };
  return Object.fromEntries(Object.entries(out).filter((e): e is [string, string] => Boolean(e[1])));
}

/** What the file is asked for with, next to the proof of identity; null for a period that makes no sense. */
export function fileRequest(f: LogFilter, from: string, to: string, format: string): Record<string, string> | null {
  if (!dayStart(from) || !dayStart(to) || from > to) return null;
  return { format, ...toApi({ ...f, from, to, before: undefined }) };
}

/** Address of the same search; `change` replaces some of it. */
export function toSearch(base: Record<string, string>, f: LogFilter, change: LogFilter = {}): string {
  const all = Object.entries({ ...base, ...f, ...change }).filter((e): e is [string, string] => Boolean(e[1]));
  return new URLSearchParams(all).toString();
}

/** Where the record can be opened by whoever reads the log of the client `org`. */
export function recordHref(e: Pick<LogEvent, "target_type" | "target_id" | "target_name">, org: string | null): string | null {
  if (!org || !e.target_id || !e.target_name) return null;
  const pages: Record<string, string> = { asset: "/app/assets", library_document: "/app/documents", client_risk: "/app/client-risks", client_fix: "/app/client-fixes" };
  const page = e.target_type ? pages[e.target_type] : undefined;
  return page ? `${page}/${e.target_id}?org=${org}` : null;
}

/** One line for each detail; a change shows what it was and what it became. */
export function detailLines(details: Record<string, unknown>): [string, string][] {
  const show = (v: unknown): string => {
    if (v === null || v === undefined || v === "") return "—";
    if (Array.isArray(v)) return v.map(show).join(", ");
    if (typeof v === "object") {
      const o = v as Record<string, unknown>;
      if (Object.keys(o).length === 2 && "from" in o && "to" in o) return `${show(o.from)} → ${show(o.to)}`;
      return Object.entries(o)
        .map(([k, x]) => `${k}: ${show(x)}`)
        .join("; ");
    }
    return String(v);
  };
  return Object.entries(details).map(([k, v]) => [k, show(v)]);
}
