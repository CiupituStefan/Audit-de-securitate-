/**
 * Sprint 17 — lists of controls, conclusions with sources and the client's page.
 * Mirrors app/core/compliance.py; the API checks every rule again.
 */
import type { AuditRef } from "./client-risk";
import type { TeamFix } from "./client-fix";
import type { LinkedAnswer } from "./questionnaire";
import type { Assessment, ComplianceStatus } from "./reports";

export type Title = Partial<Record<"ro" | "en", string>> | null;
export type ListOwner = "platform" | "firm" | "client";
export type Unassessed = "no_list" | "not_assessed";
export const SOURCE_KINDS = ["evidence", "document", "answer", "observation"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];
export type SourceProblem = "rejected" | "withdrawn" | "changed" | "disposed";
export const METHODS = ["interview", "inspection"] as const;
export type Method = (typeof METHODS)[number];

export const OBSERVATION_MIN = 10;
export const NOT_APPLICABLE_MAX = 200; // controls in one request

type Variant = "neutral" | "info" | "success" | "warning" | "danger";
export const CONCLUSION_VARIANT: Record<ComplianceStatus, Variant> = {
  COMPLIANT: "success",
  PARTIALLY_COMPLIANT: "warning",
  NON_COMPLIANT: "danger",
  INSUFFICIENT_EVIDENCE: "info",
  NOT_ASSESSED: "neutral",
  NOT_APPLICABLE: "neutral",
};

/** The two rules of a conclusion (the same as the API). */
export const needsSource = (s: ComplianceStatus) => s === "COMPLIANT" || s === "PARTIALLY_COMPLIANT";
export const needsRecommendation = (s: ComplianceStatus) => s === "NON_COMPLIANT" || s === "PARTIALLY_COMPLIANT";

export interface ScopeFramework {
  key: string;
  name: string;
  owner: ListOwner | null;
  has_list: boolean;
}

export interface ControlList {
  id: string;
  owner: ListOwner;
  name: string;
  version: string;
  source: string;
  licence: string | null;
  reviewed: string;
  completeness: string;
  completeness_note: Title;
  needs_interpretation: boolean;
}

export interface FrameworkState {
  key: string;
  name: string;
  in_scope: boolean;
  fixed: boolean;
  lists: ControlList[];
  current: ControlList | null;
  total: number;
  assessed: number;
  counts: Partial<Record<ComplianceStatus, number>>;
  no_source: number;
  source_problems: number;
  unassessed: Unassessed | null;
}

export interface ControlRow {
  id: string;
  title: Title;
  heading: boolean;
  parent: string | null;
  recommended: boolean;
  status: ComplianceStatus;
  assessment_id: string | null;
  assessed_at: string | null;
  sources: number;
  no_source: boolean;
  source_problem: boolean;
  documents: number;
  answers: number;
  shared: boolean;
}

export interface FrameworkDetail extends FrameworkState {
  controls: ControlRow[];
}

export interface Source {
  kind: SourceKind;
  id: string | null;
  label: string;
  sha256: string | null;
  problem: SourceProblem | null;
  method: Method | null;
  on: string | null;
  who: string | null;
  text: string | null;
}

export interface AssessmentView extends Assessment {
  sources: Source[];
  no_source: boolean;
}

export interface ControlDetail {
  framework: FrameworkState;
  id: string;
  title: Title;
  body: string | null;
  status: ComplianceStatus;
  can_assess: boolean;
  can_verify: boolean;
  history: AssessmentView[];
  documents: { share_id: string; label: string; status: string; note: string | null }[];
  answers: LinkedAnswer[];
  related: { framework: string; version: string; control_id: string; relation: string; rationale: string }[];
  shared: TeamFix | null;
}

export interface SourceChoice {
  id: string;
  label: string;
  on: string | null;
  text: Title;
}
export interface SourceChoices {
  evidence: SourceChoice[];
  documents: SourceChoice[];
  answers: SourceChoice[];
}

export interface BeforeFramework {
  key: string;
  name: string;
  unassessed: Unassessed | null;
  total: number;
  not_assessed: { id: string; title: Title }[];
  no_source: { id: string; title: Title }[];
  source_problem: { id: string; title: Title }[];
  gaps: { id: string; title: Title; status: ComplianceStatus; published: boolean }[];
}

export interface PublishedFramework {
  key: string;
  name: string;
  version: string;
  owner: string | null;
  other_versions: boolean;
  columns: { audit: AuditRef; published_at: string; report_id: string; version_id: string }[];
  controls: { id: string; title: Title; cells: ({ status: ComplianceStatus; assessed_at: string | null; recommendation: string | null } | null)[] }[];
}
export interface ComplianceOverview {
  organization: { id: string; name: string };
  frameworks: PublishedFramework[];
}

export interface OwnList {
  id: string;
  framework: string;
  name: string;
  version: string;
  revision: number;
  language: string;
  content_class: string;
  publisher: string;
  source: string;
  licence: string;
  usage_rights: string;
  status: string;
  completeness: string;
  completeness_note: string | null;
  controls: number;
  imported_at: string;
  newest: boolean;
  audits: number;
  offers: { id: string; audit: AuditRef; offered_at: string; in_use: boolean }[];
}
export interface OwnLists {
  organization: { id: string; name: string };
  kind: "provider" | "client";
  manage: boolean;
  offer: boolean;
  lists: OwnList[];
  running_audits: AuditRef[];
}

export interface ImportResult {
  imported: boolean;
  created: boolean;
  catalog_id: string | null;
  sha256: string;
  controls: number;
  headings: number;
  errors: { row: number; code: string; detail: string }[];
  sample: { control_id: string; parent: string | null; kind: string; title: Title; body: string | null }[];
  changes: { version: string; revision: number; added: number; removed: number; changed: number } | null;
}

/** The title in the reader's language, else in the other one, else only the identifier. */
export function controlTitle(c: { id: string; title: Title }, locale: string): string {
  const other = locale === "ro" ? "en" : "ro";
  const title = c.title?.[locale as "ro" | "en"] ?? c.title?.[other];
  return title ? `${c.id} — ${title}` : c.id;
}

export const FILTERS = ["all", "to_do", "gaps", "no_source", "source_problem", "linked", "shared"] as const;
export type Filter = (typeof FILTERS)[number];

export function matches(c: ControlRow, filter: Filter): boolean {
  switch (filter) {
    case "all":
      return true;
    case "to_do":
      return c.status === "NOT_ASSESSED";
    case "gaps":
      return needsRecommendation(c.status);
    case "no_source":
      return c.no_source;
    case "source_problem":
      return c.source_problem;
    case "linked":
      return c.documents + c.answers > 0;
    case "shared":
      return c.shared;
  }
}

/** The controls to show, each under the headings above it. */
export function visibleControls(all: ControlRow[], filter: Filter, text: string, locale: string): ControlRow[] {
  const q = text.trim().toLocaleLowerCase(locale);
  const byId = new Map(all.map((c) => [c.id, c]));
  const keep = new Set<string>();
  for (const c of all) {
    if (c.heading || !matches(c, filter) || (q && !controlTitle(c, locale).toLocaleLowerCase(locale).includes(q))) continue;
    for (let x: ControlRow | undefined = c; x && !keep.has(x.id); x = x.parent ? byId.get(x.parent) : undefined) keep.add(x.id);
  }
  // A parent that is itself a control is shown too: the rows below it would lose their place.
  return all.filter((c) => keep.has(c.id));
}

const base = (auditId: string) => `/app/audits/${auditId}/reports/compliance`;
export const frameworkHref = (auditId: string, framework: string, list?: string | null) =>
  `${base(auditId)}/framework?${new URLSearchParams({ framework, ...(list ? { list } : {}) })}`;
export const controlHref = (auditId: string, framework: string, control: string, list?: string | null) =>
  `${base(auditId)}/control?${new URLSearchParams({ framework, control, ...(list ? { list } : {}) })}`;

/** Roles with control_list:manage (mirrors apps/api/app/core/rbac.py). A hint for the menu only. */
export function listMemberships<M extends { organization_kind: string; role: string }>(memberships: M[]): M[] {
  return memberships.filter((m) => (m.organization_kind === "client" ? m.role === "client_admin" : m.role === "org_admin"));
}
