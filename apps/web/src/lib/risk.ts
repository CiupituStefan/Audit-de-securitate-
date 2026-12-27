/**
 * Sprint 09 — organisational risk register: types, the matrix lookup and the status
 * rules shown in the UI.
 *
 * The lookup mirrors app/core/risks.py (same cases in tests/unit/risk.test.ts and
 * tests/test_risks.py). It only previews the level while the auditor picks a likelihood
 * and an impact: the API reads the level from the frozen matrix and is the source of
 * truth. Nothing here computes a level from a vulnerability, a finding or an answer.
 */
import type { SeenEntry } from "./client-risk";
import type { UserRef } from "./types";

export const RISK_LEVELS = ["low", "medium", "high", "critical"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const RISK_STATUSES = [
  "IDENTIFIED",
  "ASSESSED",
  "TREATMENT_PLANNED",
  "IN_TREATMENT",
  "MONITORED",
  "ACCEPTED",
  "CLOSED",
] as const;
export type RiskStatus = (typeof RISK_STATUSES)[number];

export const TREATMENTS = ["mitigate", "transfer", "avoid", "accept"] as const;
export type Treatment = (typeof TREATMENTS)[number];

export const SOURCE_KINDS = ["vulnerability", "finding", "compliance", "questionnaire_answer", "document"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

export const UPDATE_KINDS = ["comment", "treatment_proposal", "progress"] as const;
export type UpdateKind = (typeof UPDATE_KINDS)[number];

/** Same table as RISK_TRANSITIONS in app/core/risks.py (ACCEPTED is reached only by acceptance). */
export const RISK_TRANSITIONS: Record<RiskStatus, readonly RiskStatus[]> = {
  IDENTIFIED: ["ASSESSED", "CLOSED"],
  ASSESSED: ["TREATMENT_PLANNED", "CLOSED"],
  TREATMENT_PLANNED: ["IN_TREATMENT", "ASSESSED", "CLOSED"],
  IN_TREATMENT: ["MONITORED", "CLOSED"],
  MONITORED: ["IN_TREATMENT", "CLOSED"],
  ACCEPTED: ["IN_TREATMENT", "CLOSED"],
  CLOSED: [],
};

/** Statuses from which the owner may ask for acceptance (ACCEPTABLE_FROM). */
export const ACCEPTABLE_FROM: readonly RiskStatus[] = [
  "ASSESSED",
  "TREATMENT_PLANNED",
  "IN_TREATMENT",
  "MONITORED",
];

export type Localized = { ro: string; en: string };

export interface ScaleItem {
  value: number;
  label: Localized;
  description?: Localized;
}

export interface MethodologyDefinition {
  title: Localized;
  description?: Localized;
  likelihood: ScaleItem[];
  impact: ScaleItem[];
  matrix: RiskLevel[][];
  categories: { key: string; label: Localized }[];
  acceptance_threshold: RiskLevel;
}

export interface MethodologyVersionSummary {
  id: string;
  number: number;
  status: "DRAFT" | "PUBLISHED" | "RETIRED";
  title: Localized;
  published_at: string | null;
}

export interface Methodology {
  id: string;
  organization_id: string;
  name: string;
  archived: boolean;
  created_by: UserRef | null;
  created_at: string;
  versions: MethodologyVersionSummary[];
}

export interface MethodologyVersion {
  id: string;
  methodology_id: string;
  number: number;
  status: "DRAFT" | "PUBLISHED" | "RETIRED";
  revision: number;
  definition: MethodologyDefinition;
  definition_sha256: string | null;
  published_at: string | null;
  published_by: UserRef | null;
  retired_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PublishedMethodology {
  id: string;
  methodology_id: string;
  methodology_name: string;
  number: number;
  title: Localized;
}

export interface Rating {
  likelihood: number;
  impact: number;
  level: RiskLevel;
}

export interface RatingEntry extends Rating {
  kind: "inherent" | "residual";
  rationale: string;
  rated_by: UserRef | null;
  created_at: string;
}

export interface RiskSource {
  id: string;
  kind: SourceKind;
  source_id: string;
  label: string;
  note: string | null;
  added_by: UserRef | null;
  added_at: string;
  /** Sprint 11: the finding or vulnerability has an open contestation. */
  contested?: boolean;
}

export interface Acceptance {
  id: string;
  level: RiskLevel;
  requires_approval: boolean;
  justification: string;
  review_until: string | null;
  status: "PENDING" | "APPROVED" | "REJECTED" | "WITHDRAWN";
  requested_by: UserRef | null;
  requested_at: string;
  decided_by: UserRef | null;
  decided_at: string | null;
  decision_note: string | null;
}

export interface ClientUpdate {
  id: string;
  kind: UpdateKind;
  body: string;
  proposed_treatment: Treatment | null;
  proposed_due_date: string | null;
  status: "OPEN" | "APPLIED" | "DECLINED" | "NOTED";
  author: UserRef | null;
  created_at: string;
  reviewed_by: UserRef | null;
  reviewed_at: string | null;
  review_note: string | null;
}

export interface ControlRef {
  framework: string;
  control_id: string;
}

export interface Risk {
  id: string;
  number: number;
  label: string;
  title: string;
  description: string | null;
  threat: string | null;
  vulnerability: string | null;
  consequence: string | null;
  categories: string[];
  asset_ids: string[];
  existing_controls: string | null;
  control_refs: ControlRef[];
  inherent: Rating | null;
  residual: Rating | null;
  treatment: Treatment | null;
  treatment_plan: string | null;
  owner: UserRef | null;
  due_date: string | null;
  status: RiskStatus;
  closed_reason: string | null;
  version: number;
  created_at: string;
  updated_at: string;
  sources: RiskSource[];
  pending_acceptance: Acceptance | null;
  open_proposals: number;
  /** Sprint 14: this risk assesses again an entry of the client's list. */
  origin_id?: string | null;
  origin?: SeenEntry | null;
}

export interface RiskDetail extends Risk {
  ratings: RatingEntry[];
  acceptances: Acceptance[];
  updates: ClientUpdate[];
}

export type HeatCell = { level: RiskLevel; count: number };

export interface RiskRegister {
  id: string;
  status: "DRAFT" | "SHARED";
  version: number;
  shared_at: string | null;
  methodology_version: MethodologyVersion;
  methodology_name: string;
  maps: { inherent: HeatCell[][]; residual: HeatCell[][] };
  counts: Record<RiskLevel, number>;
  risks: Risk[];
}

export interface Suggestion {
  kind: SourceKind;
  source_id: string;
  label: string;
  level: string | null;
}

export type { HistoryEntry } from "./operations";

/** The level of (likelihood, impact) in the matrix, or null if out of the scales. */
export function levelOf(defn: MethodologyDefinition, likelihood: number, impact: number): RiskLevel | null {
  if (!Number.isInteger(likelihood) || !Number.isInteger(impact)) return null;
  const row = defn.matrix[likelihood - 1];
  if (likelihood < 1 || impact < 1 || !row || impact > row.length) return null;
  return row[impact - 1] ?? null;
}

/** True when accepting a risk of this level needs the independent reviewer. */
export function needsApproval(defn: MethodologyDefinition, level: RiskLevel): boolean {
  return RISK_LEVELS.indexOf(level) > RISK_LEVELS.indexOf(defn.acceptance_threshold);
}

/** Level used for acceptance and counters: residual when rated, else inherent. */
export function effectiveLevel(r: Pick<Risk, "inherent" | "residual">): RiskLevel | null {
  return r.residual?.level ?? r.inherent?.level ?? null;
}

/** True when every row and every column of the matrix is non-decreasing (same rule as the API). */
export function isMonotonic(matrix: RiskLevel[][]): boolean {
  const o = (l: RiskLevel) => RISK_LEVELS.indexOf(l);
  for (let i = 0; i < matrix.length; i++)
    for (let j = 0; j < matrix[i].length; j++) {
      if (j > 0 && o(matrix[i][j]) < o(matrix[i][j - 1])) return false;
      if (i > 0 && o(matrix[i][j]) < o(matrix[i - 1][j])) return false;
    }
  return true;
}

export function canTransition(from: RiskStatus, to: RiskStatus): boolean {
  return RISK_TRANSITIONS[from].includes(to);
}

/** Visual weight of a level (Tailwind classes; colour is never the only signal: the label is always shown). */
export const LEVEL_CLASS: Record<RiskLevel, string> = {
  low: "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-100",
  medium: "bg-amber-100 text-amber-900 dark:bg-amber-900/40 dark:text-amber-100",
  high: "bg-orange-200 text-orange-950 dark:bg-orange-900/50 dark:text-orange-100",
  critical: "bg-red-200 text-red-950 dark:bg-red-900/60 dark:text-red-100",
};

export const localized = (text: Localized | undefined, locale: "ro" | "en") => (text ? text[locale] || text.ro : "");
