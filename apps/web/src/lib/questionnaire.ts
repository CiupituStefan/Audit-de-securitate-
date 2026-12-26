/**
 * Sprint 08 — questionnaires: types and the display-condition evaluator.
 *
 * The evaluator mirrors app/core/questionnaires.py (same grammar, same cases in
 * tests/unit/questionnaire.test.ts and tests/test_questionnaires.py). It only drives
 * what the form shows while the client types: the API re-evaluates every condition,
 * refuses answers to hidden questions and is the source of truth.
 */
import type { UserRef } from "./types";

export const QUESTION_TYPES = [
  "yes_no_na",
  "single_choice",
  "multi_choice",
  "short_text",
  "long_text",
  "number",
  "date",
  "file",
] as const;
export type QuestionType = (typeof QUESTION_TYPES)[number];

export const YES_NO_NA = ["yes", "no", "na"] as const;

export const QUESTIONNAIRE_STATUSES = [
  "DRAFT",
  "SENT",
  "IN_PROGRESS",
  "SUBMITTED",
  "UNDER_REVIEW",
  "RETURNED",
  "COMPLETED",
  "CANCELLED",
] as const;
export type QuestionnaireStatus = (typeof QUESTIONNAIRE_STATUSES)[number];
export const ANSWER_REVIEWS = [
  "ACCEPTED",
  "CLARIFICATION_NEEDED",
  "NOT_VERIFIABLE",
] as const;
export type AnswerReview = (typeof ANSWER_REVIEWS)[number];
export type TemplateVersionStatus = "DRAFT" | "PUBLISHED" | "RETIRED";

export const KEY_RE = /^[a-z][a-z0-9_]{0,39}$/;
export const CONDITION_OPS = [
  "eq",
  "neq",
  "in",
  "not_in",
  "includes",
  "answered",
  "gt",
  "gte",
  "lt",
  "lte",
] as const;
export type ConditionOp = (typeof CONDITION_OPS)[number];

/** Operators allowed for a referenced question of each type (same table as the API). */
export const OPS_BY_TYPE: Record<QuestionType, readonly ConditionOp[]> = {
  yes_no_na: ["eq", "neq", "in", "not_in", "answered"],
  single_choice: ["eq", "neq", "in", "not_in", "answered"],
  multi_choice: ["includes", "answered"],
  short_text: ["eq", "neq", "answered"],
  long_text: ["answered"],
  number: ["eq", "neq", "gt", "gte", "lt", "lte", "answered"],
  date: ["answered"],
  file: ["answered"],
};

export type Bilingual = { ro: string; en: string };
export type Leaf = { q: string; op: ConditionOp; value: unknown };
export type Condition =
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition }
  | Leaf;

export interface QuestionOption {
  key: string;
  label: Bilingual;
}
export interface ControlRef {
  framework: string;
  control_id: string;
}
export interface Question {
  key: string;
  type: QuestionType;
  text: Bilingual;
  help?: Bilingual | null;
  required?: boolean;
  options?: QuestionOption[];
  min?: number | null;
  max?: number | null;
  condition?: Condition | null;
  controls?: ControlRef[];
}
export interface Section {
  key: string;
  title: Bilingual;
  description?: Bilingual | null;
  questions: Question[];
}
export interface Definition {
  title: Bilingual;
  description?: Bilingual | null;
  sections: Section[];
}

export interface TemplateVersionSummary {
  id: string;
  number: number;
  status: TemplateVersionStatus;
  title: Record<string, string>;
  questions: number;
  published_at: string | null;
}
export interface QuestionnaireTemplate {
  id: string;
  organization_id: string;
  name: string;
  archived: boolean;
  created_by: UserRef | null;
  created_at: string;
  versions: TemplateVersionSummary[];
}
export interface TemplateVersion {
  id: string;
  template_id: string;
  number: number;
  status: TemplateVersionStatus;
  revision: number;
  definition: Definition;
  definition_sha256: string | null;
  published_at: string | null;
  published_by: UserRef | null;
  retired_at: string | null;
  created_at: string;
  updated_at: string;
}
export interface PublishedVersion {
  id: string;
  template_id: string;
  template_name: string;
  number: number;
  title: Record<string, string>;
  questions: number;
}
export interface AnswerFile {
  id: string;
  filename: string;
  version: number;
  size_bytes: number;
  sha256: string;
  scan_status: string;
  disposed_at?: string | null;
  uploaded_by: UserRef | null;
  uploaded_at: string;
}
export interface Answer {
  question_key: string;
  visible: boolean;
  answered: boolean;
  value: unknown;
  version: number;
  answered_by: UserRef | null;
  answered_at: string | null;
  review_status: AnswerReview | null;
  review_note: string | null;
  reviewed_by: UserRef | null;
  reviewed_at: string | null;
  request_id: string | null;
  files: AnswerFile[];
}
export interface QuestionnaireSummary {
  id: string;
  number: number;
  label: string;
  title: Record<string, string>;
  template_version_id: string;
  template_version_number: number;
  status: QuestionnaireStatus;
  due_date: string;
  overdue: boolean;
  assignee: UserRef | null;
  version: number;
  questions: number;
  answered: number;
  to_review: number;
  clarifications: number;
  sent_at: string | null;
  submitted_at: string | null;
  completed_at: string | null;
  created_at: string;
}
export interface QuestionnaireDetail extends QuestionnaireSummary {
  instructions: string | null;
  return_note: string | null;
  definition: Definition;
  definition_sha256: string | null;
  missing_required: string[];
  answers: Answer[];
}
export interface AnswerSaved {
  answer: Answer;
  cleared: string[];
  questionnaire_status: QuestionnaireStatus;
  questionnaire_version: number;
}
export interface LinkedAnswer {
  questionnaire_id: string;
  questionnaire: string;
  questionnaire_status: QuestionnaireStatus;
  question_key: string;
  question_type: QuestionType;
  text: Bilingual;
  options: QuestionOption[] | null;
  value: unknown;
  answered: boolean;
  review_status: AnswerReview | null;
  review_note: string | null;
  files: {
    id: string;
    filename: string;
    sha256: string;
    scan_status: string;
    disposed_at?: string | null;
  }[];
}
export interface ControlCount {
  framework: string;
  control_id: string;
  answers: number;
}

// ---------------------------------------------------------------------------
// Evaluation (mirror of the API)
// ---------------------------------------------------------------------------

const isNumber = (v: unknown): v is number =>
  typeof v === "number" && Number.isFinite(v);

export function isAnswered(
  type: QuestionType,
  value: unknown,
  fileCount = 0,
): boolean {
  if (type === "file") return fileCount > 0;
  if (value === null || value === undefined) return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "string") return value.trim().length > 0;
  return true;
}

/**
 * Evaluate a condition. ``values`` holds the answers of visible questions only; a
 * missing answer makes every comparison false, except ``answered: false``.
 */
export function evaluate(
  cond: Condition,
  values: Record<string, unknown>,
  answered: Record<string, boolean>,
): boolean {
  if ("all" in cond)
    return cond.all.every((c) => evaluate(c, values, answered));
  if ("any" in cond) return cond.any.some((c) => evaluate(c, values, answered));
  if ("not" in cond) return !evaluate(cond.not, values, answered);
  const has = answered[cond.q] === true;
  if (cond.op === "answered") return has === cond.value;
  if (!has) return false;
  const actual = values[cond.q];
  const expected = cond.value;
  switch (cond.op) {
    case "eq":
      return actual === expected;
    case "neq":
      return actual !== expected;
    case "in":
      return Array.isArray(expected) && expected.includes(actual);
    case "not_in":
      return Array.isArray(expected) && !expected.includes(actual);
    case "includes":
      return Array.isArray(actual) && actual.includes(expected);
    default:
      break;
  }
  if (!isNumber(actual) || !isNumber(expected)) return false;
  if (cond.op === "gt") return actual > expected;
  if (cond.op === "gte") return actual >= expected;
  if (cond.op === "lt") return actual < expected;
  return actual <= expected; // lte
}

export function questionsOf(
  defn: Definition,
): (Question & { section: string })[] {
  return defn.sections.flatMap((s) =>
    s.questions.map((q) => ({ ...q, section: s.key })),
  );
}

/** Visibility of every question, in order; a hidden question is not "answered" downstream. */
export function visibility(
  questions: Question[],
  values: Record<string, unknown>,
  files: Record<string, number> = {},
): Record<string, boolean> {
  const visible: Record<string, boolean> = {};
  const visValues: Record<string, unknown> = {};
  const answered: Record<string, boolean> = {};
  for (const q of questions) {
    const shown = !q.condition || evaluate(q.condition, visValues, answered);
    visible[q.key] = shown;
    if (shown) {
      answered[q.key] = isAnswered(q.type, values[q.key], files[q.key] ?? 0);
      if (answered[q.key]) visValues[q.key] = values[q.key];
    }
  }
  return visible;
}

export interface Progress {
  visible: number;
  answered: number;
  missingRequired: string[];
}

/** Progress over the visible questions (what the client sees while typing). */
export function progress(
  questions: Question[],
  values: Record<string, unknown>,
  files: Record<string, number> = {},
): Progress {
  const vis = visibility(questions, values, files);
  let visible = 0;
  let answered = 0;
  const missingRequired: string[] = [];
  for (const q of questions) {
    if (!vis[q.key]) continue;
    visible += 1;
    const has = isAnswered(q.type, values[q.key], files[q.key] ?? 0);
    if (has) answered += 1;
    else if (q.required) missingRequired.push(q.key);
  }
  return { visible, answered, missingRequired };
}

// ---------------------------------------------------------------------------
// Workflow helpers
// ---------------------------------------------------------------------------

export const CLIENT_EDITABLE: readonly QuestionnaireStatus[] = [
  "SENT",
  "IN_PROGRESS",
  "RETURNED",
];
export const REVIEWABLE: readonly QuestionnaireStatus[] = [
  "SUBMITTED",
  "UNDER_REVIEW",
];

export const canClientEdit = (s: QuestionnaireStatus) =>
  CLIENT_EDITABLE.includes(s);
export const canReview = (s: QuestionnaireStatus) => REVIEWABLE.includes(s);

type Tone = "neutral" | "info" | "success" | "warning" | "danger";
export function questionnaireTone(s: QuestionnaireStatus): Tone {
  if (s === "COMPLETED") return "success";
  if (s === "RETURNED") return "warning";
  if (s === "CANCELLED") return "neutral";
  if (s === "SUBMITTED" || s === "UNDER_REVIEW") return "info";
  return s === "DRAFT" ? "neutral" : "info";
}
export function reviewTone(r: AnswerReview | null): Tone {
  if (r === "ACCEPTED") return "success";
  if (r === "CLARIFICATION_NEEDED") return "warning";
  if (r === "NOT_VERIFIABLE") return "danger";
  return "neutral";
}

/** A value typed in the form, converted to what the API expects (null clears). */
export function toApiValue(type: QuestionType, raw: unknown): unknown {
  if (type === "number") {
    if (raw === "" || raw === null || raw === undefined) return null;
    const n =
      typeof raw === "number" ? raw : Number(String(raw).replace(",", "."));
    return Number.isFinite(n) ? n : raw;
  }
  if (type === "multi_choice")
    return Array.isArray(raw) && raw.length ? raw : null;
  if (typeof raw === "string") return raw.trim() ? raw : null;
  return raw ?? null;
}

/** Answer value as text, for review / compliance display (rendered as text, never HTML). */
export function answerText(
  q: Pick<Question, "type" | "options">,
  value: unknown,
  locale: "ro" | "en",
  yesNo: Record<string, string>,
): string {
  if (value === null || value === undefined) return "";
  if (q.type === "yes_no_na") return yesNo[String(value)] ?? String(value);
  const label = (k: unknown) =>
    q.options?.find((o) => o.key === k)?.label[locale] ?? String(k);
  if (q.type === "single_choice") return label(value);
  if (q.type === "multi_choice" && Array.isArray(value))
    return value.map(label).join(", ");
  return String(value);
}

// ---------------------------------------------------------------------------
// Template editor helpers (the API's validation is authoritative)
// ---------------------------------------------------------------------------

export const emptyBilingual = (): Bilingual => ({ ro: "", en: "" });

export function newQuestion(
  type: QuestionType,
  existing: Set<string>,
): Question {
  let n = existing.size + 1;
  while (existing.has(`q${n}`)) n += 1;
  const q: Question = {
    key: `q${n}`,
    type,
    text: emptyBilingual(),
    required: false,
  };
  if (type === "single_choice" || type === "multi_choice") {
    q.options = [
      { key: "a", label: { ro: "Varianta A", en: "Option A" } },
      { key: "b", label: { ro: "Varianta B", en: "Option B" } },
    ];
  }
  return q;
}

export function newSection(existing: Set<string>): Section {
  let n = existing.size + 1;
  while (existing.has(`s${n}`)) n += 1;
  return { key: `s${n}`, title: emptyBilingual(), questions: [] };
}

export type EditorIssue = {
  where: string;
  code: "key" | "duplicate" | "text" | "empty" | "options" | "condition";
};

/** Fast local checks for the editor; the API re-validates everything on save. */
export function editorIssues(defn: Definition): EditorIssue[] {
  const issues: EditorIssue[] = [];
  const seen = new Set<string>();
  const before = new Map<string, Question>();
  if (!defn.title.ro.trim() || !defn.title.en.trim())
    issues.push({ where: "title", code: "text" });
  for (const s of defn.sections) {
    if (!KEY_RE.test(s.key)) issues.push({ where: s.key, code: "key" });
    else if (seen.has(s.key)) issues.push({ where: s.key, code: "duplicate" });
    seen.add(s.key);
    if (!s.title.ro.trim() || !s.title.en.trim())
      issues.push({ where: s.key, code: "text" });
    if (s.questions.length === 0) issues.push({ where: s.key, code: "empty" });
    for (const q of s.questions) {
      if (!KEY_RE.test(q.key)) issues.push({ where: q.key, code: "key" });
      else if (seen.has(q.key))
        issues.push({ where: q.key, code: "duplicate" });
      seen.add(q.key);
      if (!q.text.ro.trim() || !q.text.en.trim())
        issues.push({ where: q.key, code: "text" });
      if (
        (q.type === "single_choice" || q.type === "multi_choice") &&
        (!q.options || q.options.length < 2)
      )
        issues.push({ where: q.key, code: "options" });
      if (q.condition && !conditionRefsBefore(q.condition, before))
        issues.push({ where: q.key, code: "condition" });
      before.set(q.key, q);
    }
  }
  return issues;
}

function conditionRefsBefore(
  cond: Condition,
  before: Map<string, Question>,
): boolean {
  if ("all" in cond)
    return (
      cond.all.length > 0 &&
      cond.all.every((c) => conditionRefsBefore(c, before))
    );
  if ("any" in cond)
    return (
      cond.any.length > 0 &&
      cond.any.every((c) => conditionRefsBefore(c, before))
    );
  if ("not" in cond) return conditionRefsBefore(cond.not, before);
  const ref = before.get(cond.q);
  return !!ref && OPS_BY_TYPE[ref.type].includes(cond.op);
}

/** Simple (single-leaf) condition editing; compound conditions are edited as JSON. */
export function isLeaf(cond: Condition | null | undefined): cond is Leaf {
  return !!cond && "q" in cond;
}

/** Parse a JSON condition typed in the editor; null when empty, undefined when invalid. */
export function parseCondition(text: string): Condition | null | undefined {
  if (!text.trim()) return null;
  try {
    const v = JSON.parse(text) as unknown;
    return v && typeof v === "object" && !Array.isArray(v)
      ? (v as Condition)
      : undefined;
  } catch {
    return undefined;
  }
}
