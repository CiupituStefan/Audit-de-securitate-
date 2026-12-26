"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useMemo, useState } from "react";
import {
  CheckCircle2,
  ClipboardList,
  Download,
  Loader2,
  Send,
  Upload,
} from "lucide-react";
import { Link } from "@/i18n/navigation";
import { LibraryPicker, useLibraryAccess } from "@/components/library/library-picker";
import { apiFetch, apiUpload } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/operations";
import {
  ANSWER_REVIEWS,
  YES_NO_NA,
  answerText,
  canClientEdit,
  canReview,
  progress,
  questionnaireTone,
  questionsOf,
  reviewTone,
  toApiValue,
  visibility,
  type Answer,
  type AnswerReview,
  type AnswerSaved,
  type PublishedVersion,
  type Question,
  type QuestionnaireDetail,
  type QuestionnaireSummary,
} from "@/lib/questionnaire";
import type { UserRef } from "@/lib/types";
import { DisposedMark } from "@/components/retention/marks";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { HistoryToggle } from "@/components/operations/history-toggle";
import { useAction } from "@/components/operations/use-action";

type Loc = "ro" | "en";
type T = ReturnType<typeof useTranslations<"Questionnaires">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

/**
 * The questionnaires of one audit. Answers are information from the client: they are
 * reviewed by the auditor and never set a compliance status, a risk score or the
 * verdict on their own.
 */
export function AuditQuestionnaires({
  auditId,
  items,
  selected,
  versions,
  clientPeople,
  canManage,
  canAnswer,
  clientView,
  today,
}: {
  auditId: string;
  items: QuestionnaireSummary[];
  selected: QuestionnaireDetail | null;
  versions: PublishedVersion[];
  clientPeople: UserRef[];
  canManage: boolean;
  canAnswer: boolean;
  clientView: boolean;
  today: string;
}) {
  const t = useTranslations("Questionnaires");
  return (
    <div className="flex flex-col gap-4">
      <Alert variant="info">
        {t(clientView ? "clientNotice" : "providerNotice")}
      </Alert>
      {canManage ? (
        <NewQuestionnaire
          auditId={auditId}
          versions={versions}
          clientPeople={clientPeople}
          today={today}
        />
      ) : null}
      {items.length === 0 ? (
        <p
          className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground"
          data-testid="questionnaires-empty"
        >
          {t("empty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-2" data-testid="questionnaire-list">
          {items.map((q) => (
            <SummaryRow
              key={q.id}
              auditId={auditId}
              q={q}
              active={selected?.id === q.id}
              clientView={clientView}
            />
          ))}
        </ul>
      )}
      {selected ? (
        <QuestionnaireView
          key={viewKey(selected)}
          auditId={auditId}
          q={selected}
          canManage={canManage}
          canAnswer={canAnswer}
          clientView={clientView}
          today={today}
        />
      ) : null}
    </div>
  );
}

function SummaryRow({
  auditId,
  q,
  active,
  clientView,
}: {
  auditId: string;
  q: QuestionnaireSummary;
  active: boolean;
  clientView: boolean;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  return (
    <li
      className={`rounded-lg border bg-card p-3 ${active ? "border-primary" : ""}`}
      data-testid={`questionnaire-${q.label}`}
    >
      <Link
        href={`/app/audits/${auditId}/operations?tab=questionnaires&qid=${q.id}`}
        className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between"
        aria-current={active ? "true" : undefined}
      >
        <span className="min-w-0 font-medium break-words">
          <span className="text-muted-foreground">{q.label}</span>{" "}
          {q.title[locale] ?? q.title.ro}
        </span>
        <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span>
            {t("dueOn", {
              date: format.dateTime(new Date(`${q.due_date}T00:00:00`), {
                dateStyle: "medium",
              }),
            })}
          </span>
          <span>
            {t("answeredCount", { answered: q.answered, total: q.questions })}
          </span>
          {!clientView && q.to_review > 0 ? (
            <Badge variant="info">
              {t("toReview", { count: q.to_review })}
            </Badge>
          ) : null}
          {q.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
          <Badge
            variant={questionnaireTone(q.status)}
            data-testid="questionnaire-status"
          >
            {tk(t, `statuses.${q.status}`)}
          </Badge>
        </span>
      </Link>
    </li>
  );
}

function NewQuestionnaire({
  auditId,
  versions,
  clientPeople,
  today,
}: {
  auditId: string;
  versions: PublishedVersion[];
  clientPeople: UserRef[];
  today: string;
}) {
  const t = useTranslations("Questionnaires");
  const tc = useTranslations("Common");
  const locale = useLocale() as Loc;
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [version, setVersion] = useState(versions[0]?.id ?? "");
  const [due, setDue] = useState("");
  const [assignee, setAssignee] = useState("");
  const [instructions, setInstructions] = useState("");
  const [send, setSend] = useState(true);
  const [localError, setLocalError] = useState<string | null>(null);
  const [key, setKey] = useState(newIdempotencyKey);

  if (!open)
    return (
      <Button
        type="button"
        className="self-start"
        onClick={() => setOpen(true)}
        data-testid="questionnaire-new"
      >
        <ClipboardList aria-hidden /> {t("new")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("new")}</CardTitle>
      </CardHeader>
      <CardContent>
        {versions.length === 0 ? (
          <Alert variant="warning">{t("noPublished")}</Alert>
        ) : (
          <form
            className="grid gap-3 sm:grid-cols-2"
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              if (!version) return setLocalError(t("errors.version"));
              if (!due || due < today) return setLocalError(t("errors.due"));
              setLocalError(null);
              void run("create", async () => {
                await apiFetch(`/audits/${auditId}/questionnaires`, {
                  method: "POST",
                  locale,
                  idempotencyKey: key,
                  body: {
                    template_version_id: version,
                    due_date: due,
                    assignee_user_id: assignee || null,
                    instructions: instructions || null,
                    send,
                  },
                });
                setKey(newIdempotencyKey());
                setOpen(false);
              });
            }}
          >
            {error || localError ? (
              <div className="sm:col-span-2">
                <Alert variant="error">{error ?? localError}</Alert>
              </div>
            ) : null}
            <div className="sm:col-span-2">
              <Field
                id="qn-version"
                label={t("templateVersion")}
                error={fields.template_version_id}
              >
                <Select
                  value={version}
                  onChange={(e) => setVersion(e.target.value)}
                  data-testid="questionnaire-version"
                >
                  {versions.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.template_name} · v{v.number} ·{" "}
                      {v.title[locale] ?? v.title.ro} (
                      {t("questionCount", { count: v.questions })})
                    </option>
                  ))}
                </Select>
              </Field>
            </div>
            <Field id="qn-due" label={t("dueDate")} error={fields.due_date}>
              <Input
                type="date"
                min={today}
                value={due}
                onChange={(e) => setDue(e.target.value)}
                data-testid="questionnaire-due"
              />
            </Field>
            <Field
              id="qn-assignee"
              label={t("respondent")}
              help={t("respondentHelp")}
              error={fields.assignee_user_id}
            >
              <Select
                value={assignee}
                onChange={(e) => setAssignee(e.target.value)}
              >
                <option value="">{t("allRespondents")}</option>
                {clientPeople.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.full_name}
                  </option>
                ))}
              </Select>
            </Field>
            <div className="sm:col-span-2">
              <Field id="qn-instructions" label={t("instructions")}>
                <Textarea
                  value={instructions}
                  onChange={(e) => setInstructions(e.target.value)}
                  maxLength={4000}
                  rows={3}
                />
              </Field>
            </div>
            <label className="flex items-center gap-2 text-sm sm:col-span-2">
              <input
                type="checkbox"
                checked={send}
                onChange={(e) => setSend(e.target.checked)}
              />
              {t("sendNow")}
            </label>
            <div className="flex gap-2 sm:col-span-2">
              <Button
                type="submit"
                disabled={busy !== null}
                data-testid="questionnaire-create"
              >
                {busy === "create" ? (
                  <Loader2 className="animate-spin" aria-hidden />
                ) : null}
                {t("create")}
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setOpen(false)}
              >
                {tc("cancel")}
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}

type AnswerState = Record<string, Answer>;

/** Remount the view whenever the server state changes (after a refresh), so the local
 * answer state never shows stale reviews or versions. */
function viewKey(q: QuestionnaireDetail): string {
  return [
    q.id,
    q.version,
    ...q.answers.map(
      (a) =>
        `${a.question_key}:${a.version}:${a.review_status ?? ""}:${a.request_id ?? ""}:${a.files.length}`,
    ),
  ].join("|");
}

function QuestionnaireView({
  auditId,
  q,
  canManage,
  canAnswer,
  clientView,
  today,
}: {
  auditId: string;
  q: QuestionnaireDetail;
  canManage: boolean;
  canAnswer: boolean;
  clientView: boolean;
  today: string;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [answers, setAnswers] = useState<AnswerState>(() =>
    Object.fromEntries(q.answers.map((a) => [a.question_key, a])),
  );
  const [qVersion, setQVersion] = useState(q.version);
  const [cleared, setCleared] = useState<string[]>([]);
  const [lastSaved, setLastSaved] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const base = `/audits/${auditId}/questionnaires/${q.id}`;
  const editable = canAnswer && canClientEdit(q.status);
  const reviewing = canManage && canReview(q.status);
  const questions = useMemo(() => questionsOf(q.definition), [q.definition]);
  const values = Object.fromEntries(
    Object.values(answers).map((a) => [a.question_key, a.value]),
  );
  const files = Object.fromEntries(
    Object.values(answers).map((a) => [
      a.question_key,
      a.files.filter((f) => f.scan_status !== "infected").length,
    ]),
  );
  const visible = visibility(questions, values, files);
  const prog = progress(questions, values, files);
  const yesNo = { yes: t("yes"), no: t("no"), na: t("na") };

  function saved(r: AnswerSaved) {
    setAnswers((prev) => {
      const next = { ...prev, [r.answer.question_key]: r.answer };
      // The API clears answers that no longer apply and bumps their version once.
      for (const k of r.cleared)
        if (next[k])
          next[k] = {
            ...next[k],
            value: null,
            answered: false,
            version: next[k].version + 1,
            review_status: null,
            review_note: null,
          };
      return next;
    });
    setQVersion(r.questionnaire_version);
    setCleared(r.cleared);
    setLastSaved(r.answer.question_key);
  }

  return (
    <Card data-testid="questionnaire-detail">
      <CardHeader>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0">
            <CardTitle>
              <span className="text-muted-foreground">{q.label}</span>{" "}
              {q.definition.title[locale]}
            </CardTitle>
            {q.definition.description?.[locale] ? (
              <p className="mt-1 whitespace-pre-wrap text-sm text-muted-foreground">
                {q.definition.description[locale]}
              </p>
            ) : null}
            <p className="mt-1 text-xs text-muted-foreground">
              {t("dueOn", {
                date: format.dateTime(new Date(`${q.due_date}T00:00:00`), {
                  dateStyle: "medium",
                }),
              })}
              {q.assignee ? <> · {q.assignee.full_name}</> : null}
              {!clientView ? (
                <>
                  {" "}
                  · {t("templateRef", { number: q.template_version_number })} ·
                  SHA-256 <code>{q.definition_sha256?.slice(0, 12)}…</code>
                </>
              ) : null}
            </p>
          </div>
          <Badge
            variant={questionnaireTone(q.status)}
            data-testid="questionnaire-detail-status"
          >
            {tk(t, `statuses.${q.status}`)}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {q.instructions ? (
          <p className="whitespace-pre-wrap rounded-md bg-muted/50 p-3 text-sm">
            {q.instructions}
          </p>
        ) : null}
        {q.return_note ? (
          <Alert variant="warning">
            <span data-testid="questionnaire-return-note">
              {t("returnNote", { note: q.return_note })}
            </span>
          </Alert>
        ) : null}
        <div className="flex flex-col gap-1" aria-live="polite">
          <p className="text-sm" data-testid="questionnaire-progress">
            {t("progress", { answered: prog.answered, total: prog.visible })}
          </p>
          <div
            className="h-2 w-full overflow-hidden rounded bg-muted"
            aria-hidden
          >
            <div
              className="h-full bg-primary"
              style={{
                width: `${prog.visible ? Math.round((prog.answered / prog.visible) * 100) : 0}%`,
              }}
            />
          </div>
          {cleared.length > 0 ? (
            <p className="text-xs text-muted-foreground">
              {t("cleared", { count: cleared.length })}
            </p>
          ) : null}
        </div>
        {error || localError ? (
          <Alert variant="error">{error ?? localError}</Alert>
        ) : null}

        {q.definition.sections.map((s) => {
          const shown = s.questions.filter((x) => visible[x.key]);
          if (shown.length === 0) return null;
          return (
            <section
              key={s.key}
              className="flex flex-col gap-3"
              aria-labelledby={`qs-${s.key}`}
            >
              <h3 id={`qs-${s.key}`} className="text-base font-semibold">
                {s.title[locale]}
              </h3>
              {s.description?.[locale] ? (
                <p className="text-sm text-muted-foreground">
                  {s.description[locale]}
                </p>
              ) : null}
              {shown.map((question) => (
                <QuestionBlock
                  key={question.key}
                  base={base}
                  question={question}
                  answer={answers[question.key]}
                  editable={editable}
                  reviewing={reviewing}
                  clientView={clientView}
                  yesNo={yesNo}
                  today={today}
                  onSaved={saved}
                  justSaved={lastSaved === question.key}
                  missing={
                    editable && prog.missingRequired.includes(question.key)
                  }
                />
              ))}
            </section>
          );
        })}

        {editable ? (
          <div className="flex flex-col gap-2 border-t pt-3">
            {prog.missingRequired.length > 0 ? (
              <p className="text-sm text-muted-foreground">
                {t("missingRequired", { count: prog.missingRequired.length })}
              </p>
            ) : null}
            <Button
              className="self-start"
              disabled={busy !== null}
              onClick={() =>
                run("submit", () =>
                  apiFetch(`${base}/submit`, {
                    method: "POST",
                    locale,
                    body: { version: qVersion },
                  }),
                )
              }
              data-testid="questionnaire-submit"
            >
              {busy === "submit" ? (
                <Loader2 className="animate-spin" aria-hidden />
              ) : (
                <Send aria-hidden />
              )}
              {t("submit")}
            </Button>
          </div>
        ) : null}

        {canManage ? (
          <div className="flex flex-col gap-2 border-t pt-3">
            <div className="flex flex-wrap gap-2">
              {q.status === "DRAFT" ? (
                <Button
                  size="sm"
                  disabled={busy !== null}
                  onClick={() =>
                    run("send", () =>
                      apiFetch(`${base}/send`, {
                        method: "POST",
                        locale,
                        body: { version: q.version },
                      }),
                    )
                  }
                  data-testid="questionnaire-send"
                >
                  <Send aria-hidden /> {t("send")}
                </Button>
              ) : null}
              {reviewing ? (
                <Button
                  size="sm"
                  disabled={busy !== null}
                  onClick={() =>
                    run("complete", () =>
                      apiFetch(`${base}/complete`, {
                        method: "POST",
                        locale,
                        body: { version: q.version },
                      }),
                    )
                  }
                  data-testid="questionnaire-complete"
                >
                  <CheckCircle2 aria-hidden /> {t("complete")}
                </Button>
              ) : null}
              {q.status !== "COMPLETED" && q.status !== "CANCELLED" ? (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy !== null}
                  onClick={() => {
                    if (!window.confirm(t("cancelConfirm"))) return;
                    void run("cancel", () =>
                      apiFetch(`${base}/cancel`, {
                        method: "POST",
                        locale,
                        body: { version: q.version },
                      }),
                    );
                  }}
                  data-testid="questionnaire-cancel"
                >
                  {t("cancel")}
                </Button>
              ) : null}
            </div>
            {reviewing ? (
              <form
                className="flex flex-col gap-2 sm:flex-row sm:items-end"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (note.trim().length < 5)
                    return setLocalError(t("errors.note"));
                  setLocalError(null);
                  void run("return", () =>
                    apiFetch(`${base}/return`, {
                      method: "POST",
                      locale,
                      body: { version: q.version, note },
                    }),
                  );
                }}
              >
                <div className="flex-1">
                  <Field
                    id={`qn-return-${q.id}`}
                    label={t("returnLabel")}
                    help={t("returnHelp")}
                  >
                    <Input
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      maxLength={4000}
                      data-testid="questionnaire-return-note-input"
                    />
                  </Field>
                </div>
                <Button
                  type="submit"
                  size="sm"
                  variant="outline"
                  disabled={busy !== null}
                  data-testid="questionnaire-return"
                >
                  {t("return")}
                </Button>
              </form>
            ) : null}
            <HistoryToggle
              path={`${base}/history`}
              label={(h) =>
                t.has(`history.${h.action}` as Parameters<T>[0])
                  ? tk(t, `history.${h.action}`)
                  : h.action
              }
            />
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function QuestionBlock({
  base,
  question,
  answer,
  editable,
  reviewing,
  clientView,
  yesNo,
  today,
  onSaved,
  justSaved,
  missing,
}: {
  base: string;
  question: Question;
  answer: Answer | undefined;
  editable: boolean;
  reviewing: boolean;
  clientView: boolean;
  yesNo: Record<string, string>;
  today: string;
  onSaved: (r: AnswerSaved) => void;
  justSaved: boolean;
  missing: boolean;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const id = `qq-${question.key}`;
  const value = answer?.value ?? null;
  return (
    <div
      className="rounded-md border p-3"
      data-testid={`question-${question.key}`}
    >
      <div className="flex flex-col gap-1 sm:flex-row sm:items-start sm:justify-between">
        <p className="font-medium break-words" id={`${id}-label`}>
          {question.text[locale]}
          {question.required ? (
            <span className="text-destructive" aria-label={t("required")}>
              {" "}
              *
            </span>
          ) : null}
        </p>
        {answer?.review_status ? (
          <Badge
            variant={reviewTone(answer.review_status)}
            data-testid="answer-review"
          >
            {tk(t, `reviews.${answer.review_status}`)}
          </Badge>
        ) : null}
      </div>
      {question.help?.[locale] ? (
        <p className="text-xs text-muted-foreground">{question.help[locale]}</p>
      ) : null}
      {!clientView && question.controls?.length ? (
        <p className="mt-1 text-xs text-muted-foreground">
          {t("controls")}:{" "}
          {question.controls
            .map((c) => `${c.framework} ${c.control_id}`)
            .join(" · ")}
        </p>
      ) : null}
      {answer?.review_note ? (
        <p
          className="mt-1 whitespace-pre-wrap break-words rounded bg-muted/50 p-2 text-xs"
          data-testid="answer-review-note"
        >
          {answer.review_note}
        </p>
      ) : null}
      <div className="mt-2">
        {editable ? (
          question.type === "file" ? (
            <FileAnswer
              base={base}
              question={question}
              answer={answer}
              onSaved={onSaved}
              editable
            />
          ) : (
            <AnswerInput
              key={answer?.version ?? 0}
              base={base}
              question={question}
              answer={answer}
              yesNo={yesNo}
              onSaved={onSaved}
              justSaved={justSaved}
            />
          )
        ) : question.type === "file" ? (
          <FileAnswer
            base={base}
            question={question}
            answer={answer}
            onSaved={onSaved}
            editable={false}
          />
        ) : (
          <p
            className="whitespace-pre-wrap break-words text-sm"
            data-testid="answer-value"
          >
            {/* Text answers are rendered as text: React escapes them. */}
            {value === null ? (
              <span className="text-muted-foreground">{t("noAnswer")}</span>
            ) : (
              answerText(question, value, locale, yesNo)
            )}
          </p>
        )}
        {missing ? (
          <p className="mt-1 text-xs text-muted-foreground">
            {t("requiredMissing")}
          </p>
        ) : null}
      </div>
      {reviewing && answer?.answered ? (
        <ReviewControls
          base={base}
          question={question}
          answer={answer}
          today={today}
        />
      ) : null}
      {answer?.answered_by && !clientView ? (
        <p className="mt-1 text-xs text-muted-foreground">
          {t("answeredBy", { name: answer.answered_by.full_name })}
        </p>
      ) : null}
    </div>
  );
}

function AnswerInput({
  base,
  question,
  answer,
  yesNo,
  onSaved,
  justSaved,
}: {
  base: string;
  question: Question;
  answer: Answer | undefined;
  yesNo: Record<string, string>;
  onSaved: (r: AnswerSaved) => void;
  justSaved: boolean;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const { busy, error, run } = useAction();
  const initial = answer?.value ?? null;
  const [draft, setDraft] = useState<unknown>(
    initial ?? (question.type === "multi_choice" ? [] : ""),
  );
  const id = `qa-${question.key}`;

  function save(raw: unknown) {
    void run(
      "save",
      async () => {
        const r = await apiFetch<AnswerSaved>(
          `${base}/answers/${question.key}`,
          {
            method: "PUT",
            locale,
            body: {
              version: answer?.version ?? 0,
              value: toApiValue(question.type, raw),
            },
          },
        );
        onSaved(r);
      },
      { refresh: false },
    );
  }

  const status = (
    <span className="text-xs" role="status">
      {busy ? (
        <Loader2 className="inline size-3 animate-spin" aria-hidden />
      ) : justSaved && !error ? (
        <span
          className="text-muted-foreground"
          data-testid={`answer-${question.key}-saved`}
        >
          {t("saved")}
        </span>
      ) : null}
      {error ? (
        <span className="text-destructive" data-testid="answer-error">
          {error}
        </span>
      ) : null}
    </span>
  );

  if (question.type === "yes_no_na" || question.type === "single_choice") {
    const opts =
      question.type === "yes_no_na"
        ? YES_NO_NA.map((k) => ({ key: k, label: yesNo[k] }))
        : (question.options ?? []).map((o) => ({
            key: o.key,
            label: o.label[locale],
          }));
    return (
      <fieldset
        className="flex flex-col gap-1"
        aria-labelledby={`qq-${question.key}-label`}
      >
        <div className="flex flex-wrap gap-3">
          {opts.map((o) => (
            <label key={o.key} className="flex items-center gap-1.5 text-sm">
              <input
                type="radio"
                name={id}
                value={o.key}
                checked={draft === o.key}
                disabled={busy !== null}
                onChange={() => {
                  setDraft(o.key);
                  save(o.key);
                }}
                data-testid={`answer-${question.key}-${o.key}`}
              />
              {o.label}
            </label>
          ))}
        </div>
        {status}
      </fieldset>
    );
  }
  if (question.type === "multi_choice") {
    const current = Array.isArray(draft) ? (draft as string[]) : [];
    return (
      <fieldset
        className="flex flex-col gap-1"
        aria-labelledby={`qq-${question.key}-label`}
      >
        <div className="flex flex-wrap gap-3">
          {(question.options ?? []).map((o) => (
            <label key={o.key} className="flex items-center gap-1.5 text-sm">
              <input
                type="checkbox"
                checked={current.includes(o.key)}
                disabled={busy !== null}
                onChange={(e) => {
                  const next = e.target.checked
                    ? [...current, o.key]
                    : current.filter((k) => k !== o.key);
                  setDraft(next);
                  save(next);
                }}
                data-testid={`answer-${question.key}-${o.key}`}
              />
              {o.label[locale]}
            </label>
          ))}
        </div>
        {status}
      </fieldset>
    );
  }
  const text =
    typeof draft === "number"
      ? String(draft)
      : ((draft as string | null) ?? "");
  return (
    <form
      className="flex flex-col gap-2 sm:flex-row sm:items-end"
      onSubmit={(e) => {
        e.preventDefault();
        save(text);
      }}
    >
      <div className="flex-1">
        {question.type === "long_text" ? (
          <Textarea
            id={id}
            aria-labelledby={`qq-${question.key}-label`}
            value={text}
            onChange={(e) => setDraft(e.target.value)}
            maxLength={10000}
            rows={4}
            data-testid={`answer-${question.key}`}
          />
        ) : (
          <Input
            id={id}
            aria-labelledby={`qq-${question.key}-label`}
            type={
              question.type === "date"
                ? "date"
                : question.type === "number"
                  ? "number"
                  : "text"
            }
            inputMode={question.type === "number" ? "decimal" : undefined}
            min={
              question.type === "number"
                ? (question.min ?? undefined)
                : undefined
            }
            max={
              question.type === "number"
                ? (question.max ?? undefined)
                : undefined
            }
            value={text}
            onChange={(e) => setDraft(e.target.value)}
            maxLength={question.type === "short_text" ? 500 : undefined}
            data-testid={`answer-${question.key}`}
          />
        )}
      </div>
      <Button
        type="submit"
        size="sm"
        variant="outline"
        disabled={busy !== null}
        data-testid={`answer-${question.key}-save`}
      >
        {t("saveAnswer")}
      </Button>
      {status}
    </form>
  );
}

function FileAnswer({
  base,
  question,
  answer,
  onSaved,
  editable,
}: {
  base: string;
  question: Question;
  answer: Answer | undefined;
  onSaved: (r: AnswerSaved) => void;
  editable: boolean;
}) {
  const t = useTranslations("Questionnaires");
  const to = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [localError, setLocalError] = useState<string | null>(null);
  const libraryEnabled = useLibraryAccess();
  const list = answer?.files ?? [];
  return (
    <div className="flex flex-col gap-2">
      {list.length === 0 ? (
        <p className="text-xs text-muted-foreground">{t("noFiles")}</p>
      ) : (
        <ul className="flex flex-col gap-1 text-xs" data-testid="answer-files">
          {list.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2">
              <span className="font-medium break-all">{f.filename}</span>
              <Badge variant="neutral">
                {to("version", { version: f.version })}
              </Badge>
              <Badge
                variant={
                  f.scan_status === "clean"
                    ? "success"
                    : f.scan_status === "infected"
                      ? "danger"
                      : "warning"
                }
                data-testid="answer-file-scan"
              >
                {to.has(
                  `requests.scan.${f.scan_status}` as Parameters<typeof to>[0],
                )
                  ? to(
                      `requests.scan.${f.scan_status}` as Parameters<
                        typeof to
                      >[0],
                    )
                  : f.scan_status}
              </Badge>
              <span className="text-muted-foreground">
                {format.number(f.size_bytes)} B · SHA-256{" "}
                <code className="break-all">{f.sha256.slice(0, 16)}…</code>
              </span>
              {f.disposed_at ? (
                <DisposedMark at={f.disposed_at} />
              ) : f.scan_status === "clean" ? (
                <a
                  className="inline-flex items-center gap-1 text-primary underline-offset-4 hover:underline"
                  href={`/api/v1${base}/files/${f.id}/download`}
                  rel="noopener"
                >
                  <Download className="size-3" aria-hidden />{" "}
                  {to("requests.download")}
                </a>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {editable ? (
        <form
          className="flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            const formEl = e.currentTarget;
            const input = formEl.elements.namedItem(
              "file",
            ) as HTMLInputElement | null;
            const file = input?.files?.[0];
            if (!file) return setLocalError(t("errors.file"));
            setLocalError(null);
            const form = new FormData();
            form.append("file", file);
            void run(
              "upload",
              async () => {
                const r = await apiUpload<AnswerSaved>(
                  `${base}/answers/${question.key}/files`,
                  form,
                  locale,
                );
                onSaved(r);
                formEl.reset();
              },
              { refresh: false },
            );
          }}
        >
          <Field
            id={`qf-${question.key}`}
            label={t("upload")}
            help={t("uploadHelp")}
          >
            <Input
              type="file"
              name="file"
              required
              data-testid={`answer-${question.key}-file`}
            />
          </Field>
          <Button
            type="submit"
            size="sm"
            variant="outline"
            disabled={busy !== null}
            data-testid={`answer-${question.key}-upload`}
          >
            {busy === "upload" ? (
              <Loader2 className="animate-spin" aria-hidden />
            ) : (
              <Upload aria-hidden />
            )}
            {t("upload")}
          </Button>
        </form>
      ) : null}
      {editable && libraryEnabled ? (
        <LibraryPicker<AnswerSaved>
          auditId={base.split("/")[2] ?? ""}
          path={`${base}/answers/${question.key}/files/from-library`}
          onDone={onSaved}
          testId={`answer-${question.key}-library`}
        />
      ) : null}
      {error || localError ? (
        <p className="text-xs text-destructive">{error ?? localError}</p>
      ) : null}
    </div>
  );
}

function ReviewControls({
  base,
  question,
  answer,
  today,
}: {
  base: string;
  question: Question;
  answer: Answer;
  today: string;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [decision, setDecision] = useState<AnswerReview>(
    answer.review_status ?? "ACCEPTED",
  );
  const [note, setNote] = useState(answer.review_note ?? "");
  const [openRequest, setOpenRequest] = useState(false);
  const [due, setDue] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  return (
    <form
      className="mt-3 grid gap-2 border-t pt-3 sm:grid-cols-[12rem_1fr_auto] sm:items-end"
      onSubmit={(e) => {
        e.preventDefault();
        if (decision !== "ACCEPTED" && note.trim().length < 5)
          return setLocalError(t("errors.note"));
        setLocalError(null);
        void run("review", () =>
          apiFetch(`${base}/answers/${question.key}/review`, {
            method: "POST",
            locale,
            body: {
              version: answer.version,
              decision,
              note: note.trim() || null,
              open_request: decision === "CLARIFICATION_NEEDED" && openRequest,
              request_due_date:
                decision === "CLARIFICATION_NEEDED" && openRequest && due
                  ? due
                  : null,
            },
          }),
        );
      }}
      data-testid={`review-${question.key}`}
    >
      <Field id={`rv-${question.key}`} label={t("decision")}>
        <Select
          value={decision}
          onChange={(e) => setDecision(e.target.value as AnswerReview)}
          data-testid={`review-${question.key}-decision`}
        >
          {ANSWER_REVIEWS.map((r) => (
            <option key={r} value={r}>
              {tk(t, `reviews.${r}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Field
        id={`rvn-${question.key}`}
        label={t("reviewNote")}
        help={decision === "ACCEPTED" ? undefined : t("noteRequired")}
      >
        <Input
          value={note}
          onChange={(e) => setNote(e.target.value)}
          maxLength={4000}
          data-testid={`review-${question.key}-note`}
        />
      </Field>
      <Button
        type="submit"
        size="sm"
        disabled={busy !== null}
        data-testid={`review-${question.key}-save`}
      >
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("saveReview")}
      </Button>
      {decision === "CLARIFICATION_NEEDED" && !answer.request_id ? (
        <div className="flex flex-col gap-2 sm:col-span-3 sm:flex-row sm:items-end">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={openRequest}
              onChange={(e) => setOpenRequest(e.target.checked)}
              data-testid={`review-${question.key}-request`}
            />
            {t("openRequest")}
          </label>
          {openRequest ? (
            <Field id={`rvd-${question.key}`} label={t("requestDue")}>
              <Input
                type="date"
                min={today}
                value={due}
                onChange={(e) => setDue(e.target.value)}
              />
            </Field>
          ) : null}
        </div>
      ) : null}
      {answer.request_id ? (
        <p className="text-xs text-muted-foreground sm:col-span-3">
          {t("requestOpened")}
        </p>
      ) : null}
      {error || localError ? (
        <p className="text-xs text-destructive sm:col-span-3" role="alert">
          {error ?? localError}
        </p>
      ) : null}
    </form>
  );
}
