"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { type ControlDetail, type SourceChoices } from "@/lib/compliance";
import { FIX_VARIANT, NOTE_MAX, NOTE_MIN, type TeamFix } from "@/lib/client-fix";
import type { QuestionOption } from "@/lib/questionnaire";
import { answerText } from "@/lib/questionnaire";
import { tx } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { AssessForm } from "./assess-form";
import { ConclusionBadge, SourceList } from "./marks";

/** What the client already knows about this control, and the offer to record that this
 * audit's conclusion verified it. Nothing is recorded by the assessment itself. */
function Known({ auditId, item, data }: { auditId: string; item: TeamFix; data: ControlDetail }) {
  const t = useTranslations("Compliance");
  const tc = useTranslations("ClientFixes");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [note, setNote] = useState("");
  const e = item.entry;
  const latest = data.history[0];
  const result = data.status === "COMPLIANT" ? "FIXED" : data.status === "NON_COMPLIANT" || data.status === "PARTIALLY_COMPLIANT" ? "NOT_FIXED" : null;
  const offer = item.open && data.can_verify && latest && result && e.status !== "VERIFIED";
  return (
    <Card data-testid="known-gap">
      <CardHeader>
        <CardTitle>{t("knownTitle", { entry: e.label })}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <p className="text-muted-foreground">{t("knownHelp")}</p>
        <p className="flex flex-wrap items-center gap-2">
          {e.conclusion ? <ConclusionBadge status={e.conclusion} /> : null}
          <Badge variant={FIX_VARIANT[e.status]} data-testid="fix-status">
            {tc(`statuses.${e.status}`)}
          </Badge>
        </p>
        <p className="break-words">
          <span className="text-muted-foreground">{tc("recommendation")}:</span> {e.recommendation ?? "—"}
        </p>
        <p className="break-words">
          <span className="text-muted-foreground">{tc("plan")}:</span> {e.plan ?? "—"}
        </p>
        {e.updates.length > 0 ? (
          <ul className="flex flex-col gap-1">
            {e.updates.map((u, i) => (
              <li key={i} className="break-words">
                <Badge>{tc(`kinds.${u.kind}`)}</Badge> {u.on} — {u.body}
              </li>
            ))}
          </ul>
        ) : null}
        {offer ? (
          <form
            className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3"
            data-testid="verify-from-conclusion"
            onSubmit={(ev) => {
              ev.preventDefault();
              void run("verify", () =>
                apiFetch(`/audits/${auditId}/client-fixes/${item.entry_id}/verifications`, {
                  method: "POST",
                  locale,
                  body: { result, note: note.trim(), assessment_id: latest.id },
                }),
              ).then((ok) => ok && setNote(""));
            }}
          >
            <p>{t("offerVerification", { result: tc(`results.${result}`) })}</p>
            <Field id="verify-note" label={tc("verifyNote")} help={tc("verifyNoteHelp")}>
              <Textarea value={note} maxLength={NOTE_MAX} className="min-h-12" onChange={(x) => setNote(x.target.value)} />
            </Field>
            {error ? <Alert variant="error">{error}</Alert> : null}
            <Button type="submit" size="sm" className="self-start" disabled={busy !== null || note.trim().length < NOTE_MIN}>
              {t("recordVerification", { result: tc(`results.${result}`) })}
            </Button>
          </form>
        ) : null}
        <Link href={`/app/audits/${auditId}/technical/earlier`} className="self-start text-primary underline underline-offset-2 hover:no-underline">
          {t("openKnown")}
        </Link>
      </CardContent>
    </Card>
  );
}

/** One control: what it asks, the conclusion with its sources, and what bears on it. */
export function ControlView({
  auditId,
  data,
  choices,
  findings,
}: {
  auditId: string;
  data: ControlDetail;
  choices: SourceChoices | null;
  findings: { id: string; label: string }[];
}) {
  const t = useTranslations("Compliance");
  const tr = useTranslations("Reports");
  const tq = useTranslations("Questionnaires");
  const locale = useLocale() as "ro" | "en";
  const format = useFormatter();
  const yesNo = { yes: tq("yes"), no: tq("no"), na: tq("na") };
  const latest = data.history[0];
  return (
    <div className="flex flex-col gap-6">
      {data.body ? <p className="whitespace-pre-wrap break-words rounded-md border bg-muted/30 p-3 text-sm">{data.body}</p> : null}
      {data.shared ? <Known auditId={auditId} item={data.shared} data={data} /> : null}

      {data.documents.length + data.answers.length > 0 ? (
        <Card data-testid="control-linked">
          <CardHeader>
            <CardTitle>{t("linkedTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <p className="text-muted-foreground">{t("linkedHelp")}</p>
            <ul className="flex flex-col gap-2">
              {data.documents.map((d) => (
                <li key={d.share_id} className="break-words">
                  <Badge>{t("kinds.document")}</Badge> {d.label}
                  {d.status !== "ACTIVE" ? <span className="text-muted-foreground"> · {tx(t, `shares.${d.status}`, d.status)}</span> : null}
                  {d.note ? <> — {d.note}</> : null}
                </li>
              ))}
              {data.answers.map((a) => (
                <li key={`${a.questionnaire_id}:${a.question_key}`} className="break-words">
                  <Badge>{t("kinds.answer")}</Badge> {a.text[locale]} —{" "}
                  <span className="whitespace-pre-wrap">
                    {!a.answered
                      ? tq("noAnswer")
                      : a.question_type === "file"
                        ? a.files.map((f) => f.filename).join(", ")
                        : answerText({ type: a.question_type, options: (a.options as QuestionOption[] | null) ?? undefined }, a.value, locale, yesNo)}
                  </span>{" "}
                  <Badge variant="neutral">{a.review_status ? tx(tq, `reviews.${a.review_status}`, a.review_status) : tq("notReviewed")}</Badge>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      {data.can_assess && choices ? (
        <Card>
          <CardHeader>
            <CardTitle>{latest ? t("assessAgain") : tr("assessTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <p className="text-xs text-muted-foreground">{tr("assessNote")}</p>
            <AssessForm
              key={latest?.id ?? "first"}
              auditId={auditId}
              framework={data.framework.key}
              controlId={data.id}
              listId={data.framework.fixed ? null : (data.framework.current?.id ?? null)}
              previousId={latest?.id ?? null}
              choices={choices}
              findings={findings}
            />
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{tr("assessHistory")}</CardTitle>
        </CardHeader>
        <CardContent>
          {data.history.length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="assessments-empty">
              {tr("noAssessments")}
            </p>
          ) : (
            <ol className="flex flex-col gap-3 text-sm" data-testid="assessments">
              {data.history.map((a, i) => (
                <li key={a.id} className="flex flex-col gap-2 rounded-md border p-3">
                  <span className="flex flex-wrap items-center gap-2">
                    <ConclusionBadge status={a.status} />
                    {i === 0 ? <Badge variant="info">{t("current")}</Badge> : null}
                    <span className="text-xs text-muted-foreground">
                      {a.assessed_by?.full_name ?? "—"} · {format.dateTime(new Date(a.assessed_at), { dateStyle: "medium", timeStyle: "short" })}
                    </span>
                  </span>
                  <p className="whitespace-pre-wrap break-words">{a.justification}</p>
                  {a.recommendation ? (
                    <p className="whitespace-pre-wrap break-words">
                      <span className="text-muted-foreground">{tr("recommendation")}:</span> {a.recommendation}
                    </p>
                  ) : null}
                  {a.sources.length > 0 ? <SourceList sources={a.sources} /> : null}
                  {a.no_source ? <p className="text-xs text-warning" data-testid="no-source">{t("noSourceNote")}</p> : null}
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>

      {data.related.length > 0 ? (
        <Card data-testid="related">
          <CardHeader>
            <CardTitle>{t("relatedTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            <p className="text-muted-foreground">{t("relatedHelp")}</p>
            <ul className="flex flex-col gap-1">
              {data.related.map((r, i) => (
                <li key={i} className="break-words">
                  {r.framework} {r.version} · {r.control_id} · {tx(t, `relations.${r.relation}`, r.relation)} — {r.rationale}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

