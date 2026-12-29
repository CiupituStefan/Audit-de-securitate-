"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { Loader2, Plus, X } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { METHODS, OBSERVATION_MIN, needsRecommendation, needsSource, type Method, type SourceChoice, type SourceChoices } from "@/lib/compliance";
import { COMPLIANCE_STATUSES, type ComplianceStatus } from "@/lib/reports";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

type Observation = { method: Method; observed_on: string; who: string; text: string };
type Picked = Record<"evidence" | "documents" | "answers" | "findings", string[]>;
const NONE: Picked = { evidence: [], documents: [], answers: [], findings: [] };
const CONCLUSIONS = COMPLIANCE_STATUSES;

/** One conclusion. What it rests on is chosen from the audit's own material; an interview
 * or an inspection is written down. */
export function AssessForm({
  auditId,
  framework,
  controlId,
  listId,
  previousId,
  choices,
  findings,
}: {
  auditId: string;
  framework: string;
  controlId: string;
  listId: string | null;
  previousId: string | null;
  choices: SourceChoices;
  findings: { id: string; label: string }[];
}) {
  const t = useTranslations("Compliance");
  const tr = useTranslations("Reports");
  const locale = useLocale() as "ro" | "en";
  const format = useFormatter();
  const router = useRouter();
  const id = useId();
  const [status, setStatus] = useState<ComplianceStatus | "">("");
  const [justification, setJustification] = useState("");
  const [recommendation, setRecommendation] = useState("");
  const [picked, setPicked] = useState<Picked>(NONE);
  const [seen, setSeen] = useState<Observation[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const change = (i: number, part: Partial<Observation>) => setSeen((all) => all.map((o, n) => (n === i ? { ...o, ...part } : o)));
  const complete = seen.every((o) => o.observed_on && o.who.trim().length >= 2 && o.text.trim().length >= OBSERVATION_MIN);
  const sources = picked.evidence.length + picked.documents.length + picked.answers.length + seen.length;
  const missing = !status
    ? null
    : needsSource(status) && sources === 0
      ? t("needSource")
      : needsRecommendation(status) && !recommendation.trim()
        ? t("needRecommendation")
        : null;
  const ready = Boolean(status) && !missing && complete && justification.trim().length >= OBSERVATION_MIN;

  const group = (key: keyof Picked, options: SourceChoice[], empty: string) => (
    <fieldset className="flex flex-col gap-1 text-sm">
      <legend className="font-medium">{t(`from.${key}`)}</legend>
      {options.length === 0 ? <p className="text-xs text-muted-foreground">{empty}</p> : null}
      <div className="flex max-h-48 flex-col gap-1 overflow-y-auto">
        {options.map((o) => (
          <label key={o.id} className="flex min-h-6 items-start gap-2 text-xs">
            <input
              type="checkbox"
              className="mt-0.5 size-4 shrink-0"
              checked={picked[key].includes(o.id)}
              onChange={(e) => setPicked((p) => ({ ...p, [key]: e.target.checked ? [...p[key], o.id] : p[key].filter((x) => x !== o.id) }))}
            />
            <span className="break-words">
              {o.label}
              {o.on ? <> · {format.dateTime(new Date(o.on), { dateStyle: "medium", timeZone: "UTC" })}</> : null}
              {o.text ? <> — {o.text[locale] ?? o.text.en}</> : null}
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );

  return (
    <form
      className="flex flex-col gap-4"
      data-testid="assess-control"
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        if (!ready) return;
        setBusy(true);
        setError(null);
        try {
          await apiFetch(`/audits/${auditId}/compliance/assessments`, {
            method: "POST",
            locale,
            body: {
              framework,
              control_id: controlId,
              list_id: listId,
              previous_id: previousId,
              status,
              applicable: status !== "NOT_APPLICABLE",
              justification: justification.trim(),
              recommendation: recommendation.trim() || null,
              evidence_refs: picked.evidence.map((x) => ({ type: "evidence", id: x })),
              finding_refs: picked.findings.map((x) => ({ type: "finding", id: x })),
              document_share_ids: picked.documents,
              answer_ids: picked.answers,
              observations: seen.map((o) => ({ ...o, who: o.who.trim(), text: o.text.trim() })),
            },
          });
          setStatus("");
          setJustification("");
          setRecommendation("");
          setPicked(NONE);
          setSeen([]);
          router.refresh();
        } catch (err) {
          setError(err instanceof ApiError ? [err.message, ...Object.values(err.fields)].join(" ") : t("retry"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <Field id={`${id}-status`} label={tr("complianceStatusLabel")}>
        <Select value={status} onChange={(e) => setStatus(e.target.value as ComplianceStatus)}>
          <option value="">{t("chooseConclusion")}</option>
          {CONCLUSIONS.map((s) => (
            <option key={s} value={s}>
              {tr(`compliance.${s}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Field id={`${id}-why`} label={`${tr("justification")} *`} help={t("minimum", { count: OBSERVATION_MIN })}>
        <Textarea value={justification} maxLength={4000} className="min-h-16" onChange={(e) => setJustification(e.target.value)} />
      </Field>
      <Field id={`${id}-fix`} label={status && needsRecommendation(status) ? `${tr("recommendation")} *` : tr("recommendation")} help={t("recommendationHelp")}>
        <Textarea value={recommendation} maxLength={4000} className="min-h-16" onChange={(e) => setRecommendation(e.target.value)} />
      </Field>
      <section className="flex flex-col gap-3 rounded-md border p-3" aria-label={t("restsOn")} data-testid="assess-sources">
        <p className="text-sm font-medium">{t("restsOn")}</p>
        <p className="text-xs text-muted-foreground">{t("restsOnHelp")}</p>
        {group("evidence", choices.evidence, t("noEvidence"))}
        {group("documents", choices.documents, t("noDocuments"))}
        {group("answers", choices.answers, t("noAnswers"))}
        {seen.map((o, i) => (
          <fieldset key={i} className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3" data-testid="observation">
            <legend className="px-1 text-sm font-medium">{t("observation", { number: i + 1 })}</legend>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field id={`${id}-m${i}`} label={t("method")}>
                <Select value={o.method} onChange={(e) => change(i, { method: e.target.value as Method })}>
                  {METHODS.map((m) => (
                    <option key={m} value={m}>
                      {t(`methods.${m}`)}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field id={`${id}-d${i}`} label={t("when")}>
                <Input type="date" value={o.observed_on} onChange={(e) => change(i, { observed_on: e.target.value })} />
              </Field>
              <Field id={`${id}-w${i}`} label={t("who")}>
                <Input value={o.who} maxLength={200} onChange={(e) => change(i, { who: e.target.value })} />
              </Field>
            </div>
            <Field id={`${id}-t${i}`} label={t("seen")} help={t("minimum", { count: OBSERVATION_MIN })}>
              <Textarea value={o.text} maxLength={4000} className="min-h-16" onChange={(e) => change(i, { text: e.target.value })} />
            </Field>
            <Button type="button" size="sm" variant="outline" className="self-start" onClick={() => setSeen((all) => all.filter((_, n) => n !== i))}>
              <X aria-hidden /> {t("removeObservation", { number: i + 1 })}
            </Button>
          </fieldset>
        ))}
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="self-start"
          disabled={seen.length >= 10}
          onClick={() => setSeen((all) => [...all, { method: "interview", observed_on: "", who: "", text: "" }])}
        >
          <Plus aria-hidden /> {t("addObservation")}
        </Button>
      </section>
      {findings.length > 0 ? group("findings", findings.map((f) => ({ ...f, on: null, text: null })), "") : null}
      {missing ? <p className="text-sm text-warning" data-testid="assess-missing">{missing}</p> : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Button type="submit" className="self-start" disabled={busy || !ready}>
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {tr("assess")}
      </Button>
    </form>
  );
}
