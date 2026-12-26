"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  OUTCOMES,
  REASON_MIN,
  TEXT_MAX,
  decisionBody,
  lowerPriorities,
  lowerSeverities,
  validateDecision,
  type ChangeKind,
  type ContestationDetail,
  type DecisionErrors,
  type DecisionInput,
  type Outcome,
} from "@/lib/contestation";
import { addDays } from "@/lib/library";
import { tx } from "@/lib/technical";
import { useAction } from "@/components/operations/use-action";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

/** The independent reviewer's decision. "Upheld" needs one change of the closed list. */
export function DecisionForm({ auditId, c, today }: { auditId: string; c: ContestationDetail; today: string }) {
  const t = useTranslations("Contestations");
  const tt = useTranslations("Technical");
  const tv = useTranslations("Vuln");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [errors, setErrors] = useState<DecisionErrors>({});
  const [v, setV] = useState<DecisionInput>({
    outcome: "UPHELD",
    note: "",
    internalNote: "",
    kind: "",
    severity: "",
    priority: "",
    controls: "",
    responsibleName: "",
    responsibleEmail: "",
    startsOn: today,
    expiresOn: addDays(today, 90),
  });
  const set = <K extends keyof DecisionInput>(k: K, value: DecisionInput[K]) => setV((x) => ({ ...x, [k]: value }));
  const severities = lowerSeverities(c.current_level);
  const priorities = lowerPriorities(c.current_level);
  // Changes that cannot apply now are not offered (the API refuses them anyway).
  const kinds = c.changes.filter((k) => (k === "severity" ? severities.length > 0 : k === "priority" ? priorities.length > 0 : true));
  const required = t("errors.required");
  return (
    <form
      className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3"
      data-testid="decision-form"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        const found = validateDecision(v);
        setErrors(found);
        if (Object.keys(found).length) return;
        void run("decide", () => apiFetch(`/audits/${auditId}/contestations/${c.id}/decide`, { method: "POST", locale, body: decisionBody(c.version, v) }));
      }}
    >
      <h3 className="font-medium">{t("decideTitle")}</h3>
      <p className="text-xs text-muted-foreground">{t("decideHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Field id="dec-outcome" label={t("outcome")}>
        <Select value={v.outcome} onChange={(e) => set("outcome", e.target.value as Outcome)} data-testid="decision-outcome">
          {OUTCOMES.map((o) => (
            <option key={o} value={o}>
              {tx(t, `statuses.${o}`)}
            </option>
          ))}
        </Select>
      </Field>
      {v.outcome !== "DISMISSED" ? (
        <Field id="dec-kind" label={t("change")} help={t("changeHelp")} error={errors.kind ? required : null}>
          <Select value={v.kind} onChange={(e) => set("kind", e.target.value as ChangeKind | "")} data-testid="decision-kind">
            <option value="">{tc("select")}</option>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {tx(t, `changes.${k}`)}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {v.outcome !== "DISMISSED" && v.kind === "severity" ? (
        <Field id="dec-severity" label={t("newSeverity")} error={errors.severity ? required : null}>
          <Select value={v.severity} onChange={(e) => set("severity", e.target.value)} data-testid="decision-severity">
            <option value="">{tc("select")}</option>
            {severities.map((s) => (
              <option key={s} value={s}>
                {tx(tt, `severity.${s}`)}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {v.outcome !== "DISMISSED" && v.kind === "priority" ? (
        <Field id="dec-priority" label={t("newPriority")} error={errors.priority ? required : null}>
          <Select value={v.priority} onChange={(e) => set("priority", e.target.value)} data-testid="decision-priority">
            <option value="">{tc("select")}</option>
            {priorities.map((p) => (
              <option key={p} value={p}>
                {tx(tv, `priorityLabel.${p}`)}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {v.outcome !== "DISMISSED" && v.kind === "exception" ? (
        <div className="grid gap-3 sm:grid-cols-2" data-testid="decision-exception">
          <p className="text-xs text-muted-foreground sm:col-span-2">{t("exceptionHelp")}</p>
          <div className="sm:col-span-2">
            <Field id="dec-controls" label={t("controls")} error={errors.controls ? t("errors.short", { min: 10 }) : null}>
              <Textarea value={v.controls} maxLength={TEXT_MAX} onChange={(e) => set("controls", e.target.value)} />
            </Field>
          </div>
          <Field id="dec-resp" label={tv("responsibleName")} error={errors.responsibleName ? required : null}>
            <Input value={v.responsibleName} maxLength={200} onChange={(e) => set("responsibleName", e.target.value)} />
          </Field>
          <Field id="dec-email" label={tv("responsibleEmail")}>
            <Input type="email" value={v.responsibleEmail} onChange={(e) => set("responsibleEmail", e.target.value)} />
          </Field>
          <Field id="dec-start" label={tv("startsOn")}>
            <Input type="date" value={v.startsOn} onChange={(e) => set("startsOn", e.target.value)} />
          </Field>
          <Field id="dec-end" label={tv("expiresOn")} error={errors.dates ? t("errors.dates") : null}>
            <Input type="date" value={v.expiresOn} onChange={(e) => set("expiresOn", e.target.value)} />
          </Field>
        </div>
      ) : null}
      <Field id="dec-note" label={t("decisionNote")} help={t("decisionNoteHelp")} error={errors.note ? t("errors.short", { min: REASON_MIN }) : null}>
        <Textarea value={v.note} maxLength={TEXT_MAX} onChange={(e) => set("note", e.target.value)} data-testid="decision-note" />
      </Field>
      <Field id="dec-internal" label={`${t("internalNote")} (${tc("optional")})`} help={t("internalNoteHelp")}>
        <Textarea value={v.internalNote} maxLength={TEXT_MAX} className="min-h-16" onChange={(e) => set("internalNote", e.target.value)} />
      </Field>
      <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="decision-submit">
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("decideSubmit")}
      </Button>
    </form>
  );
}
