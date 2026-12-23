"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { apiFetch } from "@/lib/api";
import { lifecycleTone, type RemediationLifecycleView } from "@/lib/operations";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "./use-action";

/**
 * Operational remediation lifecycle (Sprint 07). The client may plan; only the audit
 * team asks for a retest, and VERIFIED is reached only by an auditor's retest with
 * evidence (Sprint 05 workflow). Accepted risk keeps the finding.
 */
export function RemediationLifecycle({
  auditId,
  matchId,
  view,
  canPlan,
  canRequestRetest,
}: {
  auditId: string;
  matchId: string;
  view: RemediationLifecycleView | null;
  canPlan: boolean;
  canRequestRetest: boolean;
}) {
  const t = useTranslations("Remediation");
  const to = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, fields, run } = useAction();
  const [measure, setMeasure] = useState(view?.measure ?? "");
  const [due, setDue] = useState(view?.due_date ?? "");
  const [note, setNote] = useState("");
  const [measureError, setMeasureError] = useState<string | null>(null);
  const base = `/audits/${auditId}/vulnerabilities/${matchId}/remediation`;

  return (
    <Card data-testid="remediation-lifecycle">
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>{t("subtitle")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {!view ? (
          <p className="text-sm text-muted-foreground">{t("noRemediation")}</p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm">{t("status")}:</span>
              <Badge variant={lifecycleTone(view.lifecycle_status)} data-testid="lifecycle-status">
                {t(`statuses.${view.lifecycle_status}`)}
              </Badge>
              {view.overdue ? <Badge variant="danger">{to("overdue")}</Badge> : null}
            </div>
            <dl className="grid gap-1 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-xs text-muted-foreground">{t("measure")}</dt>
                <dd className="whitespace-pre-wrap break-words">{view.measure ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">{t("owner")}</dt>
                <dd>{view.owner?.full_name ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">{t("dueDate")}</dt>
                <dd>{view.due_date ? format.dateTime(new Date(`${view.due_date}T00:00:00`), { dateStyle: "medium" }) : "—"}</dd>
              </div>
              {view.retest_requested_at ? (
                <div>
                  <dt className="sr-only">{t("requestRetest")}</dt>
                  <dd className="text-xs text-muted-foreground">
                    {t("retestRequested", { date: format.dateTime(new Date(view.retest_requested_at), { dateStyle: "medium", timeStyle: "short" }) })}
                  </dd>
                </div>
              ) : null}
            </dl>
            <p className="text-xs text-muted-foreground">{t("clientCannotVerify")}</p>
            {view.lifecycle_status === "ACCEPTED_RISK" ? <p className="text-xs text-muted-foreground">{t("acceptedRiskKept")}</p> : null}
            {error ? <Alert variant="error">{error}</Alert> : null}
            {canPlan && ["OPEN", "PLANNED", "REOPENED"].includes(view.lifecycle_status) ? (
              <form
                className="grid gap-2 sm:grid-cols-3 sm:items-end"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (measure.trim().length < 3) return setMeasureError(to("errors.measureLength"));
                  setMeasureError(null);
                  void run("plan", () => apiFetch(`${base}/plan`, { method: "POST", locale, body: { measure, due_date: due || null } }));
                }}
              >
                <div className="sm:col-span-2">
                  <Field id="rem-measure" label={t("measure")} error={measureError ?? fields.measure}>
                    <Textarea value={measure} onChange={(e) => setMeasure(e.target.value)} maxLength={4000} rows={2} />
                  </Field>
                </div>
                <Field id="rem-due" label={t("dueDate")} error={fields.due_date}>
                  <Input type="date" value={due} onChange={(e) => setDue(e.target.value)} />
                </Field>
                <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="remediation-plan">
                  {t("savePlan")}
                </Button>
              </form>
            ) : null}
            {canRequestRetest && view.lifecycle_status === "IMPLEMENTED" ? (
              <form
                className="flex flex-col gap-2 sm:flex-row sm:items-end"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run("retest", () => apiFetch(`${base}/request-retest`, { method: "POST", locale, body: { note: note || null } }));
                }}
              >
                <div className="flex-1">
                  <Field id="rem-retest-note" label={t("retestNote")}>
                    <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
                  </Field>
                </div>
                <Button type="submit" size="sm" disabled={busy !== null} data-testid="remediation-request-retest">
                  {t("requestRetest")}
                </Button>
              </form>
            ) : null}
            {view.history.length > 0 ? (
              <ol className="flex flex-col gap-1 border-l pl-3 text-xs" data-testid="lifecycle-history">
                {view.history.map((h) => (
                  <li key={h.id}>
                    <span className="font-medium">
                      {h.from_status ?? "—"} → {h.to_status ?? "—"}
                    </span>
                    <span className="text-muted-foreground">
                      {" · "}
                      {h.actor?.full_name ?? "—"} · {format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}
                    </span>
                    {h.note ? <p className="whitespace-pre-wrap break-words text-muted-foreground">{h.note}</p> : null}
                  </li>
                ))}
              </ol>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
