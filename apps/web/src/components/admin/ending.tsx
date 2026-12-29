"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Check, Circle } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { ENDING_STEPS, endingSteps, type Ending, type EndingStep } from "@/lib/data-export";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { OrgActiveToggle } from "./admin-actions";

/** The checklist for ending a relationship. It shows what is left; it deletes nothing. */
export function EndingView({ initial }: { initial: Ending }) {
  const t = useTranslations("Ending");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const [saved, setSaved] = useState<Ending | null>(null);
  // The page itself is read again after a deactivation; the newer of the two counts.
  const [seen, setSeen] = useState(initial);
  if (seen !== initial) {
    setSeen(initial);
    setSaved(null);
  }
  const e = saved ?? initial;
  const [on, setOn] = useState(e.plan?.planned_on ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "long", timeZone: "UTC" });
  const done = endingSteps(e);

  async function send(method: "PUT" | "DELETE") {
    setBusy(true);
    setError(null);
    try {
      const next = await apiFetch<Ending>(`/admin/organizations/${e.organization_id}/ending`, { method, locale, body: method === "PUT" ? { planned_on: on } : undefined });
      setSaved(next);
      setOn(next.plan?.planned_on ?? "");
    } catch (err) {
      setError(err instanceof ApiError && err.status ? err.message : tc("retry"));
    } finally {
      setBusy(false);
    }
  }

  function detail(step: EndingStep): string {
    switch (step) {
      case "announced":
        return e.plan ? t("announcedOn", { date: day(e.plan.planned_on), name: e.plan.created_by?.full_name ?? "—" }) : t("notAnnounced");
      case "export":
        if (e.export.downloaded) return t("exportDownloaded");
        if (e.export.ready_at) return t("exportReady", { date: day(e.export.ready_at) });
        return e.export.in_progress ? t("exportInProgress") : t("exportNone");
      case "audits":
        return t("openAudits", { count: e.open_audits });
      case "authorizations":
        return t("validAuthorizations", { count: e.valid_authorizations });
      case "agents":
        return t("activeAgents", { count: e.active_agents });
      case "tests":
        return t("liveTests", { count: e.live_tasks });
      case "links":
        return t("activeLinks", { count: e.active_links });
      case "deactivated":
        return e.is_active ? t("stillActive") : t("inactive");
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <Alert variant="info">{t("intro")}</Alert>
      <Card>
        <CardHeader>
          <CardTitle>{t("planTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          {e.is_active ? (
            <form
              method="post"
              className="flex max-w-sm flex-col gap-3"
              onSubmit={(ev) => {
                ev.preventDefault();
                void send("PUT");
              }}
            >
              <Field id="ending-date" label={t("date")} help={t("dateHelp")}>
                <Input type="date" required value={on} onChange={(ev) => setOn(ev.target.value)} />
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" size="sm" disabled={busy || !on || on === e.plan?.planned_on}>
                  {e.plan ? t("change") : t("announce")}
                </Button>
                {e.plan ? (
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => send("DELETE")}>
                    {t("withdraw")}
                  </Button>
                ) : null}
              </div>
            </form>
          ) : (
            <p>{t("inactive")}</p>
          )}
          {error ? (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("checklist")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ol className="flex flex-col divide-y" data-testid="ending-steps">
            {ENDING_STEPS.map((step) => (
              <li key={step} data-step={step} data-done={done[step]} className="flex items-start gap-3 py-3 text-sm">
                {done[step] ? <Check aria-hidden className="mt-0.5 size-4 shrink-0 text-success" /> : <Circle aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
                <div className="flex flex-col gap-1">
                  <p className="font-medium">
                    {t(`steps.${step}`)} <span className="font-normal text-muted-foreground">({done[step] ? t("done") : t("open")})</span>
                  </p>
                  <p>{detail(step)}</p>
                  <p className="text-xs text-muted-foreground">{t(`help.${step}`)}</p>
                  {step === "deactivated" ? <OrgActiveToggle orgId={e.organization_id} name={e.organization_name} active={e.is_active} /> : null}
                </div>
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>
    </div>
  );
}
