"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Link, useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { decisions, REMOVAL_VARIANT, type AdminRemoval, type Removals } from "@/lib/people";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { ConfirmForm } from "./identity";
import { StandingList } from "./places";

type Step = "prepare" | "approve" | "refuse";

export function RemovalsView({ initial, me, hasPassword }: { initial: Removals; me: string; hasPassword: boolean }) {
  const t = useTranslations("People");
  return (
    <div className="flex flex-col gap-4">
      {initial.administrators < 2 ? <Alert variant="warning">{t("oneAdministrator")}</Alert> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("requests")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <p>{t("requestsHelp", { days: initial.wait_days })}</p>
          {initial.items.length === 0 ? <p className="text-muted-foreground">{t("noRequests")}</p> : null}
          <ul className="flex flex-col gap-3" data-testid="removals">
            {initial.items.map((r) => (
              // Reset by a change of state: a form of the previous step does not stay open.
              <Item key={`${r.id}-${r.status}`} r={r} me={me} hasPassword={hasPassword} administrators={initial.administrators} />
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}

function Item({ r, me, hasPassword, administrators }: { r: AdminRemoval; me: string; hasPassword: boolean; administrators: number }) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const [step, setStep] = useState<Step | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const can = decisions(r, me, administrators);
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  const live = r.can_cancel;

  async function act(what: string, body?: unknown) {
    await apiFetch(`/admin/people/removals/${r.id}/${what}`, { method: "POST", locale, body });
    router.refresh();
  }

  async function plain(what: string, body?: unknown) {
    setBusy(true);
    setError(null);
    try {
      await act(what, body);
    } catch (err) {
      setError(err instanceof ApiError && err.status ? (Object.values(err.fields)[0] ?? err.message) : tc("retry"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="flex flex-col gap-2 rounded-md border p-4" data-testid={`removal-${r.code}`} data-status={r.status}>
      <p className="flex flex-wrap items-center gap-2">
        <Badge variant={REMOVAL_VARIANT[r.status]}>{t(`statuses.${r.status}`)}</Badge>
        {live ? (
          <Link href={`/app/admin/people/${r.user.id}`} className="font-medium text-primary underline underline-offset-2">
            {r.user.full_name}
          </Link>
        ) : (
          <span className="font-medium">{r.user.full_name}</span>
        )}
        {r.status !== "DONE" ? <span className="break-all text-muted-foreground">{r.user.email}</span> : null}
        <span className="font-mono text-xs text-muted-foreground">{r.code}</span>
      </p>
      <p>
        {r.requested_by?.id === r.user.id
          ? t("askedByPerson", { when: when(r.requested_at) })
          : t("askedBy", { name: r.requested_by?.full_name ?? "—", organization: r.organization?.name ?? t("platform"), when: when(r.requested_at) })}
      </p>
      <p className="break-words">
        <span className="text-muted-foreground">{t("reason")}:</span> {r.reason}
      </p>
      {r.decision_note ? (
        <p className="break-words">
          <span className="text-muted-foreground">{t("refusalReason")}:</span> {r.decision_note}
        </p>
      ) : null}
      {r.status === "SCHEDULED" && r.execute_after ? <p className="font-medium">{t("scheduledFor", { date: format.dateTime(new Date(r.execute_after), { dateStyle: "long" }) })}</p> : null}
      {live ? <StandingList standing={r.standing} /> : null}
      {live && r.user.id === me ? <p>{t("aboutYou")}</p> : null}
      {r.status === "PREPARED" && r.prepared_by?.id === me ? <p>{t("secondPerson")}</p> : null}
      {r.result ? (
        <p>
          {t("resultTitle")}{" "}
          {Object.entries(r.result)
            .filter(([k]) => t.has(`result.${k}` as never))
            .map(([k, v]) => `${t(`result.${k}` as never)}: ${v}`)
            .join("; ")}
        </p>
      ) : null}
      <details className="text-xs">
        <summary className="w-fit cursor-pointer text-primary">{t("steps")}</summary>
        <ol className="mt-2 flex flex-col gap-1">
          {r.events.map((e, i) => (
            <li key={i}>
              <span className="text-muted-foreground">{when(e.occurred_at)}</span> {t(`events.${e.kind}`)}
              {e.actor ? ` · ${e.actor.full_name}` : ""}
            </li>
          ))}
        </ol>
      </details>
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
      {step === "prepare" || step === "approve" ? (
        <ConfirmForm
          id={`${step}-${r.id}`}
          destructive={step === "approve"}
          hasPassword={hasPassword}
          submit={t(step)}
          onCancel={() => setStep(null)}
          onConfirm={(proof) => act(step, proof)}
        />
      ) : step === "refuse" ? (
        <form
          method="post"
          className="flex max-w-sm flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void plain("refuse", { note: note.trim() });
          }}
        >
          <Field id={`refuse-${r.id}`} label={t("refusalReason")} help={t("reasonHelp")}>
            <Textarea required rows={2} minLength={10} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button type="submit" size="sm" variant="destructive" disabled={busy || note.trim().length < 10}>
              {t("refuse")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setStep(null)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : live ? (
        <div className="flex flex-wrap gap-2">
          {(["prepare", "approve", "refuse"] as const).map((s) =>
            can[s] ? (
              <Button key={s} size="sm" variant={s === "refuse" ? "outline" : "default"} disabled={busy} onClick={() => setStep(s)}>
                {t(s)}…
              </Button>
            ) : null,
          )}
          {can.cancel ? (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => plain("cancel")}>
              {t("stopRemoval")}
            </Button>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

/** A request that reached the platform another way, by letter for instance. */
export function AskForPerson({ userId, hasPassword }: { userId: string; hasPassword: boolean }) {
  const t = useTranslations("People");
  const locale = useLocale();
  const router = useRouter();
  return (
    <ConfirmForm
      id="ask"
      destructive
      hasPassword={hasPassword}
      submit={t("askRemoval")}
      reasonLabel={t("reason")}
      reasonHelp={t("reasonHelp")}
      onConfirm={async (body) => {
        await apiFetch(`/admin/people/users/${userId}/removal`, { method: "POST", locale, body });
        router.push("/app/admin/people");
      }}
    />
  );
}
