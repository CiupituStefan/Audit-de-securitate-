"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import type { AccountSecurity, OwnEvent } from "@/lib/account";
import { apiFetch } from "@/lib/api";
import { deviceName } from "@/lib/sso";
import { useAction } from "@/components/operations/use-action";
import { ConfirmForm } from "@/components/people/identity";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { CodesList } from "./recovery-codes";

/** Sprint 21: nothing changes until the link sent to the new address is opened. */
export function EmailSection({ email, change, canChange }: { email: string; change: AccountSecurity["email_change"]; canChange: boolean }) {
  const t = useTranslations("EmailChange");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [address, setAddress] = useState("");
  return (
    <div className="flex max-w-md flex-col gap-3 text-sm" data-testid="email-change">
      <p className="break-all">
        <span className="text-muted-foreground">{t("current")}:</span> <strong>{email}</strong>
      </p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {change ? (
        <Alert variant="info" data-testid="email-change-waiting">
          {t("waiting", { email: change.new_email, until: format.dateTime(new Date(change.expires_at), { dateStyle: "medium", timeStyle: "short" }) })}
        </Alert>
      ) : null}
      {!canChange ? <p className="text-muted-foreground">{t("needsPassword")}</p> : null}
      {open ? (
        <>
          <p>{t("help")}</p>
          <Field id="new-address" label={t("new")}>
            <Input type="email" autoComplete="email" maxLength={320} value={address} onChange={(e) => setAddress(e.target.value)} />
          </Field>
          <ConfirmForm
            id="email-change"
            hasPassword
            submit={t("send")}
            onCancel={() => setOpen(false)}
            onConfirm={async (proof) => {
              await apiFetch("/users/me/email-change", { method: "POST", locale, body: { ...proof, email: address.trim() } });
              setOpen(false);
              setAddress("");
              router.refresh();
            }}
          />
        </>
      ) : canChange ? (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t(change ? "another" : "change")}…
          </Button>
          {change ? (
            <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run("withdraw", () => apiFetch("/users/me/email-change", { method: "DELETE", locale }))}>
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("withdraw")}
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function RecoverySection({ state }: { state: AccountSecurity }) {
  const t = useTranslations("Settings");
  const tm = useTranslations("Mfa");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  const made = state.recovery_codes_made_at;
  if (codes) {
    return (
      <div className="flex max-w-md flex-col gap-4 text-sm">
        <Alert variant="success">{t("codesNew")}</Alert>
        <p>{tm("recoverySubtitle")}</p>
        <CodesList codes={codes} />
        <div>
          <Button
            onClick={() => {
              setCodes(null);
              router.refresh();
            }}
          >
            {tm("recoveryAck")}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <div className="flex max-w-md flex-col gap-3 text-sm">
      <p>{t("codesHelp")}</p>
      <p data-testid="codes-left">
        <Badge variant={state.recovery_codes_few ? "warning" : "success"}>{t("codesLeft", { count: state.recovery_codes_left })}</Badge>{" "}
        {made ? <span className="text-muted-foreground">{t("codesMade", { date: format.dateTime(new Date(made), { dateStyle: "medium" }) })}</span> : null}
      </p>
      {state.recovery_codes_few ? <Alert variant="warning">{t("codesFew")}</Alert> : null}
      {open ? (
        <>
          <p>{t("codesOldStop")}</p>
          <ConfirmForm
            id="recovery-codes"
            hasPassword={state.has_password}
            submit={t("codesMake")}
            onCancel={() => setOpen(false)}
            onConfirm={async (body) => {
              const r = await apiFetch<{ recovery_codes: string[] }>("/users/me/recovery-codes", { method: "POST", locale, body });
              setOpen(false);
              setCodes(r.recovery_codes);
            }}
          />
        </>
      ) : (
        <div>
          <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t("codesMake")}…
          </Button>
        </div>
      )}
    </div>
  );
}

const PAGE = 20;

export function OwnEvents({ initial }: { initial: OwnEvent[] }) {
  const t = useTranslations("Settings");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [events, setEvents] = useState(initial);
  const [more, setMore] = useState(initial.length === PAGE);
  return (
    <div className="flex flex-col gap-3 text-sm">
      <p className="text-muted-foreground">{t("eventsHelp")}</p>
      <ul className="flex flex-col divide-y" data-testid="own-events">
        {events.map((e) => (
          <li key={e.id} className="flex flex-col gap-0.5 py-2" data-action={e.action}>
            <span className="flex flex-wrap items-center gap-2 font-medium">
              {e.what}
              {e.outcome === "success" ? null : <Badge variant="warning">{t("eventFailed")}</Badge>}
            </span>
            <span className="text-xs text-muted-foreground">
              {format.dateTime(new Date(e.occurred_at), { dateStyle: "medium", timeStyle: "short" })}
              {e.by_administrator ? ` · ${t("eventByAdministrator")}` : ` · ${deviceName(e.browser) ?? t("unknownDevice")} · ${e.ip_address ?? "—"}`}
            </span>
          </li>
        ))}
      </ul>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {more ? (
        <div>
          <Button
            size="sm"
            variant="outline"
            disabled={busy !== null}
            onClick={() =>
              run(
                "more",
                async () => {
                  const next = await apiFetch<OwnEvent[]>(`/users/me/security/events?limit=${PAGE}&before_id=${events.at(-1)?.id ?? 0}`, { locale });
                  setEvents([...events, ...next]);
                  setMore(next.length === PAGE);
                },
                { refresh: false },
              )
            }
          >
            {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {t("eventsMore")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** Two administrators decided; the right exists only once the person accepts. */
export function PlatformAdminOffer({ until, hasPassword }: { until: string; hasPassword: boolean }) {
  const t = useTranslations("PlatformAdmins");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  return (
    <div className="flex flex-col gap-3 text-sm" data-testid="platform-admin-offer">
      <p>{t("offer")}</p>
      <p>{t("offerUntil", { date: format.dateTime(new Date(until), { dateStyle: "long" }) })}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {open ? (
        <ConfirmForm
          id="platform-admin"
          hasPassword={hasPassword}
          submit={t("accept")}
          onCancel={() => setOpen(false)}
          onConfirm={async (body) => {
            await apiFetch("/users/me/platform-admin/accept", { method: "POST", locale, body });
            router.push("/app/admin");
            router.refresh();
          }}
        />
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => setOpen(true)}>
            {t("accept")}…
          </Button>
          <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run("decline", () => apiFetch("/users/me/platform-admin/decline", { method: "POST", locale }))}>
            {t("decline")}
          </Button>
        </div>
      )}
    </div>
  );
}
