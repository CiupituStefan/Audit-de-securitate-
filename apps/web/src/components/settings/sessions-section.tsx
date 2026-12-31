"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { deviceName, type MyIdentity, type MySession } from "@/lib/sso";
import { useAction } from "@/components/operations/use-action";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

/** Sprint 13: where the person is signed in, with a way to close every other session. */
export function SessionsSection({ sessions }: { sessions: MySession[] }) {
  const t = useTranslations("Settings");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  return (
    <div className="flex flex-col gap-4 text-sm">
      <p className="text-muted-foreground">{t("sessionsHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <ul className="flex flex-col divide-y" data-testid="sessions">
        {sessions.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 py-3" data-testid={s.current ? "session-current" : "session-other"}>
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className="flex flex-wrap items-center gap-2 font-medium">
                {deviceName(s.user_agent) ?? t("unknownDevice")}
                {s.current ? <Badge variant="success">{t("thisSession")}</Badge> : null}
              </span>
              <span className="text-xs text-muted-foreground">
                {s.mfa_method === "passkey" ? t("byPasskey") : s.auth_method === "sso" ? t("bySso", { name: s.organization_name ?? t("otherOrganization") }) : t("byPassword")}
                {s.mfa_method && s.mfa_method !== "passkey" ? ` · ${t(`second.${s.mfa_method}`)}` : ""} · {s.ip_address ?? "—"}
              </span>
              <span className="text-xs text-muted-foreground">{t("sessionTimes", { opened: when(s.created_at), seen: when(s.last_seen_at) })}</span>
            </div>
            {s.current ? null : (
              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run(s.id, () => apiFetch(`/users/me/sessions/${s.id}`, { method: "DELETE", locale }))}>
                {busy === s.id ? <Loader2 className="animate-spin" aria-hidden /> : null}
                {t("closeSession")}
              </Button>
            )}
          </li>
        ))}
      </ul>
      {sessions.some((s) => !s.current) ? (
        <div>
          <Button variant="outline" disabled={busy !== null} onClick={() => run("others", () => apiFetch("/users/me/sessions/close-others", { method: "POST", locale }))}>
            {busy === "others" ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {t("closeOthers")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** Company accounts that open this account. */
export function IdentitiesSection({ identities, hasPassword }: { identities: MyIdentity[]; hasPassword: boolean }) {
  const t = useTranslations("Settings");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  return (
    <div className="flex flex-col gap-4 text-sm">
      <p className="text-muted-foreground">{t("identitiesHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {identities.length === 0 ? <p>{t("noIdentities")}</p> : null}
      {identities.length > 0 && !hasPassword ? <Alert variant="warning">{t("unlinkNoPassword")}</Alert> : null}
      <ul className="flex flex-col divide-y" data-testid="identities">
        {identities.map((i) => (
          <li key={i.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className="break-all font-medium">{i.company_email}</span>
              <span className="text-xs text-muted-foreground">
                {i.organization_name} · {t("linkedOn", { date: day(i.linked_at) })}
              </span>
            </div>
            <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run(i.id, () => apiFetch(`/users/me/identities/${i.id}`, { method: "DELETE", locale }))}>
              {busy === i.id ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("unlink")}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}
