"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { useRouter } from "@/i18n/navigation";
import { canEnd, type PlatformAdmin, type PlatformAdminProposal, type PlatformAdmins } from "@/lib/account";
import { apiFetch } from "@/lib/api";
import { useAction } from "@/components/operations/use-action";
import { ConfirmForm } from "@/components/people/identity";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const PATH = "/admin/platform-admins";

function useWhen() {
  const format = useFormatter();
  return (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
}

/** Sprint 21: who administers the platform. Never one person's decision, never nobody. */
export function PlatformAdminsView({ data, hasPassword }: { data: PlatformAdmins; hasPassword: boolean }) {
  const t = useTranslations("PlatformAdmins");
  const when = useWhen();
  return (
    <div className="flex flex-col gap-6">
      {data.can_propose ? null : <Alert variant="warning">{t("onlyOne")}</Alert>}
      <Card>
        <CardHeader>
          <CardTitle>{t("current")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col divide-y text-sm" data-testid="platform-admins">
            {data.administrators.map((a) => (
              <Administrator key={a.user.id} a={a} all={data.administrators} hasPassword={hasPassword} />
            ))}
          </ul>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("proposals")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          <p>{t("help", { days: data.offer_days })}</p>
          {data.proposals.length === 0 ? <p className="text-muted-foreground">{t("noProposals")}</p> : null}
          <ul className="flex flex-col gap-3" data-testid="proposals">
            {data.proposals.map((p) => (
              <Proposal key={`${p.id}-${p.state}`} p={p} hasPassword={hasPassword} />
            ))}
          </ul>
          {data.can_propose ? <Propose hasPassword={hasPassword} /> : null}
        </CardContent>
      </Card>
      {data.past.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("past")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col divide-y text-sm" data-testid="past-admins">
              {data.past.map((p) => (
                <li key={p.id} className="flex flex-col gap-0.5 py-2">
                  <span className="font-medium">{p.full_name ?? t("nobody")}</span>
                  <span>
                    {t(`outcomes.${p.outcome}`)} · {when(p.closed_at)}
                    {p.closed_by ? ` · ${p.closed_by.full_name}` : ""}
                  </span>
                  {p.since ? <span className="text-xs text-muted-foreground">{t("since", { when: when(p.since) })}</span> : null}
                  {p.reason ? <span className="break-words text-muted-foreground">{p.reason}</span> : null}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function Administrator({ a, all, hasPassword }: { a: PlatformAdmin; all: PlatformAdmin[]; hasPassword: boolean }) {
  const t = useTranslations("PlatformAdmins");
  const locale = useLocale();
  const router = useRouter();
  const when = useWhen();
  const [open, setOpen] = useState(false);
  return (
    <li className="flex flex-col gap-2 py-3" data-testid={`admin-${a.email}`}>
      <p className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{a.user.full_name}</span>
        <span className="break-all text-muted-foreground">{a.email}</span>
        {a.is_me ? <Badge variant="info">{t("you")}</Badge> : null}
        {a.is_active ? null : <Badge variant="neutral">{t("inactive")}</Badge>}
      </p>
      <p className="text-xs text-muted-foreground">
        {t("since", { when: when(a.since) })} ·{" "}
        {a.via === "application" ? t("byTwo", { first: a.proposed_by?.full_name ?? "—", second: a.approved_by?.full_name ?? "—" }) : t(`vias.${a.via}`)}
      </p>
      {open ? (
        <>
          <p>{t(a.is_me ? "giveUpHelp" : "endHelp")}</p>
          <ConfirmForm
            id={`end-${a.user.id}`}
            destructive
            hasPassword={hasPassword}
            submit={t(a.is_me ? "giveUp" : "end")}
            reasonLabel={t("reason")}
            reasonHelp={t("reasonHelp")}
            onCancel={() => setOpen(false)}
            onConfirm={async (body) => {
              await apiFetch(`${PATH}/users/${a.user.id}/end`, { method: "POST", locale, body });
              // Whoever gives it up has no session any more.
              if (a.is_me) router.push("/login");
              else setOpen(false);
              router.refresh();
            }}
          />
        </>
      ) : canEnd(a, all) ? (
        <div>
          <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t(a.is_me ? "giveUp" : "end")}…
          </Button>
        </div>
      ) : null}
    </li>
  );
}

function Proposal({ p, hasPassword }: { p: PlatformAdminProposal; hasPassword: boolean }) {
  const t = useTranslations("PlatformAdmins");
  const locale = useLocale();
  const router = useRouter();
  const when = useWhen();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  return (
    <li className="flex flex-col gap-2 rounded-md border p-4" data-testid={`proposal-${p.email}`} data-state={p.state}>
      <p className="flex flex-wrap items-center gap-2">
        <Badge variant={p.state === "approved" ? "success" : "info"}>{t(`states.${p.state}`)}</Badge>
        <span className="font-medium">{p.full_name}</span>
        <span className="break-all text-muted-foreground">{p.email}</span>
      </p>
      <p>{t("proposedBy", { name: p.proposed_by?.full_name ?? "—", when: when(p.proposed_at) })}</p>
      {p.approved_by ? <p>{t("approvedBy", { name: p.approved_by.full_name })}</p> : null}
      {p.reason ? (
        <p className="break-words">
          <span className="text-muted-foreground">{t("reason")}:</span> {p.reason}
        </p>
      ) : null}
      {p.new_account ? <p className="text-muted-foreground">{t("newAccount")}</p> : null}
      {p.expires_at ? <p className="text-xs text-muted-foreground">{t("until", { when: when(p.expires_at) })}</p> : null}
      {p.mine && p.state === "proposed" ? <p>{t("secondPerson")}</p> : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {open ? (
        <ConfirmForm
          id={`approve-${p.id}`}
          hasPassword={hasPassword}
          submit={t("approve")}
          onCancel={() => setOpen(false)}
          onConfirm={async (body) => {
            await apiFetch(`${PATH}/${p.id}/approve`, { method: "POST", locale, body });
            router.refresh();
          }}
        />
      ) : (
        <div className="flex flex-wrap gap-2">
          {p.can_approve ? (
            <Button size="sm" onClick={() => setOpen(true)}>
              {t("approve")}…
            </Button>
          ) : null}
          <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run("close", () => apiFetch(`${PATH}/${p.id}/refuse`, { method: "POST", locale, body: {} }))}>
            {t(p.can_approve ? "refuse" : "withdraw")}
          </Button>
        </div>
      )}
    </li>
  );
}

function Propose({ hasPassword }: { hasPassword: boolean }) {
  const t = useTranslations("PlatformAdmins");
  const tl = useTranslations("Language");
  const locale = useLocale();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [language, setLanguage] = useState<string>(locale);
  if (!open) {
    return (
      <div>
        <Button size="sm" onClick={() => setOpen(true)}>
          {t("propose")}…
        </Button>
      </div>
    );
  }
  return (
    <div className="flex max-w-sm flex-col gap-3 rounded-md border p-4" data-testid="propose">
      <p>{t("proposeHelp")}</p>
      <Field id="propose-email" label={t("email")}>
        <Input type="email" maxLength={320} autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field id="propose-name" label={t("fullName")} help={t("fullNameHelp")}>
        <Input maxLength={200} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field id="propose-language" label={t("language")}>
        <select className="h-9 rounded-md border bg-background px-2 text-sm" value={language} onChange={(e) => setLanguage(e.target.value)}>
          <option value="ro">{tl("ro")}</option>
          <option value="en">{tl("en")}</option>
        </select>
      </Field>
      <ConfirmForm
        id="propose"
        hasPassword={hasPassword}
        submit={t("propose")}
        reasonLabel={t("reason")}
        reasonHelp={t("reasonHelp")}
        onCancel={() => setOpen(false)}
        onConfirm={async (proof) => {
          await apiFetch(PATH, { method: "POST", locale, body: { ...proof, email: email.trim(), full_name: name.trim(), locale: language } });
          setOpen(false);
          setEmail("");
          setName("");
          router.refresh();
        }}
      />
    </div>
  );
}
