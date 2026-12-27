"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState, type ReactNode } from "react";
import { Check, Copy, ExternalLink, Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { connectionBody, type SsoConnection, type SsoOverview } from "@/lib/sso";
import { useAction } from "@/components/operations/use-action";
import { DomainChallenges } from "@/components/ownership/domain-challenges";
import { ActionForm, type FieldSpec } from "@/components/vuln/action-form";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const BARE = "flex flex-col gap-2";
const GUIDES = ["entra", "google", "okta", "keycloak"] as const;

/** The organisation administrators' page. A connection is written and tested by one
 * administrator and put into use by another (enforced by the API); disabling is immediate. */
export function SsoAdmin({ orgId, data, test }: { orgId: string; data: SsoOverview; test?: "ok" | "failed" }) {
  const t = useTranslations("Sso");
  const base = `/organizations/${orgId}/sso`;
  const { active, draft } = data;
  return (
    <div className="flex flex-col gap-6">
      {data.administrators < 2 ? (
        <Alert variant="warning" data-testid="single-admin">
          {t("singleAdmin")}
        </Alert>
      ) : null}
      {test ? (
        <Alert variant={test === "ok" ? "success" : "error"} data-testid="test-result">
          {test === "ok" ? t("testOk") : t("testFailed", { reason: t(`errors.${draft?.last_test_error ?? "attempt_invalid"}`) })}
        </Alert>
      ) : null}

      <Section title={t("activeTitle")} testId="active">
        {active ? (
          <>
            <Details connection={active} />
            <p>{t(data.required ? "requiredOn" : "requiredOff")}</p>
            <div className="flex flex-wrap items-start gap-3">
              {data.required ? <ActionForm path={`${base}/requirement/lift`} testId="lift" className={BARE} variant="outline" fields={[]} build={() => ({})} submitLabel={t("lift")} /> : null}
              <details className="rounded-md border p-3" data-testid="disable">
                <summary className="cursor-pointer font-medium">{t("disable")}</summary>
                <p className="my-2 text-muted-foreground">{t("disableHelp")}</p>
                <ActionForm path={`${base}/disable`} className={BARE} variant="destructive" fields={[]} build={() => ({})} submitLabel={t("disableNow")} />
              </details>
            </div>
          </>
        ) : (
          <Alert variant="info" data-testid="no-connection">
            {t("noConnection")}
          </Alert>
        )}
      </Section>

      <Section title={t("draftTitle")} testId="draft">
        <p className="text-muted-foreground">{t("draftHelp")}</p>
        {draft ? <Draft draft={draft} base={base} /> : <NewDraft base={base} active={active} />}
      </Section>

      <Instructions redirectUri={data.redirect_uri} />
      <DomainChallenges orgId={orgId} items={data.domains} canManage path="sso/domains" />
      <Members data={data} base={base} />
      <History data={data} />
    </div>
  );
}

function Section({ title, children, testId }: { title: string; children: ReactNode; testId: string }) {
  return (
    <Card data-testid={testId}>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">{children}</CardContent>
    </Card>
  );
}

function useDates() {
  const format = useFormatter();
  return {
    day: (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" }),
    when: (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }),
  };
}

function Details({ connection: c }: { connection: SsoConnection }) {
  const t = useTranslations("Sso");
  const { day, when } = useDates();
  const rows: [string, ReactNode][] = [
    [t("issuer"), c.issuer],
    [t("clientId"), c.client_id],
    [t("secretExpires"), c.secret_expires_on ? day(c.secret_expires_on) : t("notGiven")],
    [
      t("domains"),
      <ul key="domains" className="flex flex-col gap-0.5">
        {c.domains.map((d) => (
          <li key={d.domain} className="flex flex-wrap items-center gap-2">
            {d.domain}
            {d.proven_until ? <span className="text-xs text-muted-foreground">{t("provenUntil", { date: day(d.proven_until) })}</span> : <Badge variant="danger">{t("notProven")}</Badge>}
          </li>
        ))}
      </ul>,
    ],
    [t("writtenBy"), c.author?.full_name ?? "—"],
    [t("lastTest"), c.tested_at ? `${when(c.tested_at)} · ${c.tested_by?.full_name ?? "—"}` : t("notTested")],
    ...(c.approved_at ? [[t("approvedBy"), `${c.approved_by?.full_name ?? "—"} · ${when(c.approved_at)}`] as [string, ReactNode]] : []),
  ];
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-wrap items-center gap-2 font-medium">
        <span className="break-words">{c.display_name}</span>
        <span className="text-xs font-normal text-muted-foreground">{t("versionNumber", { number: c.number })}</span>
        <Badge variant={c.status === "ACTIVE" ? "success" : "warning"}>{t(`statuses.${c.status}`)}</Badge>
        {c.sso_required ? <Badge variant="warning">{t("requiredBadge")}</Badge> : null}
      </p>
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="break-all">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function useFields(from: SsoConnection | null, stored: boolean): FieldSpec[] {
  const t = useTranslations("Sso");
  return [
    { name: "display_name", label: t("name"), required: true, initial: from?.display_name ?? "", help: t("nameHelp"), maxLength: 100 },
    { name: "issuer", label: t("issuer"), required: true, initial: from?.issuer ?? "", help: t("issuerHelp"), placeholder: "https://login.example.com", maxLength: 500 },
    { name: "client_id", label: t("clientId"), required: true, initial: from?.client_id ?? "", maxLength: 300 },
    { name: "client_secret", label: t("clientSecret"), kind: "password", required: !stored, help: t(stored ? "secretKept" : "secretHelp"), maxLength: 1000 },
    { name: "secret_expires_on", label: t("secretExpires"), kind: "date", initial: from?.secret_expires_on ?? "", help: t("secretExpiresHelp") },
    { name: "domains", label: t("domains"), required: true, initial: from?.domains.map((d) => d.domain).join(", ") ?? "", help: t("domainsHelp"), placeholder: "example.com" },
    { name: "sso_required", label: t("requireSso"), kind: "checkbox", initial: from?.sso_required ? "true" : "", help: t("requireSsoHelp") },
  ];
}

function NewDraft({ base, active }: { base: string; active: SsoConnection | null }) {
  const t = useTranslations("Sso");
  const fields = useFields(active, active !== null);
  return (
    <details className="rounded-md border p-3" data-testid="draft-new">
      <summary className="cursor-pointer font-medium">{t(active ? "newVersion" : "firstVersion")}</summary>
      <div className="mt-3">
        <ActionForm path={`${base}/draft`} testId="draft-create" fields={fields} build={(v) => connectionBody(v)} submitLabel={t("createDraft")} />
      </div>
    </details>
  );
}

function Draft({ draft, base }: { draft: SsoConnection; base: string }) {
  const t = useTranslations("Sso");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const fields = useFields(draft, true);
  const version = () => ({ version: draft.version });
  return (
    <div className="flex flex-col gap-4">
      <Details connection={draft} />
      {draft.last_test_error ? (
        <Alert variant="error" data-testid="draft-error">
          {t("testFailed", { reason: t(`errors.${draft.last_test_error}`) })}
        </Alert>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      <div className="flex flex-wrap items-start gap-3">
        <Button
          size="sm"
          variant={draft.tested_at ? "outline" : "default"}
          disabled={busy !== null}
          onClick={() =>
            run("test", async () => {
              const { authorization_url } = await apiFetch<{ authorization_url: string }>(`${base}/draft/test`, { method: "POST", locale, body: version() });
              window.location.assign(authorization_url);
            }, { refresh: false })
          }
        >
          {busy === "test" ? <Loader2 className="animate-spin" aria-hidden /> : <ExternalLink aria-hidden />}
          {t("runTest")}
        </Button>
        {draft.can_approve ? <ActionForm path={`${base}/draft/approve`} testId="approve" className={BARE} fields={[]} build={version} submitLabel={t("approve")} /> : null}
        <ActionForm path={`${base}/draft/discard`} testId="discard" className={BARE} variant="outline" fields={[]} build={version} submitLabel={t("discard")} />
      </div>
      <p className="text-muted-foreground">{t("testHelp")}</p>
      {draft.tested_at && !draft.can_approve ? (
        <p className="text-muted-foreground" data-testid="draft-waits">
          {t("needsSecond")}
        </p>
      ) : null}
      <details className="rounded-md border p-3" data-testid="draft-edit">
        <summary className="cursor-pointer font-medium">{t("editDraft")}</summary>
        <p className="my-2 text-muted-foreground">{t("editHelp")}</p>
        <ActionForm key={draft.version} path={`${base}/draft`} method="PUT" variant="outline" fields={fields} build={(v) => connectionBody(v, draft.version)} submitLabel={t("saveDraft")} />
      </details>
    </div>
  );
}

function Instructions({ redirectUri }: { redirectUri: string }) {
  const t = useTranslations("Sso");
  const tc = useTranslations("Common");
  const [copied, setCopied] = useState(false);
  return (
    <Section title={t("setupTitle")} testId="setup">
      <p>{t("setupHelp")}</p>
      <div className="flex flex-wrap items-center gap-2">
        <code className="break-all rounded bg-muted px-2 py-1 font-mono text-xs" data-testid="redirect-uri">
          {redirectUri}
        </code>
        <Button
          size="sm"
          variant="outline"
          onClick={async () => {
            await navigator.clipboard?.writeText(redirectUri);
            setCopied(true);
          }}
        >
          {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
          {copied ? tc("copied") : tc("copy")}
        </Button>
      </div>
      <ul className="flex flex-col gap-2">
        {GUIDES.map((g) => (
          <li key={g}>
            <span className="font-medium">{t(`guides.${g}.name`)}</span>
            <span className="text-muted-foreground"> — {t(`guides.${g}.steps`)}</span>
          </li>
        ))}
      </ul>
      <p className="text-xs text-muted-foreground">{t("guidesNote")}</p>
    </Section>
  );
}

function Members({ data, base }: { data: SsoOverview; base: string }) {
  const t = useTranslations("Sso");
  const locale = useLocale();
  const { day } = useDates();
  const { busy, error, run } = useAction();
  const linked = data.members.filter((m) => m.identity_id).length;
  return (
    <Section title={t("membersTitle", { linked, total: data.members.length })} testId="members">
      <p className="text-muted-foreground">{t("membersHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <ul className="flex flex-col divide-y">
        {data.members.map((m) => (
          <li key={m.user.id} className="flex flex-wrap items-center justify-between gap-3 py-2" data-testid="member">
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className="flex flex-wrap items-center gap-2 font-medium">
                {m.user.full_name}
                {m.is_admin ? <Badge>{t("administrator")}</Badge> : null}
                <Badge variant={m.identity_id ? "success" : "neutral"}>{t(m.identity_id ? "linked" : "notLinked")}</Badge>
              </span>
              <span className="break-all text-xs text-muted-foreground">
                {m.user.email}
                {m.identity_id && m.method && m.linked_at ? ` · ${t(`methods.${m.method}`, { date: day(m.linked_at) })}` : ""}
                {m.company_email && m.company_email !== m.user.email ? ` · ${m.company_email}` : ""}
              </span>
            </div>
            {m.identity_id ? (
              <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => run(m.user.id, () => apiFetch(`${base}/identities/${m.identity_id}`, { method: "DELETE", locale }))}>
                {busy === m.user.id ? <Loader2 className="animate-spin" aria-hidden /> : null}
                {t("unlink")}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </Section>
  );
}

function History({ data }: { data: SsoOverview }) {
  const t = useTranslations("Sso");
  const { when } = useDates();
  if (data.history.length === 0) return null;
  // Links name the person; someone who left the organisation is no longer listed.
  const person = (id: unknown) => data.members.find((m) => m.user.id === id)?.user.full_name;
  return (
    <Section title={t("historyTitle")} testId="history">
      {data.previous.length > 0 ? (
        <details>
          <summary className="cursor-pointer text-muted-foreground">{t("previous", { count: data.previous.length })}</summary>
          <ul className="mt-2 flex flex-col gap-1 text-xs text-muted-foreground">
            {data.previous.map((c) => (
              <li key={c.id} className="break-all">
                {t("versionNumber", { number: c.number })} · {t(`statuses.${c.status}`)} · {c.display_name} · {c.issuer}
                {c.closed_at ? ` · ${when(c.closed_at)}` : ""}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      <ul className="flex flex-col gap-1">
        {data.history.map((e) => (
          <li key={e.id}>
            <span className="text-xs text-muted-foreground">{when(e.created_at)}</span> {t(`events.${e.action}`)}
            {person(e.details.user_id) ? `: ${person(e.details.user_id)}` : ""}
            {e.actor ? <span className="text-muted-foreground"> · {e.actor.full_name}</span> : null}
          </li>
        ))}
      </ul>
    </Section>
  );
}
