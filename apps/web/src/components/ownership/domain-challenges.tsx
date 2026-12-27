"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Globe, Loader2, RefreshCw } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { DomainVerification } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const VARIANT = { pending: "warning", verified: "success", expired: "danger", revoked: "neutral" } as const;
const OUTCOME_VARIANT = { verified: "success", not_found: "warning", mismatch: "danger", error: "danger", expired: "danger" } as const;

export function DomainChallenges({
  orgId,
  items,
  canManage,
  path = "ownership/domains",
}: {
  orgId: string;
  items: DomainVerification[];
  canManage: boolean;
  /** Sprint 13: the single sign-on page offers the same proof to provider organisations. */
  path?: "ownership/domains" | "sso/domains";
}) {
  const t = useTranslations("Ownership");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const base = `/organizations/${orgId}/${path}`;
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setError(null);
    try {
      await fn();
      router.refresh();
      return true;
    } catch (err) {
      setError(err instanceof ApiError ? Object.values(err.fields)[0] ?? err.message : tc("retry"));
      return false;
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Globe className="size-4" aria-hidden />
          {t("domains")}
        </CardTitle>
        <CardDescription>{t("domainsHelp")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <Alert variant="error">{error}</Alert> : null}
        {canManage ? (
          <form
            method="post"
            className="flex flex-col gap-2 sm:flex-row sm:items-end"
            onSubmit={async (e) => {
              e.preventDefault();
              if (await run("create", () => apiFetch(base, { method: "POST", locale, body: { domain } }))) setDomain("");
            }}
          >
            <div className="flex-1">
              <Field id="domain" label={t("domain")} help={t("domainHelp")}>
                <Input required value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" />
              </Field>
            </div>
            <Button type="submit" disabled={busy !== null || !domain.trim()}>
              {busy === "create" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("createChallenge")}
            </Button>
          </form>
        ) : null}
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("noDomains")}</p>
        ) : (
          <ul className="flex flex-col gap-3" data-testid="domain-list">
            {items.map((v) => (
              <li key={v.id} className="rounded-md border p-3 text-sm" data-testid={`domain-${v.domain}`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{v.domain}</span>
                    <Badge variant={VARIANT[v.status]} data-testid="domain-status">
                      {t(`domainStatus.${v.status}`)}
                    </Badge>
                  </div>
                  {canManage && v.status === "pending" ? (
                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => run(`check-${v.id}`, () => apiFetch(`${base}/${v.id}/check`, { method: "POST", locale }))}>
                        {busy === `check-${v.id}` ? <Loader2 className="animate-spin" aria-hidden /> : <RefreshCw aria-hidden />}
                        {t("check")}
                      </Button>
                    </div>
                  ) : null}
                  {canManage && v.status === "verified" ? (
                    <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => run(`rev-${v.id}`, () => apiFetch(`${base}/${v.id}/revoke`, { method: "POST", locale }))}>
                      {t("revoke")}
                    </Button>
                  ) : null}
                </div>
                {v.status === "pending" ? (
                  <div className="mt-3 flex flex-col gap-2 rounded-md bg-muted/50 p-3">
                    <p className="text-xs text-muted-foreground">{t("publishRecord", { when: when(v.expires_at) })}</p>
                    <dl className="grid gap-1 font-mono text-xs sm:grid-cols-[6rem_1fr]">
                      <dt className="text-muted-foreground">{t("recordType")}</dt>
                      <dd>TXT</dd>
                      <dt className="text-muted-foreground">{t("recordName")}</dt>
                      <dd className="break-all" data-testid="record-name">{v.record_name}</dd>
                      <dt className="text-muted-foreground">{t("recordValue")}</dt>
                      <dd className="break-all" data-testid="record-value">{v.record_value}</dd>
                    </dl>
                  </div>
                ) : null}
                {v.status === "verified" && v.valid_until ? (
                  <p className="mt-2 text-xs text-muted-foreground">{t("verifiedUntil", { when: when(v.valid_until) })}</p>
                ) : null}
                {v.checks.length > 0 ? (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-xs text-muted-foreground">{t("checkHistory", { count: v.checks.length })}</summary>
                    <ul className="mt-2 flex flex-col gap-1">
                      {v.checks.map((c) => (
                        <li key={c.id} className="flex flex-wrap items-center gap-2 text-xs">
                          <Badge variant={OUTCOME_VARIANT[c.outcome]}>{t(`outcome.${c.outcome}`)}</Badge>
                          <span className="text-muted-foreground">
                            {when(c.checked_at)}
                            {c.checked_by ? ` · ${c.checked_by.full_name}` : ""}
                            {c.resolver ? ` · ${c.resolver}` : ""}
                          </span>
                          {c.evidence.records && c.evidence.records.length > 0 ? (
                            <span className="font-mono break-all text-muted-foreground">{c.evidence.records.join(" | ")}</span>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  </details>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
