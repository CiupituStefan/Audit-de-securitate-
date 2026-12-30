"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Link2, Loader2, Plus } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { OrgRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

function useAction() {
  const tc = useTranslations("Common");
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function run(fn: () => Promise<unknown>): Promise<boolean> {
    setBusy(true);
    setError(null);
    try {
      await fn();
      router.refresh();
      return true;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
      return false;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, run };
}

function ErrorText({ error }: { error: string | null }) {
  return error ? (
    <p role="alert" className="text-xs text-destructive">
      {error}
    </p>
  ) : null;
}

type Impact = Record<"open_audits" | "valid_authorizations" | "active_agents" | "live_tasks" | "active_links", number>;
const IMPACT = ["open_audits", "valid_authorizations", "active_agents", "live_tasks", "active_links"] as const;

/** Deactivating stops everything at once, so what is affected is shown before confirming. */
export function OrgActiveToggle({ orgId, name, active }: { orgId: string; name: string; active: boolean }) {
  const t = useTranslations("Admin");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [asking, setAsking] = useState(false);
  const [impact, setImpact] = useState<Impact | null>(null);
  const change = (to: boolean) =>
    run(() => apiFetch(`/admin/organizations/${orgId}`, { method: "PATCH", locale, body: { is_active: to } }));

  async function ask() {
    setAsking(true);
    setImpact(null);
    await run(async () => setImpact(await apiFetch<Impact>(`/admin/organizations/${orgId}/impact`, { locale })));
  }

  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex items-center gap-2">
        <Badge variant={active ? "success" : "danger"}>{active ? t("active") : t("inactive")}</Badge>
        {!asking || !active ? (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => (active ? ask() : change(true))}>
            {active ? t("deactivate") : t("reactivate")}
          </Button>
        ) : null}
      </div>
      {asking && active ? (
        <div role="group" aria-label={t("deactivateTitle", { name })} className="flex max-w-sm flex-col gap-2 rounded-md border p-3 text-sm">
          <p className="font-medium">{t("deactivateTitle", { name })}</p>
          <p className="text-xs text-muted-foreground">{t("deactivateHelp")}</p>
          {impact ? (
            <dl className="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1 text-xs">
              {IMPACT.map((k) => (
                <div key={k} className="contents">
                  <dt>{t(`impact.${k}`)}</dt>
                  <dd className="text-right font-medium">{impact[k]}</dd>
                </div>
              ))}
            </dl>
          ) : error ? null : (
            <p className="text-xs">{t("impactLoading")}</p>
          )}
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="destructive"
              disabled={busy}
              onClick={async () => {
                if (await change(false)) setAsking(false);
              }}
            >
              {t("confirmDeactivate")}
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </div>
      ) : null}
      <ErrorText error={error} />
    </div>
  );
}

/** Closing the account of an organisation's only administrator needs a reason (R106). */
export function UserActiveToggle({ userId, active }: { userId: string; active: boolean }) {
  const t = useTranslations("Admin");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [alone, setAlone] = useState<OrgRef[]>([]);
  const [reason, setReason] = useState("");
  const change = (body?: { reason: string }) =>
    run(() => apiFetch(`/admin/users/${userId}/${active ? "deactivate" : "reactivate"}`, { method: "POST", locale, body }));

  async function ask() {
    let orgs: OrgRef[] = [];
    const ok = await run(async () => {
      orgs = (await apiFetch<{ last_admin_of: OrgRef[] }>(`/admin/users/${userId}/impact`, { locale })).last_admin_of;
    });
    if (!ok) return;
    if (orgs.length) setAlone(orgs);
    else await change();
  }

  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex items-center gap-2">
        <Badge variant={active ? "success" : "danger"}>{active ? t("active") : t("inactive")}</Badge>
        {active && alone.length ? null : (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => (active ? ask() : change())}>
            {active ? t("deactivate") : t("reactivate")}
          </Button>
        )}
      </div>
      {active && alone.length ? (
        <form
          method="post"
          aria-label={t("lastAdminTitle")}
          className="flex w-full max-w-sm flex-col gap-2 rounded-md border p-3 text-sm"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await change({ reason: reason.trim() })) setAlone([]);
          }}
        >
          <p className="font-medium">{t("lastAdminTitle")}</p>
          <ul className="list-inside list-disc text-xs">
            {alone.map((o) => (
              <li key={o.id}>{o.name}</li>
            ))}
          </ul>
          <Field id={`last-admin-${userId}`} label={t("lastAdminReason")} help={t("lastAdminHelp")}>
            <Textarea required rows={2} minLength={10} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button type="submit" size="sm" variant="destructive" disabled={busy || reason.trim().length < 10}>
              {t("confirmDeactivate")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setAlone([])}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
      <ErrorText error={error} />
    </div>
  );
}

export function RevokeLinkButton({ linkId }: { linkId: string }) {
  const t = useTranslations("Admin");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  if (!open) {
    return (
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        {t("revokeLink")}
      </Button>
    );
  }
  return (
    <form
      method="post"
      className="flex w-full max-w-sm flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        void run(() => apiFetch(`/admin/links/${linkId}/revoke`, { method: "POST", locale, body: { reason } }));
      }}
    >
      <Field id={`revoke-${linkId}`} label={t("revokeReason")} help={t("revokeHelp")}>
        <Textarea required rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
      <ErrorText error={error} />
      <div className="flex gap-2">
        <Button type="submit" size="sm" variant="destructive" disabled={busy || reason.trim().length < 3}>
          {t("confirmRevoke")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}

export function MfaResetButton({ userId }: { userId: string }) {
  const t = useTranslations("Admin");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  if (!open) {
    return (
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>
        {t("mfaReset")}
      </Button>
    );
  }
  return (
    <form
      method="post"
      className="flex w-full max-w-sm flex-col gap-2"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run(() => apiFetch(`/admin/users/${userId}/mfa-reset`, { method: "POST", locale, body: { reason } }))) {
          setOpen(false);
          setReason("");
        }
      }}
    >
      <Field id={`mfa-reset-${userId}`} label={t("mfaResetReason")} help={t("mfaResetHelp")}>
        <Textarea required minLength={10} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
      <ErrorText error={error} />
      <div className="flex gap-2">
        <Button type="submit" size="sm" variant="destructive" disabled={busy || reason.trim().length < 10}>
          {t("confirmMfaReset")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}

export function LinkForm({ providers, clients }: { providers: OrgRef[]; clients: OrgRef[] }) {
  const t = useTranslations("Admin");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [provider, setProvider] = useState("");
  const [client, setClient] = useState("");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newLink")}</CardTitle>
        <CardDescription>{t("newLinkHelp")}</CardDescription>
      </CardHeader>
      <CardContent>
        {error ? <Alert variant="error" className="mb-3">{error}</Alert> : null}
        <form
          method="post"
          className="flex flex-col gap-3 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() =>
              apiFetch("/admin/links", { method: "POST", locale, body: { provider_organization_id: provider, client_organization_id: client } }),
            );
          }}
        >
          <div className="flex-1">
            <Field id="link-provider" label={t("provider")}>
              <Select required value={provider} onChange={(e) => setProvider(e.target.value)}>
                <option value="">{tc("select")}</option>
                {providers.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="flex-1">
            <Field id="link-client" label={t("client")}>
              <Select required value={client} onChange={(e) => setClient(e.target.value)}>
                <option value="">{tc("select")}</option>
                {clients.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <Button type="submit" disabled={busy || !provider || !client}>
            {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Link2 aria-hidden />}
            {t("createLink")}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

export function CreateOrganizationForm() {
  const t = useTranslations("Admin");
  const tk = useTranslations("OrgKind");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({ name: "", slug: "", kind: "client", country_code: "RO" });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newOrganization")}</CardTitle>
      </CardHeader>
      <CardContent>
        {error ? <Alert variant="error" className="mb-3">{error}</Alert> : null}
        <form
          method="post"
          className="grid gap-3 sm:grid-cols-2"
          onSubmit={async (e) => {
            e.preventDefault();
            const ok = await run(() =>
              apiFetch("/organizations", { method: "POST", locale, body: { ...form, country_code: form.country_code || null } }),
            );
            if (ok) setForm({ name: "", slug: "", kind: "client", country_code: "RO" });
          }}
        >
          <Field id="org-name" label={t("name")}>
            <Input required minLength={2} value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} />
          </Field>
          <Field id="org-slug" label={t("slug")} help={t("slugHelp")}>
            <Input
              required
              pattern="[a-z0-9][a-z0-9-]*[a-z0-9]"
              value={form.slug}
              onChange={(e) => setForm((f) => ({ ...f, slug: e.target.value.toLowerCase() }))}
            />
          </Field>
          <Field id="org-kind" label={t("kind")}>
            <Select value={form.kind} onChange={(e) => setForm((f) => ({ ...f, kind: e.target.value }))}>
              <option value="client">{tk("client")}</option>
              <option value="provider">{tk("provider")}</option>
            </Select>
          </Field>
          <Field id="org-country" label={t("country")}>
            <Input maxLength={2} value={form.country_code} onChange={(e) => setForm((f) => ({ ...f, country_code: e.target.value.toUpperCase() }))} />
          </Field>
          <div>
            <Button type="submit" disabled={busy || form.name.length < 2 || form.slug.length < 2}>
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Plus aria-hidden />}
              {t("createOrganization")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
