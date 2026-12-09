"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { AuditDetail, OrgRef, UserRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

export interface ProviderOption {
  provider: OrgRef;
  clients: OrgRef[];
  auditors: UserRef[];
}

type Props =
  | { mode: "create"; providers: ProviderOption[]; audit?: undefined }
  | { mode: "edit"; providers: ProviderOption[]; audit: AuditDetail };

export function AuditForm({ mode, providers, audit }: Props) {
  const t = useTranslations("AuditForm");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [providerId, setProviderId] = useState(audit?.provider_organization.id ?? providers[0]?.provider.id ?? "");
  const option = providers.find((p) => p.provider.id === providerId);
  const [values, setValues] = useState({
    client_organization_id: audit?.client_organization.id ?? "",
    title: audit?.title ?? "",
    description: audit?.description ?? "",
    lead_auditor_id: audit?.lead_auditor.id ?? "",
    start_date: audit?.start_date ?? "",
    end_date: audit?.end_date ?? "",
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const set = (key: keyof typeof values) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setValues((v) => ({ ...v, [key]: e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrors({});
    setMessage(null);
    const common = {
      title: values.title,
      description: values.description || null,
      lead_auditor_id: values.lead_auditor_id || null,
      start_date: values.start_date || null,
      end_date: values.end_date || null,
    };
    try {
      const saved =
        mode === "create"
          ? await apiFetch<AuditDetail>("/audits", {
              method: "POST",
              locale,
              body: { ...common, provider_organization_id: providerId, client_organization_id: values.client_organization_id || null },
            })
          : await apiFetch<AuditDetail>(`/audits/${audit.id}`, { method: "PATCH", locale, body: common });
      router.push(`/app/audits/${saved.id}`);
      router.refresh();
    } catch (err) {
      setSaving(false);
      if (err instanceof ApiError) {
        setErrors(err.fields);
        setMessage(err.message);
      } else {
        setMessage(tc("retry"));
      }
    }
  }

  const auditors = option?.auditors ?? (audit ? [audit.lead_auditor] : []);
  const clients = option?.clients ?? [];

  return (
    <form method="post" onSubmit={submit} noValidate className="flex max-w-2xl flex-col gap-5">
      {message ? <Alert variant="error">{message}</Alert> : null}
      {mode === "create" && providers.length > 1 ? (
        <Field id="provider" label={t("provider")}>
          <Select value={providerId} onChange={(e) => setProviderId(e.target.value)}>
            {providers.map((p) => (
              <option key={p.provider.id} value={p.provider.id}>
                {p.provider.name}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {mode === "create" ? (
        clients.length === 0 ? (
          <Alert variant="warning">{t("noClients")}</Alert>
        ) : (
          <Field id="client_organization_id" label={t("client")} help={t("clientHelp")} error={errors.client_organization_id}>
            <Select required value={values.client_organization_id} onChange={set("client_organization_id")}>
              <option value="">{tc("select")}</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
          </Field>
        )
      ) : null}
      <Field id="title" label={t("titleLabel")} error={errors.title}>
        <Input required maxLength={200} value={values.title} onChange={set("title")} />
      </Field>
      <Field id="description" label={t("description")} error={errors.description}>
        <Textarea rows={4} maxLength={10000} value={values.description} onChange={set("description")} />
      </Field>
      <Field id="lead_auditor_id" label={t("lead")} error={errors.lead_auditor_id}>
        <Select required value={values.lead_auditor_id} onChange={set("lead_auditor_id")}>
          <option value="">{tc("select")}</option>
          {auditors.map((u) => (
            <option key={u.id} value={u.id}>
              {u.full_name} ({u.email})
            </option>
          ))}
        </Select>
      </Field>
      <div className="grid gap-5 sm:grid-cols-2">
        <Field id="start_date" label={t("startDate")} error={errors.start_date}>
          <Input type="date" value={values.start_date} onChange={set("start_date")} />
        </Field>
        <Field id="end_date" label={t("endDate")} error={errors.end_date}>
          <Input type="date" value={values.end_date} onChange={set("end_date")} />
        </Field>
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={saving || (mode === "create" && clients.length === 0)}>
          {saving ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {mode === "create" ? t("submitCreate") : tc("save")}
        </Button>
        <Button type="button" variant="ghost" onClick={() => router.back()}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}
