"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { Asset, UserRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

export function AuthorizationForm({ auditId, assets, auditors }: { auditId: string; assets: Asset[]; auditors: UserRef[] }) {
  const t = useTranslations("Authorizations");
  const tc = useTranslations("Common");
  const tt = useTranslations("AssetType");
  const locale = useLocale();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [v, setV] = useState({
    client_signatory_name: "",
    client_signatory_title: "",
    client_signatory_email: "",
    provider_responsible_user_id: auditors[0]?.id ?? "",
    issued_on: "",
    valid_from: "",
    valid_until: "",
    operational_restrictions: "",
    notes: "",
  });
  const [selected, setSelected] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) =>
    setV({ ...v, [k]: e.target.value });

  if (!open) {
    return (
      <Button onClick={() => setOpen(true)} className="w-fit">
        {t("new")}
      </Button>
    );
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrors({});
    setMessage(null);
    try {
      await apiFetch(`/audits/${auditId}/authorizations`, {
        method: "POST",
        locale,
        body: {
          ...v,
          client_signatory_title: v.client_signatory_title || null,
          client_signatory_email: v.client_signatory_email || null,
          issued_on: v.issued_on || null,
          valid_from: v.valid_from || null,
          valid_until: v.valid_until || null,
          operational_restrictions: v.operational_restrictions || null,
          notes: v.notes || null,
          asset_ids: selected,
        },
      });
      setOpen(false);
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        setErrors(err.fields);
        setMessage(err.message);
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <form method="post" onSubmit={submit} noValidate className="flex flex-col gap-5 rounded-lg border bg-card p-4 sm:p-6">
      <h3 className="text-base font-semibold">{t("new")}</h3>
      {message ? <Alert variant="error">{message}</Alert> : null}
      <fieldset className="grid gap-4 sm:grid-cols-3">
        <legend className="mb-2 text-sm font-medium">{t("signatory")}</legend>
        <Field id="client_signatory_name" label={t("signatoryName")} error={errors.client_signatory_name}>
          <Input required value={v.client_signatory_name} onChange={set("client_signatory_name")} />
        </Field>
        <Field id="client_signatory_title" label={t("signatoryTitle")} error={errors.client_signatory_title}>
          <Input value={v.client_signatory_title} onChange={set("client_signatory_title")} />
        </Field>
        <Field id="client_signatory_email" label={t("signatoryEmail")} error={errors.client_signatory_email}>
          <Input type="email" value={v.client_signatory_email} onChange={set("client_signatory_email")} />
        </Field>
      </fieldset>
      <Field id="provider_responsible_user_id" label={t("responsible")} error={errors.provider_responsible_user_id}>
        <Select required value={v.provider_responsible_user_id} onChange={set("provider_responsible_user_id")}>
          <option value="">{tc("select")}</option>
          {auditors.map((u) => (
            <option key={u.id} value={u.id}>
              {u.full_name} ({u.email})
            </option>
          ))}
        </Select>
      </Field>
      <div className="grid gap-4 sm:grid-cols-3">
        <Field id="issued_on" label={t("issuedOn")} error={errors.issued_on}>
          <Input type="date" required value={v.issued_on} onChange={set("issued_on")} />
        </Field>
        <Field id="valid_from" label={t("validFrom")} error={errors.valid_from}>
          <Input type="date" required value={v.valid_from} onChange={set("valid_from")} />
        </Field>
        <Field id="valid_until" label={t("validUntil")} error={errors.valid_until}>
          <Input type="date" required value={v.valid_until} onChange={set("valid_until")} />
        </Field>
      </div>
      <fieldset className="flex flex-col gap-2">
        <legend className="text-sm font-medium">{t("assets")}</legend>
        <p className="text-xs text-muted-foreground">{t("assetsHelp")}</p>
        {assets.length === 0 ? (
          <Alert variant="warning">{t("noAssets")}</Alert>
        ) : (
          <div className="grid max-h-64 gap-1 overflow-y-auto rounded-md border p-2 sm:grid-cols-2">
            {assets.map((a) => (
              <Label key={a.id} className="flex items-start gap-2 rounded px-1 py-1 font-normal hover:bg-muted">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-[var(--primary)]"
                  checked={selected.includes(a.id)}
                  onChange={(e) => setSelected(e.target.checked ? [...selected, a.id] : selected.filter((x) => x !== a.id))}
                />
                <span className="min-w-0">
                  <span className="block font-medium">{a.name}</span>
                  <span className="block text-xs text-muted-foreground break-all">
                    {tt(a.asset_type)} · {[a.ip_address, a.hostname].filter(Boolean).join(" · ") || "—"}
                  </span>
                </span>
              </Label>
            ))}
          </div>
        )}
        {errors.asset_ids ? <p className="text-xs font-medium text-destructive">{errors.asset_ids}</p> : null}
      </fieldset>
      <Field id="operational_restrictions" label={t("restrictions")} help={t("restrictionsHelp")} error={errors.operational_restrictions}>
        <Textarea rows={3} value={v.operational_restrictions} onChange={set("operational_restrictions")} />
      </Field>
      <Field id="notes" label={t("notes")} error={errors.notes}>
        <Textarea rows={2} value={v.notes} onChange={set("notes")} />
      </Field>
      <div className="flex gap-2">
        <Button type="submit" disabled={saving}>
          {saving ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("save")}
        </Button>
        <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}
