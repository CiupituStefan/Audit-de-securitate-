"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { ASSET_ENVIRONMENTS, ASSET_TYPES, CRITICALITIES, type Asset } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

export interface AuditOption {
  id: string;
  reference: string;
  title: string;
}

const TEXT_FIELDS = ["name", "description", "ip_address", "hostname", "operating_system", "owner_name", "owner_email"] as const;

/** Create or edit an asset. The server derives source and verification; nothing here marks data as verified. */
export function AssetForm({
  organizationId,
  asset,
  audits,
  returnHref,
  defaultAuditId,
}: {
  organizationId: string;
  asset?: Asset;
  audits: AuditOption[];
  returnHref: string;
  defaultAuditId?: string;
}) {
  const t = useTranslations("Assets");
  const tc = useTranslations("Common");
  const tt = useTranslations("AssetType");
  const te = useTranslations("AssetEnvironment");
  const tcr = useTranslations("Criticality");
  const locale = useLocale();
  const router = useRouter();
  const [v, setV] = useState({
    name: asset?.name ?? "",
    asset_type: asset?.asset_type ?? "",
    description: asset?.description ?? "",
    ip_address: asset?.ip_address ?? "",
    hostname: asset?.hostname ?? "",
    operating_system: asset?.operating_system ?? "",
    environment: asset?.environment ?? "",
    criticality: asset?.criticality ?? "",
    owner_name: asset?.owner_name ?? "",
    owner_email: asset?.owner_email ?? "",
    audit_id: asset ? (asset.audit_id ?? "") : (defaultAuditId ?? ""),
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => {
    setV({ ...v, [k]: e.target.value });
    if (errors[k]) setErrors({ ...errors, [k]: "" });
  };

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrors({});
    setMessage(null);
    const body: Record<string, string | null> = {
      asset_type: v.asset_type || null,
      environment: v.environment || null,
      criticality: v.criticality || null,
      audit_id: v.audit_id || null,
    };
    for (const k of TEXT_FIELDS) body[k] = v[k].trim() || null;
    try {
      const base = `/organizations/${organizationId}/assets`;
      await apiFetch(asset ? `${base}/${asset.id}` : base, { method: asset ? "PATCH" : "POST", locale, body });
      router.push(returnHref);
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        setErrors(err.fields);
        setMessage(err.message);
      } else {
        setMessage(tc("retry"));
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <form method="post" onSubmit={submit} noValidate className="flex flex-col gap-5" data-testid="asset-form">
      {message ? <Alert variant="error">{message}</Alert> : null}
      <Alert variant="info">{t("declaredNote")}</Alert>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="name" label={t("fields.name")} error={errors.name}>
          <Input required maxLength={200} value={v.name} onChange={set("name")} />
        </Field>
        <Field id="asset_type" label={t("fields.asset_type")} error={errors.asset_type}>
          <Select required value={v.asset_type} onChange={set("asset_type")}>
            <option value="">{tc("select")}</option>
            {ASSET_TYPES.map((x) => (
              <option key={x} value={x}>
                {tt(x)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id="ip_address" label={t("fields.ip_address")} help={t("formatIp")} error={errors.ip_address}>
          <Input maxLength={45} value={v.ip_address} onChange={set("ip_address")} />
        </Field>
        <Field id="hostname" label={t("fields.hostname")} help={t("formatHost")} error={errors.hostname}>
          <Input maxLength={253} value={v.hostname} onChange={set("hostname")} />
        </Field>
        <Field id="operating_system" label={t("fields.operating_system")} error={errors.operating_system}>
          <Input maxLength={120} value={v.operating_system} onChange={set("operating_system")} />
        </Field>
        <Field id="environment" label={t("fields.environment")} error={errors.environment}>
          <Select required value={v.environment} onChange={set("environment")}>
            <option value="">{tc("select")}</option>
            {ASSET_ENVIRONMENTS.map((x) => (
              <option key={x} value={x}>
                {te(x)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id="criticality" label={t("fields.criticality")} error={errors.criticality}>
          <Select required value={v.criticality} onChange={set("criticality")}>
            <option value="">{tc("select")}</option>
            {CRITICALITIES.map((x) => (
              <option key={x} value={x}>
                {tcr(x)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id="audit_id" label={t("fields.audit_id")} error={errors.audit_id}>
          <Select value={v.audit_id} onChange={set("audit_id")}>
            <option value="">{t("noAudit")}</option>
            {audits.map((a) => (
              <option key={a.id} value={a.id}>
                {a.reference} · {a.title}
              </option>
            ))}
          </Select>
        </Field>
        <Field id="owner_name" label={t("fields.owner_name")} error={errors.owner_name}>
          <Input maxLength={200} value={v.owner_name} onChange={set("owner_name")} />
        </Field>
        <Field id="owner_email" label={t("fields.owner_email")} error={errors.owner_email}>
          <Input type="email" value={v.owner_email} onChange={set("owner_email")} />
        </Field>
      </div>
      <Field id="description" label={t("fields.description")} error={errors.description}>
        <Textarea rows={3} maxLength={5000} value={v.description} onChange={set("description")} />
      </Field>
      <div className="flex gap-2">
        <Button type="submit" disabled={saving}>
          {saving ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("save")}
        </Button>
        <Button type="button" variant="ghost" onClick={() => router.push(returnHref)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}
