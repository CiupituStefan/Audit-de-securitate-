"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Check, Loader2, Send, Upload } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch, apiUpload } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

export function AuthorizationActions({
  auditId,
  authorizationId,
  canUpload,
  canApprove,
  canRevoke,
  canSubmit = false,
}: {
  auditId: string;
  authorizationId: string;
  canUpload: boolean;
  canApprove: boolean;
  canRevoke: boolean;
  canSubmit?: boolean;
}) {
  const t = useTranslations("Authorizations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const base = `/audits/${auditId}/authorizations/${authorizationId}`;
  const [file, setFile] = useState<File | null>(null);
  const [fileKey, setFileKey] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [reason, setReason] = useState("");

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setError(null);
    try {
      await fn();
      setRevoking(false);
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setBusy(null);
    }
  }

  if (!canUpload && !canApprove && !canRevoke && !canSubmit) return null;
  return (
    <div className="flex flex-col gap-3 border-t pt-4">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {canUpload ? (
        <form
          method="post"
          encType="multipart/form-data"
          className="flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (!file) return;
            const form = new FormData();
            form.append("file", file);
            void run("upload", async () => {
              await apiUpload(`${base}/documents`, form, locale);
              setFile(null);
              setFileKey((k) => k + 1);
            });
          }}
        >
          <div className="flex-1">
            <Field id={`file-${authorizationId}`} label={t("uploadLabel")} help={t("uploadHelp")}>
              <Input key={fileKey} type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} name="file" accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg" className="py-1.5" />
            </Field>
          </div>
          <Button type="submit" variant="outline" disabled={busy !== null || !file}>
            {busy === "upload" ? <Loader2 className="animate-spin" aria-hidden /> : <Upload aria-hidden />}
            {t("upload")}
          </Button>
        </form>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {canSubmit ? (
          <Button onClick={() => run("submit", () => apiFetch(`${base}/submit`, { method: "POST", locale }))} disabled={busy !== null}>
            {busy === "submit" ? <Loader2 className="animate-spin" aria-hidden /> : <Send aria-hidden />}
            {t("submit")}
          </Button>
        ) : null}
        {canApprove ? (
          <Button onClick={() => run("approve", () => apiFetch(`${base}/approve`, { method: "POST", locale }))} disabled={busy !== null}>
            {busy === "approve" ? <Loader2 className="animate-spin" aria-hidden /> : <Check aria-hidden />}
            {t("approve")}
          </Button>
        ) : null}
        {canRevoke && !revoking ? (
          <Button variant="outline" onClick={() => setRevoking(true)} disabled={busy !== null}>
            {t("revoke")}
          </Button>
        ) : null}
      </div>
      {revoking ? (
        <form
          method="post"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void run("revoke", () => apiFetch(`${base}/revoke`, { method: "POST", locale, body: { reason } }));
          }}
        >
          <Field id={`revoke-${authorizationId}`} label={t("revokeReason")}>
            <Textarea required rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button type="submit" size="sm" variant="destructive" disabled={reason.trim().length < 3 || busy !== null}>
              {t("confirmRevoke")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setRevoking(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}
