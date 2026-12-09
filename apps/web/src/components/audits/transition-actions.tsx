"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { AuditStatus } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";

export function TransitionActions({ auditId, allowed }: { auditId: string; allowed: AuditStatus[] }) {
  const t = useTranslations("AuditDetail");
  const ts = useTranslations("AuditStatus");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState<AuditStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [reason, setReason] = useState("");

  async function go(to: AuditStatus, why?: string) {
    setBusy(to);
    setError(null);
    try {
      await apiFetch(`/audits/${auditId}/transitions`, { method: "POST", locale, body: { to_status: to, reason: why ?? null } });
      setCancelling(false);
      setReason("");
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setBusy(null);
    }
  }

  const forward = allowed.filter((s) => s !== "CANCELLED");
  return (
    <div className="flex flex-col gap-3">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {allowed.length === 0 ? <p className="text-sm text-muted-foreground">{t("transitionsNone")}</p> : null}
      <div className="flex flex-wrap gap-2">
        {forward.map((s) => (
          <Button key={s} size="sm" onClick={() => go(s)} disabled={busy !== null}>
            {busy === s ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {t("moveTo", { status: ts(s) })}
          </Button>
        ))}
        {allowed.includes("CANCELLED") && !cancelling ? (
          <Button size="sm" variant="outline" onClick={() => setCancelling(true)} disabled={busy !== null}>
            {t("cancelAudit")}
          </Button>
        ) : null}
      </div>
      {cancelling ? (
        <form
          method="post"
          className="flex flex-col gap-3 rounded-md border border-destructive/30 p-3"
          onSubmit={(e) => {
            e.preventDefault();
            void go("CANCELLED", reason);
          }}
        >
          <Field id="cancel-reason" label={t("cancelReason")}>
            <Textarea required rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button type="submit" size="sm" variant="destructive" disabled={!reason.trim() || busy !== null}>
              {busy === "CANCELLED" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("confirmCancel")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setCancelling(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
      <p className="text-xs text-muted-foreground">{t("transitionsHint")}</p>
    </div>
  );
}
