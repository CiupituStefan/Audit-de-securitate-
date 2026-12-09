"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

/** Provider-only (enforced by the API): records how an auditor checked the asset's technical details. */
export function VerifyAsset({ organizationId, assetId, assetName }: { organizationId: string; assetId: string; assetName: string }) {
  const t = useTranslations("Assets");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [method, setMethod] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) {
    return (
      <Button size="sm" variant="ghost" className="-ml-3" onClick={() => setOpen(true)}>
        {t("verify")}
        <span className="sr-only">: {assetName}</span>
      </Button>
    );
  }
  const id = `verify-${assetId}`;
  return (
    <form
      method="post"
      className="flex min-w-64 flex-col gap-2"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        try {
          await apiFetch(`/organizations/${organizationId}/assets/${assetId}/verification`, { method: "POST", locale, body: { method } });
          setOpen(false);
          router.refresh();
        } catch (err) {
          setError(err instanceof ApiError ? err.message : tc("retry"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <label htmlFor={id} className="text-xs font-medium">
        {t("verifyMethod")}
      </label>
      <Textarea id={id} rows={2} maxLength={2000} value={method} onChange={(e) => setMethod(e.target.value)} aria-describedby={`${id}-help`} />
      <p id={`${id}-help`} className="text-xs text-muted-foreground">
        {t("verifyHelp")}
      </p>
      {error ? (
        <p role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy || method.trim().length < 3}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("confirmVerify")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}
