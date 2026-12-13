"use client";

import { useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

/**
 * Two-step destructive action that requires a written reason (stop, revoke, lift).
 * The API re-checks the permission; this component only collects the reason.
 */
export function ReasonAction({
  path,
  label,
  help,
  confirmLabel,
  body,
  variant = "destructive",
  doneMessage,
  method = "POST",
}: {
  path: string;
  label: string;
  help?: string;
  confirmLabel?: string;
  body?: Record<string, unknown>;
  variant?: "destructive" | "outline";
  doneMessage?: string;
  method?: "POST" | "PUT";
}) {
  const t = useTranslations("Technical");
  const locale = useLocale();
  const router = useRouter();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  if (!open) {
    return (
      <div className="flex flex-col items-start gap-1">
        <Button size="sm" variant={variant} onClick={() => { setOpen(true); setDone(false); }}>
          {label}
        </Button>
        {done && doneMessage ? (
          <p role="status" className="text-xs text-success">
            {doneMessage}
          </p>
        ) : null}
      </div>
    );
  }
  return (
    <form
      className="flex w-full max-w-md flex-col gap-2 rounded-md border p-3"
      onSubmit={async (e) => {
        e.preventDefault();
        if (reason.trim().length < 3) {
          setError(t("required"));
          return;
        }
        setBusy(true);
        setError(null);
        try {
          await apiFetch(path, { method, locale, body: { ...(body ?? {}), reason: reason.trim() } });
          setOpen(false);
          setReason("");
          setDone(true);
          router.refresh();
        } catch (err) {
          setError(err instanceof ApiError ? err.message : t("loadError"));
        } finally {
          setBusy(false);
        }
      }}
    >
      {help ? <p className="text-xs text-muted-foreground">{help}</p> : null}
      <Label htmlFor={`${id}-reason`}>{t("reason")}</Label>
      <Textarea id={`${id}-reason`} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} aria-invalid={error ? true : undefined} />
      {error ? (
        <p role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
      <div className="flex gap-2">
        <Button type="submit" size="sm" variant={variant} disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {confirmLabel ?? t("stopConfirm")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {t("cancel")}
        </Button>
      </div>
    </form>
  );
}
