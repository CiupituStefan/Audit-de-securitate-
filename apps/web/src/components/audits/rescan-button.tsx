"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, RefreshCw } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Button } from "@/components/ui/button";

/** Retry the antivirus scan of a quarantined document (pending / error). */
export function RescanButton({ path }: { path: string }) {
  const t = useTranslations("Scan");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="flex flex-col items-start gap-1 sm:items-end">
      <Button
        size="sm"
        variant="outline"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await apiFetch(`${path}/scan`, { method: "POST", locale });
            router.refresh();
          } catch (err) {
            setError(err instanceof ApiError ? err.message : tc("retry"));
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : <RefreshCw aria-hidden />}
        {t("rescan")}
      </Button>
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}
