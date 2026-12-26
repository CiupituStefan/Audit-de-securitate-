"use client";

import { useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { DisposedMark } from "@/components/retention/marks";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

export function EvidenceActions({ auditId, evidenceId, disposedAt, canReview }: { auditId: string; evidenceId: string; disposedAt: string | null; canReview: boolean }) {
  const t = useTranslations("Technical");
  const locale = useLocale();
  const router = useRouter();
  const id = useId();
  const base = `/audits/${auditId}/technical/evidence/${evidenceId}`;
  const [verdict, setVerdict] = useState<boolean | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("loadError"));
    } finally {
      setBusy(false);
    }
  }

  if (disposedAt) return <DisposedMark at={disposedAt} />;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => run(async () => setVerdict((await apiFetch<{ intact: boolean }>(`${base}/verify`, { method: "POST", locale })).intact))}
        >
          {t("verify")}
        </Button>
        <a href={`/api/v1${base}/raw`} className="inline-flex h-8 items-center rounded-md px-3 text-xs font-medium text-primary hover:underline">
          {t("download")}
        </a>
      </div>
      {verdict !== null ? (
        <p role="status" data-testid="evidence-integrity" className={verdict ? "text-xs text-success" : "text-xs font-medium text-destructive"}>
          {verdict ? t("intact") : t("tampered")}
        </p>
      ) : null}
      {canReview ? (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-note`}>{t("reviewNote")}</Label>
          <Textarea id={`${id}-note`} value={note} maxLength={2000} className="min-h-12" onChange={(e) => setNote(e.target.value)} />
          <div className="flex gap-2">
            {(["reviewed", "rejected"] as const).map((v) => (
              <Button
                key={v}
                size="sm"
                variant={v === "rejected" ? "destructive" : "secondary"}
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await apiFetch(`${base}/review`, { method: "POST", locale, body: { validation: v, note: note.trim() || null } });
                    setNote("");
                    router.refresh();
                  })
                }
              >
                {v === "reviewed" ? t("markReviewed") : t("reject")}
              </Button>
            ))}
          </div>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}
