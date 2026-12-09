"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Check, Loader2, Plus, X } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";

export function NewScopeVersionButton({ auditId }: { auditId: string }) {
  const t = useTranslations("Scope");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="flex flex-col items-start gap-2">
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Button
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await apiFetch(`/audits/${auditId}/scope/versions`, { method: "POST", locale, body: {} });
            router.refresh();
          } catch (err) {
            setError(err instanceof ApiError ? err.message : null);
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Plus aria-hidden />}
        {t("newVersion")}
      </Button>
      <p className="text-xs text-muted-foreground">{t("newVersionHelp")}</p>
    </div>
  );
}

/** Client-side decision on a submitted scope version (the API enforces who may decide). */
export function ScopeDecisionActions({ auditId, versionId }: { auditId: string; versionId: string }) {
  const t = useTranslations("Scope");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState<"approve" | "reject" | null>(null);
  const [rejecting, setRejecting] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function decide(kind: "approve" | "reject") {
    setBusy(kind);
    setError(null);
    try {
      await apiFetch(`/audits/${auditId}/scope/versions/${versionId}/${kind}`, {
        method: "POST",
        locale,
        body: { note: note || null },
      });
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="flex flex-col gap-3">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {!rejecting ? (
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => decide("approve")} disabled={busy !== null}>
            {busy === "approve" ? <Loader2 className="animate-spin" aria-hidden /> : <Check aria-hidden />}
            {t("approve")}
          </Button>
          <Button variant="outline" onClick={() => setRejecting(true)} disabled={busy !== null}>
            <X aria-hidden />
            {t("reject")}
          </Button>
        </div>
      ) : (
        <form
          method="post"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void decide("reject");
          }}
        >
          <Field id="reject-note" label={t("rejectNote")}>
            <Textarea required rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button type="submit" variant="destructive" size="sm" disabled={!note.trim() || busy !== null}>
              {t("confirmReject")}
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => setRejecting(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
