"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/**
 * Confirms or stops a change of address (Sprint 21) with the link from the e-mail. A button,
 * not the opening of the page: programs that check links in messages open them too. The token
 * is in the fragment, which is never sent to a server, and is taken out of the address bar.
 */
export function EmailLink({ what }: { what: "confirm" | "stop" }) {
  const t = useTranslations("EmailChange");
  const tr = useTranslations("Recovery");
  const locale = useLocale();
  const [token, setToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const value = new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
    // eslint-disable-next-line react-hooks/set-state-in-effect -- read once from the fragment
    setToken(value);
    if (value) window.history.replaceState(null, "", window.location.pathname);
  }, []);

  if (done !== null) {
    return (
      <div className="flex flex-col gap-4">
        <Alert variant="success" data-testid="email-link-done">
          {what === "confirm" ? t("confirmed", { email: done }) : t("stopped")}
        </Alert>
        <Link href={what === "confirm" ? "/login" : "/forgot-password"} className="text-sm font-medium text-primary hover:underline">
          {what === "confirm" ? tr("goToLogin") : t("newPassword")}
        </Link>
      </div>
    );
  }
  if (token === null) return <p className="text-sm text-muted-foreground">{tr("checkingLink")}</p>;
  if (!token) return <Alert variant="error">{tr("missingToken")}</Alert>;
  return (
    <div className="flex flex-col gap-4">
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Button
        size="lg"
        variant={what === "stop" ? "destructive" : "default"}
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            const r = await apiFetch<{ email: string } | undefined>(`/auth/email-change/${what}`, { method: "POST", locale, body: { token } });
            setDone(r?.email ?? "");
          } catch (err) {
            setError(err instanceof ApiError && err.status ? err.message : tr("network"));
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t(what === "confirm" ? "confirmButton" : "stopButton")}
      </Button>
    </div>
  );
}
