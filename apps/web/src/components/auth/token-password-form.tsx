"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/**
 * Choose a password with a single-use token (password reset or invitation).
 * The token travels in the URL fragment (#token=...), which browsers never send to
 * servers, so it does not appear in access logs. It is removed from the address bar.
 */
export function TokenPasswordForm({ endpoint }: { endpoint: "/auth/password/reset" | "/auth/invitations/accept" }) {
  const t = useTranslations("Recovery");
  const locale = useLocale();
  const [token, setToken] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<string | null>(null);

  useEffect(() => {
    // "" (not null) when absent, so a link without a token shows an error instead of loading forever.
    const value = new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
    // eslint-disable-next-line react-hooks/set-state-in-effect -- read once from the fragment
    setToken(value);
    if (value) window.history.replaceState(null, "", window.location.pathname);
  }, []);

  if (done) {
    return (
      <div className="flex flex-col gap-4">
        <Alert variant="success" data-testid="password-set">
          {t("passwordSet")}
        </Alert>
        <Link href="/login" className="text-sm font-medium text-primary hover:underline">
          {t("goToLogin")}
        </Link>
      </div>
    );
  }
  if (token === null) return <p className="text-sm text-muted-foreground">{t("checkingLink")}</p>;
  if (!token) return <Alert variant="error">{t("missingToken")}</Alert>;

  return (
    <form
      method="post"
      className="flex flex-col gap-5"
      onSubmit={async (e) => {
        e.preventDefault();
        setFieldError(null);
        if (password !== confirm) {
          setFieldError(t("mismatch"));
          return;
        }
        setBusy(true);
        setError(null);
        try {
          await apiFetch(endpoint, { method: "POST", locale, body: { token, new_password: password } });
          setDone(true);
        } catch (err) {
          if (err instanceof ApiError && err.fields.new_password) setFieldError(err.fields.new_password);
          else setError(err instanceof ApiError ? err.message : t("network"));
        } finally {
          setBusy(false);
        }
      }}
    >
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Field id="new-password" label={t("newPassword")} help={t("passwordHelp")} error={fieldError}>
        <Input type="password" name="new-password" required autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </Field>
      <Field id="confirm-password" label={t("confirmPassword")}>
        <Input type="password" name="confirm-password" required autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
      </Field>
      <Button type="submit" size="lg" disabled={busy || !password || !confirm}>
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("setPassword")}
      </Button>
    </form>
  );
}
