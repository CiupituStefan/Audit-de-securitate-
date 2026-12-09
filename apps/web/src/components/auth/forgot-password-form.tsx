"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/** Always shows the same confirmation, so account existence is never revealed. */
export function ForgotPasswordForm() {
  const t = useTranslations("Recovery");
  const locale = useLocale();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (sent) return <Alert variant="success" data-testid="forgot-sent">{t("sent")}</Alert>;
  return (
    <form
      method="post"
      className="flex flex-col gap-5"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        try {
          await apiFetch("/auth/password/forgot", { method: "POST", locale, body: { email: email.trim() } });
          setSent(true);
        } catch (err) {
          setError(err instanceof ApiError ? err.message : t("network"));
        } finally {
          setBusy(false);
        }
      }}
    >
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Field id="email" label={t("email")}>
        <Input type="email" name="email" required autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Button type="submit" size="lg" disabled={busy || !email.trim()}>
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("sendLink")}
      </Button>
    </form>
  );
}
