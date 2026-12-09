"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

export function PasswordForm() {
  const t = useTranslations("Settings");
  const locale = useLocale();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrors({});
    setFormError(null);
    setDone(false);
    try {
      await apiFetch("/auth/password/change", {
        method: "POST",
        body: { current_password: current, new_password: next },
        locale,
      });
      setDone(true);
      setCurrent("");
      setNext("");
    } catch (err) {
      if (err instanceof ApiError) {
        setErrors(err.fields);
        if (!Object.keys(err.fields).length) setFormError(err.message);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <form method="post" onSubmit={submit} noValidate className="flex max-w-md flex-col gap-5">
      {done ? <Alert variant="success">{t("passwordChanged")}</Alert> : null}
      {formError ? <Alert variant="error">{formError}</Alert> : null}
      <Field id="current_password" label={t("currentPassword")} error={errors.current_password}>
        <Input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
      </Field>
      <Field id="new_password" label={t("newPassword")} help={t("newPasswordHelp")} error={errors.new_password}>
        <Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
      </Field>
      <div>
        <Button type="submit" variant="outline" disabled={busy || !current || !next}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("changePassword")}
        </Button>
      </div>
    </form>
  );
}
