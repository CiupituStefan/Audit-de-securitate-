"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, ShieldCheck } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { homePathFor } from "@/lib/roles";
import type { SessionInfo } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function LoginForm() {
  const t = useTranslations("Login");
  const locale = useLocale();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  function validateEmail(value: string) {
    if (!value.trim()) return t("errors.emailRequired");
    if (!EMAIL_RE.test(value.trim())) return t("errors.emailInvalid");
    return undefined;
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    const next = {
      email: validateEmail(email),
      password: password ? undefined : t("errors.passwordRequired"),
    };
    setErrors(next);
    if (next.email || next.password) return;
    setSubmitting(true);
    setFormError(null);
    try {
      const session = await apiFetch<SessionInfo>("/auth/login", {
        method: "POST",
        body: { email: email.trim(), password },
        locale,
      });
      if (session.status === "authenticated") {
        // Continue in the user's saved language preference.
        router.replace(homePathFor(session.user), { locale: session.user.locale });
      } else {
        router.replace("/mfa");
      }
      router.refresh();
    } catch (err) {
      setPassword("");
      if (err instanceof ApiError) {
        setFormError(err.code === "network" ? t("errors.network") : err.message);
      } else {
        setFormError(t("errors.network"));
      }
      setSubmitting(false);
    }
  }

  return (
    <form method="post" onSubmit={onSubmit} noValidate className="flex flex-col gap-5" aria-describedby={formError ? "login-error" : undefined}>
      {formError ? (
        <Alert variant="error" id="login-error">
          {formError}
        </Alert>
      ) : null}
      <Field id="email" label={t("email")} error={errors.email}>
        <Input
          type="email"
          name="email"
          autoComplete="username"
          inputMode="email"
          value={email}
          onChange={(e) => {
            setEmail(e.target.value);
            if (errors.email) setErrors((p) => ({ ...p, email: undefined }));
          }}
          onBlur={() => email && setErrors((p) => ({ ...p, email: validateEmail(email) }))}
        />
      </Field>
      <Field id="password" label={t("password")} error={errors.password}>
        <Input
          type="password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => {
            setPassword(e.target.value);
            if (errors.password) setErrors((p) => ({ ...p, password: undefined }));
          }}
        />
      </Field>
      <Link href="/forgot-password" className="-mt-2 self-end text-sm font-medium text-primary hover:underline">
        {t("forgotPassword")}
      </Link>
      <Button type="submit" size="lg" disabled={submitting}>
        {submitting ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {submitting ? t("submitting") : t("submit")}
      </Button>
      <p className="flex items-start gap-2 text-xs text-muted-foreground">
        <ShieldCheck aria-hidden className="mt-px size-3.5 shrink-0" />
        {t("securityNotice")}
      </p>
    </form>
  );
}
