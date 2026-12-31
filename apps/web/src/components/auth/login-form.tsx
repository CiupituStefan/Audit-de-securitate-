"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Building2, Loader2, ShieldCheck } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { homePathFor } from "@/lib/roles";
import { answerWithKey, type GetOptions } from "@/lib/keys";
import type { SessionInfo } from "@/lib/types";
import { KeyButton } from "@/components/keys/key-button";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** ``confirmLink``: the person comes back from the company's identity provider and has to
 * prove the existing account once, with its password and authenticator. */
export function LoginForm({ confirmLink = false }: { confirmLink?: boolean }) {
  const t = useTranslations("Login");
  const locale = useLocale();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [leaving, setLeaving] = useState(false);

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
        router.replace(confirmLink ? "/mfa?sso=confirm" : "/mfa");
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

  /** Sign-in with the company account: the API answers with the address of the identity
   * provider of the e-mail's domain, and the browser goes there. */
  async function onCompanyAccount() {
    const problem = validateEmail(email);
    setErrors({ email: problem });
    if (problem) return;
    setLeaving(true);
    setFormError(null);
    try {
      const { authorization_url } = await apiFetch<{ authorization_url: string }>("/auth/sso/start", {
        method: "POST",
        body: { email: email.trim(), locale },
        locale,
      });
      window.location.assign(authorization_url);
    } catch (err) {
      setFormError(err instanceof ApiError && err.code !== "network" ? err.message : t("errors.network"));
      setLeaving(false);
    }
  }

  /** A passkey: the person's device knows the account, so nothing is typed. */
  async function onPasskey() {
    setErrors({});
    const { options } = await apiFetch<{ options: GetOptions }>("/auth/key/options", { method: "POST", locale });
    const session = await apiFetch<SessionInfo>("/auth/key", { method: "POST", body: await answerWithKey(options), locale });
    router.replace(homePathFor(session.user), { locale: session.user.locale });
    router.refresh();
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
      <Button type="submit" size="lg" disabled={submitting || leaving}>
        {submitting ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {submitting ? t("submitting") : t("submit")}
      </Button>
      {confirmLink ? null : (
        <div className="flex flex-col gap-2 border-t pt-5">
          <KeyButton size="lg" label={t("passkey")} disabled={submitting || leaving} onPress={onPasskey} onError={setFormError} />
          <p className="mb-3 text-xs text-muted-foreground">{t("passkeyHelp")}</p>
          <Button type="button" variant="outline" size="lg" disabled={submitting || leaving} onClick={onCompanyAccount}>
            {leaving ? <Loader2 className="animate-spin" aria-hidden /> : <Building2 aria-hidden />}
            {t("companyAccount")}
          </Button>
          <p className="text-xs text-muted-foreground">{t("companyAccountHelp")}</p>
        </div>
      )}
      <p className="flex items-start gap-2 text-xs text-muted-foreground">
        <ShieldCheck aria-hidden className="mt-px size-3.5 shrink-0" />
        {t("securityNotice")}
      </p>
    </form>
  );
}
