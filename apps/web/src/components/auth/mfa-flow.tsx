"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import QRCode from "qrcode";
import { Check, Copy, Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { homePathFor } from "@/lib/roles";
import type { AuthStatus, SessionInfo, User } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

function Heading({ embedded, children }: { embedded: boolean; children: React.ReactNode }) {
  return embedded ? (
    <h3 className="text-base font-semibold">{children}</h3>
  ) : (
    <h1 className="text-2xl font-semibold tracking-tight">{children}</h1>
  );
}

const CODE_RE = /^(\d{6}|[A-Za-z0-9-]{8,12})$/;

function CodeForm({
  submitLabel,
  onSubmit,
}: {
  submitLabel: string;
  onSubmit: (code: string) => Promise<void>;
}) {
  const t = useTranslations("Mfa");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const value = code.replace(/\s/g, "");
    if (!CODE_RE.test(value)) {
      setError(t("codeInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSubmit(value);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("codeInvalid"));
      setCode("");
      setBusy(false);
    }
  }

  return (
    <form method="post" onSubmit={submit} noValidate className="flex flex-col gap-4">
      <Field id="mfa-code" label={t("code")} error={error}>
        <Input
          name="code"
          inputMode="numeric"
          autoComplete="one-time-code"
          autoFocus
          maxLength={12}
          value={code}
          onChange={(e) => {
            setCode(e.target.value);
            if (error) setError(null);
          }}
          className="font-mono text-lg tracking-[0.3em]"
        />
      </Field>
      <Button type="submit" size="lg" disabled={busy}>
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {busy ? t("verifying") : submitLabel}
      </Button>
    </form>
  );
}

export function MfaFlow({
  status,
  embedded = false,
  replacePassword,
  confirmLink = false,
}: {
  status: Exclude<AuthStatus, "authenticated">;
  /** Rendered inside settings (voluntary enrollment): stay on the page when done. */
  embedded?: boolean;
  /** Replacing a lost / changed authenticator (settings): the password, asked again. */
  replacePassword?: string;
  /** Sprint 13: a company account waits to be linked; the next page asks about it. */
  confirmLink?: boolean;
}) {
  const t = useTranslations("Mfa");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [enrollment, setEnrollment] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  function goHome(user: User) {
    if (embedded) {
      router.refresh();
      return;
    }
    router.replace(confirmLink ? "/link-account" : homePathFor(user), { locale: user.locale });
    router.refresh();
  }

  async function startEnrollment() {
    setStarting(true);
    setError(null);
    try {
      const res = await apiFetch<{ secret: string; otpauth_uri: string }>(
        replacePassword === undefined ? "/auth/mfa/enroll/start" : "/auth/mfa/replace",
        {
          method: "POST",
          locale,
          ...(replacePassword === undefined ? {} : { body: { current_password: replacePassword } }),
        },
      );
      const qr = await QRCode.toDataURL(res.otpauth_uri, { margin: 1, width: 192, errorCorrectionLevel: "M" });
      setEnrollment({ secret: res.secret, uri: res.otpauth_uri, qr });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setStarting(false);
    }
  }

  if (recovery) {
    return (
      <div className="flex flex-col gap-5">
        <div className="space-y-1.5">
          <Heading embedded={embedded}>{t("recoveryTitle")}</Heading>
          <p className="text-sm text-muted-foreground">{t("recoverySubtitle")}</p>
        </div>
        <ul data-testid="recovery-codes" className="grid grid-cols-2 gap-2 rounded-md border bg-muted p-4 font-mono text-sm">
          {recovery.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <Button
          variant="outline"
          onClick={async () => {
            await navigator.clipboard?.writeText(recovery.join("\n"));
            setCopied(true);
          }}
        >
          {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
          {copied ? tc("copied") : tc("copy")}
        </Button>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} className="size-4 accent-[var(--primary)]" />
          {t("recoveryAck")}
        </label>
        <Button
          size="lg"
          disabled={!acknowledged}
          onClick={async () => {
            const s = await apiFetch<SessionInfo>("/auth/session", { locale });
            goHome(s.user);
          }}
        >
          {t("continue")}
        </Button>
      </div>
    );
  }

  if (status === "mfa_required") {
    return (
      <div className="flex flex-col gap-6">
        <div className="space-y-1.5">
          <Heading embedded={embedded}>{t("verifyTitle")}</Heading>
          <p className="text-sm text-muted-foreground">{t("verifySubtitle")}</p>
        </div>
        <CodeForm
          submitLabel={t("verify")}
          onSubmit={async (code) => {
            const s = await apiFetch<SessionInfo>("/auth/mfa/verify", { method: "POST", body: { code }, locale });
            goHome(s.user);
          }}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="space-y-1.5">
        <Heading embedded={embedded}>{t("enrollTitle")}</Heading>
        <p className="text-sm text-muted-foreground">{t("enrollSubtitle")}</p>
      </div>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {enrollment ? (
        <>
          <div className="flex flex-col items-center gap-3 rounded-md border bg-card p-4">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={enrollment.qr} alt={t("qrAlt")} width={192} height={192} className="rounded" />
            <p className="text-center text-xs text-muted-foreground">{t("manualKey")}</p>
            <code data-testid="mfa-secret" className="break-all rounded bg-muted px-2 py-1 text-center font-mono text-xs">
              {enrollment.secret}
            </code>
          </div>
          <CodeForm
            submitLabel={t("confirm")}
            onSubmit={async (code) => {
              const res = await apiFetch<{ recovery_codes: string[] }>("/auth/mfa/enroll/confirm", {
                method: "POST",
                body: { code },
                locale,
              });
              setRecovery(res.recovery_codes);
            }}
          />
        </>
      ) : (
        <Button onClick={startEnrollment} disabled={starting} size="lg">
          {starting ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("startEnroll")}
        </Button>
      )}
    </div>
  );
}
