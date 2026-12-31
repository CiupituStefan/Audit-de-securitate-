"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import QRCode from "qrcode";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { homePathFor } from "@/lib/roles";
import type { AuthStatus, SessionInfo, User } from "@/lib/types";
import { answerWithKey, type GetOptions } from "@/lib/keys";
import { KeyButton } from "@/components/keys/key-button";
import { CodesList } from "@/components/settings/recovery-codes";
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
  recovery = false,
  submitLabel,
  onSubmit,
}: {
  /** Only a recovery code is accepted. */
  recovery?: boolean;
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
    if (!CODE_RE.test(value) || (recovery && /^\d{6}$/.test(value))) {
      setError(t(recovery ? "recoveryInvalid" : "codeInvalid"));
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
      <Field id="mfa-code" label={t(recovery ? "recoveryCode" : "code")} error={error}>
        <Input
          name="code"
          inputMode={recovery ? "text" : "numeric"}
          autoComplete={recovery ? "off" : "one-time-code"}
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

export interface Enrollment {
  secret: string;
  qr: string;
}

/** What the API answers when an enrolment begins, with the picture to scan. */
export async function enrollment(res: { secret: string; otpauth_uri: string }): Promise<Enrollment> {
  return { secret: res.secret, qr: await QRCode.toDataURL(res.otpauth_uri, { margin: 1, width: 192, errorCorrectionLevel: "M" }) };
}

export function MfaFlow({
  status,
  embedded = false,
  started,
  confirmLink = false,
  hasKeys = false,
  codesOff = false,
}: {
  status: Exclude<AuthStatus, "authenticated">;
  /** Rendered inside settings (voluntary enrollment): stay on the page when done. */
  embedded?: boolean;
  /** Replacing a lost / changed authenticator (settings): begun after the identity was confirmed. */
  started?: Enrollment;
  /** Sprint 13: a company account waits to be linked; the next page asks about it. */
  confirmLink?: boolean;
  /** Sprint 22: a passkey or a key instead of the code; with ``codesOff`` a recovery code is
   * the only other way. */
  hasKeys?: boolean;
  codesOff?: boolean;
}) {
  const t = useTranslations("Mfa");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [enrolling, setEnrolling] = useState<Enrollment | null>(started ?? null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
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
      setEnrolling(await enrollment(await apiFetch<{ secret: string; otpauth_uri: string }>("/auth/mfa/enroll/start", { method: "POST", locale })));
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
        <CodesList codes={recovery} />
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
          <p className="text-sm text-muted-foreground">{t(codesOff ? "keySubtitle" : "verifySubtitle")}</p>
        </div>
        {hasKeys ? (
          <div className="flex flex-col gap-4 border-b pb-6">
            {error ? <Alert variant="error">{error}</Alert> : null}
            <KeyButton
              size="lg"
              variant={codesOff ? "default" : "outline"}
              label={t("useKey")}
              onError={setError}
              onPress={async () => {
                const { options } = await apiFetch<{ options: GetOptions }>("/auth/mfa/key/options", { method: "POST", locale });
                const s = await apiFetch<SessionInfo>("/auth/mfa/key", { method: "POST", body: await answerWithKey(options), locale });
                goHome(s.user);
              }}
            />
          </div>
        ) : null}
        <CodeForm
          recovery={codesOff}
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
      {enrolling ? (
        <>
          <div className="flex flex-col items-center gap-3 rounded-md border bg-card p-4">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={enrolling.qr} alt={t("qrAlt")} width={192} height={192} className="rounded" />
            <p className="text-center text-xs text-muted-foreground">{t("manualKey")}</p>
            <code data-testid="mfa-secret" className="break-all rounded bg-muted px-2 py-1 text-center font-mono text-xs">
              {enrolling.secret}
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
