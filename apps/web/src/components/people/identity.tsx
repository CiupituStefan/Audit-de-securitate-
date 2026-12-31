"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { answerWithKey, type GetOptions, type KeyAnswer } from "@/lib/keys";
import { useKeyError, useMyKeys } from "@/components/keys/context";
import { KeyButton } from "@/components/keys/key-button";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

export interface Proof {
  password: string | null;
  code?: string | null;
  key?: KeyAnswer;
  reason?: string;
}

/** A step a borrowed session must not be enough for: the password and a new code, or one of the
 * person's keys in place of the code (Sprint 22). */
export function ConfirmForm({
  id,
  hasPassword,
  submit,
  onConfirm,
  onCancel,
  reasonLabel,
  reasonHelp,
  destructive = false,
  recovered = false,
  onlyKey = false,
}: {
  id: string;
  hasPassword: boolean;
  submit: string;
  onConfirm: (proof: Proof) => Promise<void>;
  onCancel?: () => void;
  reasonLabel?: string;
  reasonHelp?: string;
  destructive?: boolean;
  /** Signed in with a recovery code just now: the device that gives codes is what was lost. */
  recovered?: boolean;
  /** A code is not enough for this. */
  onlyKey?: boolean;
}) {
  const t = useTranslations("People");
  const tk = useTranslations("Keys");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const say = useKeyError();
  const { hasKeys, codesOff } = useMyKeys();
  const [reason, setReason] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const byKey = onlyKey || (codesOff && !recovered);
  const variant = destructive ? "destructive" : "default";
  const incomplete = (hasPassword && !password) || (Boolean(reasonLabel) && reason.trim().length < 10);

  async function confirm(second: Pick<Proof, "code" | "key">) {
    try {
      await onConfirm({ password: hasPassword ? password : null, ...second, ...(reasonLabel ? { reason: reason.trim() } : {}) });
    } finally {
      // Neither stays on the page: the code is spent, whatever the answer.
      setPassword("");
      setCode("");
    }
  }

  async function send() {
    setBusy(true);
    setError(null);
    try {
      await confirm({ code: recovered ? null : code.replace(/\s/g, "") });
    } catch (err) {
      setError(say(err));
    } finally {
      setBusy(false);
    }
  }

  async function withKey() {
    const { options } = await apiFetch<{ options: GetOptions }>("/users/me/keys/confirm", { method: "POST", locale });
    await confirm({ key: await answerWithKey(options) });
  }

  return (
    <form
      method="post"
      className="flex max-w-sm flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!byKey) void send();
      }}
    >
      {reasonLabel ? (
        <Field id={`${id}-reason`} label={reasonLabel} help={reasonHelp}>
          <Textarea required rows={3} minLength={10} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
      ) : null}
      {hasPassword ? (
        <Field id={`${id}-password`} label={t("password")}>
          <Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
      ) : null}
      {recovered && !onlyKey ? <p className="text-sm text-muted-foreground">{t("recovered")}</p> : null}
      {byKey ? <p className="text-sm text-muted-foreground">{tk("confirmHelp")}</p> : null}
      {recovered || byKey ? null : (
        <Field id={`${id}-code`} label={t("code")} help={t("codeHelp")}>
          <Input inputMode="numeric" autoComplete="one-time-code" required minLength={6} maxLength={8} value={code} onChange={(e) => setCode(e.target.value)} />
        </Field>
      )}
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {byKey ? (
          <KeyButton label={submit} variant={variant} disabled={incomplete} onPress={withKey} onError={setError} />
        ) : (
          <Button type="submit" size="sm" variant={variant} disabled={busy || (!recovered && !code) || incomplete}>
            {busy ? <Loader2 aria-hidden className="animate-spin" /> : null}
            {submit}
          </Button>
        )}
        {hasKeys && !byKey && !recovered ? <KeyButton label={tk("useKey")} disabled={busy || incomplete} onPress={withKey} onError={setError} /> : null}
        {onCancel ? (
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
            {tc("cancel")}
          </Button>
        ) : null}
      </div>
    </form>
  );
}
