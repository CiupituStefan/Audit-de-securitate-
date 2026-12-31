"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

export interface Proof {
  password: string | null;
  code: string | null;
  reason?: string;
}

/** A step a borrowed session must not be enough for: the password and a new code. */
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
}) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const [reason, setReason] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function send() {
    setBusy(true);
    setError(null);
    try {
      await onConfirm({
        password: hasPassword ? password : null,
        code: recovered ? null : code.replace(/\s/g, ""),
        ...(reasonLabel ? { reason: reason.trim() } : {}),
      });
    } catch (err) {
      setError(err instanceof ApiError && err.status ? (Object.values(err.fields)[0] ?? err.message) : tc("retry"));
    } finally {
      // Neither stays on the page: the code is spent, whatever the answer.
      setPassword("");
      setCode("");
      setBusy(false);
    }
  }

  return (
    <form
      method="post"
      className="flex max-w-sm flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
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
      {recovered ? (
        <p className="text-sm text-muted-foreground">{t("recovered")}</p>
      ) : (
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
        <Button type="submit" size="sm" variant={destructive ? "destructive" : "default"} disabled={busy || (!recovered && !code) || (hasPassword && !password) || (Boolean(reasonLabel) && reason.trim().length < 10)}>
          {busy ? <Loader2 aria-hidden className="animate-spin" /> : null}
          {submit}
        </Button>
        {onCancel ? (
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
            {tc("cancel")}
          </Button>
        ) : null}
      </div>
    </form>
  );
}
