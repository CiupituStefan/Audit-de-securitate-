"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Copy, Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { RegistrationTokenCreated } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { tx } from "@/lib/technical";

/** Creates a single-use registration token; the clear value is displayed once only. */
export function TokenForm({ endpoint, profiles }: { endpoint: string; profiles: string[] }) {
  const t = useTranslations("Technical");
  const locale = useLocale();
  const router = useRouter();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [token, setToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  return (
    <form
      className="flex flex-col gap-4"
      data-testid="token-form"
      onSubmit={async (e) => {
        e.preventDefault();
        const missing: Record<string, string> = {};
        if (name.trim().length < 2) missing.name = t("required");
        if (selected.length === 0) missing.profiles = t("required");
        setFields(missing);
        if (Object.keys(missing).length > 0) return;
        setBusy(true);
        setError(null);
        try {
          const created = await apiFetch<RegistrationTokenCreated>(endpoint, { method: "POST", locale, body: { name: name.trim(), allowed_profiles: selected } });
          setToken(created.token);
          setName("");
          setSelected([]);
          router.refresh();
        } catch (err) {
          if (err instanceof ApiError) {
            setFields(err.fields);
            setError(err.message);
          } else setError(t("loadError"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <Field id="token-name" label={t("tokenName")} error={fields.name}>
        <Input value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />
      </Field>
      <fieldset className="flex flex-col gap-1.5">
        <legend className="mb-1 text-sm font-medium">{t("allowedProfiles")}</legend>
        {profiles.map((p) => (
          <label key={p} className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={selected.includes(p)}
              onChange={(e) => setSelected((s) => (e.target.checked ? [...s, p] : s.filter((x) => x !== p)))}
            />
            {tx(t, `profileName.${p}`)}
          </label>
        ))}
        {fields.profiles ? <p className="text-xs font-medium text-destructive">{fields.profiles}</p> : null}
      </fieldset>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {token ? (
        <Alert variant="warning" data-testid="token-created">
          <div className="flex min-w-0 flex-col gap-2">
            <p className="font-medium">{t("tokenCreated")}</p>
            <p>{t("tokenOnce")}</p>
            <code className="break-all rounded bg-card px-2 py-1 font-mono text-xs text-foreground" data-testid="token-value">
              {token}
            </code>
            <div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={async () => {
                  await navigator.clipboard?.writeText(token).catch(() => undefined);
                  setCopied(true);
                }}
              >
                <Copy aria-hidden />
                {copied ? t("copied") : t("copy")}
              </Button>
            </div>
          </div>
        </Alert>
      ) : null}
      <div>
        <Button type="submit" disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("createToken")}
        </Button>
      </div>
    </form>
  );
}
