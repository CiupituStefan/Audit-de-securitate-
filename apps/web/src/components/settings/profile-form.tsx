"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { usePathname, useRouter } from "@/i18n/navigation";
import { locales, type AppLocale } from "@/i18n/routing";
import { ApiError, apiFetch } from "@/lib/api";
import type { User } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function ProfileForm({ user }: { user: User }) {
  const t = useTranslations("Settings");
  const tc = useTranslations("Common");
  const tl = useTranslations("Language");
  const locale = useLocale();
  const router = useRouter();
  const pathname = usePathname();
  const [fullName, setFullName] = useState(user.full_name);
  const [preferred, setPreferred] = useState<AppLocale>(user.locale);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [status, setStatus] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [message, setMessage] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("saving");
    setErrors({});
    try {
      await apiFetch("/users/me", { method: "PATCH", body: { full_name: fullName, locale: preferred }, locale });
      setStatus("saved");
      if (preferred !== locale) router.replace(pathname, { locale: preferred });
      router.refresh();
    } catch (err) {
      setStatus("error");
      if (err instanceof ApiError) {
        setErrors(err.fields);
        setMessage(err.message);
      }
    }
  }

  return (
    <form method="post" onSubmit={submit} noValidate className="flex max-w-md flex-col gap-5">
      {status === "saved" ? <Alert variant="success">{tc("saved")}</Alert> : null}
      {status === "error" && message ? <Alert variant="error">{message}</Alert> : null}
      <Field id="full_name" label={t("fullName")} error={errors.full_name}>
        <Input name="full_name" autoComplete="name" value={fullName} onChange={(e) => setFullName(e.target.value)} />
      </Field>
      <Field id="email" label={t("email")}>
        <Input name="email" value={user.email} readOnly disabled />
      </Field>
      <fieldset className="flex flex-col gap-2">
        <legend className="text-sm font-medium">{t("preferredLanguage")}</legend>
        <div className="flex gap-4 pt-1">
          {locales.map((l) => (
            <Label key={l} className="flex items-center gap-2 font-normal">
              <input
                type="radio"
                name="locale"
                value={l}
                checked={preferred === l}
                onChange={() => setPreferred(l)}
                className="size-4 accent-[var(--primary)]"
              />
              {tl(l)}
            </Label>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">{t("preferredLanguageHelp")}</p>
      </fieldset>
      <div>
        <Button type="submit" disabled={status === "saving"}>
          {status === "saving" ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {tc("save")}
        </Button>
      </div>
    </form>
  );
}
