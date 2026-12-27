"use client";

import { useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch, apiUpload } from "@/lib/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

export type FieldSpec = {
  name: string;
  label: string;
  kind?: "text" | "textarea" | "select" | "date" | "number" | "email" | "checkbox" | "file" | "password";
  options?: { value: string; label: string }[];
  required?: boolean;
  help?: string;
  initial?: string;
  maxLength?: number;
  placeholder?: string;
};

type Values = Record<string, string>;

/** The field's error, or the one of an item of a list ("domains.1"). */
function errorOf(errors: Values, name: string): string | undefined {
  return errors[name] || Object.entries(errors).find(([k]) => k.startsWith(`${name}.`))?.[1];
}

/**
 * Small JSON (or multipart) form for one workflow action. The API remains the authority:
 * it validates every value again and returns localised field errors, shown next to the field.
 * Empty optional values are sent as null; `build` maps the raw values to the request body.
 */
export function ActionForm({
  path,
  method = "POST",
  fields,
  submitLabel,
  build,
  multipart = false,
  variant = "default",
  testId,
  className,
}: {
  path: string;
  method?: string;
  fields: FieldSpec[];
  submitLabel: string;
  build?: (v: Values) => Record<string, unknown>;
  multipart?: boolean;
  variant?: "default" | "outline" | "destructive";
  testId?: string;
  className?: string;
}) {
  const t = useTranslations("Vuln");
  const locale = useLocale();
  const router = useRouter();
  const id = useId();
  const initial = Object.fromEntries(fields.map((f) => [f.name, f.initial ?? (f.kind === "select" ? (f.options?.[0]?.value ?? "") : "")]));
  const [values, setValues] = useState<Values>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [done, setDone] = useState(false);
  const set = (name: string, value: string) => {
    setValues((v) => ({ ...v, [name]: value }));
    setErrors((e) => Object.fromEntries(Object.entries(e).filter(([k]) => k !== name && !k.startsWith(`${name}.`))));
  };

  return (
    <form
      data-testid={testId}
      className={className ?? "flex flex-col gap-3 rounded-md border bg-muted/30 p-3"}
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        const formEl = e.currentTarget;
        // File inputs are read from the form itself (uncontrolled), so a file picked before
        // hydration is not lost.
        const fileOf = (name: string) => (formEl.elements.namedItem(name) as HTMLInputElement | null)?.files?.[0] ?? null;
        const missing = fields.filter((f) => f.required && (f.kind === "file" ? !fileOf(f.name) : !values[f.name]?.trim()));
        if (missing.length) {
          setErrors(Object.fromEntries(missing.map((f) => [f.name, t("required")])));
          return;
        }
        setBusy(true);
        setError(null);
        setErrors({});
        setDone(false);
        try {
          if (multipart) {
            const form = new FormData();
            for (const f of fields) {
              if (f.kind === "file") {
                const file = fileOf(f.name);
                if (file) form.append(f.name, file);
              } else if (values[f.name]?.trim()) form.append(f.name, values[f.name].trim());
            }
            await apiUpload(path, form, locale);
          } else {
            const raw: Values = Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v.trim()]));
            const body = build ? build(raw) : Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, v === "" ? null : v]));
            await apiFetch(path, { method, locale, body });
          }
          setDone(true);
          setValues(initial);
          formEl.reset();
          router.refresh();
        } catch (err) {
          if (err instanceof ApiError) {
            setErrors(err.fields);
            setError(err.message);
          } else setError(t("actionError"));
        } finally {
          setBusy(false);
        }
      }}
    >
      {fields.length > 0 ? (
        <div className="grid gap-3 sm:grid-cols-2">
          {fields.map((f) => {
            const fid = `${id}-${f.name}`;
            const wide = f.kind === "textarea" || f.kind === "file";
            const control =
              f.kind === "textarea" ? (
                <Textarea value={values[f.name]} maxLength={f.maxLength ?? 4000} className="min-h-16" onChange={(e) => set(f.name, e.target.value)} />
              ) : f.kind === "select" ? (
                <Select value={values[f.name]} onChange={(e) => set(f.name, e.target.value)}>
                  {(f.options ?? []).map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </Select>
              ) : f.kind === "checkbox" ? (
                <input
                  type="checkbox"
                  className="size-4 self-start"
                  checked={values[f.name] === "true"}
                  onChange={(e) => set(f.name, e.target.checked ? "true" : "")}
                />
              ) : f.kind === "file" ? (
                <Input type="file" name={f.name} onChange={() => setErrors((x) => ({ ...x, [f.name]: "" }))} />
              ) : (
                <Input
                  type={f.kind ?? "text"}
                  autoComplete={f.kind === "password" ? "new-password" : undefined}
                  value={values[f.name]}
                  maxLength={f.maxLength}
                  placeholder={f.placeholder}
                  onChange={(e) => set(f.name, e.target.value)}
                />
              );
            return (
              <div key={f.name} className={wide ? "sm:col-span-2" : undefined}>
                <Field id={fid} label={f.required ? `${f.label} *` : f.label} help={f.help} error={errorOf(errors, f.name)}>
                  {control}
                </Field>
              </div>
            );
          })}
        </div>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {done ? (
        <p role="status" className="text-xs text-success">
          {t("saved")}
        </p>
      ) : null}
      <div>
        <Button type="submit" size="sm" variant={variant} disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
