"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, Send } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { linesToList } from "@/lib/audits";
import type { ScopeFramework } from "@/lib/compliance";
import { SCOPE_LIST_FIELDS, type ScopeListField, type ScopeVersion } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { WithoutList, useFrameworkName } from "./scope-view";

const HELP: Partial<Record<ScopeListField, "networksHelp" | "domainsHelp" | "exclusionsHelp">> = {
  networks: "networksHelp",
  domains: "domainsHelp",
  exclusions: "exclusionsHelp",
};

/** Editor for a DRAFT scope version (lists are entered one item per line). */
export function ScopeEditor({ auditId, version, available }: { auditId: string; version: ScopeVersion; available: ScopeFramework[] }) {
  const t = useTranslations("Scope");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [text, setText] = useState({
    objectives: version.objectives ?? "",
    methodology: version.methodology ?? "",
    limitations: version.limitations ?? "",
    change_summary: version.change_summary ?? "",
  });
  const [lists, setLists] = useState<Record<ScopeListField, string>>(
    Object.fromEntries(SCOPE_LIST_FIELDS.map((f) => [f, version[f].join("\n")])) as Record<ScopeListField, string>,
  );
  const name = useFrameworkName(available);
  const [frameworks, setFrameworks] = useState<string[]>(version.frameworks);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<{ kind: "error" | "success"; text: string } | null>(null);
  const [busy, setBusy] = useState<"save" | "submit" | null>(null);

  const payload = () => ({
    objectives: text.objectives || null,
    methodology: text.methodology || null,
    limitations: text.limitations || null,
    change_summary: text.change_summary || null,
    frameworks,
    ...Object.fromEntries(SCOPE_LIST_FIELDS.map((f) => [f, linesToList(lists[f])])),
  });

  async function run(action: "save" | "submit") {
    setBusy(action);
    setErrors({});
    setMessage(null);
    const base = `/audits/${auditId}/scope/versions/${version.id}`;
    try {
      await apiFetch(base, { method: "PATCH", locale, body: payload() });
      if (action === "submit") await apiFetch(`${base}/submit`, { method: "POST", locale });
      setMessage({ kind: "success", text: action === "save" ? t("saved") : tc("saved") });
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        // Field keys look like "networks.0" for list items: show them on the list field.
        setErrors(Object.fromEntries(Object.entries(err.fields).map(([k, v]) => [k.split(".")[0], v])));
        setMessage({ kind: "error", text: err.message });
      }
    } finally {
      setBusy(null);
    }
  }

  return (
    <form
      method="post"
      noValidate
      className="flex flex-col gap-5"
      onSubmit={(e) => {
        e.preventDefault();
        void run("save");
      }}
    >
      {message ? <Alert variant={message.kind}>{message.text}</Alert> : null}
      <Field id="objectives" label={t("fields.objectives")} error={errors.objectives}>
        <Textarea rows={3} value={text.objectives} onChange={(e) => setText({ ...text, objectives: e.target.value })} />
      </Field>
      <div className="grid gap-5 md:grid-cols-2">
        {SCOPE_LIST_FIELDS.map((f) => (
          <Field key={f} id={`scope-${f}`} label={t(`fields.${f}`)} help={t(HELP[f] ?? "listHelp")} error={errors[f]}>
            <Textarea
              rows={4}
              className={f === "networks" || f === "domains" ? "font-mono text-xs" : undefined}
              value={lists[f]}
              onChange={(e) => setLists({ ...lists, [f]: e.target.value })}
            />
          </Field>
        ))}
      </div>
      <fieldset className="flex flex-col gap-2">
        <legend className="text-sm font-medium">{t("fields.frameworks")}</legend>
        <div className="grid gap-2 pt-1 sm:grid-cols-2 lg:grid-cols-3">
          {available.map(({ key: f }) => (
            <Label key={f} className="flex items-center gap-2 font-normal">
              <input
                type="checkbox"
                className="size-4 accent-[var(--primary)]"
                checked={frameworks.includes(f)}
                onChange={(e) => setFrameworks(e.target.checked ? [...frameworks, f] : frameworks.filter((x) => x !== f))}
              />
              {name(f)}
            </Label>
          ))}
        </div>
        <WithoutList chosen={frameworks} available={available} />
      </fieldset>
      <Field id="methodology" label={t("fields.methodology")} error={errors.methodology}>
        <Textarea rows={3} value={text.methodology} onChange={(e) => setText({ ...text, methodology: e.target.value })} />
      </Field>
      <Field id="limitations" label={t("fields.limitations")} error={errors.limitations}>
        <Textarea rows={3} value={text.limitations} onChange={(e) => setText({ ...text, limitations: e.target.value })} />
      </Field>
      {version.version > 1 ? (
        <Field id="change_summary" label={t("fields.change_summary")} error={errors.change_summary}>
          <Textarea rows={2} value={text.change_summary} onChange={(e) => setText({ ...text, change_summary: e.target.value })} />
        </Field>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="outline" disabled={busy !== null}>
          {busy === "save" ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("saveDraft")}
        </Button>
        <Button type="button" disabled={busy !== null} onClick={() => run("submit")}>
          {busy === "submit" ? <Loader2 className="animate-spin" aria-hidden /> : <Send aria-hidden />}
          {t("submit")}
        </Button>
      </div>
    </form>
  );
}
