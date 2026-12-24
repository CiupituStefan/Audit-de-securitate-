"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Archive, FilePlus2, Loader2 } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import type { QuestionnaireTemplate } from "@/lib/questionnaire";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useAction } from "@/components/operations/use-action";

type T = ReturnType<typeof useTranslations<"Questionnaires">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

/** Questionnaire templates of the provider organisations the user manages. */
export function TemplateLibrary({
  templates,
  orgs,
}: {
  templates: QuestionnaireTemplate[];
  orgs: { id: string; name: string }[];
}) {
  const t = useTranslations("Questionnaires");
  return (
    <div className="flex flex-col gap-4">
      {orgs.length > 0 ? <NewTemplate orgs={orgs} /> : null}
      {templates.length === 0 ? (
        <p
          className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground"
          data-testid="templates-empty"
        >
          {t("templatesEmpty")}
        </p>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2" data-testid="template-list">
          {templates.map((tpl) => (
            <TemplateCard
              key={tpl.id}
              tpl={tpl}
              orgName={orgs.find((o) => o.id === tpl.organization_id)?.name}
            />
          ))}
        </ul>
      )}
    </div>
  );
}

function NewTemplate({ orgs }: { orgs: { id: string; name: string }[] }) {
  const t = useTranslations("Questionnaires");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [org, setOrg] = useState(orgs[0]?.id ?? "");
  const [name, setName] = useState("");
  const [starter, setStarter] = useState(true);
  const [localError, setLocalError] = useState<string | null>(null);
  if (!open)
    return (
      <Button
        className="self-start"
        onClick={() => setOpen(true)}
        data-testid="template-new"
      >
        <FilePlus2 aria-hidden /> {t("newTemplate")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newTemplate")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim().length < 3) return setLocalError(t("errors.name"));
            setLocalError(null);
            void run(
              "create",
              async () => {
                const tpl = await apiFetch<QuestionnaireTemplate>(
                  `/organizations/${org}/questionnaire-templates`,
                  {
                    method: "POST",
                    locale,
                    body: { name: name.trim(), from_starter: starter },
                  },
                );
                router.push(`/app/questionnaires/${tpl.id}`);
              },
              { refresh: false },
            );
          }}
        >
          {error || localError ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error ?? localError}</Alert>
            </div>
          ) : null}
          {orgs.length > 1 ? (
            <Field id="tpl-org" label={t("organization")}>
              <Select value={org} onChange={(e) => setOrg(e.target.value)}>
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          ) : null}
          <Field id="tpl-name" label={t("templateName")} error={fields.name}>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={200}
              data-testid="template-name"
            />
          </Field>
          <label className="flex items-center gap-2 text-sm sm:col-span-2">
            <input
              type="checkbox"
              checked={starter}
              onChange={(e) => setStarter(e.target.checked)}
              data-testid="template-starter"
            />
            {t("fromStarter")}
          </label>
          <p className="text-xs text-muted-foreground sm:col-span-2">
            {t("starterNote")}
          </p>
          <div className="flex gap-2 sm:col-span-2">
            <Button
              type="submit"
              disabled={busy !== null}
              data-testid="template-create"
            >
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("createTemplate")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setOpen(false)}
            >
              {tc("cancel")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function TemplateCard({
  tpl,
  orgName,
}: {
  tpl: QuestionnaireTemplate;
  orgName?: string;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as "ro" | "en";
  const format = useFormatter();
  const { busy, error, run } = useAction();
  return (
    <li
      className="rounded-lg border bg-card p-4"
      data-testid={`template-${tpl.name}`}
    >
      <div className="flex items-start justify-between gap-2">
        <Link
          href={`/app/questionnaires/${tpl.id}`}
          className="font-medium break-words hover:underline"
        >
          {tpl.name}
        </Link>
        {tpl.archived ? <Badge variant="neutral">{t("archived")}</Badge> : null}
      </div>
      <p className="text-xs text-muted-foreground">
        {orgName ? <>{orgName} · </> : null}
        {format.dateTime(new Date(tpl.created_at), { dateStyle: "medium" })}
      </p>
      <ul className="mt-2 flex flex-col gap-1 text-sm">
        {tpl.versions.map((v) => (
          <li key={v.id} className="flex flex-wrap items-center gap-2">
            <Link
              href={`/app/questionnaires/${tpl.id}?v=${v.id}`}
              className="hover:underline"
            >
              v{v.number} · {v.title[locale] ?? v.title.ro}
            </Link>
            <Badge
              variant={
                v.status === "PUBLISHED"
                  ? "success"
                  : v.status === "RETIRED"
                    ? "neutral"
                    : "warning"
              }
            >
              {tk(t, `versionStatuses.${v.status}`)}
            </Badge>
            <span className="text-xs text-muted-foreground">
              {t("questionCount", { count: v.questions })}
            </span>
          </li>
        ))}
      </ul>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {!tpl.archived ? (
        <Button
          size="sm"
          variant="ghost"
          className="mt-2"
          disabled={busy !== null}
          onClick={() => {
            if (!window.confirm(t("archiveConfirm"))) return;
            void run("archive", () =>
              apiFetch(`/questionnaire-templates/${tpl.id}/archive`, {
                method: "POST",
                locale,
              }),
            );
          }}
        >
          <Archive aria-hidden /> {t("archive")}
        </Button>
      ) : null}
    </li>
  );
}
