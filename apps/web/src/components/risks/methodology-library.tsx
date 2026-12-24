"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Archive, FilePlus2, Loader2 } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { localized, type Methodology } from "@/lib/risk";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useAction } from "@/components/operations/use-action";

type T = ReturnType<typeof useTranslations<"Risks">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

/** Risk methodologies of the provider organisations the user manages. */
export function MethodologyLibrary({ methodologies, orgs }: { methodologies: Methodology[]; orgs: { id: string; name: string }[] }) {
  const t = useTranslations("Risks");
  return (
    <div className="flex flex-col gap-4">
      {orgs.length > 0 ? <NewMethodology orgs={orgs} /> : null}
      {methodologies.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="methodologies-empty">
          {t("methodologiesEmpty")}
        </p>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2" data-testid="methodology-list">
          {methodologies.map((m) => (
            <MethodologyCard key={m.id} m={m} orgName={orgs.find((o) => o.id === m.organization_id)?.name} />
          ))}
        </ul>
      )}
    </div>
  );
}

function NewMethodology({ orgs }: { orgs: { id: string; name: string }[] }) {
  const t = useTranslations("Risks");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [org, setOrg] = useState(orgs[0]?.id ?? "");
  const [name, setName] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  if (!open)
    return (
      <Button className="self-start" onClick={() => setOpen(true)} data-testid="methodology-new">
        <FilePlus2 aria-hidden /> {t("newMethodology")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newMethodology")}</CardTitle>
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
                const m = await apiFetch<Methodology>(`/organizations/${org}/risk-methodologies`, {
                  method: "POST",
                  locale,
                  body: { name: name.trim(), from_starter: true },
                });
                router.push(`/app/risk-methodologies/${m.id}`);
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
            <Field id="rm-org" label={t("organization")}>
              <Select value={org} onChange={(e) => setOrg(e.target.value)}>
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          ) : null}
          <Field id="rm-name" label={t("methodologyName")} error={fields.name}>
            <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={200} data-testid="methodology-name" />
          </Field>
          <p className="text-xs text-muted-foreground sm:col-span-2">{t("starterNote")}</p>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="methodology-create">
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("createMethodology")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function MethodologyCard({ m, orgName }: { m: Methodology; orgName?: string }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as "ro" | "en";
  const format = useFormatter();
  const { busy, error, run } = useAction();
  return (
    <li className="rounded-lg border bg-card p-4" data-testid={`methodology-${m.name}`}>
      <div className="flex items-start justify-between gap-2">
        <Link href={`/app/risk-methodologies/${m.id}`} className="font-medium break-words hover:underline">
          {m.name}
        </Link>
        {m.archived ? <Badge variant="neutral">{t("archived")}</Badge> : null}
      </div>
      <p className="text-xs text-muted-foreground">
        {orgName ? <>{orgName} · </> : null}
        {format.dateTime(new Date(m.created_at), { dateStyle: "medium" })}
      </p>
      <ul className="mt-2 flex flex-col gap-1 text-sm">
        {m.versions.map((v) => (
          <li key={v.id} className="flex flex-wrap items-center gap-2">
            <Link href={`/app/risk-methodologies/${m.id}?v=${v.id}`} className="hover:underline">
              v{v.number} · {localized(v.title, locale)}
            </Link>
            <Badge variant={v.status === "PUBLISHED" ? "success" : v.status === "RETIRED" ? "neutral" : "warning"}>
              {tk(t, `versionStatuses.${v.status}`)}
            </Badge>
          </li>
        ))}
      </ul>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {!m.archived ? (
        <Button
          size="sm"
          variant="ghost"
          className="mt-2"
          disabled={busy !== null}
          onClick={() => {
            if (!window.confirm(t("archiveConfirm"))) return;
            void run("archive", () => apiFetch(`/risk-methodologies/${m.id}/archive`, { method: "POST", locale }));
          }}
        >
          <Archive aria-hidden /> {t("archive")}
        </Button>
      ) : null}
    </li>
  );
}
