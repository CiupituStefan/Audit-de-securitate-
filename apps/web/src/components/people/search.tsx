"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, Search } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { PeopleFound } from "@/lib/people";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/** People without an account, in the fields made for a name or an address. The words are sent
 * in the body, so that no address, history or access log keeps them. */
export function PeopleSearch({ path, links = true }: { path: string; links?: boolean }) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [q, setQ] = useState("");
  const [found, setFound] = useState<PeopleFound | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function search() {
    setBusy(true);
    setError(null);
    setFound(null);
    try {
      setFound(await apiFetch<PeopleFound>(path, { method: "POST", locale, body: { q: q.trim() } }));
    } catch (err) {
      setError(err instanceof ApiError && err.status ? (Object.values(err.fields)[0] ?? err.message) : tc("retry"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card data-testid="people-search">
      <CardHeader>
        <CardTitle>{t("searchTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        <p>{t("searchHelp")}</p>
        <form
          method="post"
          role="search"
          className="flex max-w-lg items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void search();
          }}
        >
          <div className="flex-1">
            <Field id="people-q" label={t("searchLabel")}>
              <Input required minLength={3} maxLength={100} autoComplete="off" value={q} onChange={(e) => setQ(e.target.value)} />
            </Field>
          </div>
          <Button type="submit" disabled={busy || q.trim().length < 3}>
            {busy ? <Loader2 aria-hidden className="animate-spin" /> : <Search aria-hidden />}
            {tc("search")}
          </Button>
        </form>
        {error ? (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        ) : null}
        <div aria-live="polite" className="flex flex-col gap-3">
          {found ? <p>{t("found", { count: found.items.length })}</p> : null}
          {found && found.items.length > 0 ? (
            <ul className="flex flex-col divide-y rounded-md border">
              {found.items.map((i) => (
                <li key={`${i.source}-${i.id}`} className="flex flex-col gap-1 px-3 py-2">
                  <span className="flex flex-wrap items-center gap-2">
                    {links ? (
                      <Link href={i.link} className="font-medium text-primary underline underline-offset-2">
                        {t(`sources.${i.source}`)}
                      </Link>
                    ) : (
                      <span className="font-medium">{t(`sources.${i.source}`)}</span>
                    )}
                    <Badge variant={i.changeable ? "info" : "neutral"}>{i.changeable ? t("changeable") : t("notChangeable")}</Badge>
                  </span>
                  <span className="break-words">{i.names.join(" · ")}</span>
                  <span className="text-xs text-muted-foreground">
                    {i.organization}
                    {i.audit ? ` · ${i.audit}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
          {found && found.more.length > 0 ? <p>{t("more")}</p> : null}
        </div>
      </CardContent>
    </Card>
  );
}
