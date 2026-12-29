"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Download, Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { EXPORT_VARIANT, errorKey, working, type DataExport, type DataExports } from "@/lib/data-export";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

const POLL_MS = 3000;

function useSize() {
  const format = useFormatter();
  return (bytes: number) =>
    bytes < 1024 * 1024
      ? format.number(Math.max(1, Math.ceil(bytes / 1024)), { style: "unit", unit: "kilobyte" })
      : format.number(bytes / 1024 / 1024, { style: "unit", unit: "megabyte", maximumFractionDigits: 1 });
}

export function DataExportView({ orgId, initial, hasPassword }: { orgId: string; initial: DataExports; hasPassword: boolean }) {
  const t = useTranslations("DataExport");
  const locale = useLocale();
  const format = useFormatter();
  const [data, setData] = useState(initial);
  const base = `/organizations/${orgId}/data-export`;
  const [newest, ...older] = data.exports;
  const current = newest && (working(newest) || newest.status === "READY" || newest.status === "FAILED") ? newest : undefined;
  // A failed or running attempt does not take away the copy that is still there.
  const ready = data.exports.find((e) => e.status === "READY");
  const past = data.exports.filter((e) => e !== current && e !== ready);
  const active = data.exports.some(working);

  async function reload() {
    setData(await apiFetch<DataExports>(base, { locale }));
  }

  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => {
      // A failed poll changes nothing: the next one tries again.
      apiFetch<DataExports>(base, { locale }).then(setData, () => undefined);
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [active, base, locale]);

  return (
    <div className="flex flex-col gap-6">
      {data.access_ends_on ? (
        <Alert variant="warning" data-testid="access-ends">
          {t("accessEnds", { date: format.dateTime(new Date(data.access_ends_on), { dateStyle: "long", timeZone: "UTC" }) })}
        </Alert>
      ) : null}
      {current && current !== ready ? <Attempt e={current} base={base} reload={reload} /> : null}
      {ready ? <Ready e={ready} base={base} reload={reload} /> : null}
      <Ask base={base} busy={active} replaces={Boolean(ready)} hasPassword={hasPassword} keptDays={data.kept_days} reload={reload} />
      <Card>
        <CardHeader>
          <CardTitle>{t("contentsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <p>{t("contentsIn")}</p>
          <p>{t("contentsOut")}</p>
          <p>{t("contentsForm")}</p>
          <p className="font-medium">{t("yours", { days: data.kept_days })}</p>
        </CardContent>
      </Card>
      {past.length > 0 && (older.length > 0 || !current) ? (
        <Card data-testid="export-history">
          <CardHeader>
            <CardTitle>{t("historyTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col divide-y">
              {past.map((e) => (
                <li key={e.id} className="flex flex-col gap-2 py-3 text-sm">
                  <Summary e={e} />
                  {e.status === "FAILED" ? <p>{t(`failures.${errorKey(e.error_code)}`)}</p> : null}
                  <Events e={e} />
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function Summary({ e }: { e: DataExport }) {
  const t = useTranslations("DataExport");
  const format = useFormatter();
  return (
    <p className="flex flex-wrap items-center gap-2">
      <Badge variant={EXPORT_VARIANT[e.status]}>{t(`statuses.${e.status}`)}</Badge>
      <span>
        {t("requestedBy", {
          name: e.requested_by?.full_name ?? "—",
          when: format.dateTime(new Date(e.requested_at), { dateStyle: "medium", timeStyle: "short" }),
        })}
      </span>
    </p>
  );
}

function Events({ e }: { e: DataExport }) {
  const t = useTranslations("DataExport");
  const format = useFormatter();
  return (
    <details className="text-xs">
      <summary className="w-fit cursor-pointer text-primary">{t("steps")}</summary>
      <ol className="mt-2 flex flex-col gap-1">
        {e.events.map((x, i) => (
          <li key={i}>
            <span className="text-muted-foreground">{format.dateTime(new Date(x.occurred_at), { dateStyle: "medium", timeStyle: "medium" })}</span>{" "}
            {x.kind === "downloaded" ? t("events.downloaded", { part: x.part ?? 1 }) : t(`events.${x.kind}`)}
            {x.actor ? ` · ${x.actor.full_name}` : ""}
          </li>
        ))}
      </ol>
    </details>
  );
}

/** What is being prepared, or why the last attempt failed. */
function Attempt({ e, base, reload }: { e: DataExport; base: string; reload: () => Promise<void> }) {
  const t = useTranslations("DataExport");
  const busy = working(e);
  return (
    <Card data-testid="export-attempt">
      <CardHeader>
        <CardTitle>{busy ? t("preparingTitle") : t("failedTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <Summary e={e} />
        {busy ? (
          <>
            <div className="flex items-center gap-3">
              <progress max={100} value={e.progress} aria-label={t("preparingTitle")} className="h-2 w-full max-w-sm" />
              <span className="tabular-nums">{t("percent", { value: e.progress })}</span>
            </div>
            <p className="text-muted-foreground">{t("preparingHelp")}</p>
            <Remove e={e} base={base} reload={reload} label={t("stop")} question={t("stopConfirm")} />
          </>
        ) : (
          <Alert variant="error">{t(`failures.${errorKey(e.error_code)}`)}</Alert>
        )}
        <Events e={e} />
      </CardContent>
    </Card>
  );
}

function Ready({ e, base, reload }: { e: DataExport; base: string; reload: () => Promise<void> }) {
  const t = useTranslations("DataExport");
  const format = useFormatter();
  const size = useSize();
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "long", timeStyle: "short" }) : "—");
  return (
    <Card data-testid="export-ready">
      <CardHeader>
        <CardTitle>{t("readyTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        <Summary e={e} />
        <p>{t("asOf", { when: when(e.snapshot_at) })}</p>
        <p className="font-medium">{t("until", { when: when(e.expires_at) })}</p>
        <p>
          {t("figures", { records: e.records ?? 0, files: e.files_included ?? 0 })}{" "}
          {e.files_left_out ? t("leftOut", { count: e.files_left_out }) : t("nothingLeftOut")}
        </p>
        <ul className="flex flex-col gap-3">
          {e.parts.map((p) => (
            <li key={p.number} className="flex flex-col gap-1">
              <a className="inline-flex w-fit items-center gap-2 font-medium text-primary underline underline-offset-4" href={`/api/v1${base}/${e.id}/parts/${p.number}`} data-testid="export-part">
                <Download aria-hidden className="size-4" />
                {e.parts.length === 1 ? t("download", { size: size(p.size_bytes) }) : t("downloadPart", { number: p.number, total: e.parts.length, size: size(p.size_bytes) })}
              </a>
              <span className="text-xs text-muted-foreground">
                SHA-256: <code className="break-all">{p.sha256}</code>
              </span>
            </li>
          ))}
        </ul>
        {e.parts.length > 1 ? <p className="text-muted-foreground">{t("partsHelp")}</p> : null}
        <Remove e={e} base={base} reload={reload} label={t("remove")} question={t("removeConfirm")} />
        <Events e={e} />
      </CardContent>
    </Card>
  );
}

function Remove({ e, base, reload, label, question }: { e: DataExport; base: string; reload: () => Promise<void>; label: string; question: string }) {
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function remove() {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`${base}/${e.id}`, { method: "DELETE", locale });
      await reload();
    } catch (err) {
      setError(err instanceof ApiError && err.status ? err.message : tc("retry"));
      setBusy(false);
    }
  }

  if (!asking) {
    return (
      <Button size="sm" variant="outline" className="w-fit" onClick={() => setAsking(true)}>
        {label}
      </Button>
    );
  }
  return (
    <div role="group" aria-label={label} className="flex max-w-md flex-col gap-2 rounded-md border p-3">
      <p>{question}</p>
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
      <div className="flex gap-2">
        <Button size="sm" variant="destructive" disabled={busy} onClick={remove}>
          {label}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </div>
  );
}

function Ask({
  base,
  busy: active,
  replaces,
  hasPassword,
  keptDays,
  reload,
}: {
  base: string;
  busy: boolean;
  replaces: boolean;
  hasPassword: boolean;
  keptDays: number;
  reload: () => Promise<void>;
}) {
  const t = useTranslations("DataExport");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [lang, setLang] = useState(locale);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(base, { method: "POST", locale, body: { password: hasPassword ? password : null, code: code.replace(/\s/g, ""), lang } });
      await reload();
    } catch (err) {
      setError(err instanceof ApiError && err.status ? err.message : tc("retry"));
    } finally {
      // Neither stays on the page: the code is spent, whatever the answer.
      setPassword("");
      setCode("");
      setBusy(false);
    }
  }

  return (
    <Card data-testid="export-ask">
      <CardHeader>
        <CardTitle>{t("askTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        <p>{t("askHelp", { days: keptDays })}</p>
        {active ? (
          <p className="text-muted-foreground">{t("askBusy")}</p>
        ) : (
          <form
            method="post"
            className="flex max-w-sm flex-col gap-4"
            onSubmit={(ev) => {
              ev.preventDefault();
              void submit();
            }}
          >
            {replaces ? <p>{t("askReplaces")}</p> : null}
            <Field id="export-lang" label={t("lang")} help={t("langHelp")}>
              <Select value={lang} onChange={(ev) => setLang(ev.target.value as typeof lang)}>
                <option value="ro">Română</option>
                <option value="en">English</option>
              </Select>
            </Field>
            {hasPassword ? (
              <Field id="export-password" label={t("password")}>
                <Input type="password" autoComplete="current-password" required value={password} onChange={(ev) => setPassword(ev.target.value)} />
              </Field>
            ) : null}
            <Field id="export-code" label={t("code")} help={t("codeHelp")}>
              <Input inputMode="numeric" autoComplete="one-time-code" required minLength={6} maxLength={8} value={code} onChange={(ev) => setCode(ev.target.value)} />
            </Field>
            {error ? (
              <p role="alert" className="text-destructive">
                {error}
              </p>
            ) : null}
            <Button type="submit" className="w-fit" disabled={busy || !code || (hasPassword && !password)}>
              {busy ? <Loader2 aria-hidden className="animate-spin" /> : null}
              {t("ask")}
            </Button>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
