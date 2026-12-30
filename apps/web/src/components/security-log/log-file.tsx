"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { ConfirmForm } from "@/components/people/identity";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { ApiError, apiDownload } from "@/lib/api";
import { fileRequest, type LogFilter } from "@/lib/security-log";

const MONTH = 30;

/** The log of a period as a file. The identity is confirmed again and the taking is recorded. */
export function LogFile({ path, filter, maxDays, hasPassword, today }: { path: string; filter: LogFilter; maxDays?: number; hasPassword: boolean; today: string }) {
  const t = useTranslations("SecurityLog");
  const locale = useLocale();
  const [open, setOpen] = useState(false);
  const [to, setTo] = useState(filter.to ?? today);
  const [from, setFrom] = useState(filter.from ?? new Date(Date.parse(filter.to ?? today) - MONTH * 86_400_000).toISOString().slice(0, 10));
  const [format, setFormat] = useState("csv");
  const [done, setDone] = useState<{ events: number; sum: string } | null>(null);
  const others = Boolean(filter.category || filter.outcome || filter.person || filter.audit || filter.organization);

  return (
    <Card data-testid="log-file">
      <CardHeader>
        <CardTitle>{t("file.title")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <p>{t("file.body")}</p>
        <p className="text-muted-foreground">{t("file.recorded")}</p>
        {!open ? (
          <Button type="button" size="sm" variant="outline" className="w-fit" onClick={() => setOpen(true)}>
            {t("file.prepare")}
          </Button>
        ) : (
          <>
            <div className="grid max-w-2xl gap-3 sm:grid-cols-3">
              <Field id="file-from" label={t("from")}>
                <Input type="date" required max={today} value={from} onChange={(e) => setFrom(e.target.value)} />
              </Field>
              <Field id="file-to" label={t("to")}>
                <Input type="date" required max={today} value={to} onChange={(e) => setTo(e.target.value)} />
              </Field>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="file-format">{t("file.format")}</Label>
                <Select id="file-format" value={format} onChange={(e) => setFormat(e.target.value)}>
                  <option value="csv">{t("file.csv")}</option>
                  <option value="jsonl">{t("file.jsonl")}</option>
                </Select>
              </div>
            </div>
            {maxDays ? <p className="text-xs text-muted-foreground">{t("file.longest", { days: maxDays })}</p> : null}
            {others ? <p className="text-xs text-muted-foreground">{t("file.filtered")}</p> : null}
            <ConfirmForm
              id="file"
              hasPassword={hasPassword}
              submit={t("file.download")}
              onCancel={() => setOpen(false)}
              onConfirm={async (proof) => {
                setDone(null);
                const body = fileRequest(filter, from, to, format);
                if (!body) throw new ApiError(422, "period", t("file.badPeriod"));
                const query = filter.organization ? `?organization_id=${filter.organization}` : "";
                const headers = await apiDownload(`${path}${query}`, { ...proof, ...body }, null, locale);
                setDone({ events: Number(headers.get("X-Log-Events")), sum: headers.get("X-Content-SHA256") ?? "" });
              }}
            />
          </>
        )}
        <div role="status">
          {done ? (
            <>
              <p>{t("file.done", { events: done.events })}</p>
              <p className="break-all font-mono text-xs">SHA-256: {done.sum}</p>
            </>
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}
