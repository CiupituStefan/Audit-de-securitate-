"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { ApiError, apiFetch } from "@/lib/api";
import { REMOVAL_VARIANT, type Removal } from "@/lib/people";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

/** The state of a request, for the person and for whoever asked; it can be stopped until its day. */
export function RemovalState({ removal, cancelPath, onChange }: { removal: Removal; cancelPath: string; onChange: (r: Removal) => void }) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "long" });

  async function cancel() {
    setBusy(true);
    setError(null);
    try {
      onChange(await apiFetch<Removal>(cancelPath, { method: "POST", locale }));
    } catch (err) {
      setError(err instanceof ApiError && err.status ? err.message : tc("retry"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col items-start gap-2 text-sm" data-testid="removal-state">
      <p className="flex flex-wrap items-center gap-2">
        <Badge variant={REMOVAL_VARIANT[removal.status]}>{t(`statuses.${removal.status}`)}</Badge>
        <span>{t("askedOn", { date: day(removal.requested_at) })}</span>
      </p>
      <p>{removal.status === "SCHEDULED" && removal.execute_after ? t("scheduledFor", { date: day(removal.execute_after) }) : t(`statusHelp.${removal.status}`)}</p>
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
      {removal.can_cancel ? (
        <Button size="sm" variant="outline" disabled={busy} onClick={cancel}>
          {t("stopRemoval")}
        </Button>
      ) : null}
    </div>
  );
}
