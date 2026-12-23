"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { History, Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import type { HistoryEntry } from "@/lib/operations";
import { Button } from "@/components/ui/button";

/** Loads an append-only history on demand and lists it (oldest first). */
export function HistoryToggle({ path, label }: { path: string; label?: (entry: HistoryEntry) => string }) {
  const t = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<HistoryEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function toggle() {
    if (open) return setOpen(false);
    setOpen(true);
    setLoading(true);
    setError(null);
    try {
      setItems(await apiFetch<HistoryEntry[]>(path, { locale }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("loadError"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col gap-2">
      <Button type="button" size="sm" variant="ghost" className="self-start" onClick={toggle} aria-expanded={open}>
        <History aria-hidden /> {open ? t("hideHistory") : t("history")}
      </Button>
      {open ? (
        loading ? (
          <p className="flex items-center gap-2 text-xs text-muted-foreground" role="status">
            <Loader2 className="size-3 animate-spin" aria-hidden /> …
          </p>
        ) : error ? (
          <p className="text-xs text-destructive" role="alert">
            {error}
          </p>
        ) : items && items.length > 0 ? (
          <ol className="flex flex-col gap-1 border-l pl-3 text-xs" data-testid="history-list">
            {items.map((h) => (
              <li key={h.id}>
                <span className="font-medium">{label ? label(h) : h.action}</span>
                {h.from_status || h.to_status ? (
                  <span className="text-muted-foreground">
                    {" "}
                    {h.from_status ?? "—"} → {h.to_status ?? "—"}
                  </span>
                ) : null}
                <span className="text-muted-foreground">
                  {" · "}
                  {h.actor ? t("by", { name: h.actor.full_name }) : null} · {format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}
                </span>
                {h.note ? <p className="whitespace-pre-wrap break-words text-muted-foreground">{h.note}</p> : null}
              </li>
            ))}
          </ol>
        ) : (
          <p className="text-xs text-muted-foreground">{t("historyEmpty")}</p>
        )
      ) : null}
    </div>
  );
}
