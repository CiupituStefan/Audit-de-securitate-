"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { CheckCheck, Loader2 } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { AppNotification } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

export function NotificationList({ items, unread }: { items: AppNotification[]; unread: number }) {
  const t = useTranslations("Notifications");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function markRead(id: string) {
    try {
      await apiFetch(`/notifications/${id}/read`, { method: "POST", locale });
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? <Alert variant="error">{error}</Alert> : null}
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">{t("unreadCount", { count: unread })}</p>
        <Button
          variant="outline"
          size="sm"
          disabled={busy || unread === 0}
          onClick={async () => {
            setBusy(true);
            try {
              await apiFetch("/notifications/read-all", { method: "POST", locale });
              router.refresh();
            } catch (err) {
              setError(err instanceof ApiError ? err.message : tc("retry"));
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : <CheckCheck aria-hidden />}
          {t("markAllRead")}
        </Button>
      </div>
      {items.length === 0 ? (
        <p className="rounded-md border p-6 text-center text-sm text-muted-foreground">{t("empty")}</p>
      ) : (
        <ul className="flex flex-col divide-y rounded-md border bg-card" data-testid="notification-list">
          {items.map((n) => (
            <li key={n.id} className={cn("flex flex-col gap-2 p-4 sm:flex-row sm:items-start sm:justify-between", !n.read_at && "bg-accent/40")}>
              <div className="min-w-0">
                <p className={cn("text-sm", !n.read_at && "font-medium")}>{n.text}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {t(`kinds.${n.kind}`)} · {format.dateTime(new Date(n.created_at), { dateStyle: "medium", timeStyle: "short" })}
                </p>
              </div>
              <div className="flex shrink-0 gap-2">
                {n.link && n.link.startsWith("/app/") ? (
                  <Link
                    href={n.link}
                    onClick={() => (n.read_at ? undefined : void markRead(n.id))}
                    className="text-sm font-medium text-primary hover:underline"
                  >
                    {t("open")}
                  </Link>
                ) : null}
                {!n.read_at ? (
                  <Button size="sm" variant="ghost" onClick={() => markRead(n.id)}>
                    {t("markRead")}
                  </Button>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
