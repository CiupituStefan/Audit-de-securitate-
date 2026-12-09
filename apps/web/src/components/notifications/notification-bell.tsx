"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Bell } from "lucide-react";
import { Link, usePathname } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";

/** Unread notification counter (real data from the API, refreshed every minute). */
export function NotificationBell() {
  const t = useTranslations("Notifications");
  const locale = useLocale();
  const pathname = usePathname();
  const [unread, setUnread] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = () =>
      apiFetch<{ unread: number }>("/notifications/unread-count", { locale })
        .then((r) => !cancelled && setUnread(r.unread))
        .catch(() => !cancelled && setUnread(null));
    void load();
    const timer = window.setInterval(load, 60_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [locale, pathname]);

  const label = unread ? t("bellUnread", { count: unread }) : t("bell");
  return (
    <Link
      href="/app/notifications"
      aria-label={label}
      title={label}
      data-testid="notification-bell"
      className="relative inline-flex size-9 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
    >
      <Bell aria-hidden className="size-5" />
      {unread ? (
        <span
          data-testid="notification-count"
          className="absolute -right-0.5 -top-0.5 min-w-4 rounded-full bg-destructive px-1 text-center text-[10px] font-semibold leading-4 text-white"
        >
          {unread > 99 ? "99+" : unread}
        </span>
      ) : null}
    </Link>
  );
}
