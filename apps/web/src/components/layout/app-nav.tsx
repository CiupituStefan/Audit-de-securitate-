"use client";

import { useTranslations } from "next-intl";
import { LayoutDashboard, Settings, Users } from "lucide-react";
import { Link, usePathname } from "@/i18n/navigation";
import { cn } from "@/lib/utils";

export interface NavItem {
  href: "/app/auditor" | "/app/client" | "/app/settings";
  label: "auditorDashboard" | "clientPortal" | "settings";
}

const ICONS = { auditorDashboard: LayoutDashboard, clientPortal: Users, settings: Settings } as const;

export function AppNav({ items }: { items: NavItem[] }) {
  const t = useTranslations("Nav");
  const pathname = usePathname();
  return (
    <nav aria-label={t("dashboard")} className="flex gap-1 md:flex-col">
      {items.map((item) => {
        const Icon = ICONS[item.label];
        const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors",
              active ? "bg-white/10 text-white" : "text-ink-muted hover:bg-white/5 hover:text-white",
            )}
          >
            <Icon aria-hidden className="size-4" />
            <span>{t(item.label)}</span>
          </Link>
        );
      })}
    </nav>
  );
}
