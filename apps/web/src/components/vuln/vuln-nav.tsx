"use client";

import { useTranslations } from "next-intl";
import { Link, usePathname } from "@/i18n/navigation";
import { cn } from "@/lib/utils";

function NavLinks({ items, label }: { items: { href: string; label: string; exact?: boolean }[]; label: string }) {
  const pathname = usePathname();
  return (
    <nav aria-label={label} className="flex flex-wrap gap-2">
      {items.map((item) => {
        const active = item.exact ? pathname === item.href : pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "rounded-md border px-3 py-1.5 text-sm font-medium transition-colors",
              active ? "border-primary bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}

/** Sub-navigation inside an audit's vulnerabilities tab. */
export function AuditVulnNav({ auditId, isProvider }: { auditId: string; isProvider: boolean }) {
  const t = useTranslations("Vuln");
  const base = `/app/audits/${auditId}/vulnerabilities`;
  return (
    <NavLinks
      label={t("sections")}
      items={[
        { href: base, label: t("matchesTitle"), exact: true },
        ...(isProvider ? [{ href: `${base}/queue`, label: t("queueTitle") }] : []),
        { href: `${base}/exceptions`, label: t("exceptionsTitle") },
      ]}
    />
  );
}

/** Sub-navigation of the cross-audit vulnerability pages. */
export function VulnNav({ isPlatformAdmin = false }: { isPlatformAdmin?: boolean }) {
  const t = useTranslations("Vuln");
  return (
    <NavLinks
      label={t("sections")}
      items={[
        { href: "/app/vulnerabilities", label: t("intelTitle"), exact: true },
        { href: "/app/vulnerabilities/dashboard", label: t("dashboardTitle") },
        { href: "/app/vulnerabilities/risk-validation", label: t("rvTitle") },
        ...(isPlatformAdmin ? [{ href: "/app/vulnerabilities/epss-import", label: t("epssImportTitle") }] : []),
      ]}
    />
  );
}
