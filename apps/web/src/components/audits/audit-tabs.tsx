"use client";

import { useTranslations } from "next-intl";
import { Link, usePathname } from "@/i18n/navigation";
import { cn } from "@/lib/utils";

const TABS = [
  { key: "overview", suffix: "" },
  { key: "scope", suffix: "/scope" },
  { key: "authorizations", suffix: "/authorizations" },
  { key: "assets", suffix: "/assets" },
  { key: "team", suffix: "/team" },
  { key: "operations", suffix: "/operations" },
  { key: "technical", suffix: "/technical" },
  { key: "vulnerabilities", suffix: "/vulnerabilities" },
  { key: "contestations", suffix: "/contestations" },
  { key: "risks", suffix: "/risks" },
  { key: "documents", suffix: "/documents" },
  { key: "reports", suffix: "/reports" },
] as const;

export function AuditTabs({ auditId }: { auditId: string }) {
  const t = useTranslations("AuditDetail");
  const pathname = usePathname();
  const base = `/app/audits/${auditId}`;
  return (
    <nav aria-label={t("tabsLabel")} className="-mb-px flex gap-1 overflow-x-auto border-b">
      {TABS.map((tab) => {
        const href = `${base}${tab.suffix}`;
        const active = pathname === href || ((tab.key === "technical" || tab.key === "vulnerabilities" || tab.key === "contestations" || tab.key === "reports") && pathname.startsWith(`${href}/`));
        return (
          <Link
            key={tab.key}
            href={href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors",
              active ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {t(`tabs.${tab.key}`)}
          </Link>
        );
      })}
    </nav>
  );
}
