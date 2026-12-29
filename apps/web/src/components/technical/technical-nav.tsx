"use client";

import { useTranslations } from "next-intl";
import { Link, usePathname } from "@/i18n/navigation";
import { cn } from "@/lib/utils";

/** Sub-navigation of the technical audit section (cross-audit pages). */
export function TechnicalNav({ isPlatformAdmin }: { isPlatformAdmin: boolean }) {
  const t = useTranslations("Technical");
  const pathname = usePathname();
  const items = [
    { href: "/app/technical", label: t("dashboardTitle"), exact: true },
    { href: "/app/technical/profiles", label: t("linkProfiles") },
    ...(isPlatformAdmin ? [{ href: "/app/technical/cloud", label: t("linkCloud") }] : []),
    { href: "/app/technical/agents", label: t("linkAgents") },
    { href: "/app/technical/history", label: t("linkHistory") },
  ] as const;
  return (
    <nav aria-label={t("sections")} className="-mb-px flex gap-1 overflow-x-auto border-b">
      {items.map((item) => {
        const active = "exact" in item ? pathname === item.href : pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors",
              active ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}

/** Sub-navigation inside an audit's technical tab. */
/* `showEvidence`: the audit team's side, which also has the problems of earlier audits. */
export function AuditTechnicalNav({ auditId, showEvidence }: { auditId: string; showEvidence: boolean }) {
  const t = useTranslations("Technical");
  const tf = useTranslations("ClientFixes");
  const pathname = usePathname();
  const base = `/app/audits/${auditId}/technical`;
  const items = [
    { href: base, label: t("tasks") },
    ...(showEvidence ? [{ href: `${base}/evidence`, label: t("evidenceTitle") }] : []),
    { href: `${base}/findings`, label: t("findingsTitle") },
    ...(showEvidence ? [{ href: `${base}/earlier`, label: tf("earlierNav") }] : []),
    { href: `${base}/inventory`, label: t("inventoryTitle") },
  ];
  return (
    <nav aria-label={t("sections")} className="flex flex-wrap gap-2">
      {items.map((item) => {
        const active = pathname === item.href || (item.href === base && pathname.startsWith(`${base}/tasks/`));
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
