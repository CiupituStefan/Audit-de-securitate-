import { useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { OPS_TABS, type OpsTab } from "@/lib/operations";
import { cn } from "@/lib/utils";

export function OpsTabs({ auditId, active }: { auditId: string; active: OpsTab }) {
  const t = useTranslations("Operations");
  return (
    <nav aria-label={t("tabsLabel")} className="flex flex-wrap gap-2">
      {OPS_TABS.map((tab) => (
        <Link
          key={tab}
          href={`/app/audits/${auditId}/operations?tab=${tab}`}
          aria-current={tab === active ? "page" : undefined}
          data-testid={`ops-tab-${tab}`}
          className={cn(
            "rounded-full border px-3 py-1 text-sm font-medium transition-colors",
            tab === active ? "border-primary bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {t(`tabs.${tab}` as Parameters<typeof t>[0])}
        </Link>
      ))}
    </nav>
  );
}
