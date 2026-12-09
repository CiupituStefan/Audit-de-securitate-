import { getFormatter, getTranslations } from "next-intl/server";
import { cn } from "@/lib/utils";
import type { DashboardSummary } from "@/lib/types";

export async function KpiGrid({ summary }: { summary: DashboardSummary }) {
  const t = await getTranslations("Dashboard");
  const format = await getFormatter();
  const tiles = [
    { key: "members", value: summary.member_count, tone: "neutral" },
    { key: "membersWithoutMfa", value: summary.members_without_mfa, tone: summary.members_without_mfa > 0 ? "warning" : "neutral" },
    { key: "events24h", value: summary.security_events_24h, tone: "neutral" },
    { key: "failedLogins24h", value: summary.failed_logins_24h, tone: summary.failed_logins_24h > 0 ? "danger" : "neutral" },
  ] as const;
  return (
    <section aria-label={t("kpiSource")}>
      <dl className="grid gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-2 xl:grid-cols-4">
        {tiles.map((tile) => (
          <div key={tile.key} className="flex flex-col gap-2 bg-card p-5">
            <dt className="text-sm text-muted-foreground">{t(`kpis.${tile.key}`)}</dt>
            <dd
              data-testid={`kpi-${tile.key}`}
              className={cn(
                "text-3xl font-semibold tabular-nums tracking-tight",
                tile.tone === "warning" && "text-warning",
                tile.tone === "danger" && "text-destructive",
              )}
            >
              {format.number(tile.value)}
            </dd>
          </div>
        ))}
      </dl>
      <p className="mt-2 text-xs text-muted-foreground">{t("kpiSource")}</p>
    </section>
  );
}
