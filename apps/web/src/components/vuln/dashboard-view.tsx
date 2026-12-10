import { useFormatter, useTranslations } from "next-intl";
import { tx } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FreshnessBadge } from "./badges";
import { RISK_LEVELS, VULN_STATUSES, type FeedStatus, type VulnDashboard } from "@/lib/vuln";

/** Feed provenance: one row per source with its freshness and last run outcome. */
export function FeedStatusList({ feeds }: { feeds: FeedStatus[] }) {
  const t = useTranslations("Vuln");
  const format = useFormatter();
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" }) : "—");
  return (
    <ul className="grid gap-3 sm:grid-cols-3" data-testid="feed-status">
      {feeds.map((f) => (
        <li key={f.source} className="flex flex-col gap-1 rounded-md border p-3 text-sm" data-testid={`feed-${f.source}`}>
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium">{t(`feed.${f.source}`)}</span>
            <FreshnessBadge value={f.freshness} />
          </div>
          <span className="text-xs text-muted-foreground">
            {t("lastSuccess")}: {when(f.last_success_at)}
            {f.dataset_version ? ` · ${t("datasetVersion")}: ${f.dataset_version}` : ""}
          </span>
          <span className="text-xs text-muted-foreground">
            {t("lastRun")}: {f.last_run_status ? t(`syncStatus.${f.last_run_status}`) : "—"} · {when(f.last_run_at)}
            {f.last_error_code ? ` · ${f.last_error_code}` : ""}
          </span>
          {!f.scheduled_sync_enabled ? <span className="text-xs text-warning">{t("scheduledDisabled")}</span> : null}
        </li>
      ))}
    </ul>
  );
}

function Stat({ label, value, testId }: { label: string; value: number; testId?: string }) {
  return (
    <div className="flex flex-col gap-0.5 rounded-md border p-3" data-testid={testId}>
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="text-2xl font-semibold tabular-nums">{value}</span>
    </div>
  );
}

/**
 * Risk overview of ONE organisation (or one audit). The API refuses to mix organisations;
 * when data is incomplete the figures are labelled as provisional, with the reasons.
 */
export function DashboardView({ data }: { data: VulnDashboard }) {
  const t = useTranslations("Vuln");
  const statuses = VULN_STATUSES.filter((s) => (data.by_status[s] ?? 0) > 0);
  const levels = RISK_LEVELS.filter((l) => (data.by_risk_level[l] ?? 0) > 0);
  return (
    <div className="flex flex-col gap-4" data-testid="vuln-dashboard">
      {data.complete ? (
        <Alert variant="info">{t("dashboardComplete")}</Alert>
      ) : (
        <Alert variant="warning" data-testid="dashboard-incomplete">
          <p className="font-medium">{t("dashboardIncomplete")}</p>
          <ul className="mt-1 list-disc pl-5">
            {data.incomplete_reasons.map((r) => (
              <li key={r}>{tx(t, `incomplete.${r}`, r)}</li>
            ))}
          </ul>
        </Alert>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label={t("statMatches")} value={data.total_matches} testId="stat-matches" />
        <Stat label={t("statQueue")} value={data.review_queue} testId="stat-queue" />
        <Stat label={t("statKev")} value={data.kev_confirmed} testId="stat-kev" />
        <Stat label={t("statUnassessed")} value={data.unassessed_confirmed} />
        <Stat label={t("statNeedsReview")} value={data.needs_review} />
        <Stat label={t("statOverdue")} value={data.overdue_remediations} testId="stat-overdue" />
        <Stat label={t("statExceptions")} value={data.active_exceptions} />
        <Stat label={t("statExpiring")} value={data.expiring_exceptions_30d} />
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("byStatus")}</CardTitle>
          </CardHeader>
          <CardContent>
            {statuses.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noData")}</p>
            ) : (
              <table className="w-full text-sm">
                <tbody>
                  {statuses.map((s) => (
                    <tr key={s} className="border-b last:border-0">
                      <td className="py-1.5">{t(`status.${s}`)}</td>
                      <td className="py-1.5 text-right tabular-nums">{data.by_status[s]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("byRisk")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <p className="text-xs text-muted-foreground">{t("byRiskNote")}</p>
            {levels.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noData")}</p>
            ) : (
              <table className="w-full text-sm">
                <tbody>
                  {levels.map((l) => (
                    <tr key={l} className="border-b last:border-0">
                      <td className="py-1.5">{t(`riskLevel.${l}`)}</td>
                      <td className="py-1.5 text-right tabular-nums">{data.by_risk_level[l]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>
      </div>
      <FeedStatusList feeds={data.feeds} />
    </div>
  );
}
