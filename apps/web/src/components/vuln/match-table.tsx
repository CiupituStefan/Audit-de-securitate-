import { useFormatter, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { Badge } from "@/components/ui/badge";
import { CvssValue, EpssValue, ExceptionStatusBadge, KevBadge, MatchClassBadge, RiskLevelBadge, VulnStatusBadge } from "./badges";
import { ContestedBadge } from "@/components/contestations/contest-item";
import type { MatchSummary } from "@/lib/vuln";

/** CVE–asset correlations. Every row keeps the classification separate from the auditor's status. */
export function MatchTable({ items, auditId }: { items: MatchSummary[]; auditId: string }) {
  const t = useTranslations("Vuln");
  const format = useFormatter();
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-sm" data-testid="match-table">
        <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
          <tr>
            <th className="px-3 py-2">{t("cve")}</th>
            <th className="px-3 py-2">{t("asset")}</th>
            <th className="px-3 py-2">{t("productVersion")}</th>
            <th className="px-3 py-2">{t("matchClassLabel")}</th>
            <th className="px-3 py-2">{t("statusLabel")}</th>
            <th className="px-3 py-2">{t("cvss")}</th>
            <th className="px-3 py-2">{t("epss")}</th>
            <th className="px-3 py-2">{t("riskLabel")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((m) => (
            <tr key={m.id} className="border-t align-top" data-testid={`match-${m.cve_id}`}>
              <td className="px-3 py-2 whitespace-nowrap">
                <Link href={`/app/audits/${auditId}/vulnerabilities/${m.id}`} className="font-mono text-primary hover:underline">
                  {m.cve_id}
                </Link>
                <div className="mt-1 flex flex-wrap gap-1">
                  <KevBadge listed={m.kev_listed} />
                  {m.needs_review ? <Badge variant="warning">{t("needsReview")}</Badge> : null}
                  <ContestedBadge auditId={auditId} id={m.contestation_id} label={m.contestation_label} />
                  {m.exception_status ? <ExceptionStatusBadge status={m.exception_status} /> : null}
                </div>
              </td>
              <td className="px-3 py-2">{m.asset_name}</td>
              <td className="px-3 py-2">
                {m.product} <span className="font-mono">{m.version ?? t("versionUnknown")}</span>
                <div className="text-xs text-muted-foreground">
                  {t(`source.${m.version_source}`)} · {format.dateTime(new Date(m.matched_at), { dateStyle: "short" })}
                </div>
              </td>
              <td className="px-3 py-2">
                <MatchClassBadge value={m.match_class} />
              </td>
              <td className="px-3 py-2">
                <VulnStatusBadge status={m.status} />
              </td>
              <td className="px-3 py-2 whitespace-nowrap">
                <CvssValue score={m.cvss_base_score} version={m.cvss_version} />
              </td>
              <td className="px-3 py-2 whitespace-nowrap">
                <EpssValue score={m.epss_score} />
              </td>
              <td className="px-3 py-2 whitespace-nowrap">
                <RiskLevelBadge level={m.risk_level} />
                {m.risk_score ? <span className="ml-1 font-mono text-xs">{Number(m.risk_score).toFixed(1)}</span> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
