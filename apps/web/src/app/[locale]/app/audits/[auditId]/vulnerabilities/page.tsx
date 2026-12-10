import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Search } from "lucide-react";
import { load, loadAudit } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import type { Page } from "@/lib/types";
import { MATCH_CLASSES, VULN_STATUSES, type MatchSummary, type VulnDashboard } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { Pagination } from "@/components/audits/pagination";
import { DashboardView } from "@/components/vuln/dashboard-view";
import { CorrelateAction } from "@/components/vuln/match-actions";
import { MatchTable } from "@/components/vuln/match-table";
import { AuditVulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

const PAGE_SIZE = 50;
const SORTS = ["cvss", "epss", "matched", "cve"] as const;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("matchesTitle"), robots: { index: false } };
}

function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export default async function AuditVulnerabilitiesPage({ params, searchParams }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Vuln");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const filters = {
    status: VULN_STATUSES.find((s) => s === one(sp.status)),
    match_class: MATCH_CLASSES.find((c) => c === one(sp.match_class)),
    kev: one(sp.kev) === "true" ? "true" : undefined,
    needs_review: one(sp.needs_review) === "true" ? "true" : undefined,
    q: one(sp.q)?.slice(0, 100) || undefined,
    sort: SORTS.find((s) => s === one(sp.sort)),
  };
  const page = Math.max(1, Number.parseInt(one(sp.page) ?? "1", 10) || 1);
  const base = `/audits/${audit.id}/vulnerabilities`;
  const [listRes, dashRes] = await Promise.all([
    load<Page<MatchSummary>>(`${base}${buildQuery({ ...filters, page, page_size: PAGE_SIZE })}`, locale),
    load<VulnDashboard>(`${base}/dashboard`, locale),
  ]);
  const canReview = isProvider && audit.permissions.review_findings;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("matchesTitle")}</h2>
        <p className="text-sm text-muted-foreground">{isProvider ? t("matchesSubtitle") : t("clientMatchesSubtitle")}</p>
      </div>
      <AuditVulnNav auditId={audit.id} isProvider={isProvider} />
      <Alert variant="info">{t("noAutoConfirm")}</Alert>
      {canReview ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("correlateTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <p className="text-xs text-muted-foreground">{t("correlateHelp")}</p>
            <CorrelateAction auditId={audit.id} />
          </CardContent>
        </Card>
      ) : null}
      {dashRes.ok ? <DashboardView data={dashRes.data} /> : null}
      <form method="get" className="grid gap-3 rounded-md border p-3 sm:grid-cols-6" role="search">
        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label htmlFor="mq">{t("searchMatches")}</Label>
          <Input id="mq" name="q" defaultValue={filters.q ?? ""} maxLength={100} />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="mstatus">{t("statusLabel")}</Label>
          <Select id="mstatus" name="status" defaultValue={filters.status ?? ""}>
            <option value="">{t("all")}</option>
            {VULN_STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(`status.${s}`)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="mclass">{t("matchClassLabel")}</Label>
          <Select id="mclass" name="match_class" defaultValue={filters.match_class ?? ""}>
            <option value="">{t("all")}</option>
            {MATCH_CLASSES.filter((c) => c !== "NOT_AFFECTED").map((c) => (
              <option key={c} value={c}>
                {t(`matchClass.${c}`)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="mkev">{t("kevFilter")}</Label>
          <Select id="mkev" name="kev" defaultValue={filters.kev ?? ""}>
            <option value="">{t("all")}</option>
            <option value="true">{t("kevOnly")}</option>
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="msort">{t("sort")}</Label>
          <Select id="msort" name="sort" defaultValue={filters.sort ?? "cvss"}>
            {SORTS.map((s) => (
              <option key={s} value={s}>
                {t(`matchSort.${s}`)}
              </option>
            ))}
          </Select>
        </div>
        <div className="sm:col-span-6">
          <Button type="submit" size="sm">
            <Search aria-hidden />
            {t("filter")}
          </Button>
        </div>
      </form>
      {!listRes.ok ? (
        <Alert variant="error">{listRes.status === 403 ? t("forbidden") : t("loadError")}</Alert>
      ) : listRes.data.items.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="matches-empty">
          {isProvider ? t("noMatches") : t("noClientMatches")}
        </p>
      ) : (
        <>
          <MatchTable items={listRes.data.items} auditId={audit.id} />
          <Pagination basePath={`/app/audits/${audit.id}/vulnerabilities`} params={filters} page={page} pageSize={PAGE_SIZE} total={listRes.data.total} />
        </>
      )}
    </div>
  );
}
