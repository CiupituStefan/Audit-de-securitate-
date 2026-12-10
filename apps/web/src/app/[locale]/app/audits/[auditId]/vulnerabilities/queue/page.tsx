import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import type { Page } from "@/lib/types";
import type { MatchSummary } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { Pagination } from "@/components/audits/pagination";
import { MatchTable } from "@/components/vuln/match-table";
import { AuditVulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";

const PAGE_SIZE = 50;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/queue">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("queueTitle"), robots: { index: false } };
}

export default async function ReviewQueuePage({ params, searchParams }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/queue">) {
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
  if (audit.viewer_side === "client") notFound();
  const page = Math.max(1, Number.parseInt((Array.isArray(sp.page) ? sp.page[0] : sp.page) ?? "1", 10) || 1);
  const res = await load<Page<MatchSummary>>(`/audits/${audit.id}/vulnerabilities/queue${buildQuery({ page, page_size: PAGE_SIZE })}`, locale);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("queueTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("queueSubtitle")}</p>
      </div>
      <AuditVulnNav auditId={audit.id} isProvider />
      {!res.ok ? (
        <Alert variant="error">{res.status === 403 ? t("forbidden") : t("loadError")}</Alert>
      ) : res.data.items.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="queue-empty">
          {t("queueEmpty")}
        </p>
      ) : (
        <>
          <MatchTable items={res.data.items} auditId={audit.id} />
          <Pagination basePath={`/app/audits/${audit.id}/vulnerabilities/queue`} params={{}} page={page} pageSize={PAGE_SIZE} total={res.data.total} />
        </>
      )}
    </div>
  );
}
