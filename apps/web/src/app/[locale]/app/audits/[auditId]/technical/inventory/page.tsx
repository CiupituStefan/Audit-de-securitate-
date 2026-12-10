import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { InventoryCollection } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { AuditTechnicalNav } from "@/components/technical/technical-nav";
import { InventoryCollectionList } from "@/components/vuln/inventory-collections";
import { Alert } from "@/components/ui/alert";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/inventory">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("invPageTitle"), robots: { index: false } };
}

/**
 * Software inventory collections of one audit (Sprint 05.1). A collection is requested as a
 * technical task with the SOFTWARE_INVENTORY_READONLY profile (asset of type server, local
 * agent, additional approval) — the same gate as every other technical task.
 */
export default async function AuditInventoryPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/inventory">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Vuln");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const res = await load<InventoryCollection[]>(`/audits/${audit.id}/technical/inventory-collections`, locale);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("invPageTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("invPageSubtitle")}</p>
      </div>
      <AuditTechnicalNav auditId={audit.id} showEvidence={isProvider} />
      <Alert variant="info">{isProvider ? t("invRequestHowTo") : t("invClientNote")}</Alert>
      {res.ok ? <InventoryCollectionList items={res.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
