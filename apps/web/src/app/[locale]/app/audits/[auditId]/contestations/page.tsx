import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { Contestation } from "@/lib/contestation";
import { AuditHeader } from "@/components/audits/audit-header";
import { ContestationList } from "@/components/contestations/contestation-list";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/contestations">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Contestations" });
  return { title: t("title"), robots: { index: false } };
}

export default async function ContestationsPage({ params }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Contestations");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const clientView = audit.viewer_side === "client";
  const res = await load<Contestation[]>(`/audits/${audit.id}/contestations`, locale);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{clientView ? t("subtitleClient") : t("subtitle")}</p>
      </div>
      {res.ok ? <ContestationList auditId={audit.id} items={res.data} clientView={clientView} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
