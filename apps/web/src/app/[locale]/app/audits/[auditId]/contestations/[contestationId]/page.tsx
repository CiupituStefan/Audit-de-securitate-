import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import type { ContestationDetail as Detail } from "@/lib/contestation";
import { UUID_RE } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { ContestationDetail } from "@/components/contestations/contestation-detail";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/contestations/[contestationId]">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Contestations" });
  return { title: t("detailTitle"), robots: { index: false } };
}

export default async function ContestationPage({ params }: Props) {
  const { locale: raw, auditId, contestationId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!UUID_RE.test(contestationId)) notFound();
  const t = await getTranslations("Contestations");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const res = await load<Detail>(`/audits/${audit.id}/contestations/${contestationId}`, locale);
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <Link href={`/app/audits/${audit.id}/contestations`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("back")}
      </Link>
      <ContestationDetail
        auditId={audit.id}
        c={res.data}
        clientView={audit.viewer_side === "client"}
        canUseLibrary={!!audit.permissions.manage_documents}
        today={new Date().toISOString().slice(0, 10)}
      />
    </div>
  );
}
