import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import type { FrameworkDetail } from "@/lib/compliance";
import { FrameworkControls } from "@/components/compliance/framework-controls";
import { AuditHeader } from "@/components/audits/audit-header";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/reports/compliance/framework">;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("complianceTitle"), robots: { index: false } };
}

export default async function FrameworkPage({ params, searchParams }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const query = await searchParams;
  const t = await getTranslations("Compliance");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const audit = result.data;
  if (audit.viewer_side === "client") notFound();
  const list = one(query.list);
  const q = new URLSearchParams({ framework: one(query.framework), ...(list ? { list_id: list } : {}) });
  const res = await load<FrameworkDetail>(`/audits/${audit.id}/compliance/framework?${q}`, locale);
  if (!res.ok && (res.status === 404 || res.status === 422)) notFound();
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <Link href={`/app/audits/${audit.id}/reports/compliance`} className="text-sm text-primary hover:underline">
          {t("backToFrameworks")}
        </Link>
        <h2 className="text-lg font-semibold">{res.ok ? res.data.name : t("loadError")}</h2>
      </div>
      {res.ok ? (
        <FrameworkControls key={`${res.data.key}:${res.data.current?.id}`} auditId={audit.id} data={res.data} canAssess={audit.permissions.assess_compliance && !closed} />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
