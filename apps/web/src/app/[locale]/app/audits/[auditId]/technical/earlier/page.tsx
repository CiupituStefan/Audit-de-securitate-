import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import { usableEvidence, type TeamFix } from "@/lib/client-fix";
import type { Evidence } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { EarlierProblems } from "@/components/fixes/earlier-problems";
import { AuditTechnicalNav } from "@/components/technical/technical-nav";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/technical/earlier">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "ClientFixes" });
  return { title: t("earlierNav"), robots: { index: false } };
}

/** Problems of earlier audits, for the audit team (the client has its own list). */
export default async function EarlierProblemsPage({ params }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("ClientFixes");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  if (audit.viewer_side === "client") notFound();
  const [res, evidence] = await Promise.all([
    load<TeamFix[]>(`/audits/${audit.id}/client-fixes`, locale),
    load<Evidence[]>(`/audits/${audit.id}/technical/evidence`, locale),
  ]);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("earlierNav")}</h2>
        <p className="text-sm text-muted-foreground">{t("earlierSubtitle")}</p>
      </div>
      <AuditTechnicalNav auditId={audit.id} showEvidence />
      {res.ok ? (
        <EarlierProblems
          auditId={audit.id}
          items={res.data}
          evidence={evidence.ok ? usableEvidence(evidence.data) : []}
          canVerify={audit.permissions.review_findings}
          completed={audit.status === "COMPLETED"}
        />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
