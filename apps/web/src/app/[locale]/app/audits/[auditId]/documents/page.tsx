import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import { LINKABLE_FRAMEWORKS, type SharedDocument } from "@/lib/library";
import type { RiskRegister } from "@/lib/risk";
import type { Finding } from "@/lib/technical";
import type { MatchSummary } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { AuditDocuments } from "@/components/library/audit-documents";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/documents">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Documents" });
  return { title: t("auditTitle"), robots: { index: false } };
}

export default async function AuditDocumentsPage({ params }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Documents");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const p = audit.permissions;
  const clientView = audit.viewer_side === "client";
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const canReview = !clientView && !!p.review_documents && !closed;
  const base = `/audits/${audit.id}`;
  const [docs, findings, matches, register] = await Promise.all([
    load<SharedDocument[]>(`${base}/documents`, locale),
    canReview ? load<Finding[]>(`${base}/technical/findings`, locale) : Promise.resolve(null),
    canReview ? load<{ items: MatchSummary[] }>(`${base}/vulnerabilities/queue?page_size=100`, locale) : Promise.resolve(null),
    canReview && p.manage_risks ? load<RiskRegister>(`${base}/risk-register`, locale) : Promise.resolve(null),
  ]);
  const targets = {
    findings: findings && findings.ok ? findings.data.map((f) => ({ id: f.id, label: `${f.title} — ${f.target}` })) : [],
    vulnerabilities: matches && matches.ok ? matches.data.items.map((m) => ({ id: m.id, label: `${m.cve_id} — ${m.asset_name}` })) : [],
    risks: register && register.ok ? register.data.risks.map((r) => ({ id: r.id, label: `${r.label} — ${r.title}` })) : [],
    frameworks: [...LINKABLE_FRAMEWORKS],
  };
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("auditTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("auditSubtitle")}</p>
      </div>
      {closed ? <Alert variant="info">{t("closedAudit")}</Alert> : null}
      {docs.ok ? (
        <AuditDocuments
          auditId={audit.id}
          documents={docs.data}
          clientView={clientView}
          canReview={canReview}
          canLinkRisks={canReview && !!p.manage_risks && !!(register && register.ok)}
          targets={targets}
        />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
