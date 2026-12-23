import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { Member, TeamEvent, TeamMember } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { TeamManager } from "@/components/team/team-manager";
import { TeamOperations } from "@/components/team/team-operations";
import { Alert } from "@/components/ui/alert";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/team">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Team" });
  return { title: t("title"), robots: { index: false } };
}

export default async function AuditTeamPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/team">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Team");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const teamRes = await load<TeamMember[]>(`/audits/${audit.id}/team`, locale);
  const canManage = audit.permissions.manage_team && !closed;
  // Candidate members come from the provider's member list (needs members:read).
  // Append-only team history (provider side only; the API answers 404 otherwise).
  const historyRes = audit.viewer_side !== "client" ? await load<TeamEvent[]>(`/audits/${audit.id}/team/history`, locale) : null;
  const candidates = canManage ? await load<Member[]>(`/organizations/${audit.provider_organization.id}/members`, locale) : null;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      {!teamRes.ok ? (
        <Alert variant="error">{ta("loadError")}</Alert>
      ) : (
        <TeamManager
          auditId={audit.id}
          members={teamRes.data}
          canManage={canManage}
          candidates={
            candidates && candidates.ok
              ? candidates.data.filter((m) => m.is_active && m.membership_active && !m.invitation_pending)
              : []
          }
        />
      )}
      {teamRes.ok ? (
        <TeamOperations
          auditId={audit.id}
          members={teamRes.data}
          history={historyRes && historyRes.ok ? historyRes.data : null}
          canManage={canManage}
          clientView={audit.viewer_side === "client"}
        />
      ) : null}
    </div>
  );
}
