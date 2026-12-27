import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { SharedEntry } from "@/lib/client-risk";
import type { HistoryEntry, PublishedMethodology, RiskDetail, RiskRegister, Suggestion } from "@/lib/risk";
import { getSession } from "@/lib/server-api";
import type { UserRef } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { AuditRisks } from "@/components/risks/audit-risks";
import { CarriedRisks } from "@/components/risks/carried-risks";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/risks">;
const UUID = /^[0-9a-f-]{36}$/i;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Risks" });
  return { title: t("pageTitle"), robots: { index: false } };
}

export default async function AuditRisksPage({ params, searchParams }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Risks");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const p = audit.permissions;
  const clientView = audit.viewer_side === "client";
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const canManage = !!p.manage_risks && !closed;
  const session = await getSession(locale);
  const sp = await searchParams;
  const rid = one(sp.rid);
  const validRid = rid && UUID.test(rid) ? rid : null;
  const base = `/audits/${audit.id}`;

  // The client sees the register only once it is shared: a 404 means "no register yet".
  const reg = await load<RiskRegister>(`${base}/risk-register`, locale);
  const register = reg.ok ? reg.data : null;
  const [detail, versions, suggestions, history, contacts] = await Promise.all([
    register && validRid ? load<RiskDetail>(`${base}/risks/${validRid}`, locale) : Promise.resolve(null),
    !register && canManage ? load<PublishedMethodology[]>(`${base}/risk-methodology-versions`, locale) : Promise.resolve(null),
    register && canManage && validRid ? load<Suggestion[]>(`${base}/risk-register/suggestions`, locale) : Promise.resolve(null),
    register && !clientView
      ? load<HistoryEntry[]>(validRid ? `${base}/risks/${validRid}/history` : `${base}/risk-register/history`, locale)
      : Promise.resolve(null),
    register && canManage ? load<UserRef[]>(`${base}/client-contacts`, locale) : Promise.resolve(null),
  ]);
  // Sprint 14: what the client shared from its own list, for the audit's team.
  const carried = clientView ? null : await load<SharedEntry[]>(`${base}/client-risks`, locale);
  const failed = (!reg.ok && reg.status !== 404) || (detail && !detail.ok && detail.status !== 404);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("pageTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("pageSubtitle")}</p>
      </div>
      {closed ? <Alert variant="info">{t("closedAudit")}</Alert> : null}
      {failed ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <>
        <CarriedRisks auditId={audit.id} items={carried?.ok ? carried.data : []} canPick={canManage && !!register} running={!closed} />
        <AuditRisks
          auditId={audit.id}
          register={register}
          selected={detail && detail.ok ? detail.data : null}
          versions={versions && versions.ok ? versions.data : []}
          suggestions={suggestions && suggestions.ok ? suggestions.data : []}
          history={history && history.ok ? history.data : []}
          clientPeople={contacts && contacts.ok ? contacts.data : []}
          canManage={canManage}
          canApprove={!!p.approve_risks && !closed}
          canRespond={!!p.respond_risks && !closed}
          clientView={clientView}
          meId={session?.user.id ?? ""}
          today={new Date().toISOString().slice(0, 10)}
        />
        </>
      )}
    </div>
  );
}
