import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { ScopeFramework } from "@/lib/compliance";
import type { ScopeVersion } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { NewScopeVersionButton, ScopeDecisionActions } from "@/components/audits/scope-actions";
import { ScopeEditor } from "@/components/audits/scope-editor";
import { ScopeStatusBadge } from "@/components/audits/status-badges";
import { ScopeView } from "@/components/audits/scope-view";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/scope">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Scope" });
  return { title: t("title"), robots: { index: false } };
}

export default async function ScopePage({ params }: PageProps<"/[locale]/app/audits/[auditId]/scope">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Scope");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const versionsRes = await load<ScopeVersion[]>(`/audits/${audit.id}/scope/versions`, locale);
  const frameworks = await load<ScopeFramework[]>(`/audits/${audit.id}/scope/frameworks`, locale);
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : "");

  if (!versionsRes.ok || !frameworks.ok) {
    return (
      <div className="mx-auto flex max-w-6xl flex-col gap-6">
        <AuditHeader audit={audit} />
        <Alert variant="error">{ta("loadError")}</Alert>
      </div>
    );
  }
  const versions = versionsRes.data;
  const approved = versions.find((v) => v.status === "APPROVED");
  const open = versions.find((v) => v.status === "DRAFT" || v.status === "SUBMITTED");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>

      {open ? (
        <Card data-testid="scope-open-version">
          <CardHeader>
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle>{t("versionLabel", { version: open.version })}</CardTitle>
              <ScopeStatusBadge status={open.status} />
            </div>
            <CardDescription>
              {open.status === "SUBMITTED" && open.submitted_by
                ? `${t("submittedBy", { name: open.submitted_by.full_name })} · ${when(open.submitted_at)}`
                : open.created_by
                  ? t("createdBy", { name: open.created_by.full_name })
                  : null}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-5">
            {open.status === "DRAFT" && audit.permissions.manage_scope && !closed ? (
              <ScopeEditor auditId={audit.id} version={open} available={frameworks.data} />
            ) : (
              <>
                {open.status === "DRAFT" ? <Alert variant="info">{t("draftInProgress")}</Alert> : null}
                <ScopeView version={open} available={frameworks.data} warn />
                {open.status === "SUBMITTED" ? (
                  audit.permissions.approve_scope && !closed ? (
                    <ScopeDecisionActions auditId={audit.id} versionId={open.id} />
                  ) : (
                    <Alert variant="info">{t("awaitingClient")}</Alert>
                  )
                ) : null}
              </>
            )}
          </CardContent>
        </Card>
      ) : audit.permissions.manage_scope && !closed ? (
        <Card>
          <CardContent className="flex flex-col gap-3 pt-6">
            {!approved ? <p className="text-sm text-muted-foreground">{t("emptyManager")}</p> : null}
            <NewScopeVersionButton auditId={audit.id} />
          </CardContent>
        </Card>
      ) : null}

      <Card data-testid="scope-approved">
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>{t("current")}</CardTitle>
            {approved ? <ScopeStatusBadge status="APPROVED" /> : null}
          </div>
          {approved ? (
            <CardDescription>
              {t("versionLabel", { version: approved.version })}
              {approved.decided_by ? ` · ${t("decidedBy", { name: approved.decided_by.full_name })} · ${when(approved.decided_at)}` : ""}
            </CardDescription>
          ) : null}
        </CardHeader>
        <CardContent>
          {approved ? <ScopeView version={approved} available={frameworks.data} warn /> : <p className="text-sm text-muted-foreground">{versions.length ? t("noApproved") : t("empty")}</p>}
        </CardContent>
      </Card>

      {versions.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("historyTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ol className="flex flex-col divide-y" data-testid="scope-history">
              {versions.map((v) => (
                <li key={v.id} className="flex flex-col gap-1 py-3 text-sm first:pt-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{t("versionLabel", { version: v.version })}</span>
                    <ScopeStatusBadge status={v.status} />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {[
                      v.created_by ? t("createdBy", { name: v.created_by.full_name }) : null,
                      v.submitted_by ? t("submittedBy", { name: v.submitted_by.full_name }) : null,
                      v.decided_by ? `${t("decidedBy", { name: v.decided_by.full_name })} · ${when(v.decided_at)}` : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                  {v.decision_note ? <p className="text-xs">{t("decisionNote", { note: v.decision_note })}</p> : null}
                  {v.change_summary ? <p className="text-xs text-muted-foreground">{v.change_summary}</p> : null}
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
