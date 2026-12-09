import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { Authorization } from "@/lib/types";
import type { Agent, Consent, EmergencyStop, Profile, Task } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { ConsentButton } from "@/components/technical/consent-actions";
import { ReasonAction } from "@/components/technical/reason-action";
import { StopsList } from "@/components/technical/stops-list";
import { TaskForm } from "@/components/technical/task-form";
import { TaskTable } from "@/components/technical/task-table";
import { AuditTechnicalNav } from "@/components/technical/technical-nav";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { tx } from "@/lib/technical";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("tabTitle"), robots: { index: false } };
}

export default async function AuditTechnicalPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Technical");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const perms = audit.permissions;
  const isProvider = audit.viewer_side !== "client";

  const [tasksRes, stopsRes, consentsRes, profilesRes] = await Promise.all([
    load<Task[]>(`/audits/${audit.id}/technical/tasks`, locale),
    load<EmergencyStop[]>(`/audits/${audit.id}/technical/stops`, locale),
    load<Consent[]>(`/audits/${audit.id}/technical/consents`, locale),
    load<Profile[]>("/technical/profiles", locale),
  ]);
  const profiles = profilesRes.ok ? profilesRes.data : [];

  let assets: { id: string; label: string }[] = [];
  let agents: Agent[] = [];
  if (perms.technical_execute) {
    const [authRes, agentsRes] = await Promise.all([
      load<Authorization[]>(`/audits/${audit.id}/authorizations`, locale),
      load<Agent[]>(`/organizations/${audit.client_organization.id}/agents`, locale),
    ]);
    // Only assets listed in an active authorization are offered; the gate checks again.
    const seen = new Map<string, string>();
    for (const a of authRes.ok ? authRes.data : []) {
      if (a.effective_status !== "ACTIVE") continue;
      for (const asset of a.assets) {
        seen.set(asset.id, `${asset.name}${asset.hostname || asset.ip_address ? ` (${[asset.hostname, asset.ip_address].filter(Boolean).join(" · ")})` : ""}`);
      }
    }
    assets = [...seen].map(([id, label]) => ({ id, label }));
    agents = agentsRes.ok ? agentsRes.data : [];
  }
  const consentProfiles = profiles.filter((p) => p.requires_additional_approval);
  const activeConsents = consentsRes.ok ? consentsRes.data.filter((c) => !c.revoked_at) : [];
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" });

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("tabTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("tabSubtitle")}</p>
      </div>
      <AuditTechnicalNav auditId={audit.id} showEvidence={isProvider} />

      {perms.technical_execute ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("newTask")}</CardTitle>
            <CardDescription>{t("noDirectCommands")}</CardDescription>
          </CardHeader>
          <CardContent>
            <TaskForm auditId={audit.id} profiles={profiles} assets={assets} agents={agents} />
          </CardContent>
        </Card>
      ) : isProvider ? (
        <Alert variant="info">{t("noExecutePermission")}</Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("tasks")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!tasksRes.ok ? (
            <Alert variant="error">{tasksRes.status === 403 ? t("forbidden") : t("loadError")}</Alert>
          ) : tasksRes.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noTasks")}</p>
          ) : (
            <TaskTable tasks={tasksRes.data} />
          )}
        </CardContent>
      </Card>

      {consentProfiles.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("consentsTitle")}</CardTitle>
            <CardDescription>{t("consentsHelp")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col divide-y text-sm" data-testid="consents">
              {consentProfiles.map((p) => {
                const consent = activeConsents.find((c) => c.profile_key === p.key);
                return (
                  <li key={p.key} className="flex flex-col gap-2 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <span className="font-medium">{tx(t, `profileName.${p.key}`)}</span>
                      <p className="text-xs text-muted-foreground">
                        {consent ? `${t("consentBy", { name: consent.approved_by?.full_name ?? "—" })} · ${when(consent.approved_at)}` : t("noConsents")}
                      </p>
                    </div>
                    {perms.technical_consent ? (
                      consent ? (
                        <ConsentButton path={`/audits/${audit.id}/technical/consents/${consent.id}/revoke`} label={t("revokeConsent")} variant="destructive" />
                      ) : (
                        <ConsentButton path={`/audits/${audit.id}/technical/consents`} body={{ profile_key: p.key }} label={t("grantConsent")} />
                      )
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("emergencyStop")}</CardTitle>
          <CardDescription>{t("stopHelp")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {perms.technical_stop ? <ReasonAction path={`/audits/${audit.id}/technical/stop`} label={t("auditStop")} doneMessage={t("stopDone")} /> : null}
          {stopsRes.ok ? <StopsList stops={stopsRes.data} canLift={perms.technical_stop} /> : <Alert variant="error">{t("loadError")}</Alert>}
        </CardContent>
      </Card>
    </div>
  );
}
