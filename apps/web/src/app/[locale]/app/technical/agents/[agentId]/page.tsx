import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import { UUID_RE, type Agent, type Task, tx } from "@/lib/technical";
import { OnlineBadge } from "@/components/technical/badges";
import { ReasonAction } from "@/components/technical/reason-action";
import { TaskTable } from "@/components/technical/task-table";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical/agents/[agentId]">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("agentDetails"), robots: { index: false } };
}

export default async function AgentPage({ params, searchParams }: PageProps<"/[locale]/app/technical/agents/[agentId]">) {
  const { locale: raw, agentId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const org = typeof sp.org === "string" && UUID_RE.test(sp.org) ? sp.org : null;
  if (!org || !UUID_RE.test(agentId)) notFound();
  const t = await getTranslations("Technical");
  const format = await getFormatter();
  const [agentRes, tasksRes, session] = await Promise.all([
    load<Agent>(`/organizations/${org}/agents/${agentId}`, locale),
    load<Task[]>(`/organizations/${org}/agents/${agentId}/tasks`, locale),
    getSession(locale),
  ]);
  if (!agentRes.ok && agentRes.status === 404) notFound();
  if (!agentRes.ok) return <Alert variant="error">{agentRes.status === 403 ? t("forbidden") : t("loadError")}</Alert>;
  const a = agentRes.data;
  const isClientAdmin = session?.user.memberships.some((m) => m.organization_id === org && m.role === "client_admin") ?? false;
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : t("never"));
  const rows: [string, string][] = [
    [t("status"), tx(t, `agentStatus.${a.status}`)],
    [t("hostname"), a.hostname ?? "—"],
    ["OS", a.os_info ?? "—"],
    [t("version"), a.version ?? "—"],
    [t("lastSeen"), when(a.last_heartbeat_at)],
    [t("certUntil"), when(a.cert_not_after)],
    [t("created"), when(a.created_at)],
    [t("allowedProfiles"), a.allowed_profiles.map((p) => tx(t, `profileName.${p}`)).join(", ")],
  ];
  if (a.revoked_at) rows.push([t("tokenRevoked"), `${when(a.revoked_at)} · ${a.revocation_reason ?? ""}`]);
  return (
    <>
      <Link href={`/app/technical/agents?org=${org}`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("backToAgents")}
      </Link>
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold tracking-tight" data-testid="agent-name">
          {a.name}
        </h1>
        <OnlineBadge online={a.online} revoked={a.status === "revoked"} />
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t("agentDetails")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-3 text-sm sm:grid-cols-2">
            {rows.map(([k, v]) => (
              <div key={k}>
                <dt className="text-xs text-muted-foreground">{k}</dt>
                <dd className="font-medium break-words">{v}</dd>
              </div>
            ))}
          </dl>
          {isClientAdmin && a.status === "active" ? (
            <div className="mt-4 flex flex-wrap gap-4">
              <ReasonAction path={`/organizations/${org}/agents/${a.id}/stop`} label={t("agentStop")} help={t("stopHelp")} doneMessage={t("stopDone")} />
              <ReasonAction path={`/organizations/${org}/agents/${a.id}/revoke`} label={t("revokeAgent")} help={t("revokeHelp")} confirmLabel={t("revokeAgent")} />
            </div>
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("agentTasks")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!tasksRes.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : tasksRes.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noTasks")}</p>
          ) : (
            <TaskTable tasks={tasksRes.data} />
          )}
        </CardContent>
      </Card>
    </>
  );
}
