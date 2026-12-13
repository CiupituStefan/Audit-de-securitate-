import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { loadInventoryOrgs } from "@/lib/inventory-orgs";
import { getSession } from "@/lib/server-api";
import { UUID_RE, type Agent, type EmergencyStop, type Profile, type RegistrationToken } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { OnlineBadge } from "@/components/technical/badges";
import { ConsentButton } from "@/components/technical/consent-actions";
import { ReasonAction } from "@/components/technical/reason-action";
import { StopsList } from "@/components/technical/stops-list";
import { TokenForm } from "@/components/technical/token-form";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical/agents">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("agentsTitle"), robots: { index: false } };
}

export default async function AgentsPage({ params, searchParams }: PageProps<"/[locale]/app/technical/agents">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Technical");
  const format = await getFormatter();
  const session = await getSession(locale);
  const memberships = session?.user.memberships ?? [];
  const { orgs, partial } = await loadInventoryOrgs(memberships, locale);
  if (orgs.length === 0) {
    return (
      <>
        <PageHeader title={t("agentsTitle")} subtitle={t("agentsSubtitle")} />
        {partial ? <Alert variant="error">{t("loadError")}</Alert> : <Alert variant="info">{t("noOrg")}</Alert>}
      </>
    );
  }
  const requested = typeof sp.org === "string" && UUID_RE.test(sp.org) ? sp.org : undefined;
  const org = orgs.find((o) => o.id === requested) ?? orgs[0];
  // UI hints only: the API checks the role again on every call.
  const role = memberships.find((m) => m.organization_id === org.id)?.role;
  const isClientAdmin = role === "client_admin";
  const [agents, tokens, stops, profiles, logCentral] = await Promise.all([
    load<Agent[]>(`/organizations/${org.id}/agents`, locale),
    isClientAdmin ? load<RegistrationToken[]>(`/organizations/${org.id}/agent-tokens`, locale) : Promise.resolve(null),
    role ? load<EmergencyStop[]>(`/organizations/${org.id}/technical/stops`, locale) : Promise.resolve(null),
    load<Profile[]>("/technical/profiles", locale),
    isClientAdmin
      ? load<{ enabled: boolean }>(`/organizations/${org.id}/agent-log-centralization`, locale)
      : Promise.resolve(null),
  ]);
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" }) : t("never"));
  const agentProfiles = profiles.ok ? profiles.data.filter((p) => p.locations.includes("agent") && p.enabled).map((p) => p.key) : [];

  return (
    <>
      <PageHeader title={t("agentsTitle")} subtitle={t("agentsSubtitle")} />
      {orgs.length > 1 ? (
        <form method="get" className="flex flex-wrap items-end gap-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="agents-org">{t("organization")}</Label>
            <Select id="agents-org" name="org" defaultValue={org.id} className="w-72">
              {orgs.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </Select>
          </div>
          <Button type="submit" variant="outline">
            {t("show")}
          </Button>
        </form>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{org.name}</CardTitle>
          <CardDescription>{t("installHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          {!agents.ok ? (
            <Alert variant="error">{agents.status === 403 || agents.status === 404 ? t("forbidden") : t("loadError")}</Alert>
          ) : agents.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noAgents")}</p>
          ) : (
            <ul className="flex flex-col divide-y rounded-md border" data-testid="agents">
              {agents.data.map((a) => (
                <li key={a.id} className="flex flex-col gap-1 p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link href={`/app/technical/agents/${a.id}?org=${org.id}`} className="font-medium text-primary hover:underline">
                      {a.name}
                    </Link>
                    <OnlineBadge online={a.online} revoked={a.status === "revoked"} />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t("hostname")}: {a.hostname ?? "—"} · {t("lastSeen")}: {when(a.last_heartbeat_at)} · {t("version")}: {a.version ?? "—"}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      {isClientAdmin ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>{t("createToken")}</CardTitle>
              <CardDescription>{t("tokenOnce")}</CardDescription>
            </CardHeader>
            <CardContent>
              <TokenForm endpoint={`/organizations/${org.id}/agent-tokens`} profiles={agentProfiles} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>{t("tokens")}</CardTitle>
            </CardHeader>
            <CardContent>
              {!tokens?.ok ? (
                <Alert variant="error">{t("loadError")}</Alert>
              ) : tokens.data.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("noTokens")}</p>
              ) : (
                <ul className="flex flex-col divide-y text-sm" data-testid="agent-tokens">
                  {tokens.data.map((k) => {
                    const pending = !k.used_at && !k.revoked_at && new Date(k.expires_at) > new Date();
                    return (
                      <li key={k.id} className="flex items-center justify-between gap-2 py-2">
                        <span>
                          <span className="font-medium">{k.name}</span>{" "}
                          <span className="text-xs text-muted-foreground">
                            {k.used_at ? t("tokenUsed") : k.revoked_at ? t("tokenRevoked") : pending ? t("tokenPending") : t("tokenExpired")} · {t("expires")}:{" "}
                            {when(k.expires_at)}
                          </span>
                        </span>
                        {pending ? (
                          <ConsentButton path={`/organizations/${org.id}/agent-tokens/${k.id}/revoke`} label={t("revokeToken")} variant="destructive" />
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      ) : (
        <Alert variant="info">{t("tokenClientAdminOnly")}</Alert>
      )}
      {isClientAdmin && logCentral?.ok ? (
        <Card data-testid="agent-log-centralization">
          <CardHeader>
            <CardTitle>{t("logCentralTitle")}</CardTitle>
            <CardDescription>{t("logCentralHelp")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <p>{logCentral.data.enabled ? t("logCentralOn") : t("logCentralOff")}</p>
            <ReasonAction
              path={`/organizations/${org.id}/agent-log-centralization`}
              method="PUT"
              body={{ enabled: !logCentral.data.enabled }}
              label={logCentral.data.enabled ? t("logCentralDisable") : t("logCentralEnable")}
              variant="outline"
              doneMessage={t("logCentralDone")}
            />
          </CardContent>
        </Card>
      ) : null}
      {stops ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("emergencyStop")}</CardTitle>
            <CardDescription>{t("stopHelp")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {isClientAdmin ? <ReasonAction path={`/organizations/${org.id}/technical/stop`} label={t("orgStop")} doneMessage={t("stopDone")} /> : null}
            {stops.ok ? <StopsList stops={stops.data} canLift={isClientAdmin} /> : <Alert variant="error">{t("loadError")}</Alert>}
          </CardContent>
        </Card>
      ) : null}
    </>
  );
}
