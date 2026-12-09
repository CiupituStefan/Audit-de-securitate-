import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import type { Agent, EmergencyStop, Profile, RegistrationToken } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { OnlineBadge } from "@/components/technical/badges";
import { ReasonAction } from "@/components/technical/reason-action";
import { StopsList } from "@/components/technical/stops-list";
import { TokenForm } from "@/components/technical/token-form";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { tx } from "@/lib/technical";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical/cloud">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("cloudTitle"), robots: { index: false } };
}

export default async function CloudPage({ params }: PageProps<"/[locale]/app/technical/cloud">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Technical");
  const format = await getFormatter();
  const session = await getSession(locale);
  // UI hint only: every /admin/technical endpoint re-checks is_platform_admin.
  if (!session?.user.is_platform_admin) {
    return (
      <>
        <PageHeader title={t("cloudTitle")} subtitle={t("cloudSubtitle")} />
        <Alert variant="error">{t("cloudAdminOnly")}</Alert>
      </>
    );
  }
  const [execs, tokens, stops, profiles] = await Promise.all([
    load<Agent[]>("/admin/technical/cloud-executors", locale),
    load<RegistrationToken[]>("/admin/technical/cloud-executors/tokens", locale),
    load<EmergencyStop[]>("/admin/technical/stops", locale),
    load<Profile[]>("/technical/profiles", locale),
  ]);
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" }) : t("never"));
  const cloudProfiles = profiles.ok ? profiles.data.filter((p) => p.locations.includes("cloud") && p.enabled).map((p) => p.key) : [];
  return (
    <>
      <PageHeader title={t("cloudTitle")} subtitle={t("cloudSubtitle")} />
      <Card>
        <CardHeader>
          <CardTitle>{t("executors")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!execs.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : execs.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noExecutors")}</p>
          ) : (
            <ul className="flex flex-col divide-y rounded-md border" data-testid="executors">
              {execs.data.map((a) => (
                <li key={a.id} className="flex flex-col gap-2 p-3 text-sm sm:flex-row sm:justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{a.name}</span>
                      <OnlineBadge online={a.online} revoked={a.status === "revoked"} />
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {t("lastSeen")}: {when(a.last_heartbeat_at)} · {t("version")}: {a.version ?? "—"} · {t("certUntil")}: {when(a.cert_not_after)}
                    </p>
                    <p className="text-xs text-muted-foreground">{a.allowed_profiles.map((p) => tx(t, `profileName.${p}`)).join(", ")}</p>
                  </div>
                  {a.status === "active" ? (
                    <ReasonAction path={`/admin/technical/cloud-executors/${a.id}/revoke`} label={t("revoke")} help={t("revokeHelp")} confirmLabel={t("revokeAgent")} />
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("createToken")}</CardTitle>
            <CardDescription>{t("tokenOnce")}</CardDescription>
          </CardHeader>
          <CardContent>
            <TokenForm endpoint="/admin/technical/cloud-executors/tokens" profiles={cloudProfiles} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("tokens")}</CardTitle>
          </CardHeader>
          <CardContent>
            {!tokens.ok ? (
              <Alert variant="error">{t("loadError")}</Alert>
            ) : tokens.data.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noTokens")}</p>
            ) : (
              <ul className="flex flex-col divide-y text-sm">
                {tokens.data.map((k) => (
                  <li key={k.id} className="py-2">
                    <span className="font-medium">{k.name}</span>{" "}
                    <span className="text-xs text-muted-foreground">
                      {k.used_at ? t("tokenUsed") : k.revoked_at ? t("tokenRevoked") : new Date(k.expires_at) < new Date() ? t("tokenExpired") : t("tokenPending")} ·{" "}
                      {t("expires")}: {when(k.expires_at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t("emergencyStop")}</CardTitle>
          <CardDescription>{t("stopHelp")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <ReasonAction path="/admin/technical/stop" body={{ scope: "platform" }} label={t("platformStop")} doneMessage={t("stopDone")} />
          {stops.ok ? <StopsList stops={stops.data} canLift /> : <Alert variant="error">{t("loadError")}</Alert>}
        </CardContent>
      </Card>
    </>
  );
}
