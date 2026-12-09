import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import type { Profile } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { tx } from "@/lib/technical";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical/profiles">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("profilesTitle"), robots: { index: false } };
}

function limitText(v: unknown): string {
  return Array.isArray(v) ? v.join(", ") || "—" : String(v);
}

export default async function ProfilesPage({ params }: PageProps<"/[locale]/app/technical/profiles">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Technical");
  const tt = await getTranslations("AssetType");
  const res = await load<Profile[]>("/technical/profiles", locale);
  return (
    <>
      <PageHeader title={t("profilesTitle")} subtitle={t("profilesSubtitle")} />
      {!res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <div className="grid gap-4 md:grid-cols-2" data-testid="profiles">
          {res.data.map((p) => (
            <Card key={p.key} data-testid={`profile-${p.key}`}>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle>{tx(t, `profileName.${p.key}`)}</CardTitle>
                  <Badge variant={p.enabled ? "success" : "neutral"}>{p.enabled ? t("enabled") : t("disabled")}</Badge>
                  <Badge variant={p.impact === "passive" ? "info" : "warning"}>
                    {t("impactLabel")}: {tx(t, `impact.${p.impact}`)}
                  </Badge>
                </div>
                <CardDescription className="font-mono text-xs">
                  {p.key} · v{p.version}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-2 text-sm">
                <p>
                  <span className="text-muted-foreground">{t("operations")}: </span>
                  {p.operations.join(", ")}
                </p>
                <p>
                  <span className="text-muted-foreground">{t("locations")}: </span>
                  {p.locations.map((l) => tx(t, `locationName.${l}`)).join(", ")}
                </p>
                <p>
                  <span className="text-muted-foreground">{t("assetTypes")}: </span>
                  {p.network_target ? t("networkTarget") : p.asset_types.map((a) => (tx(tt, `${a}`, a))).join(", ")}
                </p>
                <dl className="grid grid-cols-2 gap-x-3 gap-y-1 rounded-md border bg-muted/30 p-2 text-xs">
                  {Object.entries(p.limits).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="font-mono text-muted-foreground">{k}</dt>
                      <dd className="break-all">{limitText(v)}</dd>
                    </div>
                  ))}
                </dl>
                <div className="flex flex-wrap gap-2">
                  {p.requires_additional_approval ? <Badge variant="warning">{t("extraApproval")}</Badge> : null}
                  {p.needs_hostname ? <Badge>{t("needsHostname")}</Badge> : null}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
