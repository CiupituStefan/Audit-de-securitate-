import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { IMPACT_FIELDS, paramText, type BusinessContext, type CriticalityHistory, type InventoryCollection, type Software } from "@/lib/vuln";
import type { Asset } from "@/lib/types";
import { PageHeader } from "@/components/dashboard/page-header";
import { InventoryCollectionList } from "@/components/vuln/inventory-collections";
import { BusinessContextAction, SoftwareCreateAction, SoftwareRetireAction, SoftwareUpdateAction, SoftwareVerifyAction } from "@/components/vuln/asset-actions";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/assets/[assetId]">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("assetContextTitle"), robots: { index: false } };
}

/** Asset vulnerability context: business impact (risk input) and the software inventory used for correlation. */
export default async function AssetContextPage({ params, searchParams }: PageProps<"/[locale]/app/assets/[assetId]">) {
  const { locale: raw, assetId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const orgId = Array.isArray(sp.org) ? sp.org[0] : sp.org;
  if (!UUID.test(assetId) || !orgId || !UUID.test(orgId)) notFound();
  const t = await getTranslations("Vuln");
  const format = await getFormatter();
  const session = await getSession(locale);
  const base = `/organizations/${orgId}/assets/${assetId}`;
  const [assetRes, ctxRes, swRes, histRes, permsRes, collRes] = await Promise.all([
    load<Asset>(base, locale),
    load<BusinessContext>(`${base}/business-context`, locale),
    load<Software[]>(`${base}/software`, locale),
    load<CriticalityHistory[]>(`${base}/criticality-history`, locale),
    load<{ manage: boolean; verify: boolean }>(`/organizations/${orgId}/assets/permissions`, locale),
    load<InventoryCollection[]>(`${base}/inventory-collections`, locale),
  ]);
  if (!assetRes.ok && (assetRes.status === 404 || assetRes.status === 403)) notFound();
  if (!assetRes.ok || !ctxRes.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const asset = assetRes.data;
  const ctx = ctxRes.data;
  const perms = permsRes.ok ? permsRes.data : { manage: false, verify: false };
  // UI hint only: the API decides again which sources each side may declare.
  const clientSide = (session?.user.memberships ?? []).some((m) => m.organization_id === orgId);
  // Agent-collected rows (Sprint 05.1) are shown in their own table; their provenance is
  // set by the platform and the client cannot edit or retire them (the API enforces it).
  const manual = swRes.ok ? swRes.data.filter((s) => s.source !== "agent_collected") : [];
  const collected = swRes.ok ? swRes.data.filter((s) => s.source === "agent_collected") : [];
  const dt = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : "—");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <Link href={`/app/assets?org=${orgId}`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("backToAssets")}
      </Link>
      <PageHeader title={asset.name} subtitle={t("assetContextSubtitle")} />
      <Card>
        <CardHeader>
          <CardTitle>{t("businessContext")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">{t("businessContextNote")}</p>
          <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2" data-testid="business-context">
            <div className="flex justify-between border-b py-1">
              <dt className="text-muted-foreground">{t("exposureLabel")}</dt>
              <dd>{t(`exposure.${ctx.exposure}`)}</dd>
            </div>
            {IMPACT_FIELDS.map((f) => (
              <div key={f} className="flex justify-between border-b py-1">
                <dt className="text-muted-foreground">{t(`impactField.${f}`)}</dt>
                <dd>{t(`impact.${ctx[f]}`)}</dd>
              </div>
            ))}
            <div className="flex justify-between border-b py-1">
              <dt className="text-muted-foreground">{t("ownerName")}</dt>
              <dd>{ctx.owner_name ?? "—"}</dd>
            </div>
          </dl>
          {perms.manage ? <BusinessContextAction orgId={orgId} assetId={assetId} current={ctx} /> : null}
          {histRes.ok && histRes.data.length > 0 ? (
            <details className="text-xs">
              <summary className="cursor-pointer text-muted-foreground">{t("criticalityHistory", { count: histRes.data.length })}</summary>
              <ul className="mt-2 flex flex-col gap-1" data-testid="criticality-history">
                {histRes.data.map((h, i) => (
                  <li key={i} className="rounded-md border p-2">
                    {dt(h.changed_at)} ·{" "}
                    {Object.keys(h.current)
                      .filter((k) => paramText(h.previous[k]) !== paramText(h.current[k]))
                      .map((k) => `${k}: ${paramText(h.previous[k])} → ${paramText(h.current[k])}`)
                      .join("; ") || "—"}
                    {h.justification ? <p className="text-muted-foreground">{h.justification}</p> : null}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("softwareTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">{t("softwareNote")}</p>
          {!swRes.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : manual.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noSoftware")}</p>
          ) : (
            <ul className="flex flex-col gap-3" data-testid="software-list">
              {manual.map((s) => (
                <li key={s.id} className="flex flex-col gap-2 rounded-md border p-3 text-sm" data-testid={`software-${s.product}`}>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{[s.vendor, s.product].filter(Boolean).join(" ")}</span>
                    <span className="font-mono">{s.version ?? t("versionUnknown")}</span>
                    <Badge>{t(`source.${s.source}`)}</Badge>
                    {s.cpe_verified ? <Badge variant="success">{t("cpeVerifiedBadge")}</Badge> : null}
                    {s.retired_at ? <Badge variant="neutral">{t("retired")}</Badge> : null}
                  </div>
                  {s.cpe ? <span className="font-mono text-xs break-all text-muted-foreground">{s.cpe}</span> : null}
                  <span className="text-xs text-muted-foreground">
                    {t("addedAt")}: {dt(s.created_at)} · {t("verifiedAt")}: {dt(s.verified_at)}
                  </span>
                  {perms.manage && !s.retired_at ? (
                    <details>
                      <summary className="cursor-pointer text-xs text-primary">{t("manageEntry")}</summary>
                      <div className="mt-2 flex flex-col gap-2">
                        {perms.verify && !clientSide ? <SoftwareVerifyAction orgId={orgId} assetId={assetId} softwareId={s.id} /> : null}
                        <SoftwareUpdateAction orgId={orgId} assetId={assetId} softwareId={s.id} version={s.version} />
                        <SoftwareRetireAction orgId={orgId} assetId={assetId} softwareId={s.id} />
                      </div>
                    </details>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {perms.manage ? <SoftwareCreateAction orgId={orgId} assetId={assetId} clientSide={clientSide} canVerify={perms.verify} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("invCollectedTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">{t("invCollectedNote")}</p>
          {!swRes.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : collected.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("invNoCollected")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" data-testid="collected-software">
                <thead className="text-xs text-muted-foreground">
                  <tr className="border-b">
                    <th className="py-2 pr-3 font-medium">{t("product")}</th>
                    <th className="py-2 pr-3 font-medium">{t("version")}</th>
                    <th className="py-2 pr-3 font-medium">{t("invArch")}</th>
                    <th className="py-2 pr-3 font-medium">{t("invManager")}</th>
                    <th className="py-2 pr-3 font-medium">{t("invCollectedAt")}</th>
                    <th className="py-2 pr-3 font-medium">{t("invVerification")}</th>
                    <th className="py-2 font-medium">
                      <span className="sr-only">{t("manageEntry")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {collected.map((s) => {
                    const mapping = (s.evidence.mapping ?? {}) as { status?: string; cpe?: string[] };
                    return (
                      <tr key={s.id} className="border-b align-top" data-testid={`collected-${s.product}`}>
                        <td className="py-2 pr-3">
                          <span className="font-medium">{s.product}</span>
                          {s.source_package && s.source_package !== s.product ? (
                            <span className="block text-xs text-muted-foreground">{t("invSourcePackage", { name: s.source_package })}</span>
                          ) : null}
                          <span className="block text-xs text-muted-foreground">
                            {mapping.status === "unmapped" ? t("invUnmapped") : (mapping.cpe ?? []).join(", ")}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono text-xs break-all">{s.version ?? t("versionUnknown")}</td>
                        <td className="py-2 pr-3 font-mono text-xs">{s.architecture ?? "—"}</td>
                        <td className="py-2 pr-3 text-xs">{s.package_manager ?? "—"}</td>
                        <td className="py-2 pr-3 text-xs">{dt(s.observed_at)}</td>
                        <td className="py-2 pr-3">
                          {s.retired_at ? (
                            <Badge variant="neutral">{t("retired")}</Badge>
                          ) : s.cpe_verified || s.evidence.version_verified ? (
                            <Badge variant="success">{t("invVerified")}</Badge>
                          ) : (
                            <Badge variant="warning">{t("invNotVerified")}</Badge>
                          )}
                        </td>
                        <td className="py-2">
                          {perms.manage && perms.verify && !clientSide && !s.retired_at ? (
                            <details>
                              <summary className="cursor-pointer text-xs text-primary">{t("manageEntry")}</summary>
                              <div className="mt-2 flex min-w-64 flex-col gap-2">
                                <SoftwareVerifyAction orgId={orgId} assetId={assetId} softwareId={s.id} />
                                <SoftwareRetireAction orgId={orgId} assetId={assetId} softwareId={s.id} />
                              </div>
                            </details>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <h3 className="mt-2 text-sm font-semibold">{t("invCollectionsTitle")}</h3>
          {collRes.ok ? <InventoryCollectionList items={collRes.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
        </CardContent>
      </Card>
    </div>
  );
}
