import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Plus, Search, Server } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import { loadInventoryOrgs } from "@/lib/inventory-orgs";
import { ASSET_ENVIRONMENTS, ASSET_TYPES, CRITICALITIES, type Asset, type Audit, type Page } from "@/lib/types";
import { AssetForm } from "@/components/assets/asset-form";
import { AssetTable } from "@/components/assets/asset-table";
import { Pagination } from "@/components/audits/pagination";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

const PAGE_SIZE = 25;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/assets">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Assets" });
  return { title: t("title"), robots: { index: false } };
}

function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

function pick<T extends string>(list: readonly T[], v: string | undefined): T | undefined {
  return list.find((x) => x === v);
}

export default async function AssetsPage({ params, searchParams }: PageProps<"/[locale]/app/assets">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Assets");
  const tc = await getTranslations("Common");
  const tt = await getTranslations("AssetType");
  const te = await getTranslations("AssetEnvironment");
  const tcr = await getTranslations("Criticality");
  const tv = await getTranslations("VerificationStatus");

  const session = await getSession(locale);
  const { orgs, partial } = await loadInventoryOrgs(session?.user.memberships ?? [], locale);
  if (orgs.length === 0) {
    return (
      <div className="mx-auto flex max-w-6xl flex-col gap-6">
        <PageHeader title={t("title")} subtitle={t("subtitle")} />
        {partial ? <Alert variant="error">{t("loadError")}</Alert> : <Alert variant="info">{t("noOrg")}</Alert>}
      </div>
    );
  }

  const orgParam = one(sp.org);
  const org = orgs.find((o) => o.id === orgParam) ?? orgs[0];
  const filters = {
    q: one(sp.q)?.slice(0, 100) || undefined,
    asset_type: pick(ASSET_TYPES, one(sp.asset_type)),
    environment: pick(ASSET_ENVIRONMENTS, one(sp.environment)),
    criticality: pick(CRITICALITIES, one(sp.criticality)),
    verification_status: pick(["unverified", "verified"] as const, one(sp.verification_status)),
  };
  const page = Math.max(1, Number.parseInt(one(sp.page) ?? "1", 10) || 1);
  const editId = one(sp.edit);
  const creating = one(sp.new) === "1";
  const base = `/organizations/${org.id}/assets`;
  const selfHref = `/app/assets${buildQuery({ org: org.id, ...filters, page: page > 1 ? page : undefined })}`;

  const [listRes, permsRes, auditsRes, editRes] = await Promise.all([
    load<Page<Asset>>(`${base}${buildQuery({ ...filters, page, page_size: PAGE_SIZE })}`, locale),
    load<{ manage: boolean; verify: boolean }>(`${base}/permissions`, locale),
    load<Page<Audit>>(`/audits${buildQuery({ organization_id: org.id, page_size: 100 })}`, locale),
    editId && UUID.test(editId) ? load<Asset>(`${base}/${editId}`, locale) : Promise.resolve(null),
  ]);
  const perms = permsRes.ok ? permsRes.data : { manage: false, verify: false };
  const auditOptions = auditsRes.ok
    ? auditsRes.data.items
        .filter((a) => a.client_organization.id === org.id && a.status !== "COMPLETED" && a.status !== "CANCELLED")
        .map((a) => ({ id: a.id, reference: a.reference, title: a.title }))
    : [];
  const filtered = Object.values(filters).some(Boolean);
  const showForm = perms.manage && (creating || (editRes !== null && editRes.ok));

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <PageHeader title={t("title")} subtitle={t("subtitle")} />
        {perms.manage && !showForm ? (
          <Link href={`/app/assets${buildQuery({ org: org.id, new: 1 })}`} className={buttonVariants()}>
            <Plus aria-hidden />
            {t("add")}
          </Link>
        ) : null}
      </div>

      {partial ? <Alert variant="warning">{t("partialOrgs")}</Alert> : null}

      {showForm ? (
        <Card>
          <CardHeader>
            <CardTitle>{editRes?.ok ? t("editTitle", { name: editRes.data.name }) : t("addTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <AssetForm
              key={editRes?.ok ? editRes.data.id : "new"}
              organizationId={org.id}
              asset={editRes?.ok ? editRes.data : undefined}
              audits={auditOptions}
              returnHref={selfHref}
            />
          </CardContent>
        </Card>
      ) : null}
      {editRes && !editRes.ok ? <Alert variant="error">{t("notFound")}</Alert> : null}

      <form method="get" role="search" className="grid gap-3 rounded-lg border bg-card p-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="org">{t("organization")}</Label>
          <Select id="org" name="org" defaultValue={org.id}>
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5 sm:col-span-1 lg:col-span-3">
          <Label htmlFor="q">{tc("search")}</Label>
          <Input id="q" name="q" type="search" defaultValue={filters.q ?? ""} placeholder={t("searchPlaceholder")} maxLength={100} />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="asset_type">{t("filters.type")}</Label>
          <Select id="asset_type" name="asset_type" defaultValue={filters.asset_type ?? ""}>
            <option value="">{tc("all")}</option>
            {ASSET_TYPES.map((x) => (
              <option key={x} value={x}>
                {tt(x)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="environment">{t("filters.environment")}</Label>
          <Select id="environment" name="environment" defaultValue={filters.environment ?? ""}>
            <option value="">{tc("all")}</option>
            {ASSET_ENVIRONMENTS.map((x) => (
              <option key={x} value={x}>
                {te(x)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="criticality">{t("filters.criticality")}</Label>
          <Select id="criticality" name="criticality" defaultValue={filters.criticality ?? ""}>
            <option value="">{tc("all")}</option>
            {CRITICALITIES.map((x) => (
              <option key={x} value={x}>
                {tcr(x)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="verification_status">{t("filters.verification")}</Label>
          <Select id="verification_status" name="verification_status" defaultValue={filters.verification_status ?? ""}>
            <option value="">{tc("all")}</option>
            {(["unverified", "verified"] as const).map((x) => (
              <option key={x} value={x}>
                {tv(x)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex gap-2 sm:col-span-2 lg:col-span-4">
          <Button type="submit" variant="secondary">
            <Search aria-hidden />
            {tc("search")}
          </Button>
          {filtered ? (
            <Link href={`/app/assets${buildQuery({ org: org.id })}`} className={buttonVariants({ variant: "ghost" })}>
              {tc("reset")}
            </Link>
          ) : null}
        </div>
      </form>

      {!listRes.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : listRes.data.items.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-start gap-3 p-6">
            <Server aria-hidden className="size-5 text-muted-foreground" />
            <p className="font-medium">{filtered ? t("emptyFiltered") : t("empty")}</p>
            {!filtered && perms.manage && !showForm ? (
              <Link href={`/app/assets${buildQuery({ org: org.id, new: 1 })}`} className={buttonVariants({ size: "sm" })}>
                <Plus aria-hidden />
                {t("add")}
              </Link>
            ) : null}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <AssetTable
            assets={listRes.data.items}
            canVerify={perms.verify}
            editHrefs={
              perms.manage
                ? Object.fromEntries(
                    listRes.data.items.map((a) => [a.id, `/app/assets${buildQuery({ org: org.id, ...filters, page: page > 1 ? page : undefined, edit: a.id })}`]),
                  )
                : undefined
            }
          />
          <div className="border-t p-4">
            <Pagination
              basePath="/app/assets"
              params={{ org: org.id, ...filters }}
              page={listRes.data.page}
              pageSize={listRes.data.page_size}
              total={listRes.data.total}
            />
          </div>
        </Card>
      )}
    </div>
  );
}
