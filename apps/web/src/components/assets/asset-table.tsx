import { getFormatter, getTranslations } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { CRITICALITY_VARIANT } from "@/lib/audits";
import type { Asset } from "@/lib/types";
import { VerifyAsset } from "@/components/assets/verify-asset";
import { Badge } from "@/components/ui/badge";

/** Inventory table; declared vs verified is always shown explicitly. */
export async function AssetTable({
  assets,
  editHrefs,
  canVerify,
}: {
  assets: Asset[];
  /** asset id -> edit URL (only when the caller may manage the inventory). */
  editHrefs?: Record<string, string>;
  canVerify: boolean;
}) {
  const t = await getTranslations("Assets");
  const tt = await getTranslations("AssetType");
  const te = await getTranslations("AssetEnvironment");
  const tcr = await getTranslations("Criticality");
  const tsrc = await getTranslations("AssetSource");
  const tv = await getTranslations("VerificationStatus");
  const tc = await getTranslations("Common");
  const tvuln = await getTranslations("Vuln");
  const format = await getFormatter();
  // Every row links to its vulnerability context (Sprint 05), so the column is always shown.
  const showActions = true;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm" data-testid="asset-table">
        <thead className="border-b bg-muted/60 text-xs text-muted-foreground">
          <tr>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.name")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.type")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.address")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.environment")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.criticality")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.source")}</th>
            <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.verification")}</th>
            {showActions ? <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.actions")}</th> : null}
          </tr>
        </thead>
        <tbody className="divide-y">
          {assets.map((a) => (
            <tr key={a.id} className="align-top hover:bg-muted/40">
              <td className="px-4 py-3">
                <p className="font-medium">{a.name}</p>
                {a.operating_system ? <p className="text-xs text-muted-foreground">{a.operating_system}</p> : null}
                {a.owner_name ? <p className="text-xs text-muted-foreground">{a.owner_name}</p> : null}
              </td>
              <td className="whitespace-nowrap px-4 py-3">{tt(a.asset_type)}</td>
              <td className="px-4 py-3 font-mono text-xs break-all">
                {[a.ip_address, a.hostname].filter(Boolean).join(" · ") || tc("none")}
              </td>
              <td className="whitespace-nowrap px-4 py-3">{te(a.environment)}</td>
              <td className="px-4 py-3">
                <Badge variant={CRITICALITY_VARIANT[a.criticality]}>{tcr(a.criticality)}</Badge>
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-xs">{tsrc(a.source)}</td>
              <td className="px-4 py-3">
                <Badge variant={a.verification_status === "verified" ? "success" : "neutral"}>{tv(a.verification_status)}</Badge>
                {a.last_verified_at ? (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t("verifiedOn", { date: format.dateTime(new Date(a.last_verified_at), { dateStyle: "medium" }) })}
                  </p>
                ) : null}
              </td>
              {showActions ? (
                <td className="px-4 py-3">
                  <div className="flex flex-col items-start gap-1">
                    <Link href={`/app/assets/${a.id}?org=${a.organization_id}`} className="text-sm font-medium text-primary hover:underline">
                      {tvuln("assetContextLink")}
                      <span className="sr-only">: {a.name}</span>
                    </Link>
                    {editHrefs?.[a.id] ? (
                      <Link href={editHrefs[a.id]} className="text-sm font-medium text-primary hover:underline">
                        {tc("edit")}
                        <span className="sr-only">: {a.name}</span>
                      </Link>
                    ) : null}
                    {canVerify && a.verification_status !== "verified" ? (
                      <VerifyAsset organizationId={a.organization_id} assetId={a.id} assetName={a.name} />
                    ) : null}
                  </div>
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
