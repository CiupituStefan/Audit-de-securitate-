"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Link } from "@/i18n/navigation";
import { controlTitle, needsRecommendation, type PublishedFramework } from "@/lib/compliance";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { ConclusionBadge } from "./marks";

type Show = "all" | "gaps";

/** What published reports say about each control, audit by audit. No score is computed. */
function Framework({ data }: { data: PublishedFramework }) {
  const t = useTranslations("Compliance");
  const locale = useLocale();
  const format = useFormatter();
  const [show, setShow] = useState<Show>("all");
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  // The latest audit that has the control says where it stands.
  const last = (c: PublishedFramework["controls"][number]) => c.cells.findLast((x) => x !== null)?.status;
  const rows = data.controls.filter((c) => {
    const s = last(c);
    return show === "all" || (s !== undefined && needsRecommendation(s));
  });
  const id = `show-${data.key}-${data.version}`.replace(/[^\w-]/g, "_");
  return (
    <Card data-testid={`published-${data.key}`}>
      <CardHeader>
        <CardTitle>
          {data.name} · {data.version}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {data.other_versions ? <Alert variant="info">{t("otherVersions")}</Alert> : null}
        <Field id={id} label={t("show")}>
          <Select value={show} onChange={(e) => setShow(e.target.value as Show)} className="max-w-sm">
            <option value="all">{t("filters.all")}</option>
            <option value="gaps">{t("showGaps")}</option>
          </Select>
        </Field>
        {rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("noControls")}</p> : null}
        {rows.length > 0 ? (
          <div className="overflow-x-auto" role="region" aria-label={`${data.name} · ${data.version}`} tabIndex={0}>
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="p-2">{t("control")}</th>
                  {data.columns.map((c) => (
                    <th key={c.version_id} scope="col" className="p-2 align-bottom">
                      <Link href={`/app/audits/${c.audit.id}/reports/${c.report_id}/versions/${c.version_id}`} className="text-primary underline underline-offset-2 hover:no-underline">
                        {c.audit.reference}
                      </Link>
                      <span className="block font-normal">{c.audit.provider}</span>
                      <span className="block font-normal">{t("publishedOn", { date: day(c.published_at) })}</span>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id} className="border-t" data-testid={`published-control-${c.id}`}>
                    <th scope="row" className="p-2 text-left align-top font-medium break-words">{controlTitle(c, locale)}</th>
                    {c.cells.map((x, i) => (
                      <td key={data.columns[i].version_id} className="p-2 align-top">
                        {x ? (
                          <div className="flex flex-col items-start gap-1">
                            <ConclusionBadge status={x.status} />
                            {x.assessed_at ? <span className="text-xs text-muted-foreground">{day(x.assessed_at)}</span> : null}
                            {x.recommendation && needsRecommendation(x.status) ? <span className="whitespace-pre-wrap break-words text-xs">{x.recommendation}</span> : null}
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">{t("notInAudit")}</span>
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function ComplianceOverviewView({ frameworks }: { frameworks: PublishedFramework[] }) {
  const t = useTranslations("Compliance");
  return (
    <div className="flex flex-col gap-6">
      <Alert variant="info">{t("overviewNotice")}</Alert>
      {frameworks.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="overview-empty">
          {t("overviewEmpty")}
        </p>
      ) : (
        frameworks.map((f) => <Framework key={`${f.key}:${f.owner}:${f.version}`} data={f} />)
      )}
      {frameworks.length > 0 ? (
        <Link href="/app/client-fixes" className="self-start text-sm text-primary underline underline-offset-2 hover:no-underline">
          {t("openFixes")}
        </Link>
      ) : null}
    </div>
  );
}
