import { useFormatter, useLocale, useTranslations } from "next-intl";
import { Download } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { RETENTION_CLASSES, type ClientRetention } from "@/lib/retention";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PeriodText } from "./marks";

/** What the client's administrator sees: periods, files near the end of theirs, holds
 * (without the reason) and what was deleted. Read-only. */
export function ClientRetentionView({ data }: { data: ClientRetention }) {
  const t = useTranslations("Retention");
  const locale = useLocale();
  const format = useFormatter();
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  return (
    <div className="flex flex-col gap-6">
      <Card data-testid="client-policies">
        <CardHeader>
          <CardTitle>{t("clientPolicies")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          {data.policies.length === 0 ? <p className="text-muted-foreground">{t("noProviders")}</p> : null}
          {data.policies.map((p) => (
            <div key={p.provider.id} className="flex flex-col gap-1">
              <h3 className="font-medium">{p.provider.name}</h3>
              {p.periods ? (
                <>
                  <p className="text-xs text-muted-foreground">{t("inForceSince", { date: p.approved_at ? day(p.approved_at) : "—" })}</p>
                  <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                    {RETENTION_CLASSES.map((k) => (
                      <div key={k} className="contents">
                        <dt className="text-muted-foreground">{t(`classes.${k}`)}</dt>
                        <dd>{p.periods ? <PeriodText months={p.periods[k]} /> : null}</dd>
                      </div>
                    ))}
                  </dl>
                </>
              ) : (
                <p className="text-muted-foreground">{t("clientNoPolicy")}</p>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      <Card data-testid="client-holds">
        <CardHeader>
          <CardTitle>{t("holdsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <p className="text-muted-foreground">{t("clientHoldsHelp")}</p>
          {data.holds.length === 0 ? <p>{t("noHolds")}</p> : null}
          <ul className="flex flex-col gap-1">
            {data.holds.map((h) => (
              <li key={`${h.provider}-${h.label}`} className="flex flex-wrap items-center gap-2" data-testid="client-hold">
                <Badge variant="danger">{h.label}</Badge>
                {t(`scopes.${h.scope}`)}: {h.audit_id ? <Link href={`/app/audits/${h.audit_id}`} className="text-primary hover:underline">{h.subject}</Link> : h.subject}
                <span className="text-xs text-muted-foreground">
                  {h.provider} · {t("holdSince", { date: day(h.since) })}
                </span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      <Card data-testid="client-upcoming">
        <CardHeader>
          <CardTitle>{t("upcomingTitle", { count: data.upcoming_total })}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <p className="text-muted-foreground">{t("upcomingHelp")}</p>
          {data.upcoming_total > data.upcoming.length ? <p className="text-xs text-muted-foreground">{t("upcomingShown", { shown: data.upcoming.length })}</p> : null}
          <ul className="flex flex-col divide-y">
            {data.upcoming.map((u, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2 py-1.5">
                <span className="break-all">{u.label ?? t("internalFile")}</span>
                <Badge>{t(`classes.${u.kind}`)}</Badge>
                {u.held ? <Badge variant="danger">{t("onHold")}</Badge> : null}
                <span className="text-xs text-muted-foreground">
                  {u.audit_reference} · {u.provider} · {t("periodEnds", { date: day(u.eligible_at) })}
                </span>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      <Card data-testid="client-disposals">
        <CardHeader>
          <CardTitle>{t("clientDisposals")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          {data.disposals.length === 0 ? <p className="text-muted-foreground">{t("noDisposals")}</p> : null}
          <ul className="flex flex-col gap-1">
            {data.disposals.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{d.label}</span>
                <span className="text-xs text-muted-foreground">
                  {d.provider} · {d.approved_at ? day(d.approved_at) : "—"} · {t("disposedCount", { count: d.files })}
                </span>
                <a className="inline-flex items-center gap-1 text-primary hover:underline" href={`/api/v1/organizations/${data.organization.id}/retention/client/lists/${d.id}/record?locale=${locale}`}>
                  <Download className="size-3" aria-hidden /> {t("downloadRecord")}
                </a>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
