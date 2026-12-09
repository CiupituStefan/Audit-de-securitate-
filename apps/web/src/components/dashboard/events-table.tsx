import { getFormatter, getTranslations } from "next-intl/server";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AuditEvent } from "@/lib/types";

const OUTCOME_VARIANT = { success: "success", failure: "danger", denied: "warning" } as const;

export async function EventsTable({ events }: { events: AuditEvent[] | null }) {
  const t = await getTranslations("Dashboard");
  const format = await getFormatter();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("recentEvents")}</CardTitle>
      </CardHeader>
      <CardContent className="px-0 pb-2">
        {events === null ? (
          <p className="px-6 pb-4 text-sm text-muted-foreground">{t("noPermissionEvents")}</p>
        ) : events.length === 0 ? (
          <p className="px-6 pb-4 text-sm text-muted-foreground">{t("noEvents")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-y bg-muted/60 text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="px-6 py-2 font-medium">{t("eventColumns.time")}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t("eventColumns.action")}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t("eventColumns.outcome")}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t("eventColumns.actor")}</th>
                  <th scope="col" className="px-6 py-2 font-medium">{t("eventColumns.ip")}</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {events.map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap px-6 py-2.5 tabular-nums text-muted-foreground">
                      {format.dateTime(new Date(e.occurred_at), "full")}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-xs">{e.action}</td>
                    <td className="px-3 py-2.5">
                      <Badge variant={OUTCOME_VARIANT[e.outcome]}>{t(`outcomes.${e.outcome}`)}</Badge>
                    </td>
                    <td className="px-3 py-2.5">{e.actor_email ?? "—"}</td>
                    <td className="px-6 py-2.5 font-mono text-xs text-muted-foreground">{e.ip_address ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
