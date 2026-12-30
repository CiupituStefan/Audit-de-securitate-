import { getTranslations } from "next-intl/server";
import { EventList } from "@/components/security-log/event-list";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Link } from "@/i18n/navigation";
import type { LogEvent } from "@/lib/security-log";

/** The latest events, in the words of the security log, which has all of them. */
export async function EventsTable({ events, organizationId, client = false }: { events: LogEvent[] | null; organizationId: string; client?: boolean }) {
  const t = await getTranslations("Dashboard");
  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>{t("recentEvents")}</CardTitle>
        {events !== null ? (
          <Link href={`/app/security-log?org=${organizationId}`} className="text-sm text-primary underline underline-offset-2">
            {t("allEvents")}
          </Link>
        ) : null}
      </CardHeader>
      <CardContent className="px-0 pb-2">
        {events === null ? (
          <p className="px-6 pb-4 text-sm text-muted-foreground">{t("noPermissionEvents")}</p>
        ) : events.length === 0 ? (
          <p className="px-6 pb-4 text-sm text-muted-foreground">{t("noEvents")}</p>
        ) : (
          <EventList events={events} clientId={client ? organizationId : null} brief testId="recent-events" />
        )}
      </CardContent>
    </Card>
  );
}
