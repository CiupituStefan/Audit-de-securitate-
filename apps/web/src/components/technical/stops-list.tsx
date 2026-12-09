import { useFormatter, useTranslations } from "next-intl";
import type { EmergencyStop } from "@/lib/technical";
import { Badge } from "@/components/ui/badge";
import { ReasonAction } from "./reason-action";
import { tx } from "@/lib/technical";

export function StopsList({ stops, canLift }: { stops: EmergencyStop[]; canLift: boolean }) {
  const t = useTranslations("Technical");
  const format = useFormatter();
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" });
  if (stops.length === 0) return <p className="text-sm text-muted-foreground">{t("noStops")}</p>;
  return (
    <ul className="flex flex-col divide-y rounded-md border" data-testid="stops-list">
      {stops.map((s) => (
        <li key={s.id} className="flex flex-col gap-2 p-3 text-sm sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={s.lifted_at ? "neutral" : "danger"}>{s.lifted_at ? t("stopLifted") : t("stopActive")}</Badge>
              <span className="font-medium">{tx(t, `stopScope.${s.scope}`)}</span>
              <span className="text-xs text-muted-foreground">{when(s.created_at)}</span>
            </div>
            <p className="mt-1 whitespace-pre-line">{s.reason}</p>
            <p className="text-xs text-muted-foreground">
              {s.created_by ? t("by", { name: s.created_by.full_name }) : null}
              {s.lifted_at && s.lift_reason ? ` · ${t("stopLifted")}: ${s.lift_reason}` : null}
            </p>
          </div>
          {canLift && !s.lifted_at ? (
            <ReasonAction path={`/technical/stops/${s.id}/lift`} label={t("lift")} help={t("liftHelp")} confirmLabel={t("lift")} variant="outline" />
          ) : null}
        </li>
      ))}
    </ul>
  );
}
