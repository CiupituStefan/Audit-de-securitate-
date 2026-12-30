import { getFormatter, getTranslations } from "next-intl/server";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import type { HistoryItem } from "@/lib/types";

const OUTCOME_VARIANT = { success: "success", failure: "danger", denied: "warning" } as const;

/** Engagement history, read from the append-only audit log. */
export async function HistoryList({ items }: { items: HistoryItem[] | null }) {
  const t = await getTranslations("AuditDetail");
  const ts = await getTranslations("AuditStatus");
  const td = await getTranslations("Dashboard");
  const format = await getFormatter();
  const tl = await getTranslations("SecurityLog");
  const who = (h: HistoryItem) => {
    const name = h.actor_kind === "person" ? (h.actor_name ?? h.actor_email ?? tl("actors.other")) : tl(`actors.${h.actor_kind}`);
    const more = [h.actor_organization, h.actor_name_now ? tl("nameNow", { name: h.actor_name_now }) : null, h.actor_name_unsure ? tl("nameUnsure") : null].filter(Boolean);
    return more.length ? `${name} (${more.join("; ")})` : name;
  };
  const statusLabel = (v: unknown) => (typeof v === "string" && ts.has(v as Parameters<typeof ts>[0]) ? ts(v as Parameters<typeof ts>[0]) : String(v));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("historyTitle")}</CardTitle>
      </CardHeader>
      <CardContent>
        {items === null ? (
          <p className="text-sm text-destructive">{td("loadError")}</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("historyEmpty")}</p>
        ) : (
          <ol className="flex flex-col gap-3" data-testid="audit-history">
            {items.map((h) => (
              <li key={h.id} className="flex flex-col gap-0.5 border-l-2 pl-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{h.what}</span>
                  {h.action === "audit.status_change" ? (
                    <span className="text-muted-foreground">
                      {statusLabel(h.details.from)} → {statusLabel(h.details.to)}
                    </span>
                  ) : null}
                  {h.outcome !== "success" ? <Badge variant={OUTCOME_VARIANT[h.outcome]}>{td(`outcomes.${h.outcome}`)}</Badge> : null}
                </div>
                <span className="text-xs text-muted-foreground">
                  {format.dateTime(new Date(h.occurred_at), { dateStyle: "medium", timeStyle: "short" })}
                  {h.actor_kind !== "nobody" ? ` · ${t("historyBy", { actor: who(h) })}` : ""}
                </span>
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}
