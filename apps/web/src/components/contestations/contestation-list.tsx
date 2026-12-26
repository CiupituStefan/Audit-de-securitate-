import { useFormatter, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { CONTEST_VARIANT, OPEN_STATUSES, dueDate, type Contestation } from "@/lib/contestation";
import { tx } from "@/lib/technical";
import { Badge } from "@/components/ui/badge";

/** Open contestations first (they carry the due dates), then the closed ones. */
export function ContestationList({ auditId, items, clientView }: { auditId: string; items: Contestation[]; clientView: boolean }) {
  const t = useTranslations("Contestations");
  const open = items.filter((c) => OPEN_STATUSES.includes(c.status));
  const closed = items.filter((c) => !OPEN_STATUSES.includes(c.status));
  if (items.length === 0)
    return (
      <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="contestations-empty">
        {clientView ? t("emptyClient") : t("empty")}
      </p>
    );
  return (
    <div className="flex flex-col gap-6" data-testid="contestations">
      <Group title={t("openTitle", { count: open.length })} auditId={auditId} items={open} />
      {closed.length > 0 ? <Group title={t("closedTitle", { count: closed.length })} auditId={auditId} items={closed} /> : null}
    </div>
  );
}

function Group({ title, auditId, items }: { title: string; auditId: string; items: Contestation[] }) {
  const t = useTranslations("Contestations");
  const format = useFormatter();
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-sm font-medium">{title}</h3>
      {items.length === 0 ? <p className="text-sm text-muted-foreground">{t("noneOpen")}</p> : null}
      <ul className="flex flex-col gap-2">
        {items.map((c) => {
          const due = dueDate(c);
          return (
            <li key={c.id} className="rounded-lg border bg-card p-3" data-testid={`contestation-${c.label}`}>
              <div className="flex flex-wrap items-center gap-2">
                <Link href={`/app/audits/${auditId}/contestations/${c.id}`} className="font-medium break-words text-primary hover:underline">
                  {c.label} · {c.target_label}
                </Link>
                <Badge variant={CONTEST_VARIANT[c.status]}>{tx(t, `statuses.${c.status}`)}</Badge>
                {c.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                {tx(t, `kinds.${c.target_kind}`)} · {tx(t, `grounds.${c.grounds}`)} · {t("openedOn", { date: day(c.created_at) })}
                {due ? ` · ${c.status === "RESPONDED" ? t("decisionBy", { date: day(due) }) : t("responseBy", { date: day(due) })}` : ""}
              </p>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
