import { getFormatter, getTranslations } from "next-intl/server";
import { Badge } from "@/components/ui/badge";
import { Link } from "@/i18n/navigation";
import { detailLines, OUTCOME_VARIANT, recordHref, type LogEvent } from "@/lib/security-log";

/** Events of the security log in plain words. What is in them was decided by the server. */
export async function EventList({ events, clientId = null, platform = false, brief = false, testId }: { events: LogEvent[]; clientId?: string | null; platform?: boolean; brief?: boolean; testId?: string }) {
  const t = await getTranslations("SecurityLog");
  const format = await getFormatter();
  const th = "px-3 py-2 font-medium first:pl-6 last:pr-6";
  const td = "px-3 py-2.5 align-top first:pl-6 last:pr-6";
  return (
    <div className="overflow-x-auto" role="region" aria-label={t("listLabel")} tabIndex={0}>
      <table className="w-full text-left text-sm" data-testid={testId}>
        <thead className="border-y bg-muted/60 text-xs text-muted-foreground">
          <tr>
            <th scope="col" className={th}>{t("columns.when")}</th>
            <th scope="col" className={th}>{t("columns.what")}</th>
            <th scope="col" className={th}>{t("columns.who")}</th>
            {platform ? <th scope="col" className={th}>{t("columns.organization")}</th> : null}
            <th scope="col" className={th}>{t("columns.outcome")}</th>
            <th scope="col" className={th}>{t("columns.from")}</th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {events.map((e) => {
            const href = platform ? null : recordHref(e, clientId);
            const lines = detailLines(e.details);
            return (
              <tr key={e.id} data-action={e.action}>
                <td className={`${td} whitespace-nowrap tabular-nums text-muted-foreground`}>
                  <time dateTime={e.occurred_at}>{format.dateTime(new Date(e.occurred_at), { dateStyle: "medium", timeStyle: "medium" })}</time>
                </td>
                <td className={`${td} min-w-64`}>
                  <span className="font-medium">{e.what}</span>
                  {e.target_name && e.target_id !== e.audit_id ? (
                    <span className="block break-words text-xs">{href ? <Link href={href} className="inline-block min-h-6 leading-6 text-primary underline underline-offset-2">{e.target_name}</Link> : e.target_name}{e.target_name_now ? <span className="block text-muted-foreground">{t("nameNow", { name: e.target_name_now })}</span> : null}</span>
                  ) : null}
                  {e.audit_id && e.audit_reference ? (
                    <span className="block text-xs">
                      {t("inAudit")}{" "}
                      {platform ? (
                        e.audit_reference
                      ) : (
                        <Link href={`/app/audits/${e.audit_id}`} className="inline-block min-h-6 leading-6 text-primary underline underline-offset-2">
                          {e.audit_reference}
                        </Link>
                      )}
                    </span>
                  ) : null}
                  {!brief ? (
                    <details className="mt-1 text-xs text-muted-foreground">
                      <summary className="min-h-6 w-fit cursor-pointer leading-6">{t("details")}</summary>
                      <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 break-all font-mono">
                        <dt>{t("eventNumber")}</dt>
                        <dd>{e.id}</dd>
                        <dt>{t("kind")}</dt>
                        <dd>{e.action}</dd>
                        {e.browser ? (
                          <>
                            <dt>{t("browser")}</dt>
                            <dd>{e.browser}</dd>
                          </>
                        ) : null}
                        {lines.map(([k, v]) => (
                          <div key={k} className="contents">
                            <dt>{k}</dt>
                            <dd>{v}</dd>
                          </div>
                        ))}
                      </dl>
                    </details>
                  ) : null}
                </td>
                <td className={`${td} break-words`}>
                  {e.actor_kind === "person" ? (e.actor_name ?? e.actor_email ?? t("actors.other")) : t(`actors.${e.actor_kind}`)}
                  {e.actor_name_now ? <span className="block text-xs text-muted-foreground">{t("nameNow", { name: e.actor_name_now })}</span> : null}
                  {e.actor_name_unsure ? <span className="block text-xs text-muted-foreground">{t("nameUnsure")}</span> : null}
                  {e.actor_kind === "platform_admin" && e.actor_name ? <span className="block text-xs text-muted-foreground">{e.actor_name}</span> : null}
                  {e.actor_organization ? <span className="block text-xs text-muted-foreground">{e.actor_organization}</span> : null}
                  {e.actor_email && e.actor_name ? <span className="block break-all text-xs text-muted-foreground">{e.actor_email}</span> : null}
                </td>
                {platform ? <td className={td}>{e.organization?.name ?? "—"}</td> : null}
                <td className={td}>
                  <Badge variant={OUTCOME_VARIANT[e.outcome]}>{t(`outcomes.${e.outcome}`)}</Badge>
                </td>
                <td className={`${td} text-xs text-muted-foreground`}>
                  <span className="font-mono">{e.ip_address ?? "—"}</span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
