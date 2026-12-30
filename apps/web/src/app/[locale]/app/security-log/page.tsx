import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { LogView } from "@/components/security-log/log-view";
import { Alert } from "@/components/ui/alert";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { logMemberships, PAGE_SIZE, readFilter, toApi, type LogChoices, type LogEvent } from "@/lib/security-log";
import { getSession } from "@/lib/server-api";

type Props = PageProps<"/[locale]/app/security-log">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "SecurityLog" });
  return { title: t("title"), robots: { index: false } };
}

export default async function SecurityLogPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("SecurityLog");
  const format = await getFormatter();
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = logMemberships(session?.user.memberships ?? []);
  const sp = await searchParams;
  const wanted = [sp.org].flat()[0];
  const org = orgs.find((o) => o.organization_id === wanted) ?? orgs[0];
  const filter = { ...readFilter(sp), organization: undefined };
  const api = org ? `/organizations/${org.organization_id}/audit-events` : "";
  const [events, choices] = org
    ? await Promise.all([
        load<LogEvent[]>(`${api}?${new URLSearchParams({ ...toApi(filter), limit: String(PAGE_SIZE + 1) })}`, locale),
        load<LogChoices>(`${api}/filters`, locale),
      ])
    : [null, null];
  const client = org?.organization_kind === "client";
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t(client ? "subtitleClient" : "subtitleFirm", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("columns.organization")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/security-log?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {!org ? <Alert variant="info">{t("noAccess")}</Alert> : null}
      {choices?.ok ? (
        <Alert variant="info" data-testid="log-complete-since">
          {t(client ? "completeClient" : "completeFirm", { when: format.dateTime(new Date(choices.data.complete_since), "full") })}
        </Alert>
      ) : null}
      {choices && !choices.ok ? <Alert variant="error">{t("loadError")}</Alert> : null}
      {org && events && choices?.ok ? (
        <LogView
          path="/app/security-log"
          base={{ org: org.organization_id }}
          filter={filter}
          events={events}
          choices={choices.data}
          categories={choices.data.categories}
          filePath={`${api}/file`}
          clientId={client ? org.organization_id : null}
          hasPassword={session?.user.has_password ?? true}
        />
      ) : null}
    </div>
  );
}
