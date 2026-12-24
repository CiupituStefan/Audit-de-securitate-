import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import { getSession } from "@/lib/server-api";
import type { CalendarEvent, CalendarFilters } from "@/lib/operations";
import { EventList } from "@/components/operations/calendar-panel";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

type Props = PageProps<"/[locale]/app/calendar">;
const VIEWS = ["general", "mine", "auditor", "client"] as const;
const UUID = /^[0-9a-f-]{36}$/i;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "CalendarPage" });
  return { title: t("title"), robots: { index: false } };
}

const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

/**
 * General / per-auditor / per-client calendar views across the caller's audits. What
 * each role may see is decided by the API (team membership, tenant, visibility).
 */
export default async function CalendarPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("CalendarPage");
  const session = await getSession(locale);
  const rawView = one(sp.view) ?? "general";
  const view = (VIEWS as readonly string[]).includes(rawView) ? (rawView as (typeof VIEWS)[number]) : "general";
  const today = new Date();
  const fromDay = DAY.test(one(sp.from) ?? "") ? one(sp.from)! : today.toISOString().slice(0, 10);
  const toDay = DAY.test(one(sp.to) ?? "") ? one(sp.to)! : new Date(today.getTime() + 30 * 86_400_000).toISOString().slice(0, 10);
  const client = one(sp.client_id) ?? "";
  const auditor = one(sp.user_id) ?? "";
  const includeCancelled = one(sp.include_cancelled) === "1";
  const query = buildQuery({
    from: `${fromDay}T00:00:00Z`,
    to: `${toDay}T23:59:59Z`,
    include_cancelled: includeCancelled ? "true" : undefined,
    user_id: view === "mine" ? session?.user.id : view === "auditor" && UUID.test(auditor) ? auditor : undefined,
    client_id: view === "client" && UUID.test(client) ? client : undefined,
  });
  const [res, filters] = await Promise.all([
    load<CalendarEvent[]>(`/calendar${query}`, locale),
    load<CalendarFilters>("/calendar/filters", locale),
  ]);
  const auditors = filters.ok ? filters.data.auditors : [];
  const clients = filters.ok ? filters.data.clients : [];

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      <form method="get" className="grid gap-3 rounded-lg border bg-card p-4 sm:grid-cols-3 lg:grid-cols-6 lg:items-end" role="search">
        <label className="flex flex-col gap-1 text-sm">
          {t("view")}
          <Select name="view" defaultValue={view}>
            {VIEWS.map((v) => (
              <option key={v} value={v}>
                {t(`views.${v}` as Parameters<typeof t>[0])}
              </option>
            ))}
          </Select>
        </label>
        <label className="flex flex-col gap-1 text-sm">
          {t("from")}
          <Input type="date" name="from" defaultValue={fromDay} />
        </label>
        <label className="flex flex-col gap-1 text-sm">
          {t("to")}
          <Input type="date" name="to" defaultValue={toDay} aria-describedby="cal-range-help" />
        </label>
        <label className="flex flex-col gap-1 text-sm">
          {t("auditor")}
          <Select name="user_id" defaultValue={auditor} data-testid="cal-auditor">
            <option value="">{t("any")}</option>
            {auditors.map((a) => (
              <option key={a.id} value={a.id}>
                {a.full_name} ({a.email})
              </option>
            ))}
          </Select>
        </label>
        <label className="flex flex-col gap-1 text-sm">
          {t("client")}
          <Select name="client_id" defaultValue={client} data-testid="cal-client">
            <option value="">{t("any")}</option>
            {clients.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </Select>
        </label>
        <div className="flex flex-col gap-2">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="include_cancelled" value="1" defaultChecked={includeCancelled} />
            {t("includeCancelled")}
          </label>
          <Button type="submit" variant="outline">
            {t("apply")}
          </Button>
        </div>
        <p id="cal-range-help" className="text-xs text-muted-foreground sm:col-span-3 lg:col-span-6">
          {t("rangeHelp")}
        </p>
      </form>
      {!res.ok ? <Alert variant="error">{t("loadError")}</Alert> : <EventList events={res.data} canManage={false} />}
    </div>
  );
}
