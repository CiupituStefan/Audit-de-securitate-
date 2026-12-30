import { getTranslations } from "next-intl/server";
import { EventList } from "@/components/security-log/event-list";
import { LogFile } from "@/components/security-log/log-file";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Link } from "@/i18n/navigation";
import type { Loaded } from "@/lib/audit-data";
import { LOG_CATEGORIES, LOG_OUTCOMES, PAGE_SIZE, today, toSearch, type LogCategory, type LogChoices, type LogEvent, type LogFilter } from "@/lib/security-log";

/** The search, one page of events and the file. The same for an organisation and the platform. */
export async function LogView({
  path,
  base,
  filter,
  events,
  choices,
  organizations,
  categories = LOG_CATEGORIES,
  filePath,
  clientId = null,
  hasPassword,
}: {
  path: string;
  /** What the page's address needs besides the search. */
  base: Record<string, string>;
  filter: LogFilter;
  events: Loaded<LogEvent[]>;
  choices?: LogChoices;
  /** Only for platform administrators. */
  organizations?: { id: string; name: string }[];
  categories?: readonly LogCategory[];
  filePath: string;
  clientId?: string | null;
  hasPassword: boolean;
}) {
  const t = await getTranslations("SecurityLog");
  const platform = organizations !== undefined;
  const shown = events.ok ? events.data.slice(0, PAGE_SIZE) : [];
  const older = events.ok && events.data.length > PAGE_SIZE ? shown.at(-1) : undefined;
  const search: LogFilter = { ...filter, before: undefined };
  const filtered = Object.values(search).some(Boolean);
  const day = today();
  const group = "flex min-w-0 flex-col gap-1.5";
  return (
    <>
      <form method="get" role="search" aria-label={t("search")} className="grid gap-3 rounded-md border bg-card p-3 sm:grid-cols-2 lg:grid-cols-3">
        {Object.entries(base).map(([k, v]) => (
          <input key={k} type="hidden" name={k} value={v} />
        ))}
        <div className={group}>
          <Label htmlFor="log-from">{t("from")}</Label>
          <Input id="log-from" name="from" type="date" max={day} defaultValue={filter.from ?? ""} />
        </div>
        <div className={group}>
          <Label htmlFor="log-to">{t("to")}</Label>
          <Input id="log-to" name="to" type="date" max={day} defaultValue={filter.to ?? ""} />
        </div>
        <div className={group}>
          <Label htmlFor="log-outcome">{t("columns.outcome")}</Label>
          <Select id="log-outcome" name="outcome" defaultValue={filter.outcome ?? ""}>
            <option value="">{t("all")}</option>
            {LOG_OUTCOMES.map((o) => (
              <option key={o} value={o}>
                {t(`outcomes.${o}`)}
              </option>
            ))}
          </Select>
        </div>
        <div className={group}>
          <Label htmlFor="log-category">{t("category")}</Label>
          <Select id="log-category" name="category" defaultValue={filter.category ?? ""}>
            <option value="">{t("all")}</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {t(`categories.${c}`)}
              </option>
            ))}
          </Select>
        </div>
        {choices ? (
          <>
            <div className={group}>
              <Label htmlFor="log-person">{t("person")}</Label>
              <Select id="log-person" name="person" defaultValue={filter.person ?? ""}>
                <option value="">{t("all")}</option>
                {choices.people.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.organization ? `${p.full_name} (${p.organization})` : p.full_name}
                  </option>
                ))}
              </Select>
            </div>
            <div className={group}>
              <Label htmlFor="log-audit">{t("audit")}</Label>
              <Select id="log-audit" name="audit" defaultValue={filter.audit ?? ""}>
                <option value="">{t("all")}</option>
                {choices.audits.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.reference} — {a.title}
                  </option>
                ))}
              </Select>
            </div>
          </>
        ) : null}
        {platform ? (
          <div className={group}>
            <Label htmlFor="log-organization">{t("columns.organization")}</Label>
            <Select id="log-organization" name="organization" defaultValue={filter.organization ?? ""}>
              <option value="">{t("all")}</option>
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </Select>
          </div>
        ) : null}
        <div className="flex flex-wrap items-center gap-3 sm:col-span-full">
          <Button type="submit" size="sm">
            {t("show")}
          </Button>
          {filtered ? (
            <Link href={`${path}?${toSearch(base, {})}`} className="text-sm text-primary underline underline-offset-2">
              {t("clear")}
            </Link>
          ) : null}
        </div>
      </form>

      <Card>
        <CardHeader>
          <CardTitle>{t("events")}</CardTitle>
        </CardHeader>
        <CardContent className="px-0 pb-4">
          {!events.ok ? (
            <div className="px-6">
              <Alert variant="error">{t("loadError")}</Alert>
            </div>
          ) : shown.length === 0 ? (
            <p className="px-6 text-sm text-muted-foreground">{filtered || filter.before ? t("noneFound") : t("none")}</p>
          ) : (
            <EventList events={shown} clientId={clientId} platform={platform} testId="security-log" />
          )}
          {older || filter.before ? (
            <nav aria-label={t("pages")} className="flex flex-wrap gap-4 px-6 pt-4 text-sm">
              {filter.before ? (
                <Link href={`${path}?${toSearch(base, search)}`} className="text-primary underline underline-offset-2">
                  {t("newest")}
                </Link>
              ) : null}
              {older ? (
                <Link href={`${path}?${toSearch(base, search, { before: String(older.id) })}`} className="text-primary underline underline-offset-2">
                  {t("older")}
                </Link>
              ) : null}
            </nav>
          ) : null}
        </CardContent>
      </Card>

      <LogFile key={toSearch(base, search)} path={filePath} filter={search} maxDays={choices?.file_max_days} hasPassword={hasPassword} today={day} />
    </>
  );
}
