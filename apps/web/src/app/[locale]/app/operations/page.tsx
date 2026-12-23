import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { Dashboard } from "@/lib/operations";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const ROLES = ["platform", "lead", "reviewer", "client"] as const;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/operations">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Dashboards" });
  return { title: t("title"), robots: { index: false } };
}

const UUID = /^[0-9a-f-]{36}$/i;

/**
 * Role dashboards. Every figure is computed by the API for the caller's role and
 * organizations; a dashboard the caller has no right to answers 404 and is not shown.
 */
export default async function OperationsDashboardPage({ params }: PageProps<"/[locale]/app/operations">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Dashboards");
  const format = await getFormatter();
  const results = await Promise.all(ROLES.map(async (role) => [role, await load<Dashboard>(`/dashboards/${role}`, locale)] as const));
  const dashboards = results.filter(([, r]) => r.ok).map(([, r]) => (r as { ok: true; data: Dashboard }).data);
  const failed = results.some(([, r]) => !r.ok && r.status !== 404);
  const label = (key: string) => (t.has(`counters.${key}` as Parameters<typeof t>[0]) ? t(`counters.${key}` as Parameters<typeof t>[0]) : key);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      {failed ? <Alert variant="error">{t("none")}</Alert> : null}
      {dashboards.length === 0 && !failed ? <Alert variant="info">{t("none")}</Alert> : null}
      {dashboards.map((d) => (
        <section key={d.role} className="flex flex-col gap-3" data-testid={`dashboard-${d.role}`} aria-labelledby={`dash-${d.role}`}>
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 id={`dash-${d.role}`} className="text-lg font-semibold">
              {t(`roles.${d.role}` as Parameters<typeof t>[0])}
            </h2>
            <p className="text-xs text-muted-foreground">{t("generated", { date: format.dateTime(new Date(d.generated_at), { dateStyle: "medium", timeStyle: "short" }) })}</p>
          </div>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
            {d.counters.map((c) => (
              <div key={c.key} className="rounded-lg border bg-card p-4" data-testid={`counter-${c.key}`}>
                <dt className="text-xs text-muted-foreground">{label(c.key)}</dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums">{format.number(c.value)}</dd>
              </div>
            ))}
          </dl>
          {d.limitations.map((l) => (
            <Alert key={l} variant="warning">
              {t.has(`limitations.${l}` as Parameters<typeof t>[0]) ? t(`limitations.${l}` as Parameters<typeof t>[0]) : l}
            </Alert>
          ))}
          {Object.entries(d.items).some(([, rows]) => rows.length > 0) ? (
            <Card>
              <CardHeader>
                <CardTitle>{t("lists")}</CardTitle>
                <CardDescription>{t("subtitle")}</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                {Object.entries(d.items).map(([name, rows]) =>
                  rows.length === 0 ? null : (
                    <div key={name}>
                      <h3 className="text-sm font-medium">{label(name)}</h3>
                      <ul className="mt-1 flex flex-col divide-y text-sm">
                        {rows.slice(0, 10).map((row, i) => {
                          const auditId = typeof row.audit_id === "string" && UUID.test(row.audit_id) ? row.audit_id : null;
                          const head = typeof row.key === "string" ? `${label(row.key)}: ${String(row.value ?? "")}` : null;
                          const text =
                            head ??
                            [row.reference, row.name, row.title, row.kind, row.status, row.due_date, row.open_tasks]
                              .filter((v) => typeof v === "string" || typeof v === "number")
                              .join(" · ");
                          return (
                            <li key={i} className="py-1.5">
                              {auditId ? (
                                <Link href={`/app/audits/${auditId}/operations`} className="hover:underline">
                                  {text || auditId}
                                </Link>
                              ) : (
                                text
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ),
                )}
              </CardContent>
            </Card>
          ) : null}
        </section>
      ))}
    </div>
  );
}
