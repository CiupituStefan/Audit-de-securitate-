import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ClipboardList, Plus, Search } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { auditManagerMemberships, buildQuery } from "@/lib/audits";
import { AUDIT_STATUSES, type Audit, type Page } from "@/lib/types";
import { AuditStatusBadge } from "@/components/audits/status-badges";
import { Pagination } from "@/components/audits/pagination";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

const PAGE_SIZE = 20;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Audits" });
  return { title: t("title"), robots: { index: false } };
}

function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export default async function AuditsPage({ params, searchParams }: PageProps<"/[locale]/app/audits">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const q = one(sp.q)?.slice(0, 100) ?? "";
  const statusParam = one(sp.status);
  const status = AUDIT_STATUSES.find((s) => s === statusParam);
  const page = Math.max(1, Number.parseInt(one(sp.page) ?? "1", 10) || 1);

  const t = await getTranslations("Audits");
  const ts = await getTranslations("AuditStatus");
  const tc = await getTranslations("Common");
  const format = await getFormatter();
  const session = await getSession(locale);
  const canCreate = session ? auditManagerMemberships(session.user.memberships).length > 0 : false;
  const result = await load<Page<Audit>>(
    `/audits${buildQuery({ q, status, page, page_size: PAGE_SIZE })}`,
    locale,
  );
  const filtered = Boolean(q || status);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <PageHeader title={t("title")} subtitle={t("subtitle")} />
        {canCreate ? (
          <Link href="/app/audits/new" className={buttonVariants()}>
            <Plus aria-hidden />
            {t("create")}
          </Link>
        ) : null}
      </div>

      <form method="get" role="search" className="flex flex-col gap-3 rounded-lg border bg-card p-4 sm:flex-row sm:items-end">
        <div className="flex flex-1 flex-col gap-1.5">
          <Label htmlFor="q">{t("searchLabel")}</Label>
          <Input id="q" name="q" type="search" defaultValue={q} placeholder={t("searchPlaceholder")} maxLength={100} />
        </div>
        <div className="flex flex-col gap-1.5 sm:w-56">
          <Label htmlFor="status">{t("statusFilter")}</Label>
          <Select id="status" name="status" defaultValue={status ?? ""}>
            <option value="">{t("allStatuses")}</option>
            {AUDIT_STATUSES.map((s) => (
              <option key={s} value={s}>
                {ts(s)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex gap-2">
          <Button type="submit" variant="secondary">
            <Search aria-hidden />
            {tc("search")}
          </Button>
          {filtered ? (
            <Link href="/app/audits" className={buttonVariants({ variant: "ghost" })}>
              {tc("reset")}
            </Link>
          ) : null}
        </div>
      </form>

      {!result.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : result.data.items.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-start gap-3 p-6">
            <ClipboardList aria-hidden className="size-5 text-muted-foreground" />
            <p className="font-medium">{filtered ? t("emptyFiltered") : t("empty")}</p>
            {!filtered ? (
              <p className="max-w-prose text-sm text-muted-foreground">{canCreate ? t("emptyManager") : t("emptyClient")}</p>
            ) : null}
            {!filtered && canCreate ? (
              <Link href="/app/audits/new" className={buttonVariants({ size: "sm" })}>
                <Plus aria-hidden />
                {t("create")}
              </Link>
            ) : null}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b bg-muted/60 text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.reference")}</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.title")}</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.client")}</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.lead")}</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.period")}</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">{t("columns.status")}</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {result.data.items.map((a) => (
                  <tr key={a.id} className="hover:bg-muted/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-muted-foreground">{a.reference}</td>
                    <td className="px-4 py-3">
                      <Link href={`/app/audits/${a.id}`} className="font-medium text-primary hover:underline">
                        {a.title}
                      </Link>
                    </td>
                    <td className="px-4 py-3">{a.client_organization.name}</td>
                    <td className="px-4 py-3">{a.lead_auditor.full_name}</td>
                    <td className="whitespace-nowrap px-4 py-3 tabular-nums text-muted-foreground">
                      {a.start_date && a.end_date
                        ? t("period", {
                            start: format.dateTime(new Date(a.start_date), { dateStyle: "medium" }),
                            end: format.dateTime(new Date(a.end_date), { dateStyle: "medium" }),
                          })
                        : t("notScheduled")}
                    </td>
                    <td className="px-4 py-3">
                      <AuditStatusBadge status={a.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border-t p-4">
            <Pagination
              basePath="/app/audits"
              params={{ q: q || undefined, status }}
              page={result.data.page}
              pageSize={result.data.page_size}
              total={result.data.total}
            />
          </div>
        </Card>
      )}
    </div>
  );
}
