import { getTranslations } from "next-intl/server";
import { ClipboardList } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { Audit, Page } from "@/lib/types";
import { AuditStatusBadge } from "@/components/audits/status-badges";
import { EmptyStateCard } from "@/components/dashboard/empty-state";
import { Alert } from "@/components/ui/alert";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

/** Most recent audits of one organisation, read from the API (no placeholder data). */
export async function AuditsCard({
  organizationId,
  locale,
  title,
  emptyBody,
  countLabel,
}: {
  organizationId: string;
  locale: string;
  title: string;
  emptyBody: string;
  countLabel: (total: number) => string;
}) {
  const t = await getTranslations("Audits");
  const res = await load<Page<Audit>>(`/audits?organization_id=${organizationId}&page_size=5`, locale);
  if (res.ok && res.data.total === 0) return <EmptyStateCard title={title} body={emptyBody} icon={ClipboardList} />;
  return (
    <Card data-testid="audits-card">
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {!res.ok ? (
          <Alert variant="error">{t("loadError")}</Alert>
        ) : (
          <>
            <p className="text-sm text-muted-foreground">{countLabel(res.data.total)}</p>
            <ul className="flex flex-col divide-y rounded-md border">
              {res.data.items.map((a) => (
                <li key={a.id} className="flex flex-col gap-1 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <Link href={`/app/audits/${a.id}`} className="font-medium text-primary hover:underline">
                      {a.title}
                    </Link>
                    <p className="text-xs text-muted-foreground">
                      {a.reference} · {a.client_organization.name}
                    </p>
                  </div>
                  <AuditStatusBadge status={a.status} />
                </li>
              ))}
            </ul>
            <Link href="/app/audits" className={buttonVariants({ variant: "outline", size: "sm", className: "w-fit" })}>
              {t("viewAll")}
            </Link>
          </>
        )}
      </CardContent>
    </Card>
  );
}
