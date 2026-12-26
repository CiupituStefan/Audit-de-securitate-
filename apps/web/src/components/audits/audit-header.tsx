import { getFormatter, getTranslations } from "next-intl/server";
import { ArrowLeft, Pencil } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { AuditStatusBadge } from "@/components/audits/status-badges";
import { AuditTabs } from "@/components/audits/audit-tabs";
import { HoldBadges } from "@/components/retention/marks";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import type { AuditDetail } from "@/lib/types";

export async function AuditHeader({ audit }: { audit: AuditDetail }) {
  const t = await getTranslations("AuditDetail");
  const tc = await getTranslations("Common");
  const format = await getFormatter();
  const viewer = { provider: t("viewerProvider"), client: t("viewerClient"), platform: t("viewerPlatform") }[audit.viewer_side];
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  return (
    <div className="flex flex-col gap-4">
      <Link href="/app/audits" className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("back")}
      </Link>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex min-w-0 flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-muted-foreground" data-testid="audit-reference">
              {audit.reference}
            </span>
            <AuditStatusBadge status={audit.status} />
            <Badge>{viewer}</Badge>
            <HoldBadges holds={audit.legal_holds} />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight break-words">{audit.title}</h1>
          <p className="text-sm text-muted-foreground">
            {audit.client_organization.name} · {audit.lead_auditor.full_name}
            {audit.start_date && audit.end_date
              ? ` · ${format.dateTimeRange(new Date(audit.start_date), new Date(audit.end_date), { dateStyle: "medium" })}`
              : ""}
          </p>
        </div>
        {audit.permissions.manage && !closed ? (
          <Link href={`/app/audits/${audit.id}/edit`} className={buttonVariants({ variant: "outline", size: "sm" })}>
            <Pencil aria-hidden />
            {tc("edit")}
          </Link>
        ) : null}
      </div>
      <AuditTabs auditId={audit.id} />
    </div>
  );
}
