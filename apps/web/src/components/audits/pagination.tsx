import { useTranslations } from "next-intl";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { buildQuery, totalPages } from "@/lib/audits";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** Server-rendered pagination: plain links that keep the current filters. */
export function Pagination({
  basePath,
  params,
  page,
  pageSize,
  total,
}: {
  basePath: string;
  params: Record<string, string | undefined>;
  page: number;
  pageSize: number;
  total: number;
}) {
  const t = useTranslations("Common");
  const pages = totalPages(total, pageSize);
  const href = (p: number) => `${basePath}${buildQuery({ ...params, page: p > 1 ? p : undefined })}`;
  const linkClass = (disabled: boolean) =>
    cn(buttonVariants({ variant: "outline", size: "sm" }), disabled && "pointer-events-none opacity-50");
  return (
    <nav aria-label={t("pageOf", { page, pages })} className="flex flex-wrap items-center justify-between gap-3 text-sm">
      <span className="text-muted-foreground" data-testid="results-total">
        {t("results", { total })} · {t("pageOf", { page, pages })}
      </span>
      <div className="flex gap-2">
        <Link href={href(page - 1)} className={linkClass(page <= 1)} aria-disabled={page <= 1} rel="prev">
          <ChevronLeft aria-hidden />
          <span className="hidden sm:inline">{t("previous")}</span>
        </Link>
        <Link href={href(page + 1)} className={linkClass(page >= pages)} aria-disabled={page >= pages} rel="next">
          <span className="hidden sm:inline">{t("next")}</span>
          <ChevronRight aria-hidden />
        </Link>
      </div>
    </nav>
  );
}
