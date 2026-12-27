import { useTranslations } from "next-intl";
import { Check } from "lucide-react";
import { cn } from "@/lib/utils";
import type { AuditStatus } from "@/lib/types";

/** Status stepper along the workflow's main path (derived from the real status). */
export function AuditProgress({ status, steps }: { status: AuditStatus; steps: AuditStatus[] }) {
  const t = useTranslations("AuditStatus");
  const td = useTranslations("AuditDetail");
  const ta = useTranslations("Audits");
  if (status === "CANCELLED") {
    return <p className="text-sm text-destructive">{td("progressCancelled")}</p>;
  }
  const current = steps.indexOf(status);
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted-foreground" data-testid="progress-label">
        {ta("progressLabel", { step: current + 1, steps: steps.length })}
      </p>
      <div
        role="progressbar"
        aria-label={ta("progressTitle")}
        aria-valuemin={1}
        aria-valuemax={steps.length}
        aria-valuenow={current + 1}
        aria-valuetext={t(status)}
        className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div className="h-full rounded-full bg-primary" style={{ width: `${((current + 1) / steps.length) * 100}%` }} />
      </div>
      <ol className="grid gap-2 text-xs sm:grid-cols-4 lg:grid-cols-7">
        {steps.map((step, i) => (
          <li
            key={step}
            aria-current={i === current ? "step" : undefined}
            className={cn(
              "flex items-center gap-1.5",
              i < current && "text-success",
              i === current && "font-semibold text-foreground",
              i > current && "text-muted-foreground",
            )}
          >
            <span
              className={cn(
                "flex size-5 shrink-0 items-center justify-center rounded-full border text-[10px]",
                i < current && "border-success bg-success/10",
                i === current && "border-primary bg-primary text-primary-foreground",
              )}
            >
              {i < current ? <Check aria-hidden className="size-3" /> : i + 1}
            </span>
            {t(step)}
          </li>
        ))}
      </ol>
    </div>
  );
}
