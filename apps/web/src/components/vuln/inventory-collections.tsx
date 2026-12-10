import { getFormatter, getTranslations } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import type { InventoryCollection, InventoryStatus } from "@/lib/vuln";
import { tx } from "@/lib/technical";
import { Badge } from "@/components/ui/badge";

const STATUS_VARIANT: Record<InventoryStatus, "success" | "warning" | "neutral" | "danger"> = {
  complete: "success",
  partial: "warning",
  unknown: "neutral",
  failed: "danger",
  interrupted: "danger",
};

/**
 * Software inventory collections (Sprint 05.1) with their provenance: agent, task,
 * status, progress (received/total packages and batches), counts and error codes.
 * A collected package list is an inventory, never by itself proof of a vulnerability.
 */
export async function InventoryCollectionList({ items, auditLink = true }: { items: InventoryCollection[]; auditLink?: boolean }) {
  const t = await getTranslations("Vuln");
  const format = await getFormatter();
  const dt = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : "—");
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{t("invNoCollections")}</p>;
  return (
    <ul className="flex flex-col gap-3" data-testid="inventory-collections">
      {items.map((c) => (
        <li key={c.id} className="flex flex-col gap-2 rounded-md border p-3 text-sm" data-testid={`collection-${c.status}`}>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={STATUS_VARIANT[c.status] ?? "neutral"}>{tx(t, `invStatus.${c.status}`, c.status)}</Badge>
            <span className="text-muted-foreground">{dt(c.collected_at ?? c.received_at)}</span>
            {c.os_release.PRETTY_NAME ? <span>{c.os_release.PRETTY_NAME}</span> : null}
          </div>
          <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">{t("invProgress")}</dt>
              <dd data-testid="collection-progress">
                {t("invProgressValue", { received: c.received_packages, total: c.total_packages, batches: c.batches_received, expected: c.batches_expected })}
              </dd>
            </div>
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">{t("invResult")}</dt>
              <dd>{t("invResultValue", { created: c.created_count, updated: c.updated_count, unchanged: c.unchanged_count, retired: c.retired_count })}</dd>
            </div>
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">{t("invAgent")}</dt>
              <dd className="font-mono">{c.agent_id ? `${c.agent_id.slice(0, 8)} · ${c.agent_version ?? "?"}` : "—"}</dd>
            </div>
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">{t("invTask")}</dt>
              <dd className="font-mono">
                {auditLink ? (
                  <Link className="text-primary hover:underline" href={`/app/audits/${c.audit_id}/technical/tasks/${c.task_id}`}>
                    {c.task_id.slice(0, 8)}
                  </Link>
                ) : (
                  c.task_id.slice(0, 8)
                )}
              </dd>
            </div>
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">{t("invSources")}</dt>
              <dd>{c.sources.map((s) => `${String(s.manager ?? "?")}:${String(s.status ?? "?")}`).join(", ") || "—"}</dd>
            </div>
            <div className="flex justify-between gap-2 border-b py-0.5">
              <dt className="text-muted-foreground">SHA-256</dt>
              <dd className="font-mono" title={c.sha256}>
                {c.sha256.slice(0, 16)}…
              </dd>
            </div>
          </dl>
          {c.error_codes.length > 0 ? (
            <p className="text-xs text-warning" data-testid="collection-errors">
              {t("invErrors")}: {c.error_codes.map((e) => tx(t, `invError.${e}`, e)).join("; ")}
            </p>
          ) : null}
        </li>
      ))}
    </ul>
  );
}
