import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { ACTIVE_TASK_STATUSES, UUID_RE, type Evidence, type TaskDetail, tx } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { OutcomeBadge, TaskStatusBadge } from "@/components/technical/badges";
import { ReasonAction } from "@/components/technical/reason-action";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/tasks/[taskId]">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("taskDetails"), robots: { index: false } };
}

export default async function TaskPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/tasks/[taskId]">) {
  const { locale: raw, auditId, taskId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!UUID_RE.test(taskId)) notFound();
  const t = await getTranslations("Technical");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const taskRes = await load<TaskDetail>(`/audits/${audit.id}/technical/tasks/${taskId}`, locale);
  if (!taskRes.ok && taskRes.status === 404) notFound();
  if (!taskRes.ok) return <Alert variant="error">{taskRes.status === 403 ? t("forbidden") : t("loadError")}</Alert>;
  const task = taskRes.data;
  const isProvider = audit.viewer_side !== "client";
  const evidenceRes = isProvider ? await load<Evidence[]>(`/audits/${audit.id}/technical/evidence?task_id=${task.id}`, locale) : null;
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "medium" }) : "—");
  const check = (code: string) => (tx(t, `checks.${code}`, code));
  const rows: [string, React.ReactNode][] = [
    [t("profile"), `${tx(t, `profileName.${task.profile_key}`)} (${task.profile_key} v${task.profile_version})`],
    [t("target"), task.asset_name ?? task.target_network ?? "—"],
    [t("location"), tx(t, `locationName.${task.location}`)],
    [t("executor"), task.executor_name ?? t("unassigned")],
    [t("requestedBy"), task.requested_by?.full_name ?? "—"],
    [t("progress"), `${task.progress}%`],
    [t("created"), when(task.created_at)],
    [t("expires"), when(task.expires_at)],
    [t("started"), when(task.started_at)],
    [t("finished"), when(task.finished_at)],
  ];
  if (task.payload_sha256) rows.push([t("payloadHash"), <span key="h" className="font-mono text-xs break-all">{task.payload_sha256}</span>]);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <Link href={`/app/audits/${audit.id}/technical`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("backToTasks")}
      </Link>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold">{t("taskDetails")}</h2>
        <TaskStatusBadge status={task.status} />
      </div>
      <Card>
        <CardContent className="flex flex-col gap-4 pt-6">
          <dl className="grid gap-3 text-sm sm:grid-cols-2">
            {rows.map(([k, v]) => (
              <div key={k}>
                <dt className="text-xs text-muted-foreground">{k}</dt>
                <dd className="font-medium break-words">{v}</dd>
              </div>
            ))}
          </dl>
          {task.block_reasons.length > 0 ? (
            <Alert variant="error" data-testid="block-reasons">
              <div>
                <p className="font-medium">{t("blockReasons")}</p>
                <ul className="list-disc pl-5">
                  {task.block_reasons.map((r) => (
                    <li key={r}>{check(r)}</li>
                  ))}
                </ul>
              </div>
            </Alert>
          ) : null}
          {task.stop_reason ? (
            <Alert variant="warning" data-testid="stop-reason">
              {t("stopReason")}: {task.stop_reason}
            </Alert>
          ) : null}
          {task.halt_state !== "not_applicable" ? (
            <Alert
              variant={task.halt_state === "executor_confirmed" || task.halt_state === "nothing_started" ? "info" : "warning"}
              data-testid="halt-state"
            >
              {t(`halt.${task.halt_state}`)}
            </Alert>
          ) : null}
          {Object.keys(task.result_summary).length > 0 ? (
            <p className="text-sm">
              <span className="text-muted-foreground">{t("resultSummary")}: </span>
              {Object.entries(task.result_summary)
                .filter(([k]) => k !== "termination")
                .map(([k, v]) => `${tx(t, `outcome.${k}`, k)}: ${String(v)}`)
                .join(" · ")}
            </p>
          ) : null}
          {audit.permissions.technical_stop && ACTIVE_TASK_STATUSES.includes(task.status) ? (
            <ReasonAction path={`/audits/${audit.id}/technical/tasks/${task.id}/stop`} label={t("stopTask")} help={t("stopTaskHelp")} />
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("events")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ol className="flex flex-col gap-2 text-sm" data-testid="task-events">
            {task.events.map((e) => {
              const reasons = Array.isArray(e.details.reasons) ? (e.details.reasons as string[]) : [];
              return (
                <li key={e.id} className="flex flex-col border-l-2 pl-3">
                  <span className="font-medium">{tx(t, `event.${e.kind}`, e.kind)}</span>
                  <span className="text-xs text-muted-foreground">
                    {when(e.at)}
                    {e.actor ? ` · ${t("by", { name: e.actor.full_name })}` : ""}
                    {typeof e.details.reason === "string" ? ` · ${e.details.reason}` : ""}
                    {reasons.length > 0 ? ` · ${reasons.map(check).join(", ")}` : ""}
                  </span>
                </li>
              );
            })}
          </ol>
        </CardContent>
      </Card>
      {evidenceRes ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("evidenceTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            {!evidenceRes.ok ? (
              <Alert variant="error">{t("loadError")}</Alert>
            ) : evidenceRes.data.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noEvidence")}</p>
            ) : (
              <ul className="flex flex-col divide-y text-sm">
                {evidenceRes.data.map((e) => (
                  <li key={e.id} className="flex flex-wrap items-center gap-2 py-2">
                    <span className="font-mono text-xs">{e.check_type}</span>
                    <span className="break-all">{e.target}</span>
                    <OutcomeBadge outcome={e.outcome} />
                  </li>
                ))}
              </ul>
            )}
            <Link href={`/app/audits/${audit.id}/technical/evidence`} className="mt-3 inline-block text-sm font-medium text-primary hover:underline">
              {t("evidenceTitle")} →
            </Link>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
