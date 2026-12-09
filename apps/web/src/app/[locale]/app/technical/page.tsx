import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Activity, CheckCircle2, OctagonX } from "lucide-react";
import { load } from "@/lib/audit-data";
import { ACTIVE_TASK_STATUSES, type Task } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { TaskTable } from "@/components/technical/task-table";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("dashboardTitle"), robots: { index: false } };
}

export default async function TechnicalDashboard({ params }: PageProps<"/[locale]/app/technical">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Technical");
  const res = await load<Task[]>("/technical/tasks?limit=50", locale);
  const tasks = res.ok ? res.data : [];
  const active = tasks.filter((x) => ACTIVE_TASK_STATUSES.includes(x.status)).length;
  const finished = tasks.filter((x) => ["COMPLETED", "PARTIAL", "FAILED"].includes(x.status)).length;
  const blocked = tasks.filter((x) => ["BLOCKED", "STOPPED", "EXPIRED"].includes(x.status)).length;
  const kpis = [
    { label: t("activeCount"), value: active, icon: Activity, id: "kpi-active" },
    { label: t("finishedCount"), value: finished, icon: CheckCircle2, id: "kpi-finished" },
    { label: t("blockedCount"), value: blocked, icon: OctagonX, id: "kpi-blocked" },
  ];
  return (
    <>
      <PageHeader title={t("dashboardTitle")} subtitle={t("dashboardSubtitle")} />
      <Alert variant="info">{t("noDirectCommands")}</Alert>
      <div className="grid gap-4 sm:grid-cols-3">
        {kpis.map((k) => (
          <Card key={k.id}>
            <CardContent className="flex items-center gap-3 pt-6">
              <k.icon aria-hidden className="size-5 text-muted-foreground" />
              <div>
                <p className="text-xs text-muted-foreground">{k.label}</p>
                <p className="text-2xl font-semibold" data-testid={k.id}>
                  {k.value}
                </p>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t("recentTasks")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!res.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : tasks.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noTasks")}</p>
          ) : (
            <TaskTable tasks={tasks.slice(0, 10)} />
          )}
        </CardContent>
      </Card>
      <Alert variant="warning">
        <span>
          <strong>{t("incompleteIntegration")}:</strong> {t("greenbone")}
        </span>
      </Alert>
    </>
  );
}
