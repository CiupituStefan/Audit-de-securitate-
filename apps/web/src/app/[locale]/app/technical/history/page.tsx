import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import { TASK_STATUSES, type Task, type TaskStatus, tx } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { TaskTable } from "@/components/technical/task-table";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/technical/history">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("historyTitle"), robots: { index: false } };
}

export default async function HistoryPage({ params, searchParams }: PageProps<"/[locale]/app/technical/history">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Technical");
  const wanted = typeof sp.status === "string" ? TASK_STATUSES.find((s) => s === sp.status) : undefined;
  const res = await load<Task[]>("/technical/tasks?limit=200", locale);
  const tasks = res.ok ? res.data.filter((x) => !wanted || x.status === (wanted as TaskStatus)) : [];
  return (
    <>
      <PageHeader title={t("historyTitle")} subtitle={t("historySubtitle")} />
      <form className="flex flex-wrap items-end gap-2" method="get">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="history-status">{t("filterStatus")}</Label>
          <Select id="history-status" name="status" defaultValue={wanted ?? ""} className="w-48">
            <option value="">{t("all")}</option>
            {TASK_STATUSES.map((s) => (
              <option key={s} value={s}>
                {tx(t, `taskStatus.${s}`)}
              </option>
            ))}
          </Select>
        </div>
        <Button type="submit" variant="outline">
          {t("show")}
        </Button>
      </form>
      {!res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : tasks.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noTasks")}</p>
      ) : (
        <TaskTable tasks={tasks} testId="history-table" />
      )}
    </>
  );
}
