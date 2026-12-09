import { useFormatter, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import type { Task } from "@/lib/technical";
import { TaskStatusBadge } from "./badges";
import { tx } from "@/lib/technical";

/** Read-only list of technical tasks; each row links to the task details. */
export function TaskTable({ tasks, testId = "task-table" }: { tasks: Task[]; testId?: string }) {
  const t = useTranslations("Technical");
  const format = useFormatter();
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" }) : "—");
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full min-w-[720px] text-sm" data-testid={testId}>
        <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">{t("profile")}</th>
            <th className="px-3 py-2 font-medium">{t("target")}</th>
            <th className="px-3 py-2 font-medium">{t("location")}</th>
            <th className="px-3 py-2 font-medium">{t("status")}</th>
            <th className="px-3 py-2 font-medium">{t("created")}</th>
            <th className="px-3 py-2 font-medium">{t("finished")}</th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {tasks.map((task) => (
            <tr key={task.id}>
              <td className="px-3 py-2">
                <Link href={`/app/audits/${task.audit_id}/technical/tasks/${task.id}`} className="font-medium text-primary hover:underline">
                  {tx(t, `profileName.${task.profile_key}`)}
                </Link>
                <span className="ml-1 text-xs text-muted-foreground">v{task.profile_version}</span>
              </td>
              <td className="px-3 py-2 break-all">{task.asset_name ?? task.target_network ?? "—"}</td>
              <td className="px-3 py-2">
                {tx(t, `locationName.${task.location}`)}
                <span className="block text-xs text-muted-foreground">{task.executor_name ?? t("unassigned")}</span>
              </td>
              <td className="px-3 py-2">
                <TaskStatusBadge status={task.status} />
              </td>
              <td className="px-3 py-2 whitespace-nowrap">{when(task.created_at)}</td>
              <td className="px-3 py-2 whitespace-nowrap">{when(task.finished_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
