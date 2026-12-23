"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, Plus } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  TASK_PRIORITIES,
  needsNote,
  newIdempotencyKey,
  taskTone,
  validateTask,
  type AuditTask,
  type FieldErrors,
  type TaskPriority,
  type TaskStatus,
} from "@/lib/operations";
import type { UserRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { HistoryToggle } from "./history-toggle";
import { useAction } from "./use-action";

/**
 * Audit tasks. Everything shown as possible comes from the API (allowed_transitions,
 * permission hints); every action is re-authorised server-side. Closing a task never
 * touches findings or the audit's conclusions.
 */
export function TaskBoard({
  auditId,
  tasks,
  people,
  canManage,
  canWork,
  meId,
  clientView,
  today,
}: {
  auditId: string;
  tasks: AuditTask[];
  people: UserRef[];
  canManage: boolean;
  canWork: boolean;
  meId: string;
  clientView: boolean;
  today: string;
}) {
  const t = useTranslations("Operations");
  return (
    <div className="flex flex-col gap-4">
      <p className="text-xs text-muted-foreground">{t("tasks.noAuthority")}</p>
      {canManage ? <NewTask auditId={auditId} people={people} today={today} /> : null}
      {tasks.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="tasks-empty">
          {clientView ? t("tasks.emptyClient") : t("tasks.empty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="task-list">
          {tasks.map((task) => (
            <TaskRow key={task.id} auditId={auditId} task={task} canAct={canManage || (canWork && task.assignee?.id === meId)} />
          ))}
        </ul>
      )}
    </div>
  );
}

function NewTask({ auditId, people, today }: { auditId: string; people: UserRef[]; today: string }) {
  const t = useTranslations("Operations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [assignee, setAssignee] = useState("");
  const [priority, setPriority] = useState<TaskPriority>("medium");
  const [due, setDue] = useState("");
  const [clientVisible, setClientVisible] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  // One key per form fill: a retried submit cannot create a duplicate task.
  const [key, setKey] = useState(newIdempotencyKey);

  if (!open)
    return (
      <Button type="button" className="self-start" onClick={() => setOpen(true)} data-testid="task-new">
        <Plus aria-hidden /> {t("tasks.new")}
      </Button>
    );

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("tasks.new")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const v = validateTask({ title, due_date: due || undefined }, today);
            setErrors(v);
            if (Object.keys(v).length) return;
            void run("create", async () => {
              await apiFetch(`/audits/${auditId}/tasks`, {
                method: "POST",
                locale,
                idempotencyKey: key,
                body: {
                  title,
                  description: description || null,
                  assignee_user_id: assignee || null,
                  priority,
                  due_date: due || null,
                  client_visible: clientVisible,
                },
              });
              setTitle("");
              setDescription("");
              setDue("");
              setKey(newIdempotencyKey());
              setOpen(false);
            });
          }}
        >
          {error ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error}</Alert>
            </div>
          ) : null}
          <div className="sm:col-span-2">
            <Field id="task-title" label={t("tasks.titleField")} error={errors.title ? t(`errors.${errors.title}` as Parameters<typeof t>[0]) : fields.title}>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} required />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <Field id="task-description" label={t("tasks.description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={8000} rows={3} />
            </Field>
          </div>
          <Field id="task-assignee" label={t("tasks.assignee")} error={fields.assignee_user_id}>
            <Select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
              <option value="">{t("tasks.unassigned")}</option>
              {people.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.full_name}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="task-priority" label={t("tasks.priority")}>
            <Select value={priority} onChange={(e) => setPriority(e.target.value as TaskPriority)}>
              {TASK_PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  {t(`tasks.priorities.${p}` as Parameters<typeof t>[0])}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="task-due" label={t("tasks.dueDate")} error={errors.due_date ? t(`errors.${errors.due_date}` as Parameters<typeof t>[0]) : fields.due_date}>
            <Input type="date" value={due} onChange={(e) => setDue(e.target.value)} />
          </Field>
          <label className="flex items-start gap-2 self-end text-sm">
            <input type="checkbox" className="mt-1" checked={clientVisible} onChange={(e) => setClientVisible(e.target.checked)} />
            <span>
              {t("tasks.clientVisible")}
              <span className="block text-xs text-muted-foreground">{t("tasks.clientVisibleHelp")}</span>
            </span>
          </label>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="task-create">
              {busy === "create" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("tasks.create")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function TaskRow({ auditId, task, canAct }: { auditId: string; task: AuditTask; canAct: boolean }) {
  const t = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [to, setTo] = useState<TaskStatus | "">("");
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const transitions = canAct ? task.allowed_transitions : [];

  return (
    <li className="rounded-lg border bg-card p-4" data-testid={`task-${task.title}`}>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className="font-medium break-words">{task.title}</p>
          {task.description ? <p className="mt-1 whitespace-pre-wrap break-words text-sm text-muted-foreground">{task.description}</p> : null}
          <p className="mt-1 text-xs text-muted-foreground">
            {task.assignee ? task.assignee.full_name : t("tasks.unassigned")} · {t(`tasks.priorities.${task.priority}` as Parameters<typeof t>[0])}
            {task.due_date ? <> · {t("dueOn", { date: format.dateTime(new Date(`${task.due_date}T00:00:00`), { dateStyle: "medium" }) })}</> : null}
          </p>
          {task.status_note ? <p className="mt-1 whitespace-pre-wrap break-words text-xs text-muted-foreground">{task.status_note}</p> : null}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {task.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
          {task.client_visible ? <Badge variant="info">{t("tasks.clientVisible")}</Badge> : null}
          <Badge variant={taskTone(task.status)} data-testid="task-status">
            {t(`tasks.statuses.${task.status}` as Parameters<typeof t>[0])}
          </Badge>
        </div>
      </div>
      {error ? (
        <div className="mt-2">
          <Alert variant="error">{error}</Alert>
        </div>
      ) : null}
      {transitions.length > 0 ? (
        <form
          className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (!to) return;
            if (needsNote(to) && note.trim().length < 3) return setNoteError(t("errors.noteRequired"));
            setNoteError(null);
            void run("move", async () => {
              await apiFetch(`/audits/${auditId}/tasks/${task.id}/transition`, {
                method: "POST",
                locale,
                body: { version: task.version, status: to, note: note || null },
              });
              setTo("");
              setNote("");
            });
          }}
        >
          <div className="sm:w-56">
            <Field id={`task-to-${task.id}`} label={t("tasks.moveTo")}>
              <Select value={to} onChange={(e) => setTo(e.target.value as TaskStatus)}>
                <option value="">—</option>
                {transitions.map((s) => (
                  <option key={s} value={s}>
                    {t(`tasks.statuses.${s}` as Parameters<typeof t>[0])}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="flex-1">
            <Field id={`task-note-${task.id}`} label={t("noteLabel")} error={noteError}>
              <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
            </Field>
          </div>
          <Button type="submit" size="sm" disabled={!to || busy !== null} data-testid="task-move">
            {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {t("tasks.move")}
          </Button>
        </form>
      ) : null}
      <div className="mt-2">
        <HistoryToggle path={`/audits/${auditId}/tasks/${task.id}/history`} />
      </div>
    </li>
  );
}
