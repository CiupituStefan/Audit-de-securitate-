"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Download, FilePlus2, Loader2, Upload } from "lucide-react";
import { apiFetch, apiUpload } from "@/lib/api";
import { LibraryPicker } from "@/components/library/library-picker";
import { useRouter } from "@/i18n/navigation";
import {
  REQUEST_KINDS,
  canAnswer,
  newIdempotencyKey,
  requestTone,
  validateRequest,
  type DocumentRequest,
  type FieldErrors,
  type OperationFile,
  type RequestKind,
} from "@/lib/operations";
import type { UserRef } from "@/lib/types";
import { DisposedMark } from "@/components/retention/marks";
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
 * Document / clarification / evidence requests between the audit team and the client.
 * Files go through the API's secure upload (antivirus, real type, size, SHA-256,
 * versioning); an upload never changes risk scores or the audit verdict.
 */
export function RequestsPanel({
  auditId,
  requests,
  clientPeople,
  canManage,
  canRespond,
  canUseLibrary = false,
  today,
}: {
  auditId: string;
  requests: DocumentRequest[];
  clientPeople: UserRef[];
  canManage: boolean;
  canRespond: boolean;
  /** Sprint 10: answer with a version from the client's document library (UI hint). */
  canUseLibrary?: boolean;
  today: string;
}) {
  const t = useTranslations("Operations");
  return (
    <div className="flex flex-col gap-4">
      {canManage ? <NewRequest auditId={auditId} clientPeople={clientPeople} today={today} /> : null}
      {requests.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="requests-empty">
          {t("requests.empty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="request-list">
          {requests.map((r) => (
            <RequestRow key={r.id} auditId={auditId} req={r} canManage={canManage} canRespond={canRespond} canUseLibrary={canUseLibrary} today={today} />
          ))}
        </ul>
      )}
    </div>
  );
}

function NewRequest({ auditId, clientPeople, today }: { auditId: string; clientPeople: UserRef[]; today: string }) {
  const t = useTranslations("Operations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<RequestKind>("document");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [due, setDue] = useState("");
  const [assignee, setAssignee] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [key, setKey] = useState(newIdempotencyKey);

  if (!open)
    return (
      <Button type="button" className="self-start" onClick={() => setOpen(true)} data-testid="request-new">
        <FilePlus2 aria-hidden /> {t("requests.new")}
      </Button>
    );

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("requests.new")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const v = validateRequest({ title, due_date: due }, today);
            setErrors(v);
            if (Object.keys(v).length) return;
            void run("create", async () => {
              await apiFetch(`/audits/${auditId}/requests`, {
                method: "POST",
                locale,
                idempotencyKey: key,
                body: { kind, title, description: description || null, due_date: due, assignee_user_id: assignee || null },
              });
              setTitle("");
              setDescription("");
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
          <Field id="rq-kind" label={t("requests.kind")}>
            <Select value={kind} onChange={(e) => setKind(e.target.value as RequestKind)}>
              {REQUEST_KINDS.map((k) => (
                <option key={k} value={k}>
                  {t(`requests.kinds.${k}` as Parameters<typeof t>[0])}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="rq-due" label={t("requests.dueDate")} error={errors.due_date ? t(`errors.${errors.due_date}` as Parameters<typeof t>[0]) : fields.due_date}>
            <Input type="date" min={today} value={due} onChange={(e) => setDue(e.target.value)} />
          </Field>
          <div className="sm:col-span-2">
            <Field id="rq-title" label={t("requests.titleField")} error={errors.title ? t(`errors.${errors.title}` as Parameters<typeof t>[0]) : fields.title}>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <Field id="rq-description" label={t("requests.description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={8000} rows={3} />
            </Field>
          </div>
          {clientPeople.length > 0 ? (
            <Field id="rq-assignee" label={t("tasks.assignee")} error={fields.assignee_user_id}>
              <Select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
                <option value="">{t("tasks.unassigned")}</option>
                {clientPeople.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.full_name}
                  </option>
                ))}
              </Select>
            </Field>
          ) : null}
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="request-create">
              {busy === "create" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("requests.create")}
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

function FileList({ auditId, requestId, files }: { auditId: string; requestId: string; files: OperationFile[] }) {
  const t = useTranslations("Operations");
  const format = useFormatter();
  if (files.length === 0) return <p className="text-xs text-muted-foreground">{t("requests.noFiles")}</p>;
  return (
    <ul className="flex flex-col gap-1 text-xs" data-testid="request-files">
      {files.map((f) => (
        <li key={f.id} className="flex flex-wrap items-center gap-2">
          <span className="font-medium break-all">{f.filename}</span>
          <Badge variant="neutral">{t("version", { version: f.version })}</Badge>
          <Badge variant={f.scan_status === "clean" ? "success" : f.scan_status === "infected" ? "danger" : "warning"} data-testid="file-scan">
            {t.has(`requests.scan.${f.scan_status}` as Parameters<typeof t>[0]) ? t(`requests.scan.${f.scan_status}` as Parameters<typeof t>[0]) : f.scan_status}
          </Badge>
          <span className="text-muted-foreground">
            {format.number(f.size_bytes)} B · {t("requests.sha256")} <code className="break-all">{f.sha256.slice(0, 16)}…</code>
          </span>
          {f.disposed_at ? (
            <DisposedMark at={f.disposed_at} />
          ) : f.scan_status === "clean" ? (
            <a
              className="inline-flex items-center gap-1 text-primary underline-offset-4 hover:underline"
              href={`/api/v1/audits/${auditId}/requests/${requestId}/files/${f.id}/download`}
              rel="noopener"
            >
              <Download className="size-3" aria-hidden /> {t("requests.download")}
            </a>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

function RequestRow({
  auditId,
  req,
  canManage,
  canRespond,
  canUseLibrary,
  today,
}: {
  auditId: string;
  req: DocumentRequest;
  canManage: boolean;
  canRespond: boolean;
  canUseLibrary: boolean;
  today: string;
}) {
  const t = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [text, setText] = useState("");
  const [fileDescription, setFileDescription] = useState("");
  const [replaces, setReplaces] = useState("");
  const [note, setNote] = useState("");
  const [newDue, setNewDue] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const router = useRouter();
  const answerable = canRespond && canAnswer(req.status);
  const base = `/audits/${auditId}/requests/${req.id}`;

  return (
    <li className="rounded-lg border bg-card p-4" data-testid={`request-${req.title}`}>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className="font-medium break-words">
            <span className="text-muted-foreground">{req.label}</span> {req.title}
          </p>
          <p className="text-xs text-muted-foreground">
            {t(`requests.kinds.${req.kind}` as Parameters<typeof t>[0])} · {t("dueOn", { date: format.dateTime(new Date(`${req.due_date}T00:00:00`), { dateStyle: "medium" }) })}
            {req.assignee ? <> · {req.assignee.full_name}</> : null}
          </p>
          {req.description ? <p className="mt-1 whitespace-pre-wrap break-words text-sm">{req.description}</p> : null}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {req.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
          <Badge variant={requestTone(req.status)} data-testid="request-status">
            {t(`requests.statuses.${req.status}` as Parameters<typeof t>[0])}
          </Badge>
        </div>
      </div>

      {req.response_text ? (
        <div className="mt-3 rounded-md bg-muted/50 p-3 text-sm">
          <p className="text-xs font-medium text-muted-foreground">
            {t("requests.response")}
            {req.responded_by ? <> · {t("requests.respondedBy", { name: req.responded_by.full_name })}</> : null}
          </p>
          {/* Rendered as text: React escapes it; never interpreted as HTML. */}
          <p className="mt-1 whitespace-pre-wrap break-words" data-testid="request-response">
            {req.response_text}
          </p>
        </div>
      ) : null}
      {req.decision_note ? (
        <p className="mt-2 whitespace-pre-wrap break-words text-xs text-muted-foreground">
          {req.decided_by ? t("requests.decidedBy", { name: req.decided_by.full_name }) : null}: {req.decision_note}
        </p>
      ) : null}

      <div className="mt-3">
        <p className="text-xs font-medium">{t("requests.files")}</p>
        <FileList auditId={auditId} requestId={req.id} files={req.files} />
      </div>

      {error || localError ? (
        <div className="mt-2">
          <Alert variant="error">{error ?? localError}</Alert>
        </div>
      ) : null}

      {answerable ? (
        <div className="mt-3 grid gap-3 border-t pt-3 sm:grid-cols-2">
          <form
            className="flex flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              // Read from the form itself (works even if the file was chosen before hydration).
              const formEl = e.currentTarget;
              const input = formEl.elements.namedItem("file") as HTMLInputElement | null;
              const file = input?.files?.[0];
              if (!file) return setLocalError(t("errors.required"));
              setLocalError(null);
              const form = new FormData();
              form.append("file", file);
              if (fileDescription) form.append("description", fileDescription);
              if (replaces) form.append("version", replaces);
              void run("upload", async () => {
                await apiUpload(`${base}/files`, form, locale);
                formEl.reset();
                setFileDescription("");
              });
            }}
          >
            <Field id={`rq-file-${req.id}`} label={t("requests.upload")} help={t("requests.uploadHelp")}>
              <Input type="file" name="file" required />
            </Field>
            <Field id={`rq-file-desc-${req.id}`} label={t("requests.fileDescription")}>
              <Input value={fileDescription} onChange={(e) => setFileDescription(e.target.value)} maxLength={2000} />
            </Field>
            {req.files.length > 0 ? (
              <Field id={`rq-file-ver-${req.id}`} label={t("requests.replaces")}>
                <Select value={replaces} onChange={(e) => setReplaces(e.target.value)}>
                  <option value="">{t("requests.newFile")}</option>
                  {req.files.map((f) => (
                    <option key={f.id} value={String(f.version)}>
                      {f.filename} ({t("version", { version: f.version })})
                    </option>
                  ))}
                </Select>
              </Field>
            ) : null}
            <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="request-upload">
              {busy === "upload" ? <Loader2 className="animate-spin" aria-hidden /> : <Upload aria-hidden />}
              {t("requests.upload")}
            </Button>
            {canUseLibrary ? (
              <LibraryPicker
                auditId={auditId}
                path={`${base}/files/from-library`}
                version={req.version}
                onDone={() => router.refresh()}
                testId="request-library"
              />
            ) : null}
          </form>
          <form
            className="flex flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!text.trim()) return setLocalError(t("errors.required"));
              setLocalError(null);
              void run("respond", async () => {
                await apiFetch(`${base}/respond`, { method: "POST", locale, body: { version: req.version, text } });
                setText("");
              });
            }}
          >
            <Field id={`rq-text-${req.id}`} label={t("requests.responseText")}>
              <Textarea value={text} onChange={(e) => setText(e.target.value)} maxLength={8000} rows={4} />
            </Field>
            <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="request-respond">
              {t("requests.respond")}
            </Button>
          </form>
        </div>
      ) : null}

      {canManage ? (
        <div className="mt-3 flex flex-col gap-2 border-t pt-3">
          {req.status === "CLIENT_RESPONDED" ? (
            <Button
              size="sm"
              variant="outline"
              className="self-start"
              disabled={busy !== null}
              onClick={() => run("review", () => apiFetch(`${base}/review`, { method: "POST", locale, body: { version: req.version } }))}
              data-testid="request-review"
            >
              {t("requests.startReview")}
            </Button>
          ) : null}
          {req.status === "CLIENT_RESPONDED" || req.status === "UNDER_REVIEW" ? (
            <form className="flex flex-col gap-2 sm:flex-row sm:items-end" onSubmit={(e) => e.preventDefault()}>
              <div className="flex-1">
                <Field id={`rq-note-${req.id}`} label={t("requests.decisionNote")} help={t("requests.rejectNoteHelp")}>
                  <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
                </Field>
              </div>
              <Button
                type="button"
                size="sm"
                disabled={busy !== null}
                onClick={() => run("accept", () => apiFetch(`${base}/decide`, { method: "POST", locale, body: { version: req.version, accept: true, note: note || null } }))}
                data-testid="request-accept"
              >
                {t("requests.accept")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="destructive"
                disabled={busy !== null}
                onClick={() => {
                  if (note.trim().length < 3) return setLocalError(t("requests.rejectNoteHelp"));
                  setLocalError(null);
                  void run("reject", () => apiFetch(`${base}/decide`, { method: "POST", locale, body: { version: req.version, accept: false, note } }));
                }}
                data-testid="request-reject"
              >
                {t("requests.reject")}
              </Button>
            </form>
          ) : null}
          {req.status === "EXPIRED" ? (
            <form
              className="flex flex-col gap-2 sm:flex-row sm:items-end"
              onSubmit={(e) => {
                e.preventDefault();
                if (!newDue || newDue < today) return setLocalError(t("errors.dueInPast"));
                setLocalError(null);
                void run("reopen", () => apiFetch(`${base}/reopen`, { method: "POST", locale, body: { version: req.version, due_date: newDue } }));
              }}
            >
              <Field id={`rq-newdue-${req.id}`} label={t("requests.newDue")}>
                <Input type="date" min={today} value={newDue} onChange={(e) => setNewDue(e.target.value)} />
              </Field>
              <Button type="submit" size="sm" variant="outline" disabled={busy !== null}>
                {t("requests.reopen")}
              </Button>
            </form>
          ) : null}
        </div>
      ) : null}
      <div className="mt-2">
        <HistoryToggle path={`${base}/history`} />
      </div>
    </li>
  );
}
