"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { CheckCheck, Download, Loader2, MessageSquarePlus, Paperclip, Send } from "lucide-react";
import { ApiError, apiFetch, apiUpload } from "@/lib/api";
import { newIdempotencyKey, type Conversation, type Message, type OperationFile } from "@/lib/operations";
import type { Page } from "@/lib/types";
import { DisposedMark } from "@/components/retention/marks";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "./use-action";

const SUBJECTS = ["audit", "document_request", "vulnerability", "remediation", "report", "finding", "task"] as const;
const PROVIDER_ONLY = new Set(["finding", "task"]);

/**
 * Conversations of one engagement (never across tenants, never public). Messages are
 * immutable: no edit or delete exists in the API. Bodies are rendered as text.
 */
export function ConversationsPanel({
  auditId,
  conversations,
  canPost,
  clientView,
  platformView,
}: {
  auditId: string;
  conversations: Conversation[];
  canPost: boolean;
  clientView: boolean;
  platformView: boolean;
}) {
  const t = useTranslations("Operations");
  const [openId, setOpenId] = useState<string | null>(null);
  return (
    <div className="flex flex-col gap-4">
      <p className="text-xs text-muted-foreground">{t("messages.immutable")}</p>
      {canPost ? <NewConversation auditId={auditId} clientView={clientView} onOpened={setOpenId} /> : null}
      {conversations.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="conversations-empty">
          {t("messages.empty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="conversation-list">
          {conversations.map((c) => (
            <li key={c.id} className="rounded-lg border bg-card p-4" data-testid={`conversation-${c.title}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="font-medium break-words">{c.title}</p>
                  <p className="text-xs text-muted-foreground">{t(`messages.subjects.${c.subject_type}` as Parameters<typeof t>[0])}</p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {c.internal ? <Badge variant="warning">{t("messages.internalBadge")}</Badge> : null}
                  {c.unread > 0 ? <Badge variant="info">{t("messages.unread", { count: c.unread })}</Badge> : null}
                  <Button size="sm" variant="outline" onClick={() => setOpenId(openId === c.id ? null : c.id)} aria-expanded={openId === c.id} data-testid="conversation-open">
                    {openId === c.id ? t("messages.close") : t("messages.open")}
                  </Button>
                </div>
              </div>
              {openId === c.id ? <Thread auditId={auditId} conversation={c} canPost={canPost} platformView={platformView} /> : null}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function NewConversation({ auditId, clientView, onOpened }: { auditId: string; clientView: boolean; onOpened: (id: string) => void }) {
  const t = useTranslations("Operations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [subject, setSubject] = useState<(typeof SUBJECTS)[number]>("audit");
  const [subjectId, setSubjectId] = useState("");
  // Choices come from the API, already limited to what this user may see.
  const [options, setOptions] = useState<{ id: string; label: string }[] | null>(null);
  const [optionsError, setOptionsError] = useState(false);
  const [title, setTitle] = useState("");
  const [internal, setInternal] = useState(false);
  const [titleError, setTitleError] = useState<string | null>(null);
  const subjects = SUBJECTS.filter((s) => !clientView || !PROVIDER_ONLY.has(s));

  if (!open)
    return (
      <Button type="button" className="self-start" onClick={() => setOpen(true)} data-testid="conversation-new">
        <MessageSquarePlus aria-hidden /> {t("messages.new")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("messages.new")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (title.trim().length < 3 || title.trim().length > 200) return setTitleError(t("errors.titleLength"));
            if (subject !== "audit" && !subjectId) return;
            setTitleError(null);
            void run("open", async () => {
              const conv = await apiFetch<Conversation>(`/audits/${auditId}/conversations`, {
                method: "POST",
                locale,
                body: { subject_type: subject, subject_id: subject === "audit" ? auditId : subjectId, title, internal: clientView ? false : internal },
              });
              setOpen(false);
              setTitle("");
              onOpened(conv.id);
            });
          }}
        >
          {error ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error}</Alert>
            </div>
          ) : null}
          <Field id="cv-subject" label={t("messages.subject")}>
            <Select
              value={subject}
              onChange={(e) => {
                const next = e.target.value as (typeof SUBJECTS)[number];
                setSubject(next);
                setSubjectId("");
                setOptions(null);
                setOptionsError(false);
                if (next === "audit") return;
                apiFetch<{ id: string; label: string }[]>(`/audits/${auditId}/conversations/subjects?subject_type=${next}`, { locale })
                  .then((rows) => {
                    setOptions(rows);
                    if (rows.length > 0) setSubjectId(rows[0].id);
                  })
                  .catch(() => setOptionsError(true));
              }}
              data-testid="conversation-subject"
            >
              {subjects.map((s) => (
                <option key={s} value={s}>
                  {t(`messages.subjects.${s}` as Parameters<typeof t>[0])}
                </option>
              ))}
            </Select>
          </Field>
          {subject !== "audit" ? (
            <Field id="cv-subject-id" label={t("messages.subjectId")} error={optionsError ? t("messages.subjectsError") : fields.subject_id}>
              {options === null && !optionsError ? (
                <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
                  <Loader2 className="size-4 animate-spin" aria-hidden /> {t("messages.subjectsLoading")}
                </p>
              ) : options && options.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("messages.subjectsEmpty")}</p>
              ) : (
                <Select value={subjectId} onChange={(e) => setSubjectId(e.target.value)} data-testid="conversation-subject-id">
                  {(options ?? []).map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.label}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          ) : (
            <span />
          )}
          <div className="sm:col-span-2">
            <Field id="cv-title" label={t("messages.titleField")} error={titleError ?? fields.title}>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
            </Field>
          </div>
          {!clientView ? (
            <label className="flex items-center gap-2 text-sm sm:col-span-2">
              <input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} />
              {t("messages.internal")}
            </label>
          ) : null}
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="conversation-create">
              {t("messages.create")}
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

function Thread({ auditId, conversation, canPost, platformView }: { auditId: string; conversation: Conversation; canPost: boolean; platformView: boolean }) {
  const t = useTranslations("Operations");
  const locale = useLocale();
  const format = useFormatter();
  const base = `/audits/${auditId}/conversations/${conversation.id}`;
  const { busy, error, run } = useAction();
  const [messages, setMessages] = useState<Message[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [body, setBody] = useState("");
  const [requiresAck, setRequiresAck] = useState(false);
  const [attachments, setAttachments] = useState<OperationFile[]>([]);
  const [key, setKey] = useState(newIdempotencyKey);

  async function reload() {
    try {
      const page = await apiFetch<Page<Message>>(`${base}/messages?page_size=100`, { locale });
      setMessages(page.items);
      setLoadError(null);
      if (!platformView) {
        // Mark the latest message read (an append-only receipt; repeated calls are no-ops).
        const last = page.items.at(-1);
        if (last) await apiFetch(`${base}/messages/${last.id}/receipts`, { method: "POST", locale, body: { kind: "read" } }).catch(() => undefined);
      }
    } catch (err) {
      setLoadError(err instanceof ApiError ? err.message : t("loadError"));
    }
  }

  useEffect(() => {
    // Load once when the thread is opened; later reloads follow the user's actions.
    let cancelled = false;
    apiFetch<Page<Message>>(`${base}/messages?page_size=100`, { locale })
      .then(async (page) => {
        if (cancelled) return;
        setMessages(page.items);
        const last = page.items.at(-1);
        if (last && !platformView)
          await apiFetch(`${base}/messages/${last.id}/receipts`, { method: "POST", locale, body: { kind: "read" } }).catch(() => undefined);
      })
      .catch((err: unknown) => !cancelled && setLoadError(err instanceof ApiError ? err.message : t("loadError")));
    return () => {
      cancelled = true;
    };
  }, [base, locale, platformView, t]);

  return (
    <div className="mt-3 flex flex-col gap-3 border-t pt-3">
      {loadError ? <Alert variant="error">{loadError}</Alert> : null}
      {messages === null && !loadError ? (
        <p className="flex items-center gap-2 text-xs text-muted-foreground" role="status">
          <Loader2 className="size-3 animate-spin" aria-hidden /> …
        </p>
      ) : null}
      {messages && messages.length === 0 ? <p className="text-sm text-muted-foreground">{t("messages.noMessages")}</p> : null}
      {messages && messages.length > 0 ? (
        <ol className="flex flex-col gap-2" data-testid="message-list">
          {messages.map((m) => {
            const acked = m.receipts.some((r) => r.kind === "acknowledged");
            return (
              <li key={m.id} className="rounded-md bg-muted/40 p-3 text-sm">
                <p className="text-xs text-muted-foreground">
                  <span className="font-medium text-foreground">{m.author?.full_name ?? "—"}</span> · {t(`messages.sides.${m.author_side}` as Parameters<typeof t>[0])} ·{" "}
                  {format.dateTime(new Date(m.created_at), { dateStyle: "medium", timeStyle: "short" })}
                </p>
                <p className="mt-1 whitespace-pre-wrap break-words" data-testid="message-body">
                  {m.body}
                </p>
                {m.attachments.length > 0 ? (
                  <ul className="mt-1 flex flex-col gap-1 text-xs">
                    {m.attachments.map((f) => (
                      <li key={f.id}>
                        {f.disposed_at ? (
                          <span className="inline-flex flex-wrap gap-1">
                            {f.filename} <DisposedMark at={f.disposed_at} />
                          </span>
                        ) : f.scan_status === "clean" ? (
                          <a className="inline-flex items-center gap-1 text-primary hover:underline" href={`/api/v1${base}/attachments/${f.id}/download`} rel="noopener">
                            <Download className="size-3" aria-hidden /> {f.filename}
                          </a>
                        ) : (
                          <span>
                            {f.filename} ({f.scan_status})
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  {m.receipts.length > 0 ? <span>{t("messages.read")}: {m.receipts.length}</span> : null}
                  {m.requires_ack ? (
                    acked ? (
                      <Badge variant="success">
                        <CheckCheck className="size-3" aria-hidden /> {t("messages.acknowledged")}
                      </Badge>
                    ) : !platformView ? (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy !== null}
                        onClick={() =>
                          run(
                            `ack-${m.id}`,
                            async () => {
                              await apiFetch(`${base}/messages/${m.id}/receipts`, { method: "POST", locale, body: { kind: "acknowledged" } });
                              await reload();
                            },
                            { refresh: false },
                          )
                        }
                        data-testid="message-ack"
                      >
                        {t("messages.acknowledge")}
                      </Button>
                    ) : null
                  ) : null}
                </div>
              </li>
            );
          })}
        </ol>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {canPost ? (
        <form
          className="flex flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (!body.trim()) return;
            void run(
              "send",
              async () => {
                await apiFetch(`${base}/messages`, {
                  method: "POST",
                  locale,
                  idempotencyKey: key,
                  body: { body, attachment_ids: attachments.map((a) => a.id), requires_ack: requiresAck },
                });
                setBody("");
                setAttachments([]);
                setRequiresAck(false);
                setKey(newIdempotencyKey());
                await reload();
              },
              { refresh: false },
            );
          }}
        >
          <Field id={`msg-${conversation.id}`} label={t("messages.body")}>
            <Textarea value={body} onChange={(e) => setBody(e.target.value)} maxLength={10000} rows={3} />
          </Field>
          {attachments.length > 0 ? (
            <ul className="text-xs text-muted-foreground">
              {attachments.map((a) => (
                <li key={a.id}>{t("messages.attached", { name: a.filename })}</li>
              ))}
            </ul>
          ) : null}
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex cursor-pointer items-center gap-1 text-sm text-primary">
              <Paperclip className="size-4" aria-hidden />
              {t("messages.attach")}
              <input
                type="file"
                className="sr-only"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (!f) return;
                  const form = new FormData();
                  form.append("file", f);
                  void run(
                    "attach",
                    async () => {
                      const uploaded = await apiUpload<OperationFile>(`${base}/attachments`, form, locale);
                      setAttachments((prev) => [...prev, uploaded]);
                    },
                    { refresh: false },
                  );
                  e.target.value = "";
                }}
              />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={requiresAck} onChange={(e) => setRequiresAck(e.target.checked)} />
              {t("messages.requiresAck")}
            </label>
            <Button type="submit" size="sm" disabled={busy !== null || !body.trim()} data-testid="message-send">
              {busy === "send" ? <Loader2 className="animate-spin" aria-hidden /> : <Send aria-hidden />}
              {t("messages.send")}
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}
