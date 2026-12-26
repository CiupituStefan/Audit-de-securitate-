"use client";

import { useFormatter, useTranslations } from "next-intl";
import type { ReactNode } from "react";
import { Download } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { CONTEST_VARIANT, dueDate, targetHref, type ContestationDetail as Detail } from "@/lib/contestation";
import { addDays } from "@/lib/library";
import { tx } from "@/lib/technical";
import type { UserRef } from "@/lib/types";
import { LibraryPicker } from "@/components/library/library-picker";
import { DisposedMark } from "@/components/retention/marks";
import { ActionForm } from "@/components/vuln/action-form";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DecisionForm } from "./decision-form";

/** One contestation: the client's position, the evidence, the team's response, the
 * reviewer's decision and the full history. Actions come from the API (`allowed_actions`). */
export function ContestationDetail({ auditId, c, clientView, canUseLibrary, today }: { auditId: string; c: Detail; clientView: boolean; canUseLibrary: boolean; today: string }) {
  const t = useTranslations("Contestations");
  const tt = useTranslations("Technical");
  const tv = useTranslations("Vuln");
  const router = useRouter();
  const format = useFormatter();
  const can = (a: Detail["allowed_actions"][number]) => c.allowed_actions.includes(a);
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  const statusText = (s: string) => (c.target_kind === "finding" ? tx(tt, `findingStatus.${s}`, s) : tx(tv, `status.${s}`, s));
  const levelText = (s: string) => (c.target_kind === "finding" ? tx(tt, `severity.${s}`, s) : tx(tv, `priorityLabel.${s}`, s));
  const by = (u: UserRef | null) => (clientView ? t("team") : (u?.full_name ?? "—"));
  const path = `/audits/${auditId}/contestations/${c.id}`;
  const due = dueDate(c);
  const stage = c.status === "RESPONDED" ? "decision" : "response";
  const withVersion = (extra: (v: Record<string, string>) => Record<string, unknown>) => (v: Record<string, string>) => ({ version: c.version, ...extra(v) });
  const clientActions = can("add_evidence") || can("reply") || can("withdraw");
  const teamActions = can("respond") || can("request_info") || can("extend");
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold break-words" data-testid="contestation-heading">
          {c.label} · {c.target_label}
        </h2>
        <Badge variant={CONTEST_VARIANT[c.status]} data-testid="contestation-status">
          {tx(t, `statuses.${c.status}`)}
        </Badge>
        {c.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
      </div>
      <p className="text-sm text-muted-foreground">
        {tx(t, `kinds.${c.target_kind}`)} · {tx(t, `grounds.${c.grounds}`)}
        {due ? <span data-testid="contestation-due"> · {stage === "decision" ? t("decisionBy", { date: day(due) }) : t("responseBy", { date: day(due) })}</span> : null}
      </p>
      <p className="text-sm">
        <Link href={targetHref(auditId, c)} className="text-primary hover:underline">
          {t("openItem")}
        </Link>{" "}
        <span className="text-muted-foreground" data-testid="contestation-item">
          {c.current_status ? `${t("itemNow")}: ${statusText(c.current_status)}${c.current_level ? ` · ${levelText(c.current_level)}` : ""}` : t("itemHidden")}
        </span>
      </p>

      <Card>
        <CardHeader>
          <CardTitle>{t("clientPosition")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <p className="text-xs text-muted-foreground">
            {c.created_by?.full_name ?? "—"} · {when(c.created_at)} · {t("statusWhenOpened", { status: statusText(c.target_status) })}
          </p>
          <Quote testId="contestation-statement">{c.statement}</Quote>
          {c.proposed_outcome ? <Labelled label={t("proposed")}>{c.proposed_outcome}</Labelled> : null}
          <h3 className="font-medium">{t("evidence")}</h3>
          {c.files.length + c.documents.length === 0 ? <p className="text-muted-foreground">{t("noEvidence")}</p> : null}
          <ul className="flex flex-col gap-1" data-testid="contestation-evidence">
            {c.files.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center gap-2 break-all">
                <Badge variant={f.scan_status === "clean" ? "success" : f.scan_status === "infected" ? "danger" : "warning"}>{tx(t, `scan.${f.scan_status}`, f.scan_status)}</Badge>
                {f.disposed_at ? (
                  <>
                    {f.filename} <DisposedMark at={f.disposed_at} />
                  </>
                ) : f.scan_status === "clean" ? (
                  <a className="inline-flex items-center gap-1 hover:underline" href={`/api/v1${path}/files/${f.id}/download`}>
                    <Download className="size-3" aria-hidden /> {f.filename}
                  </a>
                ) : (
                  f.filename
                )}
                <code className="text-[11px] text-muted-foreground">SHA-256 {f.sha256.slice(0, 16)}…</code>
              </li>
            ))}
            {c.documents.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center gap-2 break-all">
                <Badge>{t("fromLibrary")}</Badge>
                <Link href={`/app/audits/${auditId}/documents`} className="hover:underline">
                  {d.reference} · {d.title} · v{d.version}
                </Link>
                <code className="text-[11px] text-muted-foreground">SHA-256 {d.sha256.slice(0, 16)}…</code>
              </li>
            ))}
          </ul>
          {c.info_note ? (
            <Labelled label={`${t("infoRequested")}${c.info_requested_at ? ` · ${when(c.info_requested_at)}` : ""}`} testId="contestation-info">
              {c.info_note}
            </Labelled>
          ) : null}
          {c.info_reply ? <Labelled label={`${t("infoReply")}${c.info_replied_at ? ` · ${when(c.info_replied_at)}` : ""}`}>{c.info_reply}</Labelled> : null}
          {c.withdraw_note ? <Labelled label={`${t("withdrawn")}${c.withdrawn_at ? ` · ${when(c.withdrawn_at)}` : ""}`}>{c.withdraw_note}</Labelled> : null}
          {clientActions ? (
            <div className="flex flex-col gap-3" data-testid="client-actions">
              {can("add_evidence") ? (
                <>
                  <ActionForm
                    path={`${path}/files`}
                    multipart
                    testId="evidence-form"
                    variant="outline"
                    fields={[{ name: "file", label: t("addFile"), kind: "file", required: true, help: t("addFileHelp") }]}
                    submitLabel={t("upload")}
                  />
                  {canUseLibrary ? <LibraryPicker auditId={auditId} path={`${path}/documents`} onDone={() => router.refresh()} testId="contest-library" /> : null}
                </>
              ) : null}
              {can("reply") ? (
                <ActionForm
                  path={`${path}/reply`}
                  testId="reply-form"
                  fields={[{ name: "note", label: t("replyLabel"), kind: "textarea", required: true, help: t("replyHelp") }]}
                  build={withVersion((v) => ({ note: v.note }))}
                  submitLabel={t("reply")}
                />
              ) : null}
              {can("withdraw") ? (
                <details>
                  <summary className="cursor-pointer text-sm text-muted-foreground" data-testid="withdraw-open">
                    {t("withdraw")}
                  </summary>
                  <ActionForm
                    path={`${path}/withdraw`}
                    testId="withdraw-form"
                    variant="destructive"
                    fields={[{ name: "note", label: t("withdrawNote"), kind: "textarea", required: true }]}
                    build={withVersion((v) => ({ note: v.note }))}
                    submitLabel={t("withdraw")}
                  />
                </details>
              ) : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("teamResponse")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {c.response ? (
            <>
              <p className="text-xs text-muted-foreground">
                {by(c.responded_by)} · {c.responded_at ? when(c.responded_at) : ""}
              </p>
              <Quote testId="contestation-response">{c.response}</Quote>
              {c.response_internal_note ? <Labelled label={t("internalNote")}>{c.response_internal_note}</Labelled> : null}
            </>
          ) : (
            <p className="text-muted-foreground">{t("noResponse")}</p>
          )}
          {teamActions ? (
            <div className="flex flex-col gap-3" data-testid="team-actions">
              {can("respond") ? (
                <ActionForm
                  path={`${path}/respond`}
                  testId="respond-form"
                  fields={[
                    { name: "response", label: t("responseLabel"), kind: "textarea", required: true, help: t("responseHelp") },
                    { name: "internal_note", label: t("internalNote"), kind: "textarea", help: t("internalNoteHelp") },
                  ]}
                  build={withVersion((v) => ({ response: v.response, internal_note: v.internal_note || null }))}
                  submitLabel={t("respond")}
                />
              ) : null}
              {can("request_info") ? (
                <details>
                  <summary className="cursor-pointer text-sm text-muted-foreground" data-testid="request-info-open">
                    {t("requestInfo")}
                  </summary>
                  <ActionForm
                    path={`${path}/request-info`}
                    testId="request-info-form"
                    variant="outline"
                    fields={[{ name: "note", label: t("requestInfoNote"), kind: "textarea", required: true, help: t("requestInfoHelp") }]}
                    build={withVersion((v) => ({ note: v.note }))}
                    submitLabel={t("requestInfo")}
                  />
                </details>
              ) : null}
              {can("extend") && due ? (
                <details>
                  <summary className="cursor-pointer text-sm text-muted-foreground" data-testid="extend-open">
                    {t("extend")}
                  </summary>
                  <ActionForm
                    path={`${path}/extend`}
                    testId="extend-form"
                    variant="outline"
                    fields={[
                      { name: "until", label: t("extendUntil"), kind: "date", required: true, initial: addDays(due, 5), help: t("extendHelp") },
                      { name: "note", label: t("extendNote"), kind: "textarea", required: true },
                    ]}
                    build={withVersion((v) => ({ stage, until: v.until, note: v.note }))}
                    submitLabel={t("extend")}
                  />
                </details>
              ) : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("decision")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {c.decision_note ? (
            <>
              <p className="text-xs text-muted-foreground">
                {tx(t, `statuses.${c.status}`)} · {by(c.decided_by)} · {c.decided_at ? when(c.decided_at) : ""}
              </p>
              {c.change ? (
                <p data-testid="contestation-change">
                  {t("changeApplied")}: {tx(t, `changes.${c.change.kind}`)}
                  {c.change.from && c.change.to && (c.change.kind === "severity" || c.change.kind === "priority") ? ` (${levelText(c.change.from)} → ${levelText(c.change.to)})` : ""}
                </p>
              ) : (
                <p>{t("noChange")}</p>
              )}
              <Quote testId="contestation-decision">{c.decision_note}</Quote>
              {c.decision_internal_note ? <Labelled label={t("internalNote")}>{c.decision_internal_note}</Labelled> : null}
            </>
          ) : c.status === "WITHDRAWN" ? (
            <p className="text-muted-foreground">{t("withdrawnNoDecision")}</p>
          ) : (
            <p className="text-muted-foreground">{t("noDecision")}</p>
          )}
          {can("decide") ? (
            <DecisionForm auditId={auditId} c={c} today={today} />
          ) : !clientView && c.status === "RESPONDED" ? (
            <p className="text-xs text-muted-foreground" data-testid="cannot-decide">
              {t("cannotDecide")}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <details open>
        <summary className="cursor-pointer text-sm font-medium">{t("history")}</summary>
        <ol className="mt-2 flex flex-col gap-1 text-xs" data-testid="contestation-history">
          {c.history.map((h) => (
            <li key={h.id} className="break-words">
              {when(h.created_at)} · {tx(t, `events.${h.action}`, h.action)} · {h.actor?.full_name ?? (h.actor_side === "client" ? t("client") : t("team"))}
              {typeof h.details.filename === "string" ? ` · ${h.details.filename}` : ""}
              {typeof h.details.document === "string" ? ` · ${h.details.document}` : ""}
              {h.action === "deadline_extended" && typeof h.details.to === "string" ? ` · ${day(h.details.to)}` : ""}
              {h.note ? ` · ${h.note}` : ""}
            </li>
          ))}
        </ol>
      </details>
    </div>
  );
}

function Quote({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <p className="rounded-md bg-muted/40 p-3 break-words whitespace-pre-wrap" data-testid={testId}>
      {children}
    </p>
  );
}

function Labelled({ label, children, testId }: { label: string; children: ReactNode; testId?: string }) {
  return (
    <div data-testid={testId}>
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="break-words whitespace-pre-wrap">{children}</p>
    </div>
  );
}
