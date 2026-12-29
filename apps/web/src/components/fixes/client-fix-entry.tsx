"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { Download } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { NOTE_MAX, RESULT_VARIANT, SHARE_VARIANT, fixAdvice, updateKinds, type ClientFixDetail } from "@/lib/client-fix";
import { tx } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DisposedMark } from "@/components/retention/marks";
import { ActionForm } from "@/components/vuln/action-form";
import { useAction } from "@/components/operations/use-action";
import { FixBadges, FixSeverity } from "./client-fix-list";

export function ScanBadge({ status }: { status: string }) {
  const t = useTranslations("ClientFixes");
  return <Badge variant={status === "clean" ? "success" : status === "infected" ? "danger" : "warning"}>{tx(t, `scan.${status}`, status)}</Badge>;
}

/** One entry of the client's list: every audit that found it and what was done since. */
export function ClientFixEntry({ orgId, fix }: { orgId: string; fix: ClientFixDetail }) {
  const t = useTranslations("ClientFixes");
  const tt = useTranslations("Technical");
  const tv = useTranslations("Vuln");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const base = `/organizations/${orgId}/client-fixes/${fix.id}`;
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  const frozen = fix.status === "VERIFIED";
  const kinds = fix.work && !frozen ? updateKinds(fix.status, fix.proposal_open) : [];
  const last = fix.occurrences.at(-1);
  return (
    <div className="flex flex-col gap-6">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {fix.status === "DECLARED_FIXED" ? <Alert variant="info">{t("declaredNotice")}</Alert> : null}
      {fix.status === "VERIFIED" ? <Alert variant="success">{t("verifiedNotice", { date: fix.verified_at ? day(fix.verified_at) : "—" })}</Alert> : null}
      {fix.kev && !frozen ? <Alert variant="warning">{t("kevNotice", { date: fix.kev_since ?? "—" })}</Alert> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("now")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[12rem_1fr]">
            <dt className="text-muted-foreground">{fix.kind === "compliance" ? t("conclusion") : t("severity")}</dt>
            <dd data-testid="client-fix-severity"><FixSeverity severity={fix.severity} conclusion={fix.conclusion} /></dd>
            <dt className="text-muted-foreground">{t("status")}</dt>
            <dd><FixBadges entry={fix} /></dd>
            <dt className="text-muted-foreground">{t("target")}</dt>
            <dd className="break-all">{[fix.asset, fix.target].filter(Boolean).join(" · ")}</dd>
            <dt className="text-muted-foreground">{t("recommendation")}</dt>
            <dd className="whitespace-pre-wrap break-words">{fixAdvice(tt, fix)}</dd>
            {fix.cve ? (
              <>
                <dt className="text-muted-foreground">CVSS</dt>
                <dd data-testid="client-fix-cvss">
                  {last?.cvss_score != null && last.cvss_score !== fix.cvss_now
                    ? t("cvssChanged", { then: last.cvss_score, now: fix.cvss_now ?? "—" })
                    : (fix.cvss_now ?? "—")}
                </dd>
              </>
            ) : null}
            <dt className="text-muted-foreground">{t("plan")}</dt>
            <dd className="whitespace-pre-wrap break-words" data-testid="client-fix-plan">{fix.plan ?? "—"}</dd>
            <dt className="text-muted-foreground">{t("owner")}</dt>
            <dd data-testid="client-fix-owner">{fix.owner?.full_name ?? "—"}</dd>
            <dt className="text-muted-foreground">{t("dueDate")}</dt>
            <dd data-testid="client-fix-due">{fix.due_date ?? "—"}</dd>
            {fix.accepted_until ? (
              <>
                <dt className="text-muted-foreground">{t("acceptedUntil")}</dt>
                <dd>{fix.accepted_until}</dd>
              </>
            ) : null}
            {fix.risk ? (
              <>
                <dt className="text-muted-foreground">{t("risk")}</dt>
                <dd>
                  <Link href={`/app/client-risks/${fix.risk.id}`} className="text-primary underline underline-offset-2 hover:no-underline">
                    {fix.risk.label} · {fix.risk.title}
                  </Link>
                </dd>
              </>
            ) : null}
          </dl>
        </CardContent>
      </Card>

      <Card data-testid="client-fix-audits">
        <CardHeader>
          <CardTitle>{t("audits")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          <ol className="flex flex-col gap-3">
            {fix.occurrences.map((o) => (
              <li key={o.match_id ?? o.finding_id ?? o.audit.id} className="flex flex-col gap-1 border-l-2 pl-3">
                <span className="flex flex-wrap items-center gap-2">
                  <strong>{t("found")}</strong> <FixSeverity severity={o.severity} conclusion={o.conclusion} /> {day(o.concluded_at)}
                  {o.priority ? <Badge>{tv(`priorityLabel.${o.priority}` as Parameters<typeof tv>[0])}</Badge> : null}
                </span>
                <span className="text-xs text-muted-foreground">
                  <Link
                    href={
                      o.match_id
                        ? `/app/audits/${o.audit.id}/vulnerabilities/${o.match_id}`
                        : o.finding_id
                          ? `/app/audits/${o.audit.id}/technical/findings`
                          : `/app/compliance?org=${orgId}`
                    }
                    className="text-primary underline underline-offset-2 hover:no-underline"
                  >
                    {o.audit.reference}
                  </Link>{" "}
                  · {o.audit.provider}
                  {o.owner_name ? <> · {t("ownerThen", { name: o.owner_name })}</> : null}
                </span>
              </li>
            ))}
          </ol>
          {fix.verifications.length > 0 ? (
            <ol className="flex flex-col gap-3" data-testid="client-fix-verifications">
              {fix.verifications.map((v) => (
                <li key={v.id} className="flex flex-col gap-1 border-l-2 pl-3">
                  <span className="flex flex-wrap items-center gap-2">
                    <Badge variant={RESULT_VARIANT[v.result]}>{t(`results.${v.result}`)}</Badge> {day(v.created_at)}
                    <span className="text-xs text-muted-foreground">
                      {v.audit.reference} · {v.audit.provider} · {t("evidenceCount", { count: v.evidence })}
                    </span>
                  </span>
                  <span className="whitespace-pre-wrap break-words">{v.note}</span>
                </li>
              ))}
            </ol>
          ) : (
            <p className="text-muted-foreground">{t("noVerification")}</p>
          )}
        </CardContent>
      </Card>

      <Card data-testid="client-fix-updates">
        <CardHeader>
          <CardTitle>{t("work")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          {fix.updates.length === 0 ? <p className="text-muted-foreground">{t("noUpdates")}</p> : null}
          <ul className="flex flex-col gap-3">
            {fix.updates.map((u) => (
              <li key={u.id} className="flex flex-col gap-1">
                <span className="flex flex-wrap items-center gap-2">
                  <Badge>{t(`kinds.${u.kind}`)}</Badge>
                  {u.proposed_due_date ? <strong>{u.proposed_due_date}</strong> : null}
                  {u.status !== "NOTED" ? <Badge variant={u.status === "OPEN" ? "warning" : "neutral"}>{t(`decisions.${u.status}`)}</Badge> : null}
                  <span className="text-xs text-muted-foreground">
                    {u.author?.full_name ?? "—"} · {day(u.created_at)}
                  </span>
                </span>
                <span className="whitespace-pre-wrap break-words">{u.body}</span>
                {u.review_note ? <span className="text-xs text-muted-foreground">{u.review_note}</span> : null}
                {u.status === "OPEN" && fix.manage && !frozen ? (
                  <ActionForm
                    key={fix.version}
                    path={`${base}/updates/${u.id}/decision`}
                    testId="date-decision"
                    submitLabel={t("decide")}
                    fields={[
                      { name: "decision", label: t("decision"), kind: "select", options: [{ value: "apply", label: t("acceptDate") }, { value: "decline", label: t("declineDate") }] },
                      { name: "note", label: t("decisionNote"), kind: "textarea", maxLength: 2000 },
                    ]}
                    build={(v) => ({ version: fix.version, decision: v.decision, note: v.note || null })}
                  />
                ) : null}
              </li>
            ))}
          </ul>
          {kinds.length > 0 ? (
            <ActionForm
              key={`update-${fix.version}`}
              path={`${base}/updates`}
              testId="client-fix-update"
              submitLabel={t("record")}
              fields={[
                { name: "kind", label: t("kind"), kind: "select", options: kinds.map((k) => ({ value: k, label: t(`kinds.${k}`) })) },
                ...(kinds.includes("due_date") ? [{ name: "proposed_due_date", label: t("newDate"), kind: "date" as const, help: t("newDateHelp") }] : []),
                { name: "body", label: t("what"), kind: "textarea", required: true, maxLength: NOTE_MAX },
              ]}
              build={(v) => ({ version: fix.version, kind: v.kind, body: v.body, proposed_due_date: v.kind === "due_date" ? v.proposed_due_date || null : null })}
            />
          ) : null}
        </CardContent>
      </Card>

      <Card data-testid="client-fix-files">
        <CardHeader>
          <CardTitle>{t("files")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <p className="text-muted-foreground">{t("filesHelp")}</p>
          <ul className="flex flex-col gap-2">
            {fix.files.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center gap-2">
                <span className="font-medium break-all">{f.filename}</span>
                <ScanBadge status={f.scan_status} />
                <span className="text-xs text-muted-foreground">
                  {f.uploaded_side === "provider" ? t("auditTeam") : (f.uploaded_by?.full_name ?? "—")} · {day(f.uploaded_at)}
                </span>
                {f.disposed_at ? (
                  <DisposedMark at={f.disposed_at} />
                ) : f.scan_status === "clean" ? (
                  <a className="inline-flex items-center gap-1 text-primary underline underline-offset-2 hover:no-underline" href={`/api/v1${base}/files/${f.id}/download`} rel="noopener">
                    <Download className="size-3" aria-hidden /> {t("downloadFile", { name: f.filename })}
                  </a>
                ) : null}
              </li>
            ))}
          </ul>
          {fix.work && !frozen ? (
            <ActionForm path={`${base}/files`} multipart variant="outline" testId="client-fix-upload" submitLabel={t("upload")} fields={[{ name: "file", label: t("file"), kind: "file", required: true }]} />
          ) : null}
        </CardContent>
      </Card>

      {fix.manage && !frozen ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("editTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ActionForm
              key={`edit-${fix.version}`}
              path={base}
              method="PATCH"
              testId="client-fix-edit"
              submitLabel={t("save")}
              fields={[
                {
                  name: "owner_user_id",
                  label: t("owner"),
                  kind: "select",
                  initial: fix.owner_active ? (fix.owner?.id ?? "") : "",
                  options: [{ value: "", label: "—" }, ...fix.owners.map((o) => ({ value: o.id, label: o.full_name }))],
                },
                { name: "due_date", label: t("dueDate"), kind: "date", initial: fix.due_date ?? "" },
                {
                  name: "client_risk_id",
                  label: t("risk"),
                  kind: "select",
                  initial: fix.risk?.id ?? "",
                  options: [{ value: "", label: "—" }, ...fix.risks.map((r) => ({ value: r.id, label: `${r.label} · ${r.title}` }))],
                  help: t("riskHelp"),
                },
                { name: "plan", label: t("plan"), kind: "textarea", maxLength: 8000, initial: fix.plan ?? "" },
              ]}
              build={(v) => {
                // Only what was changed is sent: an old date or a former owner is not repeated.
                const now = { owner_user_id: fix.owner_active ? (fix.owner?.id ?? "") : "", due_date: fix.due_date ?? "", client_risk_id: fix.risk?.id ?? "", plan: fix.plan ?? "" };
                const changed = Object.entries(now).filter(([k, was]) => v[k] !== was);
                return { version: fix.version, ...Object.fromEntries(changed.map(([k]) => [k, v[k] || null])) };
              }}
            />
          </CardContent>
        </Card>
      ) : null}

      {fix.shares.length > 0 ? (
        <Card data-testid="client-fix-shares">
          <CardHeader>
            <CardTitle>{t("sharesTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2 text-sm">
              {fix.shares.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-2">
                  <Badge variant={SHARE_VARIANT[s.status]}>{t(`shareStatuses.${s.status}`)}</Badge>
                  {s.audit.reference} · {s.audit.provider} · {day(s.shared_at)}
                  {s.status === "UNUSED" ? <span className="text-muted-foreground">{t("notSeen", { audit: s.audit.reference })}</span> : null}
                  {s.status === "SHARED" && fix.manage ? (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy !== null}
                      onClick={() => void run("withdraw", () => apiFetch(`${base}/shares/${s.id}/withdraw`, { method: "POST", locale, body: {} }))}
                    >
                      {t("withdraw")}
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      <details className="rounded-md border p-3">
        <summary className="cursor-pointer text-sm font-medium">{t("history")}</summary>
        <ol className="mt-2 flex flex-col gap-1 text-xs" data-testid="client-fix-history">
          {fix.history.map((h) => (
            <li key={h.id} className="break-words">
              <span className="text-muted-foreground">{format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}</span> ·{" "}
              {h.actor?.full_name ?? (h.actor_side === "provider" ? t("auditTeam") : h.actor_side === "client" ? "—" : t("system"))} · {tx(t, `actions.${h.action}`, h.action)}
              {typeof h.details.audit === "string" ? <> · {h.details.audit}</> : null}
              {typeof h.details.result === "string" ? <> · {tx(t, `results.${h.details.result}`, h.details.result)}</> : null}
              {typeof h.details.filename === "string" ? <> · {h.details.filename}</> : null}
              {h.note ? <> — {h.note}</> : null}
            </li>
          ))}
        </ol>
      </details>
    </div>
  );
}
