"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { CHANGE_VARIANT, NOTE_MAX, SHARE_VARIANT, updateKinds, type ClientRisk, type ClientRiskDetail } from "@/lib/client-risk";
import { localized } from "@/lib/risk";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ActionForm } from "@/components/vuln/action-form";
import { useAction } from "@/components/operations/use-action";
import { LevelBadge } from "./level-badge";
import { FollowBadges } from "./client-risk-list";

type Loc = "ro" | "en";
const TEXTS = ["description", "threat", "vulnerability", "consequence", "existing_controls"] as const;

/** One entry of the client's list, with its level in every audit and what was done since. */
export function ClientRiskEntry({ orgId, risk, others }: { orgId: string; risk: ClientRiskDetail; others: ClientRisk[] }) {
  const t = useTranslations("ClientRisks");
  const tr = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const base = `/organizations/${orgId}/client-risks/${risk.id}`;
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  const act = (path: string, body: Record<string, unknown> = {}) => void run(path, () => apiFetch(`${base}/${path}`, { method: "POST", locale, body }));
  const frozen = risk.status === "CLOSED" || risk.merged_into !== null;
  const kinds = risk.respond && !frozen ? updateKinds(risk.status, risk.proposal_open) : [];
  const action = (name: string) => {
    const key = `actions.${name}` as Parameters<typeof t>[0];
    return t.has(key) ? t(key) : name;
  };
  return (
    <div className="flex flex-col gap-6">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {risk.status === "DECLARED_DONE" ? <Alert variant="info">{t("doneNotice")}</Alert> : null}
      {risk.acceptance_expired ? <Alert variant="warning">{t("expiredNotice", { date: risk.accepted_until ?? "" })}</Alert> : null}
      {risk.merged_into ? (
        <Alert variant="info">
          {t("mergedNotice")}{" "}
          <Link href={`/app/client-risks/${risk.merged_into_id}`} className="underline">
            {risk.merged_into}
          </Link>
        </Alert>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("now")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[12rem_1fr]">
            <dt className="text-muted-foreground">{t("level")}</dt>
            <dd data-testid="client-risk-level"><LevelBadge level={risk.level} /></dd>
            <dt className="text-muted-foreground">{t("status")}</dt>
            <dd><FollowBadges entry={risk} /></dd>
            <dt className="text-muted-foreground">{t("treatment")}</dt>
            <dd>{risk.treatment ? tr(`treatments.${risk.treatment}`) : "—"}</dd>
            <dt className="text-muted-foreground">{t("plan")}</dt>
            <dd className="whitespace-pre-wrap break-words" data-testid="client-risk-plan">{risk.treatment_plan ?? "—"}</dd>
            <dt className="text-muted-foreground">{t("owner")}</dt>
            <dd data-testid="client-risk-owner">{risk.owner?.full_name ?? "—"}</dd>
            <dt className="text-muted-foreground">{t("dueDate")}</dt>
            <dd data-testid="client-risk-due">{risk.due_date ?? "—"}</dd>
            {risk.accepted_until ? (
              <>
                <dt className="text-muted-foreground">{t("acceptedUntil")}</dt>
                <dd>{risk.accepted_until}</dd>
              </>
            ) : null}
            {TEXTS.map((k) =>
              risk[k] ? (
                <div key={k} className="contents">
                  <dt className="text-muted-foreground">{tr(k === "existing_controls" ? "existingControls" : k)}</dt>
                  <dd className="whitespace-pre-wrap break-words">{risk[k]}</dd>
                </div>
              ) : null,
            )}
          </dl>
        </CardContent>
      </Card>

      <Card data-testid="client-risk-timeline">
        <CardHeader>
          <CardTitle>{t("timeline")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <p className="text-muted-foreground">{t("timelineHelp")}</p>
          <ol className="flex flex-col gap-3">
            {risk.assessments.map((a) => (
              <li key={a.risk_id} className="flex flex-col gap-1 border-l-2 pl-3">
                <span className="flex flex-wrap items-center gap-2">
                  <LevelBadge level={a.level} />
                  {a.change ? <Badge variant={CHANGE_VARIANT[a.change]}>{t(`changes.${a.change}`)}</Badge> : null}
                  {a.methodology_changed ? <Badge variant="warning">{t("methodologyChanged")}</Badge> : null}
                  <span>{day(a.assessed_at)}</span>
                  {a.entry !== risk.label ? <span className="text-xs text-muted-foreground">{a.entry}</span> : null}
                </span>
                <span className="text-xs text-muted-foreground">
                  <Link href={`/app/audits/${a.audit.id}/risks?rid=${a.risk_id}`} className="text-primary underline underline-offset-2 hover:no-underline">
                    {a.audit.reference} · {a.risk}
                  </Link>{" "}
                  · {a.audit.provider} · {localized(a.methodology_title, locale)} v{a.methodology_version} · {tr(`statuses.${a.outcome}`)}
                </span>
                {a.closed_reason ? <span className="break-words">{a.closed_reason}</span> : null}
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>

      <Card data-testid="client-risk-updates">
        <CardHeader>
          <CardTitle>{t("between")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          {risk.updates.length === 0 ? <p className="text-muted-foreground">{t("noUpdates")}</p> : null}
          <ul className="flex flex-col gap-3">
            {risk.updates.map((u) => (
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
                {u.status === "OPEN" && risk.manage && !frozen ? (
                  <ActionForm
                    key={risk.version}
                    path={`${base}/updates/${u.id}/decision`}
                    testId="date-decision"
                    submitLabel={t("decide")}
                    fields={[
                      { name: "decision", label: t("decision"), kind: "select", options: [{ value: "apply", label: t("acceptDate") }, { value: "decline", label: t("declineDate") }] },
                      { name: "note", label: t("decisionNote"), kind: "textarea", maxLength: 2000 },
                    ]}
                    build={(v) => ({ version: risk.version, decision: v.decision, note: v.note || null })}
                  />
                ) : null}
              </li>
            ))}
          </ul>
          {kinds.length > 0 ? (
            <ActionForm
              key={`update-${risk.version}`}
              path={`${base}/updates`}
              testId="client-risk-update"
              submitLabel={t("record")}
              fields={[
                { name: "kind", label: t("kind"), kind: "select", options: kinds.map((k) => ({ value: k, label: t(`kinds.${k}`) })) },
                ...(kinds.includes("due_date") ? [{ name: "proposed_due_date", label: t("newDate"), kind: "date" as const, help: t("newDateHelp") }] : []),
                { name: "body", label: t("what"), kind: "textarea", required: true, maxLength: NOTE_MAX },
              ]}
              build={(v) => ({ version: risk.version, kind: v.kind, body: v.body, proposed_due_date: v.kind === "due_date" ? v.proposed_due_date || null : null })}
            />
          ) : null}
        </CardContent>
      </Card>

      {risk.manage && !frozen ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("editTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ActionForm
              key={`edit-${risk.version}`}
              path={base}
              method="PATCH"
              testId="client-risk-edit"
              submitLabel={t("save")}
              fields={[
                {
                  name: "owner_user_id",
                  label: t("owner"),
                  kind: "select",
                  initial: risk.owner_active ? (risk.owner?.id ?? "") : "",
                  options: [{ value: "", label: "—" }, ...risk.owners.map((o) => ({ value: o.id, label: o.full_name }))],
                },
                { name: "due_date", label: t("dueDate"), kind: "date", initial: risk.due_date ?? "" },
                { name: "treatment_plan", label: t("plan"), kind: "textarea", maxLength: 8000, initial: risk.treatment_plan ?? "" },
              ]}
              build={(v) => ({ version: risk.version, owner_user_id: v.owner_user_id || null, due_date: v.due_date || null, treatment_plan: v.treatment_plan || null })}
            />
          </CardContent>
        </Card>
      ) : null}

      {risk.shares.length > 0 ? (
        <Card data-testid="client-risk-shares">
          <CardHeader>
            <CardTitle>{t("sharesTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2 text-sm">
              {risk.shares.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-2">
                  <Badge variant={SHARE_VARIANT[s.status]}>{t(`shareStatuses.${s.status}`)}</Badge>
                  {s.audit.reference} · {s.audit.provider} · {day(s.shared_at)}
                  {s.status === "SHARED" && risk.manage ? (
                    <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => act(`shares/${s.id}/withdraw`)}>
                      {t("withdraw")}
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      {risk.manage && risk.status !== "CLOSED" && (risk.merged_into || risk.same_as.length > 0 || others.length > 0) ? (
        <Card data-testid="client-risk-same">
          <CardHeader>
            <CardTitle>{t("sameTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <p className="text-muted-foreground">{t("sameHelp")}</p>
            {risk.same_as.map((s) => (
              <Link key={s.id} href={`/app/client-risks/${s.id}`} className="text-primary hover:underline">
                {s.label} · {s.title}
              </Link>
            ))}
            {risk.merged_into ? (
              <Button className="self-start" variant="outline" disabled={busy !== null} data-testid="unmerge" onClick={() => act("unmerge", { version: risk.version })}>
                {t("unmerge")}
              </Button>
            ) : others.length > 0 && risk.same_as.length === 0 ? (
              <ActionForm
                key={`merge-${risk.version}`}
                path={`${base}/merge`}
                variant="outline"
                testId="client-risk-merge"
                submitLabel={t("merge")}
                fields={[{ name: "into_id", label: t("keep"), kind: "select", options: others.map((o) => ({ value: o.id, label: `${o.label} · ${o.title}` })) }]}
                build={(v) => ({ version: risk.version, into_id: v.into_id })}
              />
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <details className="rounded-md border p-3">
        <summary className="cursor-pointer text-sm font-medium">{t("history")}</summary>
        <ol className="mt-2 flex flex-col gap-1 text-xs" data-testid="client-risk-history">
          {risk.history.map((h) => (
            <li key={h.id}>
              <span className="text-muted-foreground">{format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}</span> ·{" "}
              {h.actor?.full_name ?? (h.actor_side === "provider" ? t("auditTeam") : t("system"))} · {action(h.action)}
              {typeof h.details.audit === "string" ? <> · {h.details.audit}</> : null}
              {h.note ? <> — {h.note}</> : null}
            </li>
          ))}
        </ol>
      </details>
    </div>
  );
}
