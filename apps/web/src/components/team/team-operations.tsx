"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { apiFetch } from "@/lib/api";
import { TECHNICAL_DOMAINS } from "@/lib/operations";
import type { TeamEvent, TeamMember } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";

/**
 * Sprint 07: assignment details (responsibilities, domains, period), suspension /
 * withdrawal / reinstatement with a reason, and the append-only team history. The
 * API refuses self-changes, client changes and anything outside team:manage.
 */
export function TeamOperations({
  auditId,
  members,
  history,
  canManage,
  clientView,
}: {
  auditId: string;
  members: TeamMember[];
  history: TeamEvent[] | null;
  canManage: boolean;
  clientView: boolean;
}) {
  const t = useTranslations("Team");
  const format = useFormatter();
  return (
    <div className="flex flex-col gap-4">
      {clientView ? <Alert variant="info">{t("clientReadOnly")}</Alert> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("editDetails")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col divide-y" data-testid="team-details">
            {members.map((m) => (
              <MemberDetails key={m.id} auditId={auditId} member={m} canManage={canManage && m.role !== "lead_auditor"} />
            ))}
          </ul>
        </CardContent>
      </Card>
      {history !== null ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("history")}</CardTitle>
            <CardDescription>{t("historyHelp")}</CardDescription>
          </CardHeader>
          <CardContent>
            {history.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("historyEmpty")}</p>
            ) : (
              <ol className="flex flex-col gap-1 text-sm" data-testid="team-history">
                {history.map((e) => (
                  <li key={e.id}>
                    <span className="font-medium">{t.has(`actions.${e.action}` as Parameters<typeof t>[0]) ? t(`actions.${e.action}` as Parameters<typeof t>[0]) : e.action}</span> · {e.member.full_name}
                    {e.to_status ? (
                      <span className="text-muted-foreground">
                        {" "}
                        ({e.from_status ?? "—"} → {e.to_status})
                      </span>
                    ) : null}
                    <span className="text-muted-foreground">
                      {" · "}
                      {e.actor?.full_name ?? "—"} · {format.dateTime(new Date(e.created_at), { dateStyle: "medium", timeStyle: "short" })}
                    </span>
                    {e.note ? <p className="whitespace-pre-wrap break-words text-xs text-muted-foreground">{e.note}</p> : null}
                  </li>
                ))}
              </ol>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function MemberDetails({ auditId, member, canManage }: { auditId: string; member: TeamMember; canManage: boolean }) {
  const t = useTranslations("Team");
  const tr = useTranslations("TeamRoles");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [editing, setEditing] = useState(false);
  const [responsibilities, setResponsibilities] = useState(member.responsibilities ?? "");
  const [domains, setDomains] = useState<string[]>(member.domains ?? []);
  const [startsOn, setStartsOn] = useState(member.starts_on ?? "");
  const [endsOn, setEndsOn] = useState(member.ends_on ?? "");
  const [target, setTarget] = useState<"active" | "suspended" | "withdrawn" | null>(null);
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState<string | null>(null);
  const status = member.status ?? "active";
  const base = `/audits/${auditId}/team/${member.id}`;
  const options: ("active" | "suspended" | "withdrawn")[] =
    status === "active" ? ["suspended", "withdrawn"] : status === "suspended" ? ["active", "withdrawn"] : ["active"];

  return (
    <li className="flex flex-col gap-2 py-3" data-testid={`team-details-${member.user.email}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{member.user.full_name}</span>
        <Badge variant="neutral">{tr(member.role)}</Badge>
        <Badge variant={status === "active" ? "success" : status === "suspended" ? "warning" : "danger"} data-testid="team-status">
          {t(`statuses.${status}`)}
        </Badge>
        {member.effective === false && status === "active" ? <Badge variant="warning">{t("notEffective")}</Badge> : null}
      </div>
      <p className="text-xs text-muted-foreground">
        {(member.domains ?? []).map((d) => t(`domainNames.${d}` as Parameters<typeof t>[0])).join(", ") || "—"}
        {member.starts_on || member.ends_on ? (
          <>
            {" · "}
            {t("period")}: {member.starts_on ?? "…"} – {member.ends_on ?? "…"}
          </>
        ) : null}
      </p>
      {member.responsibilities ? <p className="whitespace-pre-wrap break-words text-sm">{member.responsibilities}</p> : null}
      {member.status_reason && status !== "active" ? <p className="text-xs text-muted-foreground">{member.status_reason}</p> : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {canManage ? (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => setEditing(!editing)} aria-expanded={editing}>
            {t("editDetails")}
          </Button>
          {options.map((o) => (
            <Button
              key={o}
              size="sm"
              variant={o === "active" ? "outline" : "ghost"}
              onClick={() => setTarget(target === o ? null : o)}
              data-testid={`team-${o === "active" ? "reinstate" : o === "suspended" ? "suspend" : "withdraw"}`}
            >
              {o === "active" ? t("reinstate") : o === "suspended" ? t("suspend") : t("withdraw")}
            </Button>
          ))}
        </div>
      ) : null}
      {target ? (
        <form
          className="flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (reason.trim().length < 3) return setReasonError(t("reasonRequired"));
            setReasonError(null);
            void run("status", async () => {
              await apiFetch(`${base}/status`, { method: "POST", locale, body: { status: target, reason } });
              setTarget(null);
              setReason("");
            });
          }}
        >
          <div className="flex-1">
            <Field id={`reason-${member.id}`} label={t("reason")} error={reasonError ?? fields.reason}>
              <Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />
            </Field>
          </div>
          <Button type="submit" size="sm" variant={target === "active" ? "default" : "destructive"} disabled={busy !== null} data-testid="team-status-confirm">
            {t("confirmStatus")}
          </Button>
        </form>
      ) : null}
      {editing ? (
        <form
          className="grid gap-3 sm:grid-cols-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run("details", async () => {
              await apiFetch(base, {
                method: "PATCH",
                locale,
                body: { responsibilities: responsibilities || null, domains, starts_on: startsOn || null, ends_on: endsOn || null },
              });
              setEditing(false);
            });
          }}
        >
          <div className="sm:col-span-2">
            <Field id={`resp-${member.id}`} label={t("responsibilities")} error={fields.responsibilities}>
              <Textarea value={responsibilities} onChange={(e) => setResponsibilities(e.target.value)} maxLength={4000} rows={2} />
            </Field>
          </div>
          <fieldset className="sm:col-span-2">
            <legend className="text-sm font-medium">{t("domains")}</legend>
            <div className="mt-2 flex flex-wrap gap-3">
              {TECHNICAL_DOMAINS.map((d) => (
                <label key={d} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={domains.includes(d)} onChange={(e) => setDomains(e.target.checked ? [...domains, d] : domains.filter((x) => x !== d))} />
                  {t(`domainNames.${d}`)}
                </label>
              ))}
            </div>
          </fieldset>
          <Field id={`starts-${member.id}`} label={t("startsOn")} error={fields.starts_on}>
            <Input type="date" value={startsOn} onChange={(e) => setStartsOn(e.target.value)} />
          </Field>
          <Field id={`ends-${member.id}`} label={t("endsOn")} error={fields.ends_on}>
            <Input type="date" value={endsOn} onChange={(e) => setEndsOn(e.target.value)} />
          </Field>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" size="sm" disabled={busy !== null}>
              {t("saveDetails")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setEditing(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
    </li>
  );
}
