"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, UserPlus } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { ASSIGNABLE_TEAM_ROLES, type Member, type TeamMember, type TeamRole } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";

/**
 * Audit team members and their engagement roles. Every change is authorised by the
 * API (team:manage, no self-change, lead set only from the audit details); this
 * component only reflects what the server allows.
 */
export function TeamManager({
  auditId,
  members,
  candidates,
  canManage,
}: {
  auditId: string;
  members: TeamMember[];
  candidates: Member[];
  canManage: boolean;
}) {
  const t = useTranslations("Team");
  const tr = useTranslations("TeamRoles");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState<TeamRole>("auditor");
  const onTeam = new Set(members.map((m) => m.user.id));
  const available = candidates.filter((c) => !onTeam.has(c.user_id));

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setError(null);
    try {
      await fn();
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("members")}</CardTitle>
          <CardDescription>{t("rolesHelp")}</CardDescription>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col divide-y" data-testid="team-list">
            {members.map((m) => (
              <li key={m.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between" data-testid={`team-member-${m.user.email}`}>
                <div className="min-w-0">
                  <p className="font-medium">{m.user.full_name}</p>
                  <p className="text-xs text-muted-foreground break-all">{m.user.email}</p>
                  <p className="mt-1 text-xs text-muted-foreground">{t(`roleRights.${m.role}`)}</p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {canManage && m.role !== "lead_auditor" ? (
                    <>
                      <label className="sr-only" htmlFor={`role-${m.id}`}>
                        {t("role")}
                      </label>
                      <Select
                        id={`role-${m.id}`}
                        className="h-9 w-48"
                        value={m.role}
                        disabled={busy !== null}
                        onChange={(e) =>
                          run(`role-${m.id}`, () =>
                            apiFetch(`/audits/${auditId}/team/${m.id}`, { method: "PATCH", locale, body: { role: e.target.value } }),
                          )
                        }
                      >
                        {ASSIGNABLE_TEAM_ROLES.map((r) => (
                          <option key={r} value={r}>
                            {tr(r)}
                          </option>
                        ))}
                      </Select>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={busy !== null}
                        onClick={() => run(`del-${m.id}`, () => apiFetch(`/audits/${auditId}/team/${m.id}`, { method: "DELETE", locale }))}
                      >
                        {t("remove")}
                      </Button>
                    </>
                  ) : (
                    <Badge variant={m.role === "lead_auditor" ? "info" : "neutral"}>{tr(m.role)}</Badge>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      {canManage ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("add")}</CardTitle>
            <CardDescription>{t("addHelp")}</CardDescription>
          </CardHeader>
          <CardContent>
            {available.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noCandidates")}</p>
            ) : (
              <form
                method="post"
                className="flex flex-col gap-3 sm:flex-row sm:items-end"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!userId) return;
                  void run("add", async () => {
                    await apiFetch(`/audits/${auditId}/team`, { method: "POST", locale, body: { user_id: userId, role } });
                    setUserId("");
                  });
                }}
              >
                <div className="flex-1">
                  <Field id="team-user" label={t("person")}>
                    <Select required value={userId} onChange={(e) => setUserId(e.target.value)}>
                      <option value="">{tc("select")}</option>
                      {available.map((c) => (
                        <option key={c.user_id} value={c.user_id}>
                          {c.full_name} ({c.email})
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>
                <div className="sm:w-56">
                  <Field id="team-role" label={t("role")}>
                    <Select value={role} onChange={(e) => setRole(e.target.value as TeamRole)}>
                      {ASSIGNABLE_TEAM_ROLES.map((r) => (
                        <option key={r} value={r}>
                          {tr(r)}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>
                <Button type="submit" disabled={busy !== null || !userId}>
                  {busy === "add" ? <Loader2 className="animate-spin" aria-hidden /> : <UserPlus aria-hidden />}
                  {t("addButton")}
                </Button>
              </form>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
