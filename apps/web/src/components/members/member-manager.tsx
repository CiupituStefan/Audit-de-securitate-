"use client";

import { useLocale, useTranslations } from "next-intl";
import { Fragment, useState } from "react";
import { Loader2, Send } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { Departure } from "@/lib/people";
import type { Member, Role } from "@/lib/types";
import { DepartureResult, LeavePanel, RemovalPanel } from "@/components/people/leave";
import { PeopleSearch } from "@/components/people/search";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

/** Members of one organisation: invite, change role, end access with hand-over, reactivate. */
export function MemberManager({
  orgId,
  orgName,
  members,
  canManage,
  grantableRoles,
  currentUserId,
  hasPassword,
}: {
  orgId: string;
  orgName: string;
  members: Member[];
  canManage: boolean;
  grantableRoles: Role[];
  currentUserId: string;
  hasPassword: boolean;
}) {
  const t = useTranslations("Members");
  const tr = useTranslations("Roles");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [invite, setInvite] = useState({ email: "", full_name: "", role: grantableRoles[grantableRoles.length - 1] ?? "viewer" });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [panel, setPanel] = useState<{ user: string; what: "leave" | "remove" | "withdraw" } | null>(null);
  const [departure, setDeparture] = useState<{ name: string; result: Departure } | null>(null);
  const base = `/organizations/${orgId}`;

  async function run(key: string, fn: () => Promise<unknown>, success?: string) {
    setBusy(key);
    setError(null);
    setNotice(null);
    setDeparture(null);
    try {
      await fn();
      if (success) setNotice(success);
      router.refresh();
      return true;
    } catch (err) {
      if (err instanceof ApiError) {
        setFieldErrors(err.fields);
        if (!Object.keys(err.fields).length) setError(err.message);
      } else setError(tc("retry"));
      return false;
    } finally {
      setBusy(null);
    }
  }

  const patch = (userId: string, body: Record<string, unknown>) =>
    apiFetch(`/organizations/${orgId}/members/${userId}`, { method: "PATCH", locale, body });

  return (
    <div className="flex flex-col gap-4">
      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}
      <div role="status">{departure ? <DepartureResult name={departure.name} departure={departure.result} /> : null}</div>
      <Card>
        <CardHeader>
          <CardTitle>{orgName}</CardTitle>
          <CardDescription>{t("count", { count: members.length })}</CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="member-table">
            <thead>
              <tr className="border-b text-left text-xs text-muted-foreground">
                <th className="py-2 pr-4 font-medium">{t("name")}</th>
                <th className="py-2 pr-4 font-medium">{t("role")}</th>
                <th className="py-2 pr-4 font-medium">{t("status")}</th>
                {canManage ? <th className="py-2 font-medium">{t("actions")}</th> : null}
              </tr>
            </thead>
            <tbody>
              {members.map((m) => {
                const self = m.user_id === currentUserId;
                const editable = canManage && !self && (m.role !== "org_admin" || grantableRoles.includes("org_admin"));
                const open = panel?.user === m.user_id ? panel.what : null;
                const pending = m.invitation_pending && m.is_active;
                return (
                  <Fragment key={m.user_id}>
                  <tr className="border-b last:border-0" data-testid={`member-${m.email}`}>
                    <td className="py-2 pr-4">
                      <p className="font-medium">{m.full_name}</p>
                      <p className="text-xs text-muted-foreground break-all">{m.email}</p>
                    </td>
                    <td className="py-2 pr-4">
                      {editable ? (
                        <>
                          <label className="sr-only" htmlFor={`role-${m.user_id}`}>
                            {t("role")}
                          </label>
                          <Select
                            id={`role-${m.user_id}`}
                            className="h-9 w-44"
                            value={m.role}
                            disabled={busy !== null}
                            onChange={(e) => run(`role-${m.user_id}`, () => patch(m.user_id, { role: e.target.value }), tc("saved"))}
                          >
                            {[...new Set([m.role, ...grantableRoles])].map((r) => (
                              <option key={r} value={r}>
                                {tr(r)}
                              </option>
                            ))}
                          </Select>
                        </>
                      ) : (
                        tr(m.role)
                      )}
                    </td>
                    <td className="py-2 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {!m.is_active ? (
                          <Badge variant="danger">{t("accountDisabled")}</Badge>
                        ) : !m.membership_active ? (
                          <Badge variant="danger">{t("deactivated")}</Badge>
                        ) : m.invitation_pending ? (
                          <Badge variant="warning">{t("invitationPending")}</Badge>
                        ) : (
                          <Badge variant="success">{t("active")}</Badge>
                        )}
                        {m.mfa_enabled ? <Badge variant="info">MFA</Badge> : null}
                      </div>
                    </td>
                    {canManage ? (
                      <td className="py-2">
                        {editable ? (
                          <div className="flex flex-wrap gap-2">
                            {pending ? (
                              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => setPanel({ user: m.user_id, what: "withdraw" })}>
                                {t("withdrawInvitation")}
                              </Button>
                            ) : (
                              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => setPanel({ user: m.user_id, what: "leave" })}>
                                {m.membership_active ? t("endAccess") : t("openWork")}
                              </Button>
                            )}
                            {!m.membership_active && m.is_active ? (
                              <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => run(`active-${m.user_id}`, () => patch(m.user_id, { is_active: true }), tc("saved"))}>
                                {t("reactivate")}
                              </Button>
                            ) : null}
                            {pending ? null : (
                              <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => setPanel({ user: m.user_id, what: "remove" })}>
                                {t("removeFromPlatform")}
                              </Button>
                            )}
                          </div>
                        ) : self ? (
                          <span className="text-xs text-muted-foreground">{t("you")}</span>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                  {open ? (
                    <tr>
                      <td colSpan={4}>
                        {open === "leave" ? (
                          <LeavePanel
                            base={base}
                            member={m}
                            others={members.filter((x) => x.user_id !== m.user_id && x.is_active && x.membership_active && !x.invitation_pending)}
                            onCancel={() => setPanel(null)}
                            onDone={(result) => {
                              setPanel(null);
                              setError(null);
                              setNotice(null);
                              setDeparture({ name: m.full_name, result });
                              router.refresh();
                            }}
                          />
                        ) : open === "remove" ? (
                          <RemovalPanel base={base} member={m} hasPassword={hasPassword} onClose={() => setPanel(null)} />
                        ) : (
                          <div role="group" aria-label={t("withdrawInvitation")} className="my-2 flex max-w-md flex-col gap-2 rounded-md border p-3">
                            <p>{t("withdrawHelp")}</p>
                            <div className="flex gap-2">
                              <Button
                                size="sm"
                                variant="destructive"
                                disabled={busy !== null}
                                onClick={async () => {
                                  await run(`withdraw-${m.user_id}`, () => apiFetch(`${base}/invitations/${m.user_id}`, { method: "DELETE", locale }), t("withdrawn"));
                                  setPanel(null);
                                }}
                              >
                                {t("confirmWithdraw")}
                              </Button>
                              <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => setPanel(null)}>
                                {tc("cancel")}
                              </Button>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  ) : null}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </CardContent>
      </Card>

      {canManage ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("invite")}</CardTitle>
            <CardDescription>{t("inviteHelp")}</CardDescription>
          </CardHeader>
          <CardContent>
            <form
              method="post"
              className="grid gap-3 sm:grid-cols-2"
              onSubmit={async (e) => {
                e.preventDefault();
                setFieldErrors({});
                const ok = await run(
                  "invite",
                  () => apiFetch(`/organizations/${orgId}/invitations`, { method: "POST", locale, body: { ...invite, locale } }),
                  t("invited", { email: invite.email }),
                );
                if (ok) setInvite((v) => ({ ...v, email: "", full_name: "" }));
              }}
            >
              <Field id="invite-name" label={t("fullName")} error={fieldErrors.full_name}>
                <Input required minLength={2} value={invite.full_name} onChange={(e) => setInvite((v) => ({ ...v, full_name: e.target.value }))} />
              </Field>
              <Field id="invite-email" label={t("email")} error={fieldErrors.email}>
                <Input type="email" required value={invite.email} onChange={(e) => setInvite((v) => ({ ...v, email: e.target.value }))} />
              </Field>
              <Field id="invite-role" label={t("role")}>
                <Select value={invite.role} onChange={(e) => setInvite((v) => ({ ...v, role: e.target.value as Role }))}>
                  {grantableRoles.map((r) => (
                    <option key={r} value={r}>
                      {tr(r)}
                    </option>
                  ))}
                </Select>
              </Field>
              <div className="flex items-end">
                <Button type="submit" disabled={busy !== null || !invite.email || invite.full_name.length < 2}>
                  {busy === "invite" ? <Loader2 className="animate-spin" aria-hidden /> : <Send aria-hidden />}
                  {t("sendInvite")}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      ) : null}
      {canManage ? <PeopleSearch path={`${base}/people/search`} /> : null}
    </div>
  );
}
