"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, Network } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { EvidenceDocument, IpAttestation } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

const VARIANT = { pending: "warning", confirmed: "success", rejected: "danger", revoked: "neutral", expired: "danger" } as const;

export function IpAttestations({
  orgId,
  items,
  canManage,
  documents,
  currentUserId,
}: {
  orgId: string;
  items: IpAttestation[];
  canManage: boolean;
  documents: EvidenceDocument[];
  currentUserId: string;
}) {
  const t = useTranslations("Ownership");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const base = `/organizations/${orgId}/ownership/ip-ranges`;
  const empty = { cidr: "", document_id: "", authorized_person_name: "", authorized_person_title: "", statement: "" };
  const [form, setForm] = useState(empty);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setError(null);
    setFieldErrors({});
    try {
      await fn();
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

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Network className="size-4" aria-hidden />
          {t("ipRanges")}
        </CardTitle>
        <CardDescription>{t("ipRangesHelp")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <Alert variant="error">{error}</Alert> : null}
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("noRanges")}</p>
        ) : (
          <ul className="flex flex-col gap-3" data-testid="ip-list">
            {items.map((a) => {
              const decidable = canManage && a.status === "pending" && a.submitted_by?.id !== currentUserId;
              return (
                <li key={a.id} className="rounded-md border p-3 text-sm" data-testid={`ip-${a.cidr}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium">{a.cidr}</span>
                      <Badge variant={VARIANT[a.status]} data-testid="ip-status">
                        {t(`ipStatus.${a.status}`)}
                      </Badge>
                    </div>
                    {canManage && a.status === "confirmed" ? (
                      <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => run(`rev-${a.id}`, () => apiFetch(`${base}/${a.id}/revoke`, { method: "POST", locale }))}>
                        {t("revoke")}
                      </Button>
                    ) : null}
                  </div>
                  <p className="mt-2">
                    {a.authorized_person_name}
                    {a.authorized_person_title ? `, ${a.authorized_person_title}` : ""} — <span className="italic">“{a.statement}”</span>
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t("evidence", { file: a.document_filename ?? a.document_id })}
                    {a.submitted_by ? ` · ${t("submittedBy", { name: a.submitted_by.full_name })}` : ""}
                    {a.decided_by && a.decided_at ? ` · ${t("decidedBy", { name: a.decided_by.full_name, when: when(a.decided_at) })}` : ""}
                    {a.valid_until ? ` · ${t("validUntil", { when: when(a.valid_until) })}` : ""}
                  </p>
                  {a.decision_note ? <p className="mt-1 text-xs">{a.decision_note}</p> : null}
                  {canManage && a.status === "pending" && !decidable ? (
                    <p className="mt-2 text-xs text-muted-foreground">{t("awaitingSecondApprover")}</p>
                  ) : null}
                  {decidable ? (
                    <div className="mt-3 flex flex-col gap-2 border-t pt-3">
                      <Field id={`note-${a.id}`} label={t("decisionNote")}>
                        <Textarea rows={2} value={notes[a.id] ?? ""} onChange={(e) => setNotes((n) => ({ ...n, [a.id]: e.target.value }))} />
                      </Field>
                      <div className="flex gap-2">
                        <Button size="sm" disabled={busy !== null} onClick={() => run(`ok-${a.id}`, () => apiFetch(`${base}/${a.id}/confirm`, { method: "POST", locale, body: { note: notes[a.id] || null } }))}>
                          {t("confirm")}
                        </Button>
                        <Button size="sm" variant="outline" disabled={busy !== null || !(notes[a.id] ?? "").trim()} onClick={() => run(`no-${a.id}`, () => apiFetch(`${base}/${a.id}/reject`, { method: "POST", locale, body: { note: notes[a.id] } }))}>
                          {t("reject")}
                        </Button>
                      </div>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}

        {canManage ? (
          documents.length === 0 ? (
            <Alert variant="info">{t("needsDocument")}</Alert>
          ) : (
            <form
              method="post"
              className="grid gap-3 border-t pt-4 sm:grid-cols-2"
              onSubmit={async (e) => {
                e.preventDefault();
                const ok = await run("create", () =>
                  apiFetch(base, { method: "POST", locale, body: { ...form, authorized_person_title: form.authorized_person_title || null } }),
                );
                if (ok) setForm(empty);
              }}
            >
              <h3 className="text-sm font-semibold sm:col-span-2">{t("newAttestation")}</h3>
              <Field id="ip-cidr" label={t("cidr")} help={t("cidrHelp")} error={fieldErrors.cidr}>
                <Input required value={form.cidr} onChange={(e) => setForm((f) => ({ ...f, cidr: e.target.value }))} placeholder="203.0.113.0/24" />
              </Field>
              <Field id="ip-doc" label={t("document")} help={t("documentHelp")} error={fieldErrors.document_id}>
                <Select required value={form.document_id} onChange={(e) => setForm((f) => ({ ...f, document_id: e.target.value }))}>
                  <option value="">{tc("select")}</option>
                  {documents.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.filename} ({d.audit_reference} · v{d.authorization_version})
                    </option>
                  ))}
                </Select>
              </Field>
              <Field id="ip-person" label={t("authorizedPerson")} error={fieldErrors.authorized_person_name}>
                <Input required value={form.authorized_person_name} onChange={(e) => setForm((f) => ({ ...f, authorized_person_name: e.target.value }))} />
              </Field>
              <Field id="ip-title" label={t("authorizedTitle")}>
                <Input value={form.authorized_person_title} onChange={(e) => setForm((f) => ({ ...f, authorized_person_title: e.target.value }))} />
              </Field>
              <div className="sm:col-span-2">
                <Field id="ip-statement" label={t("statement")} help={t("statementHelp")} error={fieldErrors.statement}>
                  <Textarea required rows={3} minLength={20} value={form.statement} onChange={(e) => setForm((f) => ({ ...f, statement: e.target.value }))} />
                </Field>
              </div>
              <div>
                <Button type="submit" disabled={busy !== null}>
                  {busy === "create" ? <Loader2 className="animate-spin" aria-hidden /> : null}
                  {t("submitAttestation")}
                </Button>
              </div>
            </form>
          )
        ) : null}
      </CardContent>
    </Card>
  );
}
