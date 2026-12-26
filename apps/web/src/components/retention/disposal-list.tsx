"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Download } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { ITEM_STATUSES, ITEM_VARIANT, LIST_VARIANT, NOTE_MIN, TEXT_MAX, type DisposalListDetail } from "@/lib/retention";
import { tx } from "@/lib/technical";
import { useAction } from "@/components/operations/use-action";
import { ActionForm } from "@/components/vuln/action-form";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

const BARE = "flex flex-col gap-2";

/** One disposal list: what would be deleted, exclusions, the second administrator's
 * decision, the result of each file and the history. */
export function DisposalListView({ orgId, list }: { orgId: string; list: DisposalListDetail }) {
  const t = useTranslations("Retention");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [chosen, setChosen] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const path = `/organizations/${orgId}/retention/lists/${list.id}`;
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  const draft = list.status === "DRAFT";
  const executed = list.status === "APPROVED" || list.status === "COMPLETED";
  const selected = list.items.filter((i) => chosen.includes(i.id));
  const change = (excluded: boolean) => {
    const ids = selected.filter((i) => i.status === (excluded ? "PENDING" : "EXCLUDED")).map((i) => i.id);
    void run("items", async () => {
      await apiFetch(`${path}/items`, { method: "POST", locale, body: { version: list.version, item_ids: ids, excluded, note: note.trim() || null } });
      setChosen([]);
      setNote("");
    });
  };
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold tracking-tight" data-testid="list-heading">
          {t("listHeading", { label: list.label })}
        </h1>
        <Badge variant={LIST_VARIANT[list.status]} data-testid="list-status">
          {t(`listStatuses.${list.status}`)}
        </Badge>
      </div>
      <p className="text-sm text-muted-foreground">
        {t("builtBy", { name: list.created_by?.full_name ?? t("monthlyJob"), date: when(list.created_at), number: list.policy_number })}
        {list.submitted_at ? ` · ${t("submittedBy", { name: list.submitted_by?.full_name ?? "—", date: when(list.submitted_at) })}` : ""}
        {list.decided_at ? ` · ${t("decidedBy", { name: list.decided_by?.full_name ?? "—", date: when(list.decided_at) })}` : ""}
      </p>
      {list.decision_note ? <p className="whitespace-pre-wrap break-words text-sm">{list.decision_note}</p> : null}
      <p className="flex flex-wrap gap-2 text-sm" data-testid="list-counts">
        {ITEM_STATUSES.filter((s) => list.counts[s] > 0).map((s) => (
          <Badge key={s} variant={ITEM_VARIANT[s]}>
            {t(`itemStatuses.${s}`)}: {list.counts[s]}
          </Badge>
        ))}
      </p>
      {draft || list.status === "SUBMITTED" ? <Alert variant="warning">{t("irreversible")}</Alert> : null}
      {executed ? (
        <a className="inline-flex w-fit items-center gap-1 text-sm text-primary hover:underline" href={`/api/v1${path}/record?locale=${locale}`} data-testid="record">
          <Download className="size-4" aria-hidden /> {t("downloadRecord")}
        </a>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("filesTitle", { count: list.items.length })}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {error ? <Alert variant="error">{error}</Alert> : null}
          {draft ? (
            <div className="flex flex-col gap-2 rounded-md border bg-muted/30 p-3 sm:flex-row sm:items-end" data-testid="exclude-form">
              <div className="flex flex-1 flex-col gap-1">
                <Label htmlFor="exclude-note">{t("excludeNote", { min: NOTE_MIN })}</Label>
                <Input id="exclude-note" value={note} maxLength={TEXT_MAX} onChange={(e) => setNote(e.target.value)} />
              </div>
              <Button size="sm" variant="outline" disabled={busy !== null || !selected.some((i) => i.status === "PENDING") || note.trim().length < NOTE_MIN} onClick={() => change(true)} data-testid="exclude">
                {t("exclude")}
              </Button>
              <Button size="sm" variant="ghost" disabled={busy !== null || !selected.some((i) => i.status === "EXCLUDED")} onClick={() => change(false)} data-testid="include">
                {t("include")}
              </Button>
            </div>
          ) : null}
          <ul className="flex flex-col divide-y" data-testid="list-items">
            {list.items.map((i) => (
              <li key={i.id} className="flex items-start gap-3 py-2" data-testid="list-item">
                {draft ? (
                  <input
                    type="checkbox"
                    className="mt-1 size-4"
                    aria-label={t("choose", { name: i.label })}
                    checked={chosen.includes(i.id)}
                    onChange={(e) => setChosen((c) => (e.target.checked ? [...c, i.id] : c.filter((x) => x !== i.id)))}
                  />
                ) : null}
                <div className="flex min-w-0 flex-col gap-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium break-all">{i.label}</span>
                    <Badge>{t(`classes.${i.kind}`)}</Badge>
                    <Badge variant={ITEM_VARIANT[i.status]} data-testid="item-status">
                      {t(`itemStatuses.${i.status}`)}
                    </Badge>
                    {i.held ? (
                      <Badge variant="danger" data-testid="item-held" title={t("heldHelp")}>
                        {t("onHold")}
                      </Badge>
                    ) : null}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {i.client} ·{" "}
                    <Link href={`/app/audits/${i.audit_id}`} className="hover:underline">
                      {i.audit_reference}
                    </Link>{" "}
                    · {format.number(i.size_bytes)} B · {t("received", { date: day(i.stored_at) })} · {t("periodEnded", { from: day(i.period_from), to: day(i.eligible_at) })}
                  </p>
                  <code className="text-[11px] text-muted-foreground break-all">SHA-256 {i.sha256}</code>
                  {i.note ? <p className="text-xs break-words">{i.note}</p> : null}
                  {i.disposed_at ? <p className="text-xs">{t("disposedOn", { date: when(i.disposed_at) })}</p> : null}
                  {i.error ? (
                    <p className="text-xs text-muted-foreground" data-testid="item-error">
                      {tx(t, `itemErrors.${i.error}`, i.error)}
                      {i.status === "FAILED" ? ` · ${t("attempts", { count: i.attempts })}` : ""}
                    </p>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>

      {draft ? (
        <div className="flex flex-col gap-3 rounded-md border p-3">
          <p className="text-sm text-muted-foreground">{t("submitHelp")}</p>
          <ActionForm path={`${path}/submit`} testId="submit-list" className={BARE} fields={[]} build={() => ({ version: list.version })} submitLabel={t("submitList", { count: list.counts.PENDING })} />
        </div>
      ) : null}
      {list.status === "SUBMITTED" ? (
        list.can_decide ? (
          <div className="grid gap-3 sm:grid-cols-2">
            <ActionForm
              path={`${path}/approve`}
              testId="approve-list"
              variant="destructive"
              fields={[{ name: "note", label: t("decisionNote"), kind: "textarea", maxLength: TEXT_MAX }]}
              build={(v) => ({ version: list.version, note: v.note || null })}
              submitLabel={t("approveList", { count: list.counts.PENDING })}
            />
            <ActionForm
              path={`${path}/reject`}
              testId="reject-list"
              variant="outline"
              fields={[{ name: "note", label: t("rejectNote"), kind: "textarea", required: true, maxLength: TEXT_MAX, help: t("minimumText", { min: NOTE_MIN }) }]}
              build={(v) => ({ version: list.version, note: v.note })}
              submitLabel={t("rejectList")}
            />
          </div>
        ) : (
          <Alert variant="info" data-testid="list-waits">
            {t("needsSecond")}
          </Alert>
        )
      ) : null}
      {draft || list.status === "SUBMITTED" ? (
        <ActionForm
          path={`${path}/cancel`}
          testId="cancel-list"
          variant="outline"
          fields={[{ name: "note", label: t("cancelNote"), kind: "textarea", required: true, maxLength: TEXT_MAX, help: t("minimumText", { min: NOTE_MIN }) }]}
          build={(v) => ({ version: list.version, note: v.note })}
          submitLabel={t("cancelList")}
        />
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("history")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col gap-1 text-xs" data-testid="list-history">
            {list.history.map((h) => (
              <li key={h.id}>
                {when(h.created_at)} · {h.actor?.full_name ?? t("system")} · {tx(t, `actions.${h.action}`, h.action)}
                {h.note ? ` · ${h.note}` : ""}
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
