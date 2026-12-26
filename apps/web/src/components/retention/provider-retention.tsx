"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import type { ReactNode } from "react";
import { ListChecks, Loader2 } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import {
  HOLD_VARIANT,
  LIST_VARIANT,
  NOTE_MIN,
  REASON_MIN,
  TEXT_MAX,
  holdTarget,
  itemTotal,
  policyBody,
  type DisposalListDetail,
  type LegalHold,
  type RetentionOverview,
  type RetentionPolicy,
} from "@/lib/retention";
import { useAction } from "@/components/operations/use-action";
import { ActionForm, type FieldSpec } from "@/components/vuln/action-form";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PeriodText } from "./marks";

const BARE = "flex flex-col gap-2";

/** The provider administrators' page: policy, holds and disposal lists. Every decision
 * that leads to a deletion or lifts a hold needs a second administrator (enforced by the API). */
export function ProviderRetention({ data }: { data: RetentionOverview }) {
  const t = useTranslations("Retention");
  const base = `/organizations/${data.organization.id}/retention`;
  return (
    <div className="flex flex-col gap-6">
      {data.approvers < 2 ? (
        <Alert variant="warning" data-testid="single-admin">
          {t("singleAdmin")}
        </Alert>
      ) : null}
      <Policy data={data} base={base} />
      <Lists data={data} base={base} />
      <Holds data={data} base={base} />
    </div>
  );
}

function Section({ title, children, testId }: { title: string; children: ReactNode; testId: string }) {
  return (
    <Card data-testid={testId}>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">{children}</CardContent>
    </Card>
  );
}

function Policy({ data, base }: { data: RetentionOverview; base: string }) {
  const t = useTranslations("Retention");
  const format = useFormatter();
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  const current = data.policies.find((p) => p.status === "APPROVED");
  const draft = data.policies.find((p) => p.status === "DRAFT");
  const older = data.policies.filter((p) => p.status === "REPLACED");
  const fields = (from: RetentionPolicy | undefined): FieldSpec[] => [
    ...data.rules.map((r) => ({
      name: r.kind,
      label: t(`classes.${r.kind}`),
      kind: "number" as const,
      required: true,
      initial: String(from?.periods[r.kind] ?? r.example),
      help: t("periodHelp", { minimum: r.minimum, maximum: r.maximum }),
    })),
    { name: "note", label: t("policyNote"), kind: "textarea", initial: from?.note ?? "", maxLength: TEXT_MAX },
  ];
  return (
    <Section title={t("policyTitle")} testId="policy">
      <p className="text-muted-foreground">{t("policyHelp")}</p>
      <p className="text-muted-foreground" data-testid="minimum-days">
        {t("minimumDays", { days: data.minimum_days })}
      </p>
      {current ? (
        <div className="flex flex-col gap-2" data-testid="policy-in-force">
          <p className="flex flex-wrap items-center gap-2 font-medium">
            {t("policyVersion", { number: current.number })} <Badge variant="success">{t("policyStatuses.APPROVED")}</Badge>
          </p>
          <p className="text-xs text-muted-foreground">
            {t("policyBy", { author: current.author?.full_name ?? "—", approver: current.approved_by?.full_name ?? "—", date: current.approved_at ? day(current.approved_at) : "—" })}
          </p>
          <PeriodTable periods={current.periods} kinds={data.rules.map((r) => r.kind)} due={data.due} />
          {current.note ? <p className="whitespace-pre-wrap break-words">{current.note}</p> : null}
        </div>
      ) : (
        <Alert variant="info" data-testid="no-policy">
          {t("noPolicy")}
        </Alert>
      )}
      {draft ? (
        <div className="flex flex-col gap-3 rounded-md border p-3" data-testid="policy-draft">
          <p className="flex flex-wrap items-center gap-2 font-medium">
            {t("policyVersion", { number: draft.number })} <Badge variant="warning">{t("policyStatuses.DRAFT")}</Badge>
            <span className="text-xs font-normal text-muted-foreground">{t("writtenBy", { name: draft.author?.full_name ?? "—" })}</span>
          </p>
          <ActionForm
            key={draft.version}
            path={`${base}/policies/${draft.id}`}
            method="PUT"
            testId="policy-edit"
            variant="outline"
            fields={fields(draft)}
            build={(v) => policyBody(v, draft.version)}
            submitLabel={t("saveDraft")}
          />
          {draft.can_approve ? (
            <ActionForm path={`${base}/policies/${draft.id}/approve`} testId="policy-approve" className={BARE} fields={[]} build={() => ({ version: draft.version })} submitLabel={t("approvePolicy")} />
          ) : (
            <p className="text-muted-foreground" data-testid="policy-waits">
              {t("needsSecond")}
            </p>
          )}
        </div>
      ) : (
        <details className="rounded-md border p-3" data-testid="policy-new">
          <summary className="cursor-pointer font-medium">{current ? t("newVersion") : t("firstVersion")}</summary>
          <p className="my-2 text-muted-foreground">{t("examplesHelp")}</p>
          <ActionForm path={`${base}/policies`} testId="policy-create" fields={fields(current)} build={(v) => policyBody(v)} submitLabel={t("createDraft")} />
        </details>
      )}
      {older.length > 0 ? (
        <details>
          <summary className="cursor-pointer text-muted-foreground">{t("olderVersions", { count: older.length })}</summary>
          <ul className="mt-2 flex flex-col gap-1 text-xs text-muted-foreground">
            {older.map((p) => (
              <li key={p.id}>
                {t("policyVersion", { number: p.number })} · {p.approved_at ? day(p.approved_at) : "—"} – {p.replaced_at ? day(p.replaced_at) : "—"} ·{" "}
                {data.rules.map((r) => `${t(`classes.${r.kind}`)}: ${t("months", { n: p.periods[r.kind] })}`).join("; ")}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </Section>
  );
}

function PeriodTable({ periods, kinds, due }: { periods: RetentionPolicy["periods"]; kinds: RetentionOverview["rules"][number]["kind"][]; due: RetentionOverview["due"] }) {
  const t = useTranslations("Retention");
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm" data-testid="periods">
        <thead className="text-xs text-muted-foreground">
          <tr>
            <th className="py-1 pr-4 font-medium">{t("category")}</th>
            <th className="py-1 pr-4 font-medium">{t("keptFor")}</th>
            <th className="py-1 pr-4 font-medium">{t("dueNow")}</th>
            <th className="py-1 font-medium">{t("heldNow")}</th>
          </tr>
        </thead>
        <tbody>
          {kinds.map((k) => {
            const d = due.find((x) => x.kind === k);
            return (
              <tr key={k} className="border-t">
                <td className="py-1.5 pr-4">{t(`classes.${k}`)}</td>
                <td className="py-1.5 pr-4">
                  <PeriodText months={periods[k]} />
                </td>
                <td className="py-1.5 pr-4" data-testid={`due-${k}`}>
                  {d ? d.eligible : t("automatic")}
                </td>
                <td className="py-1.5">{d ? d.held : "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Lists({ data, base }: { data: RetentionOverview; base: string }) {
  const t = useTranslations("Retention");
  const locale = useLocale();
  const router = useRouter();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const waiting = data.lists.some((l) => l.status === "DRAFT" || l.status === "SUBMITTED");
  const usable = data.policies.some((p) => p.status === "APPROVED") && !waiting;
  return (
    <Section title={t("listsTitle")} testId="lists">
      <p className="text-muted-foreground">{t("listsHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {usable ? (
        <Button
          size="sm"
          className="self-start"
          disabled={busy !== null}
          data-testid="build-list"
          onClick={() =>
            void run(
              "build",
              async () => {
                const l = await apiFetch<DisposalListDetail>(`${base}/lists`, { method: "POST", locale, body: {} });
                router.push(`/app/retention/lists/${l.id}?org=${data.organization.id}`);
              },
              { refresh: false },
            )
          }
        >
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : <ListChecks aria-hidden />} {t("buildList")}
        </Button>
      ) : null}
      {data.lists.length === 0 ? <p className="text-muted-foreground">{t("noLists")}</p> : null}
      <ul className="flex flex-col gap-2">
        {data.lists.map((l) => (
          <li key={l.id} className="flex flex-wrap items-center gap-2 rounded-md border p-3" data-testid="list-row">
            <Link href={`/app/retention/lists/${l.id}?org=${data.organization.id}`} className="font-medium hover:underline">
              {l.label}
            </Link>
            <Badge variant={LIST_VARIANT[l.status]}>{t(`listStatuses.${l.status}`)}</Badge>
            {l.counts.FAILED > 0 ? <Badge variant="danger">{t("failedCount", { count: l.counts.FAILED })}</Badge> : null}
            <span className="text-xs text-muted-foreground">
              {format.dateTime(new Date(l.created_at), { dateStyle: "medium" })} · {l.created_by?.full_name ?? t("monthlyJob")} · {t("filesCount", { count: itemTotal(l.counts) })} ·{" "}
              {t("disposedCount", { count: l.counts.DISPOSED })}
            </span>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Holds({ data, base }: { data: RetentionOverview; base: string }) {
  const t = useTranslations("Retention");
  const active = data.holds.filter((h) => h.status !== "RELEASED");
  const released = data.holds.filter((h) => h.status === "RELEASED");
  const targets = [
    ...data.audits.map((a) => ({ value: `audit:${a.id}`, label: `${t("scopes.audit")}: ${a.reference} · ${a.title} · ${a.client}` })),
    ...data.clients.map((c) => ({ value: `client:${c.id}`, label: `${t("scopes.client")}: ${c.name}` })),
  ];
  return (
    <Section title={t("holdsTitle")} testId="holds">
      <p className="text-muted-foreground">{t("holdsHelp")}</p>
      {active.length === 0 ? <p className="text-muted-foreground">{t("noHolds")}</p> : null}
      <ul className="flex flex-col gap-3">
        {active.map((h) => (
          <Hold key={h.id} h={h} base={base} />
        ))}
      </ul>
      {targets.length > 0 ? (
        <details className="rounded-md border p-3" data-testid="hold-new">
          <summary className="cursor-pointer font-medium">{t("placeHold")}</summary>
          <p className="my-2 text-muted-foreground">{t("placeHoldHelp")}</p>
          <ActionForm
            path={`${base}/holds`}
            testId="hold-form"
            fields={[
              { name: "target", label: t("holdTarget"), kind: "select", options: targets, required: true },
              { name: "case", label: t("caseReference"), maxLength: 120 },
              { name: "reason", label: t("holdReason"), kind: "textarea", required: true, maxLength: TEXT_MAX, help: t("minimumText", { min: REASON_MIN }) },
            ]}
            build={(v) => ({ ...holdTarget(v.target), reason: v.reason, case_reference: v.case || null })}
            submitLabel={t("placeHold")}
          />
        </details>
      ) : null}
      {released.length > 0 ? (
        <details>
          <summary className="cursor-pointer text-muted-foreground">{t("releasedHolds", { count: released.length })}</summary>
          <ul className="mt-2 flex flex-col gap-3">
            {released.map((h) => (
              <Hold key={h.id} h={h} base={base} />
            ))}
          </ul>
        </details>
      ) : null}
    </Section>
  );
}

function Hold({ h, base }: { h: LegalHold; base: string }) {
  const t = useTranslations("Retention");
  const format = useFormatter();
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  const path = `${base}/holds/${h.id}`;
  return (
    <li className="flex flex-col gap-2 rounded-md border p-3" data-testid="hold-row">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{h.label}</span>
        <Badge variant={HOLD_VARIANT[h.status]} data-testid="hold-status">
          {t(`holdStatuses.${h.status}`)}
        </Badge>
        <span>
          {t(`scopes.${h.scope}`)}: {h.audit_id ? <Link href={`/app/audits/${h.audit_id}`} className="text-primary hover:underline">{h.subject}</Link> : h.subject}
          {h.audit_id ? ` · ${h.client}` : ""}
        </span>
      </div>
      <p className="text-xs text-muted-foreground">
        {t("placedBy", { name: h.placed_by?.full_name ?? "—", date: when(h.placed_at) })}
        {h.case_reference ? ` · ${t("caseReference")}: ${h.case_reference}` : ""}
      </p>
      <p className="whitespace-pre-wrap break-words">{h.reason}</p>
      {h.release_requested_at && h.status !== "ACTIVE" ? (
        <p className="text-xs">
          {t("releaseRequestedBy", { name: h.release_requested_by?.full_name ?? "—", date: when(h.release_requested_at) })}: {h.release_note}
        </p>
      ) : null}
      {h.released_at ? <p className="text-xs">{t("releasedBy", { name: h.released_by?.full_name ?? "—", date: when(h.released_at) })}</p> : null}
      {h.status === "ACTIVE" ? (
        <ActionForm
          path={`${path}/request-release`}
          testId="release-request"
          className={BARE}
          variant="outline"
          fields={[{ name: "note", label: t("releaseNote"), kind: "textarea", required: true, maxLength: TEXT_MAX, help: t("minimumText", { min: NOTE_MIN }) }]}
          build={(v) => ({ version: h.version, note: v.note })}
          submitLabel={t("requestRelease")}
        />
      ) : null}
      {h.status === "RELEASE_REQUESTED" ? (
        <div className="flex flex-wrap items-start gap-3">
          {h.can_release ? (
            <ActionForm path={`${path}/release`} testId="release" className={BARE} variant="destructive" fields={[]} build={() => ({ version: h.version })} submitLabel={t("release")} />
          ) : (
            <p className="text-muted-foreground" data-testid="release-waits">
              {t("needsSecond")}
            </p>
          )}
          <ActionForm path={`${path}/keep`} testId="keep" className={BARE} variant="outline" fields={[]} build={() => ({ version: h.version })} submitLabel={t("keepHold")} />
        </div>
      ) : null}
    </li>
  );
}
