"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { Download } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { FIX_RESULTS, FIX_VARIANT, NOTE_MAX, NOTE_MIN, RESULT_VARIANT, SHARE_VARIANT, fixAdvice, fixTitle, type FixResult, type FixesBeforeCompletion, type TeamFix } from "@/lib/client-fix";
import type { Evidence } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { controlHref } from "@/lib/compliance";
import { ActionForm } from "@/components/vuln/action-form";
import { useAction } from "@/components/operations/use-action";
import { ScanBadge } from "./client-fix-entry";
import { FixSeverity } from "./client-fix-list";

/** What the team records: fixed (with evidence), not fixed or could not be verified. */
function VerifyForm({ auditId, item, evidence }: { auditId: string; item: TeamFix; evidence: Evidence[] }) {
  const t = useTranslations("ClientFixes");
  const locale = useLocale();
  const format = useFormatter();
  const id = useId();
  const { busy, error, run } = useAction();
  const [result, setResult] = useState<FixResult>("NOT_FIXED");
  const [note, setNote] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const files = item.entry.files.filter((f) => f.side === "provider" && f.scan_status === "clean");
  const options = [
    ...evidence.map((e) => ({ id: e.id, label: `${e.check_type} · ${e.target} · ${format.dateTime(new Date(e.collected_at), { dateStyle: "short", timeStyle: "short" })}` })),
    ...files.map((f) => ({ id: f.id, label: f.filename })),
  ];
  const isFile = (x: string) => files.some((f) => f.id === x);
  const ready = note.trim().length >= NOTE_MIN && (result !== "FIXED" || picked.length > 0);
  return (
    <form
      className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3"
      data-testid="fix-verify"
      onSubmit={(ev) => {
        ev.preventDefault();
        void run("verify", () =>
          apiFetch(`/audits/${auditId}/client-fixes/${item.entry_id}/verifications`, {
            method: "POST",
            locale,
            body: { result, note: note.trim(), evidence_ids: picked.filter((x) => !isFile(x)), file_ids: picked.filter(isFile) },
          }),
        ).then((ok) => {
          if (!ok) return;
          setNote("");
          setPicked([]);
        });
      }}
    >
      <Field id={`${id}-result`} label={t("result")}>
        <Select value={result} onChange={(e) => setResult(e.target.value as FixResult)}>
          {FIX_RESULTS.map((r) => (
            <option key={r} value={r}>
              {t(`results.${r}`)}
            </option>
          ))}
        </Select>
      </Field>
      <fieldset className="flex flex-col gap-1 text-sm">
        <legend className="font-medium">{t("evidence")}</legend>
        <p className="text-xs text-muted-foreground">{t("evidenceHelp")}</p>
        {options.length === 0 ? <p className="text-xs text-muted-foreground">{t("noEvidence")}</p> : null}
        <div className="flex max-h-48 flex-col gap-1 overflow-y-auto">
          {options.map((o) => (
            <label key={o.id} className="flex items-start gap-2 text-xs">
              <input
                type="checkbox"
                className="mt-0.5 size-4 shrink-0"
                checked={picked.includes(o.id)}
                onChange={(e) => setPicked((p) => (e.target.checked ? [...p, o.id] : p.filter((x) => x !== o.id)))}
              />
              <span className="break-all">{o.label}</span>
            </label>
          ))}
        </div>
      </fieldset>
      <Field id={`${id}-note`} label={t("verifyNote")} help={t("verifyNoteHelp")}>
        <Textarea value={note} maxLength={NOTE_MAX} className="min-h-12" onChange={(e) => setNote(e.target.value)} />
      </Field>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Button type="submit" size="sm" className="self-start" disabled={busy !== null || !ready}>
        {t("verify")}
      </Button>
    </form>
  );
}

function Problem({ auditId, item, evidence, canVerify }: { auditId: string; item: TeamFix; evidence: Evidence[]; canVerify: boolean }) {
  const t = useTranslations("ClientFixes");
  const tt = useTranslations("Technical");
  const e = item.entry;
  const base = `/audits/${auditId}/client-fixes/${item.entry_id}`;
  const where = (reference: string | null) => reference ?? t("otherFirm");
  return (
    <li className="flex flex-col gap-2 py-4 text-sm" data-testid={`earlier-${e.label}`}>
      <span className="flex flex-wrap items-center gap-2">
        <strong className="break-words">
          {e.label} · {fixTitle(tt, e)}
        </strong>
        <FixSeverity severity={e.severity} conclusion={e.conclusion} />
        <Badge variant={FIX_VARIANT[e.status]} data-testid="fix-status">{t(`statuses.${e.status}`)}</Badge>
        {item.share_status ? <Badge variant={SHARE_VARIANT[item.share_status]}>{t(`teamStatuses.${item.share_status}`)}</Badge> : null}
        {e.kev ? <Badge variant="danger">{t("kev")}</Badge> : null}
      </span>
      <span className="text-xs text-muted-foreground break-all">{[e.asset, e.target].filter(Boolean).join(" · ")}</span>
      <p className="break-words"><span className="text-muted-foreground">{t("recommendation")}:</span> {fixAdvice(tt, e)}</p>
      <p className="break-words">
        <span className="text-muted-foreground">{t("plan")}:</span> {e.plan ?? "—"} · {e.owner ?? "—"} · {e.due_date ?? "—"}
      </p>
      <ul className="flex flex-col gap-1">
        {e.found.map((f, i) => (
          <li key={`f${i}`} className="flex flex-wrap items-center gap-2">
            {t("found")} <FixSeverity severity={f.severity} conclusion={f.conclusion} /> {f.on} <span className="text-xs text-muted-foreground">{where(f.audit_reference)}</span>
          </li>
        ))}
        {e.verifications.map((v, i) => (
          <li key={`v${i}`} className="break-words">
            <Badge variant={RESULT_VARIANT[v.result]}>{t(`results.${v.result}`)}</Badge> {v.on} <span className="text-xs text-muted-foreground">{where(v.audit_reference)}</span>
            {v.note ? <> — {v.note}</> : null}
          </li>
        ))}
      </ul>
      {e.updates.length > 0 ? (
        <>
          <p className="text-xs text-muted-foreground">{t("declaredSince")}</p>
          <ul className="flex flex-col gap-1">
            {e.updates.map((u, i) => (
              <li key={i} className="break-words">
                <Badge>{t(`kinds.${u.kind}`)}</Badge> {u.on}
                {u.proposed_due_date ? <> · {u.proposed_due_date}</> : null} — {u.body}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {e.files.length > 0 ? (
        <ul className="flex flex-col gap-1">
          {e.files.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2">
              <span className="break-all">{f.filename}</span> <ScanBadge status={f.scan_status} />
              <span className="text-xs text-muted-foreground">{f.side === "provider" ? t("auditTeam") : t("client")} · {f.on}</span>
              {item.open && f.scan_status === "clean" ? (
                <a className="inline-flex items-center gap-1 text-primary underline underline-offset-2 hover:no-underline" href={`/api/v1${base}/files/${f.id}/download`} rel="noopener">
                  <Download className="size-3" aria-hidden /> {t("downloadFile", { name: f.filename })}
                </a>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {item.open && item.use_retest && e.match_id ? (
        <Link href={`/app/audits/${auditId}/vulnerabilities/${e.match_id}`} className="self-start text-primary underline underline-offset-2 hover:no-underline">
          {t("retest")}
        </Link>
      ) : null}
      {item.open && e.framework && e.control_id ? (
        <Link href={controlHref(auditId, e.framework, e.control_id)} className="self-start text-primary underline underline-offset-2 hover:no-underline">
          {t("openControl")}
        </Link>
      ) : null}
      {item.open && canVerify && !item.use_retest && e.status !== "VERIFIED" ? (
        <details className="rounded-md border p-3">
          <summary className="cursor-pointer font-medium">{t("verifyTitle")}</summary>
          <div className="mt-3 flex flex-col gap-3">
            <ActionForm path={`${base}/files`} multipart variant="outline" testId="fix-team-upload" submitLabel={t("upload")} fields={[{ name: "file", label: t("teamFile"), kind: "file", required: true, help: t("teamFileHelp") }]} />
            <VerifyForm auditId={auditId} item={item} evidence={evidence} />
          </div>
        </details>
      ) : null}
    </li>
  );
}

/** In the audit's technical part: problems the client shared, and this audit's own ones
 * once it is completed. */
export function EarlierProblems({ auditId, items, evidence, canVerify, completed }: { auditId: string; items: TeamFix[]; evidence: Evidence[]; canVerify: boolean; completed: boolean }) {
  const t = useTranslations("ClientFixes");
  const groups = [
    { key: "shared", title: t("earlierTitle"), help: completed ? t("earlierFrozen") : t("earlierHelp"), rows: items.filter((x) => x.shared) },
    { key: "own", title: t("ownTitle"), help: t("ownHelp"), rows: items.filter((x) => !x.shared) },
  ];
  if (items.length === 0)
    return (
      <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="earlier-empty">
        {t("earlierEmpty")}
      </p>
    );
  return (
    <div className="flex flex-col gap-6">
      {groups
        .filter((g) => g.rows.length > 0)
        .map((g) => (
          <Card key={g.key} data-testid={`earlier-group-${g.key}`}>
            <CardHeader>
              <CardTitle>{g.title}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground">{g.help}</p>
              <ul className="flex flex-col divide-y">
                {g.rows.map((x) => (
                  <Problem key={x.entry_id} auditId={auditId} item={x} evidence={evidence} canVerify={canVerify} />
                ))}
              </ul>
            </CardContent>
          </Card>
        ))}
    </div>
  );
}

/** Shown before an audit is completed: what goes to the client's list. Not a condition. */
export function FixesBeforeCompletionList({ auditId, data }: { auditId: string; data: FixesBeforeCompletion }) {
  const t = useTranslations("ClientFixes");
  const tt = useTranslations("Technical");
  if (data.to_fix.length + data.unverified.length === 0) return null;
  return (
    <div className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3 text-sm" data-testid="fixes-before-completion">
      <h3 className="font-medium">{t("beforeTitle")}</h3>
      {data.to_fix.length > 0 ? (
        <>
          <p className="text-muted-foreground">{t("beforeOpen")}</p>
          <ul className="flex flex-col gap-1">
            {data.to_fix.map((r, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2">
                <FixSeverity severity={r.severity} />
                <span className="break-words">{fixTitle(tt, r)}</span>
                <span className="text-xs text-muted-foreground break-all">
                  {r.target} · {t(`statuses.${r.status}`)}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {data.unverified.length > 0 ? (
        <>
          <p className="font-medium text-warning">{t("beforeUnverified")}</p>
          <ul>
            {data.unverified.map((x) => (
              <li key={x.entry_id} className="break-words">
                {x.entry.label} · {fixTitle(tt, x.entry)}
              </li>
            ))}
          </ul>
          <Link href={`/app/audits/${auditId}/technical/earlier`} className="self-start text-primary underline underline-offset-2 hover:no-underline">
            {t("openEarlier")}
          </Link>
        </>
      ) : null}
    </div>
  );
}
