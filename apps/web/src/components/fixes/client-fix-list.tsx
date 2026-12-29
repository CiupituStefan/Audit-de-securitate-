"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Download } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { FIX_VARIANT, VIEWS, fixTitle, inView, shareable, type ClientFix, type ClientFixList, type View } from "@/lib/client-fix";
import type { ComplianceStatus } from "@/lib/reports";
import { SEVERITIES, type Severity } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { useAction } from "@/components/operations/use-action";
import { ConclusionBadge } from "@/components/compliance/marks";
import { SeverityBadge } from "@/components/technical/badges";

/** Unknown stays unknown: it is never shown as low. A non-compliance has a conclusion, and
 * no severity is invented for it. */
export function FixSeverity({ severity, conclusion }: { severity: Severity | null; conclusion?: ComplianceStatus | null }) {
  const t = useTranslations("ClientFixes");
  if (conclusion) return <ConclusionBadge status={conclusion} />;
  return severity ? <SeverityBadge severity={severity} /> : <Badge>{t("notAssessed")}</Badge>;
}

export function FixBadges({ entry }: { entry: ClientFix }) {
  const t = useTranslations("ClientFixes");
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <Badge variant={FIX_VARIANT[entry.status]} data-testid="fix-status">
        {t(`statuses.${entry.status}`)}
      </Badge>
      {entry.kev ? <Badge variant="danger">{t("kev")}</Badge> : null}
      {entry.overdue ? <Badge variant="danger">{t("overdue")}</Badge> : null}
      {entry.proposal_open ? <Badge variant="info">{t("dateProposed")}</Badge> : null}
      {entry.status !== "VERIFIED" && !entry.owner_active ? <Badge variant="warning">{t("noActiveOwner")}</Badge> : null}
    </span>
  );
}

/** The client's list: filters, the audits to bring in and sharing with a running audit. */
export function ClientFixesView({ data, meId }: { data: ClientFixList; meId: string }) {
  const t = useTranslations("ClientFixes");
  const tt = useTranslations("Technical");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [view, setView] = useState<View>("active");
  const [severity, setSeverity] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [audit, setAudit] = useState("");
  const base = `/organizations/${data.organization.id}/client-fixes`;
  const rows = data.entries.filter((e) => inView(e, view, meId) && (!severity || (e.kind === "compliance" ? "compliance" : (e.severity ?? "none")) === severity));
  // Only what is on screen is shared: a hidden selection would be a surprise.
  const chosen = rows.filter((e) => picked.includes(e.id) && shareable(e)).map((e) => e.id);
  const canShare = data.manage && data.running_audits.length > 0;
  return (
    <div className="flex flex-col gap-6">
      <Alert variant="info">{t("notice")}</Alert>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {data.importable.length > 0 ? (
        <Card data-testid="client-fixes-import">
          <CardHeader>
            <CardTitle>{t("importTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            <p className="text-muted-foreground">{t("importHelp")}</p>
            <ul className="flex flex-col gap-2">
              {data.importable.map((i) => (
                <li key={i.audit.id} className="flex flex-wrap items-center gap-2">
                  <span>
                    {i.audit.reference} · {i.audit.title} · {i.audit.provider}
                  </span>
                  <Badge>{t("problemCount", { count: i.problems })}</Badge>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy !== null}
                    onClick={() => void run("import", () => apiFetch(`${base}/import`, { method: "POST", locale, body: { audit_id: i.audit.id } }))}
                  >
                    {t("import")}
                  </Button>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      <div className="flex flex-wrap items-end gap-3">
        <Field id="cf-view" label={t("view")}>
          <Select value={view} onChange={(e) => setView(e.target.value as View)} data-testid="client-fixes-view">
            {VIEWS.map((v) => (
              <option key={v} value={v}>
                {t(`views.${v}`)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id="cf-severity" label={t("severity")}>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)} data-testid="client-fixes-severity">
            <option value="">{t("anySeverity")}</option>
            {[...SEVERITIES].map((s) => (
              <option key={s} value={s}>
                {tt(`severity.${s}`)}
              </option>
            ))}
            <option value="none">{t("notAssessed")}</option>
            <option value="compliance">{t("nonCompliance")}</option>
          </Select>
        </Field>
        <a className="ml-auto inline-flex items-center gap-1 text-sm text-primary hover:underline" href={`/api/v1${base}/record?locale=${locale}`}>
          <Download className="size-4" aria-hidden /> {t("download")}
        </a>
      </div>

      {rows.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="client-fixes-empty">
          {data.entries.length === 0 ? t("empty") : t("emptyView")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="client-fixes">
            <thead className="text-left text-xs text-muted-foreground">
              <tr>
                {canShare ? (
                  <th scope="col" className="p-2">
                    <span className="sr-only">{t("choose")}</span>
                  </th>
                ) : null}
                <th scope="col" className="p-2">{t("problem")}</th>
                <th scope="col" className="p-2">{t("severity")}</th>
                <th scope="col" className="p-2">{t("status")}</th>
                <th scope="col" className="p-2">{t("owner")}</th>
                <th scope="col" className="p-2">{t("dueDate")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id} className="border-t" data-testid={`client-fix-${e.label}`}>
                  {canShare ? (
                    <td className="p-2">
                      <input
                        type="checkbox"
                        className="size-4"
                        aria-label={t("chooseProblem", { problem: e.label })}
                        disabled={!shareable(e)}
                        checked={chosen.includes(e.id)}
                        onChange={(ev) => setPicked((p) => (ev.target.checked ? [...p, e.id] : p.filter((x) => x !== e.id)))}
                      />
                    </td>
                  ) : null}
                  <td className="p-2">
                    <Link href={`/app/client-fixes/${e.id}`} className="font-medium break-words hover:underline">
                      {e.label} · {fixTitle(tt, e)}
                    </Link>
                    <span className="block text-xs text-muted-foreground break-all">{[e.asset, e.target].filter(Boolean).join(" · ")}</span>
                  </td>
                  <td className="p-2"><FixSeverity severity={e.severity} conclusion={e.conclusion} /></td>
                  <td className="p-2"><FixBadges entry={e} /></td>
                  <td className="p-2">{e.owner?.full_name ?? "—"}</td>
                  <td className="p-2 whitespace-nowrap">{(e.status === "ACCEPTED" ? e.accepted_until : e.due_date) ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canShare ? (
        <Card data-testid="client-fixes-share">
          <CardHeader>
            <CardTitle>{t("shareTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <p className="text-sm text-muted-foreground">{t("shareHelp")}</p>
            <Field id="cf-audit" label={t("audit")}>
              <Select value={audit} onChange={(e) => setAudit(e.target.value)} data-testid="share-audit">
                <option value="">{t("chooseAudit")}</option>
                {data.running_audits.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.reference} · {a.title} · {a.provider}
                  </option>
                ))}
              </Select>
            </Field>
            <Button
              className="self-start"
              disabled={busy !== null || !audit || chosen.length === 0}
              data-testid="share-submit"
              onClick={() =>
                void run("share", () => apiFetch(`${base}/share`, { method: "POST", locale, body: { audit_id: audit, entry_ids: chosen } })).then(
                  (ok) => ok && setPicked([]),
                )
              }
            >
              {t("share", { count: chosen.length })}
            </Button>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
