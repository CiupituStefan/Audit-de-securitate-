"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { FILTERS, NOT_APPLICABLE_MAX, OBSERVATION_MIN, controlHref, controlTitle, frameworkHref, matches, visibleControls, type ControlRow, type Filter, type FrameworkDetail } from "@/lib/compliance";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { ConclusionBadge, ListLine } from "./marks";

export function Marks({ c }: { c: ControlRow }) {
  const t = useTranslations("Compliance");
  return (
    <span className="flex flex-wrap items-center gap-1">
      {c.sources > 0 ? <span className="text-xs text-muted-foreground">{t("sourceCount", { count: c.sources })}</span> : null}
      {c.no_source ? <Badge variant="warning">{t("noSource")}</Badge> : null}
      {c.source_problem ? <Badge variant="danger">{t("sourceProblem")}</Badge> : null}
      {c.documents > 0 ? <Badge variant="info">{t("documentCount", { count: c.documents })}</Badge> : null}
      {c.answers > 0 ? <Badge variant="info">{t("answerCount", { count: c.answers })}</Badge> : null}
      {c.shared ? <Badge variant="warning">{t("sharedMark")}</Badge> : null}
      {c.recommended ? <Badge>{t("recommended")}</Badge> : null}
    </span>
  );
}

/** One framework in one audit: every control, filters and "not applicable" for several. */
export function FrameworkControls({ auditId, data, canAssess }: { auditId: string; data: FrameworkDetail; canAssess: boolean }) {
  const t = useTranslations("Compliance");
  const locale = useLocale();
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [filter, setFilter] = useState<Filter>("all");
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const list = data.fixed ? null : (data.current?.id ?? null);
  const rows = visibleControls(data.controls, filter, text, locale);
  // Only what is on screen is recorded: a hidden selection would be a surprise.
  const chosen = rows.filter((c) => !c.heading && picked.includes(c.id)).map((c) => c.id);
  const count = (f: Filter) => data.controls.filter((c) => !c.heading && matches(c, f)).length;
  const ready = chosen.length > 0 && chosen.length <= NOT_APPLICABLE_MAX && reason.trim().length >= OBSERVATION_MIN;
  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <CardTitle data-testid="framework-progress">{t("progress", { assessed: data.assessed, total: data.total })}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <progress className="h-2 w-full accent-[var(--primary)]" max={Math.max(data.total, 1)} value={data.assessed} aria-label={t("progress", { assessed: data.assessed, total: data.total })} />
          {data.current ? <ListLine list={data.current} /> : null}
          {data.fixed ? (
            <p className="text-xs text-muted-foreground" data-testid="list-fixed">{t("listFixed")}</p>
          ) : data.lists.length > 1 ? (
            <Field id="list-choice" label={t("chooseList")} help={t("chooseListHelp")}>
              <Select value={data.current?.id} onChange={(e) => router.push(frameworkHref(auditId, data.key, e.target.value))} data-testid="list-choice">
                {data.lists.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name} · {x.version} · {t(`owners.${x.owner}`)}
                  </option>
                ))}
              </Select>
            </Field>
          ) : (
            <p className="text-xs text-muted-foreground">{t("listNotFixed")}</p>
          )}
        </CardContent>
      </Card>

      <div className="flex flex-wrap items-end gap-3">
        <Field id="control-filter" label={t("show")}>
          <Select value={filter} onChange={(e) => setFilter(e.target.value as Filter)} data-testid="control-filter">
            {FILTERS.map((f) => (
              <option key={f} value={f}>
                {t(`filters.${f}`)} ({count(f)})
              </option>
            ))}
          </Select>
        </Field>
        <Field id="control-search" label={t("search")}>
          <Input value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
      </div>

      {rows.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="controls-empty">
          {t("noControls")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="controls">
            <thead className="text-left text-xs text-muted-foreground">
              <tr>
                {canAssess ? (
                  <th scope="col" className="p-2">
                    <span className="sr-only">{t("choose")}</span>
                  </th>
                ) : null}
                <th scope="col" className="p-2">{t("control")}</th>
                <th scope="col" className="p-2">{t("conclusion")}</th>
                <th scope="col" className="p-2">{t("details")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) =>
                c.heading ? (
                  <tr key={c.id} className="border-t bg-muted/40">
                    <th scope="colgroup" colSpan={canAssess ? 4 : 3} className="p-2 text-left font-medium break-words">
                      {controlTitle(c, locale)}
                    </th>
                  </tr>
                ) : (
                  <tr key={c.id} className="border-t" data-testid={`control-${c.id}`}>
                    {canAssess ? (
                      <td className="p-2 align-top">
                        <input
                          type="checkbox"
                          className="size-4"
                          aria-label={t("chooseControl", { control: c.id })}
                          checked={chosen.includes(c.id)}
                          onChange={(e) => setPicked((p) => (e.target.checked ? [...p, c.id] : p.filter((x) => x !== c.id)))}
                        />
                      </td>
                    ) : null}
                    <td className="p-2 align-top">
                      <Link href={controlHref(auditId, data.key, c.id, list)} className="font-medium break-words text-primary underline underline-offset-2 hover:no-underline">
                        {controlTitle(c, locale)}
                      </Link>
                    </td>
                    <td className="p-2 align-top whitespace-nowrap">
                      <ConclusionBadge status={c.status} />
                    </td>
                    <td className="p-2 align-top">
                      <Marks c={c} />
                    </td>
                  </tr>
                ),
              )}
            </tbody>
          </table>
        </div>
      )}

      {canAssess ? (
        <Card data-testid="not-applicable">
          <CardHeader>
            <CardTitle>{t("bulkTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <p className="text-sm text-muted-foreground">{t("bulkHelp")}</p>
            <Field id="bulk-reason" label={t("bulkReason")} help={t("minimum", { count: OBSERVATION_MIN })}>
              <Textarea value={reason} maxLength={4000} className="min-h-16" onChange={(e) => setReason(e.target.value)} />
            </Field>
            {error ? <Alert variant="error">{error}</Alert> : null}
            <Button
              className="self-start"
              disabled={busy !== null || !ready}
              data-testid="bulk-submit"
              onClick={() =>
                void run("bulk", () =>
                  apiFetch(`/audits/${auditId}/compliance/not-applicable`, {
                    method: "POST",
                    locale,
                    body: { framework: data.key, control_ids: chosen, justification: reason.trim(), list_id: list },
                  }),
                ).then((ok) => {
                  if (!ok) return;
                  setPicked([]);
                  setReason("");
                })
              }
            >
              {t("bulkSubmit", { count: chosen.length })}
            </Button>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
