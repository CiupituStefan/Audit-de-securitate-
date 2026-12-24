"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import {
  LEVEL_CLASS,
  RISK_LEVELS,
  isMonotonic,
  localized,
  type Localized,
  type Methodology,
  type MethodologyDefinition,
  type MethodologyVersion,
  type RiskLevel,
} from "@/lib/risk";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useAction } from "@/components/operations/use-action";

type T = ReturnType<typeof useTranslations<"Risks">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);


function LocalizedInputs({ id, label, value, onChange, disabled }: { id: string; label: string; value: Localized; onChange: (v: Localized) => void; disabled: boolean }) {
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      {(["ro", "en"] as const).map((lang) => (
        <Field key={lang} id={`${id}-${lang}`} label={`${label} (${lang.toUpperCase()})`}>
          <Input value={value[lang]} disabled={disabled} maxLength={200} onChange={(e) => onChange({ ...value, [lang]: e.target.value })} />
        </Field>
      ))}
    </div>
  );
}

export function MethodologyEditor({ methodology, version }: { methodology: Methodology; version: MethodologyVersion }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as "ro" | "en";
  const format = useFormatter();
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [defn, setDefn] = useState<MethodologyDefinition>(version.definition);
  const draft = version.status === "DRAFT" && !methodology.archived;
  const monotonic = isMonotonic(defn.matrix);
  const set = (patch: Partial<MethodologyDefinition>) => setDefn({ ...defn, ...patch });
  const base = `/risk-methodologies/${methodology.id}/versions/${version.id}`;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={version.status === "PUBLISHED" ? "success" : version.status === "RETIRED" ? "neutral" : "warning"} data-testid="methodology-status">
          {tk(t, `versionStatuses.${version.status}`)}
        </Badge>
        <span className="text-sm text-muted-foreground">v{version.number}</span>
        {version.definition_sha256 ? <span className="font-mono text-xs text-muted-foreground">SHA-256 {version.definition_sha256}</span> : null}
        {version.published_at ? (
          <span className="text-xs text-muted-foreground">
            {t("publishedAt", { at: format.dateTime(new Date(version.published_at), { dateStyle: "medium" }) })}
          </span>
        ) : null}
      </div>
      {draft ? <Alert variant="info">{t("draftNotice")}</Alert> : <Alert variant="info">{t("frozenNotice")}</Alert>}
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("general")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <LocalizedInputs id="m-title" label={t("methodologyTitle")} value={defn.title} disabled={!draft} onChange={(v) => set({ title: v })} />
          <Field id="m-threshold" label={t("acceptanceThreshold")} help={t("thresholdHelp")}>
            <Select
              value={defn.acceptance_threshold}
              disabled={!draft}
              onChange={(e) => set({ acceptance_threshold: e.target.value as RiskLevel })}
              data-testid="methodology-threshold"
            >
              {RISK_LEVELS.map((l) => (
                <option key={l} value={l}>
                  {tk(t, `levels.${l}`)}
                </option>
              ))}
            </Select>
          </Field>
        </CardContent>
      </Card>
      {(["likelihood", "impact"] as const).map((axis) => (
        <Card key={axis}>
          <CardHeader>
            <CardTitle>{axis === "likelihood" ? t("likelihoodScale") : t("impactScale")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {defn[axis].map((item, i) => (
              <LocalizedInputs
                key={item.value}
                id={`m-${axis}-${item.value}`}
                label={`${item.value}`}
                value={item.label}
                disabled={!draft}
                onChange={(v) => set({ [axis]: defn[axis].map((x, j) => (j === i ? { ...x, label: v } : x)) } as Partial<MethodologyDefinition>)}
              />
            ))}
          </CardContent>
        </Card>
      ))}
      <Card>
        <CardHeader>
          <CardTitle>{t("matrix")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <p className="text-xs text-muted-foreground">{t("matrixHelp")}</p>
          {!monotonic ? <Alert variant="error">{t("errors.notMonotonic")}</Alert> : null}
          <div className="overflow-x-auto">
            <table className="border-collapse text-xs" data-testid="methodology-matrix">
              <thead>
                <tr>
                  <th scope="col" className="p-1 text-left font-normal text-muted-foreground">
                    {t("likelihoodShort")} \ {t("impactShort")}
                  </th>
                  {defn.impact.map((x) => (
                    <th key={x.value} scope="col" className="p-1 font-normal">
                      I{x.value} · {localized(x.label, locale)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {[...defn.likelihood].reverse().map((li) => (
                  <tr key={li.value}>
                    <th scope="row" className="p-1 text-left font-normal">
                      P{li.value} · {localized(li.label, locale)}
                    </th>
                    {defn.impact.map((im) => {
                      const level = defn.matrix[li.value - 1][im.value - 1];
                      return (
                        <td key={im.value} className={`p-1 ${LEVEL_CLASS[level]}`}>
                          {draft ? (
                            <select
                              aria-label={`P${li.value} / I${im.value}`}
                              className="w-full bg-transparent"
                              value={level}
                              onChange={(e) =>
                                set({
                                  matrix: defn.matrix.map((row, r) =>
                                    r === li.value - 1 ? row.map((c, k) => (k === im.value - 1 ? (e.target.value as RiskLevel) : c)) : row,
                                  ),
                                })
                              }
                            >
                              {RISK_LEVELS.map((l) => (
                                <option key={l} value={l}>
                                  {tk(t, `levels.${l}`)}
                                </option>
                              ))}
                            </select>
                          ) : (
                            tk(t, `levels.${level}`)
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("categories")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {defn.categories.map((c, i) => (
            <LocalizedInputs
              key={c.key}
              id={`m-cat-${c.key}`}
              label={c.key}
              value={c.label}
              disabled={!draft}
              onChange={(v) => set({ categories: defn.categories.map((x, j) => (j === i ? { ...x, label: v } : x)) })}
            />
          ))}
        </CardContent>
      </Card>
      <div className="flex flex-wrap gap-2">
        {draft ? (
          <>
            <Button
              disabled={busy !== null || !monotonic}
              data-testid="methodology-save"
              onClick={() => void run("save", () => apiFetch(base, { method: "PUT", locale, body: { revision: version.revision, definition: defn } }))}
            >
              {busy === "save" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("saveDraft")}
            </Button>
            <Button
              variant="outline"
              disabled={busy !== null || !monotonic}
              data-testid="methodology-publish"
              onClick={() => {
                if (!window.confirm(t("publishConfirm"))) return;
                void run("publish", () => apiFetch(`${base}/publish`, { method: "POST", locale, body: { revision: version.revision } }));
              }}
            >
              {t("publish")}
            </Button>
          </>
        ) : null}
        {version.status === "PUBLISHED" && !methodology.archived ? (
          <>
            <Button
              variant="outline"
              disabled={busy !== null}
              data-testid="methodology-new-version"
              onClick={() =>
                void run(
                  "new",
                  async () => {
                    const v = await apiFetch<MethodologyVersion>(`/risk-methodologies/${methodology.id}/versions`, { method: "POST", locale });
                    router.push(`/app/risk-methodologies/${methodology.id}?v=${v.id}`);
                  },
                  { refresh: false },
                )
              }
            >
              {t("newVersion")}
            </Button>
            <Button
              variant="ghost"
              disabled={busy !== null}
              onClick={() => {
                if (!window.confirm(t("retireConfirm"))) return;
                void run("retire", () => apiFetch(`${base}/retire`, { method: "POST", locale }));
              }}
            >
              {t("retire")}
            </Button>
          </>
        ) : null}
      </div>
    </div>
  );
}
