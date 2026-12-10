import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { paramText, type RiskResultView, type RiskValidation } from "@/lib/vuln";
import { tx } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { RiskLevelBadge } from "@/components/vuln/badges";
import { VulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/vulnerabilities/risk-validation">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("rvTitle"), robots: { index: false } };
}

/**
 * Methodological validation of the risk models (Sprint 05.1): the versioned scenario set
 * re-run by the API against every stored model version. Not a statistical calibration;
 * the scenario texts are methodology data kept in English.
 */
export default async function RiskValidationPage({ params }: PageProps<"/[locale]/app/vulnerabilities/risk-validation">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Vuln");
  const session = await getSession(locale);
  const res = await load<RiskValidation>("/vulnerabilities/risk-model/validation", locale);

  const Result = ({ r }: { r: RiskResultView }) => (
    <div className="flex flex-col gap-1 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <RiskLevelBadge level={r.level} />
        {/* A score is shown only when the engine produced one; provisional values are labelled. */}
        <span className="font-mono">{r.score ?? (r.provisional_score ? t("rvProvisional", { score: r.provisional_score }) : t("noScore"))}</span>
        <Badge>{r.priority}</Badge>
        {r.saturated ? <Badge variant="warning">{t("rvSaturated")}</Badge> : null}
      </div>
      <span className="text-muted-foreground">
        {t("confidence")}: {tx(t, `confidenceLevel.${r.confidence}`, r.confidence)}
      </span>
      {r.missing.length ? (
        <span className="text-warning">
          {t("missingInputs")}: {r.missing.map((x) => tx(t, `input.${x}`, x)).join(", ")}
        </span>
      ) : null}
    </div>
  );

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader title={t("rvTitle")} subtitle={t("rvSubtitle")} />
      <VulnNav isPlatformAdmin={!!session?.user.is_platform_admin} />
      <Alert variant="warning">{t("rvNotCalibrated")}</Alert>
      {!res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle>{t("rvSummary")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 text-sm">
              <p data-testid="rv-summary">
                {t("rvSummaryText", { set: res.data.scenario_set, count: res.data.scenarios.length })}{" "}
                {res.data.all_match ? <Badge variant="success">{t("rvAllMatch")}</Badge> : <Badge variant="danger">{t("rvMismatch")}</Badge>}
              </p>
              <ul className="flex flex-wrap gap-2" data-testid="rv-models">
                {res.data.models.map((m) => (
                  <li key={m.version}>
                    <Badge variant={m.is_active ? "info" : "neutral"}>
                      {m.engine} · v{m.version} · {m.is_active ? t("rvActive") : t("rvInactive")}
                    </Badge>
                  </li>
                ))}
              </ul>
              <p className="text-xs text-muted-foreground">{t("rvEnglishNote")}</p>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>{t("rvLimitsTitle")}</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="list-disc pl-5 text-sm" data-testid="rv-limits">
                {res.data.limits.map((l) => (
                  <li key={l}>{tx(t, `rvLimit.${l.replace("risk.limit.", "")}`, l)}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
          <ul className="flex flex-col gap-3" data-testid="rv-scenarios">
            {res.data.scenarios.map((s) => (
              <li key={s.id}>
                <Card data-testid={`rv-${s.id}`}>
                  <CardHeader>
                    <CardTitle className="text-base">
                      {s.id} · {s.title}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-3 text-sm">
                    <details>
                      <summary className="cursor-pointer text-xs text-primary">{t("rvInputs")}</summary>
                      <dl className="mt-2 grid gap-x-6 gap-y-0.5 font-mono text-xs sm:grid-cols-2">
                        {Object.entries(s.inputs).map(([k, v]) => (
                          <div key={k} className="flex justify-between gap-2 border-b py-0.5">
                            <dt className="text-muted-foreground">{k}</dt>
                            <dd className="break-all text-right">{paramText(v)}</dd>
                          </div>
                        ))}
                      </dl>
                    </details>
                    <div className="grid gap-3 md:grid-cols-2">
                      {Object.entries(s.results).map(([version, r]) => (
                        <div key={version} className="flex flex-col gap-2 rounded-md border p-3" data-testid={`rv-${s.id}-v${version}`}>
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="font-medium">{r.engine}</span>
                            {r.matches === true ? (
                              <Badge variant="success">{t("rvMatches")}</Badge>
                            ) : r.matches === false ? (
                              <Badge variant="danger">{t("rvDiffers")}</Badge>
                            ) : (
                              <Badge>{t("rvNoExpected")}</Badge>
                            )}
                          </div>
                          <Result r={r.actual} />
                          {r.matches === false && r.expected ? (
                            <div className="rounded border border-destructive/30 p-2">
                              <span className="text-xs text-destructive">{t("rvExpected")}</span>
                              <Result r={r.expected} />
                            </div>
                          ) : null}
                        </div>
                      ))}
                    </div>
                    <p className="text-xs">
                      <span className="font-medium">{t("rvExplanation")}: </span>
                      {s.justification}
                    </p>
                    {s.missing_information.length ? (
                      <p className="text-xs text-warning">
                        {t("rvMissingInfo")}: {s.missing_information.join("; ")}
                      </p>
                    ) : null}
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
