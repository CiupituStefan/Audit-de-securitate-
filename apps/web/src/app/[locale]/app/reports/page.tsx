import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import type { ReportsDashboard } from "@/lib/reports";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/reports">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("dashboardTitle"), robots: { index: false } };
}

const BUCKETS = ["in_work", "in_review", "approved", "signed", "published"] as const;

export default async function ReportsDashboardPage({ params }: PageProps<"/[locale]/app/reports">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Reports");
  const res = await load<ReportsDashboard>("/reports/dashboard", locale);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("dashboardTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("dashboardSubtitle")}</p>
      </div>
      {!res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <>
          <ul className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5" data-testid="reports-dashboard">
            {BUCKETS.map((b) => (
              <li key={b}>
                <Card data-bucket={b}>
                  <CardHeader>
                    <CardTitle className="text-sm font-medium text-muted-foreground">{t(`bucket.${b}`)}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-3xl font-semibold" data-testid={`bucket-${b}`}>
                      {res.data[b]}
                    </p>
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
          <Alert variant={res.data.signature.available ? "warning" : "info"} data-testid="signature-provider">
            {res.data.signature.available ? t("signatureSandbox", { provider: res.data.signature.provider ?? "" }) : t("signatureUnavailable")}
          </Alert>
        </>
      )}
    </div>
  );
}
