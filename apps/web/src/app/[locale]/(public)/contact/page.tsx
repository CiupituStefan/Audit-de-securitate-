import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { PublicPage } from "@/components/layout/public-page";
import { Alert } from "@/components/ui/alert";
import { isComplete, operatorFromEnv } from "@/lib/operator";

// The operator's details are read when the page is asked for, not when it is built.
export const dynamic = "force-dynamic";

type Props = PageProps<"/[locale]/contact">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Public" });
  return { title: t("contact.title") };
}

export default async function ContactPage({ params }: Props) {
  setRequestLocale((await params).locale as "ro" | "en");
  const t = await getTranslations("Public.contact");
  const o = operatorFromEnv(process.env);
  const rows = [
    ["company", o.name],
    ["registration", o.registration],
    ["address", o.address],
  ] as const;
  return (
    <PublicPage>
      <header className="flex flex-col gap-3">
        <h1 className="text-3xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="leading-relaxed">{t("intro")}</p>
      </header>
      {isComplete(o) ? null : (
        <Alert variant="warning" data-testid="operator-missing">
          {t("missing")}
        </Alert>
      )}
      <dl className="grid gap-4 rounded-lg border bg-card p-6 sm:grid-cols-[10rem_1fr]">
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-sm text-muted-foreground">{t(k)}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        {o.email ? (
          <div className="contents">
            <dt className="text-sm text-muted-foreground">{t("email")}</dt>
            <dd>
              <a href={`mailto:${o.email}`} className="text-primary underline">
                {o.email}
              </a>
            </dd>
          </div>
        ) : null}
        {o.phone ? (
          <div className="contents">
            <dt className="text-sm text-muted-foreground">{t("phone")}</dt>
            <dd>
              <a href={`tel:${o.phone.replace(/[^+\d]/g, "")}`} className="text-primary underline">
                {o.phone}
              </a>
            </dd>
          </div>
        ) : null}
      </dl>
      <section className="flex flex-col gap-3">
        <h2 className="text-xl font-semibold tracking-tight">{t("accountTitle")}</h2>
        <p className="leading-relaxed">{t("account")}</p>
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-xl font-semibold tracking-tight">{t("securityTitle")}</h2>
        <p className="leading-relaxed">{t("security")}</p>
      </section>
    </PublicPage>
  );
}
