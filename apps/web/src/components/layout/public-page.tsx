import { getFormatter, getTranslations } from "next-intl/server";
import { SiteFooter } from "@/components/layout/site-footer";
import { SiteHeader } from "@/components/layout/site-header";
import { Alert } from "@/components/ui/alert";
import { legalText, type LegalPage } from "@/content/legal";
import { isComplete, operatorFromEnv } from "@/lib/operator";

export function PublicPage({ children }: { children: React.ReactNode }) {
  return (
    <>
      <SiteHeader />
      <main id="main" className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-8 px-4 py-14 sm:px-6">
        {children}
      </main>
      <SiteFooter />
    </>
  );
}

/** One of the public texts, with what still has to be done before it can be relied on. */
export async function LegalTextPage({ page, locale }: { page: LegalPage; locale: "ro" | "en" }) {
  const t = await getTranslations("Public");
  const format = await getFormatter();
  const operator = operatorFromEnv(process.env);
  const text = legalText(page, locale, operator);
  return (
    <PublicPage>
      <header className="flex flex-col gap-3">
        <h1 className="text-3xl font-semibold tracking-tight">{text.title}</h1>
        {operator.textsApprovedOn && isComplete(operator) ? (
          <p className="text-sm text-muted-foreground">{t("inForce", { date: format.dateTime(new Date(`${operator.textsApprovedOn}T12:00:00Z`), { dateStyle: "long" }) })}</p>
        ) : (
          <Alert variant="warning" data-testid="legal-draft">
            {t("draft")}
          </Alert>
        )}
        <p className="leading-relaxed">{text.intro}</p>
      </header>
      {text.sections.map((s) => (
        <section key={s.title} className="flex flex-col gap-3">
          <h2 className="text-xl font-semibold tracking-tight">{s.title}</h2>
          {s.list ? (
            <ul className="flex list-disc flex-col gap-1.5 pl-5 leading-relaxed">
              {s.list.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
          ) : null}
          {(s.text ?? []).map((x) => (
            <p key={x} className="leading-relaxed">
              {x}
            </p>
          ))}
        </section>
      ))}
    </PublicPage>
  );
}
