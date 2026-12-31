import { getTranslations, setRequestLocale } from "next-intl/server";
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  FileSearch,
  Fingerprint,
  Info,
  KeyRound,
  Landmark,
  Languages,
  Layers,
  Lock,
  ScrollText,
  ShieldCheck,
  Target,
} from "lucide-react";
import { Link } from "@/i18n/navigation";
import { Button } from "@/components/ui/button";
import { SiteHeader } from "@/components/layout/site-header";
import { SiteFooter } from "@/components/layout/site-footer";

export default async function LandingPage({ params }: PageProps<"/[locale]">) {
  const { locale } = await params;
  setRequestLocale(locale as "ro" | "en");
  const t = await getTranslations("Landing");

  const pillars = [
    { key: "traceability", icon: FileSearch },
    { key: "authorization", icon: Target },
    { key: "isolation", icon: Layers },
    { key: "bilingual", icon: Languages },
  ] as const;
  const steps = ["scope", "collect", "assess", "report"] as const;
  const securityItems = [
    { key: "mfa", icon: Fingerprint },
    { key: "rbac", icon: KeyRound },
    { key: "audit", icon: ScrollText },
    { key: "encryption", icon: Lock },
  ] as const;
  const audiences = [
    { key: "companies", icon: Building2 },
    { key: "public", icon: Landmark },
    { key: "regulated", icon: ShieldCheck },
  ] as const;

  return (
    <>
      <SiteHeader />
      <main id="main" className="flex-1">
        {/* Hero */}
        <section className="relative overflow-hidden bg-ink text-ink-foreground">
          <div
            aria-hidden
            className="pointer-events-none absolute inset-0 opacity-[0.07]"
            style={{
              backgroundImage:
                "linear-gradient(to right, #fff 1px, transparent 1px), linear-gradient(to bottom, #fff 1px, transparent 1px)",
              backgroundSize: "48px 48px",
            }}
          />
          <div className="relative mx-auto grid max-w-6xl gap-12 px-4 py-20 sm:px-6 lg:grid-cols-[1.25fr_1fr] lg:py-28">
            <div className="flex flex-col gap-6">
              <p className="text-xs font-semibold uppercase tracking-[0.18em] text-[#7fa6ff]">{t("eyebrow")}</p>
              <h1 className="text-4xl font-semibold leading-[1.1] tracking-tight text-white sm:text-5xl">
                {t("title")}
              </h1>
              <p className="max-w-xl text-lg leading-relaxed text-ink-muted">{t("subtitle")}</p>
              <div className="flex flex-wrap gap-3 pt-2">
                <Button asChild size="lg" variant="inverse">
                  <Link href="/login">
                    {t("ctaPrimary")}
                    <ArrowRight />
                  </Link>
                </Button>
                <Button asChild size="lg" variant="ghost-inverse" className="border border-white/15">
                  <a href="#methodology">{t("ctaSecondary")}</a>
                </Button>
              </div>
            </div>
            {/* Evidence classification panel — illustrates report structure, no data. */}
            <div aria-hidden className="hidden self-center rounded-lg border border-white/10 bg-ink-2/80 p-5 lg:block">
              <div className="mb-4 flex items-center justify-between border-b border-white/10 pb-3 font-mono text-xs text-ink-muted">
                <span>{t("reportStructure.title")}</span>
                <span>v1</span>
              </div>
              <ul className="space-y-3 text-sm">
                {(
                  [
                    ["#7fa6ff", "client"],
                    ["#5fd3b0", "technical"],
                    ["#c8a6ff", "documents"],
                    ["#ffffff", "confirmed"],
                    ["#f2b84b", "preliminary"],
                  ] as const
                ).map(([color, key]) => (
                  <li key={key} className="flex items-center gap-3 rounded-md border border-white/5 bg-white/[0.03] px-3 py-2.5">
                    <span className="size-2 rounded-full" style={{ background: color }} />
                    <span className="font-mono text-xs text-ink-foreground/90">{t(`reportStructure.${key}`)}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <div className="border-b bg-accent">
          <p className="mx-auto flex max-w-6xl items-start gap-2 px-4 py-3 text-sm text-accent-foreground sm:px-6">
            <Info aria-hidden className="mt-0.5 size-4 shrink-0" />
            <span>
              {t("statusNotice")}{" "}
              <Link href="/contact" className="font-medium underline">
                {t("statusContact")}
              </Link>
            </span>
          </p>
        </div>

        {/* Pillars */}
        <section id="platform" className="mx-auto max-w-6xl scroll-mt-20 px-4 py-20 sm:px-6">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{t("pillarsTitle")}</h2>
          <div className="mt-10 grid gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-2 lg:grid-cols-4">
            {pillars.map(({ key, icon: Icon }) => (
              <div key={key} className="flex flex-col gap-3 bg-card p-6">
                <Icon aria-hidden className="size-5 text-primary" />
                <h3 className="font-semibold">{t(`pillars.${key}.title`)}</h3>
                <p className="text-sm leading-relaxed text-muted-foreground">{t(`pillars.${key}.body`)}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Methodology */}
        <section id="methodology" className="scroll-mt-20 border-y bg-card">
          <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{t("methodologyTitle")}</h2>
            <p className="mt-3 max-w-2xl text-muted-foreground">{t("methodologySubtitle")}</p>
            <ol className="mt-10 grid gap-6 md:grid-cols-4">
              {steps.map((key, i) => (
                <li key={key} className="relative flex flex-col gap-2 border-t-2 border-primary pt-5">
                  <span className="font-mono text-xs font-semibold text-primary">0{i + 1}</span>
                  <h3 className="font-semibold">{t(`steps.${key}.title`)}</h3>
                  <p className="text-sm leading-relaxed text-muted-foreground">{t(`steps.${key}.body`)}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Security + audiences */}
        <section id="security" className="mx-auto grid max-w-6xl scroll-mt-20 gap-12 px-4 py-20 sm:px-6 lg:grid-cols-2">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{t("securityTitle")}</h2>
            <ul className="mt-8 space-y-4">
              {securityItems.map(({ key, icon: Icon }) => (
                <li key={key} className="flex items-start gap-3">
                  <span className="flex size-9 shrink-0 items-center justify-center rounded-md border bg-card">
                    <Icon aria-hidden className="size-4 text-primary" />
                  </span>
                  <span className="pt-2 text-sm">{t(`securityItems.${key}`)}</span>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{t("audiencesTitle")}</h2>
            <ul className="mt-8 space-y-3">
              {audiences.map(({ key, icon: Icon }) => (
                <li key={key} className="flex items-center gap-3 rounded-lg border bg-card p-4">
                  <Icon aria-hidden className="size-5 text-primary" />
                  <span className="font-medium">{t(`audiences.${key}`)}</span>
                  <CheckCircle2 aria-hidden className="ml-auto size-4 text-success" />
                </li>
              ))}
            </ul>
          </div>
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
