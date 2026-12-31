import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import { OWN_CERTIFICATE, type ReportsDashboard } from "@/lib/reports";
import { signingMemberships, type SignerProfile, type SigningPolicy } from "@/lib/signing";
import type { Member } from "@/lib/types";
import { SignatureProviderNotice } from "@/components/reports/signature";
import { SigningSettings } from "@/components/signing/signing-settings";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/signing">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Signing" });
  return { title: t("title"), robots: { index: false } };
}

export default async function SigningPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Signing");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = signingMemberships(session?.user.memberships ?? []);
  const { org: wanted } = await searchParams;
  const org = orgs.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? orgs[0];
  const base = org ? `/organizations/${org.organization_id}` : "";
  const [policy, profiles, members, dashboard] = org
    ? await Promise.all([
        load<SigningPolicy>(`${base}/signing/policy`, locale),
        load<SignerProfile[]>(`${base}/signing/profiles`, locale),
        load<Member[]>(`${base}/members`, locale),
        load<ReportsDashboard>("/reports/dashboard", locale),
      ])
    : [null, null, null, null];
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t("subtitle", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("organisation")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/signing?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {!org ? <Alert variant="info">{t("noAccess")}</Alert> : null}
      {dashboard?.ok ? <SignatureProviderNotice status={dashboard.data.signature} /> : null}
      {org && session && policy?.ok && profiles?.ok && members?.ok ? (
        <SigningSettings
          orgId={org.organization_id}
          me={session.user.id}
          provider={(dashboard?.ok && dashboard.data.signature.provider) || OWN_CERTIFICATE}
          policy={policy.data}
          profiles={profiles.data}
          members={members.data}
        />
      ) : org ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : null}
    </div>
  );
}
