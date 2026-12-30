import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { cspReportOnly } from "@/lib/csp";
import type { AdminOrganization, AdminUser, AuditEvent, ProviderClientLinkInfo } from "@/lib/types";
import { cn } from "@/lib/utils";
import { CreateOrganizationForm, LinkForm, MfaResetButton, OrgActiveToggle, RevokeLinkButton, UserActiveToggle } from "@/components/admin/admin-actions";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const TABS = ["organizations", "links", "users", "history"] as const;
type Tab = (typeof TABS)[number];

export async function generateMetadata({ params }: PageProps<"/[locale]/app/admin">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Admin" });
  return { title: t("title"), robots: { index: false } };
}

export default async function AdminPage({ params, searchParams }: PageProps<"/[locale]/app/admin">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const sp = await searchParams;
  const tab: Tab = TABS.find((x) => x === sp.tab) ?? "organizations";
  const t = await getTranslations("Admin");
  const tk = await getTranslations("OrgKind");
  const tr = await getTranslations("Roles");
  const format = await getFormatter();
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });

  const orgsRes = await load<AdminOrganization[]>("/admin/organizations", locale);
  const orgs = orgsRes.ok ? orgsRes.data : [];

  let body: React.ReactNode = null;
  if (!orgsRes.ok) {
    body = <Alert variant="error">{t("loadError")}</Alert>;
  } else if (tab === "organizations") {
    body = (
      <div className="flex flex-col gap-4">
        <Card>
          <CardHeader>
            <CardTitle>{t("organizations")}</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full text-sm" data-testid="admin-orgs">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-4 font-medium">{t("name")}</th>
                  <th className="py-2 pr-4 font-medium">{t("kind")}</th>
                  <th className="py-2 pr-4 font-medium">{t("members")}</th>
                  <th className="py-2 pr-4 font-medium">{t("activeLinks")}</th>
                  <th className="py-2 font-medium">{t("status")}</th>
                </tr>
              </thead>
              <tbody>
                {orgs.map((o) => (
                  <tr key={o.id} className="border-b last:border-0">
                    <td className="py-2 pr-4">
                      <p className="font-medium">{o.name}</p>
                      <p className="text-xs text-muted-foreground">{o.slug}</p>
                      {o.kind === "client" ? (
                        <Link href={`/app/admin/organizations/${o.id}`} className="text-xs text-primary underline underline-offset-2">
                          {t("ending")}
                        </Link>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4">{tk(o.kind)}</td>
                    <td className="py-2 pr-4 tabular-nums">{o.member_count}</td>
                    <td className="py-2 pr-4 tabular-nums">{o.active_link_count}</td>
                    <td className="py-2">
                      <OrgActiveToggle orgId={o.id} name={o.name} active={o.is_active} />
                      {o.without_admin ? <Badge variant="warning">{t("withoutAdmin")}</Badge> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
        <CreateOrganizationForm />
      </div>
    );
  } else if (tab === "links") {
    const linksRes = await load<ProviderClientLinkInfo[]>("/admin/links", locale);
    body = (
      <div className="flex flex-col gap-4">
        <LinkForm
          providers={orgs.filter((o) => o.kind === "provider" && o.is_active).map((o) => ({ id: o.id, name: o.name }))}
          clients={orgs.filter((o) => o.kind === "client" && o.is_active).map((o) => ({ id: o.id, name: o.name }))}
        />
        {!linksRes.ok ? (
          <Alert variant="error">{t("loadError")}</Alert>
        ) : (
          <Card>
            <CardHeader>
              <CardTitle>{t("links")}</CardTitle>
            </CardHeader>
            <CardContent>
              {linksRes.data.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("noLinks")}</p>
              ) : (
                <ul className="flex flex-col divide-y" data-testid="admin-links">
                  {linksRes.data.map((l) => (
                    <li key={l.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="min-w-0 text-sm">
                        <p className="font-medium">
                          {l.provider.name} → {l.client.name}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t("linkedOn", { when: when(l.created_at) })}
                          {l.revoked_at ? ` · ${t("revokedOn", { when: when(l.revoked_at), reason: l.revocation_reason ?? "" })}` : ""}
                        </p>
                      </div>
                      {l.revoked_at ? <Badge variant="danger">{t("revoked")}</Badge> : <RevokeLinkButton linkId={l.id} />}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        )}
      </div>
    );
  } else if (tab === "users") {
    const q = typeof sp.q === "string" ? sp.q.slice(0, 100) : "";
    const usersRes = await load<AdminUser[]>(`/admin/users${q ? `?q=${encodeURIComponent(q)}` : ""}`, locale);
    body = (
      <Card>
        <CardHeader>
          <CardTitle>{t("users")}</CardTitle>
          <form method="get" className="mt-2 flex gap-2">
            <input type="hidden" name="tab" value="users" />
            <label htmlFor="admin-user-q" className="sr-only">
              {t("searchUsers")}
            </label>
            <input
              id="admin-user-q"
              name="q"
              defaultValue={q}
              placeholder={t("searchUsers")}
              className="h-9 w-full max-w-xs rounded-md border border-input bg-card px-3 text-sm"
            />
          </form>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          {!usersRes.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : (
            <table className="w-full text-sm" data-testid="admin-users">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-4 font-medium">{t("name")}</th>
                  <th className="py-2 pr-4 font-medium">{t("memberships")}</th>
                  <th className="py-2 font-medium">{t("status")}</th>
                </tr>
              </thead>
              <tbody>
                {usersRes.data.map((u) => (
                  <tr key={u.id} className="border-b last:border-0">
                    <td className="py-2 pr-4">
                      <p className="font-medium">
                        {u.full_name} {u.is_platform_admin ? <Badge variant="info">{t("platformAdmin")}</Badge> : null}
                      </p>
                      <p className="text-xs text-muted-foreground break-all">{u.email}</p>
                    </td>
                    <td className="py-2 pr-4 text-xs">
                      {u.memberships.map((m) => (
                        <p key={m.organization.id} className={cn(!m.is_active && "line-through text-muted-foreground")}>
                          {m.organization.name} · {tr(m.role)}
                        </p>
                      ))}
                    </td>
                    <td className="py-2">
                      {u.id === session.user.id ? (
                        <Badge variant="success">{t("you")}</Badge>
                      ) : (
                        <div className="flex flex-col items-start gap-1">
                          <UserActiveToggle userId={u.id} active={u.is_active} />
                          {u.mfa_enabled ? <MfaResetButton userId={u.id} /> : null}
                          <Link href={`/app/admin/people/${u.id}`} className="text-xs text-primary underline underline-offset-2">
                            {t("personData")}
                          </Link>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    );
  } else {
    const eventsRes = await load<AuditEvent[]>("/admin/audit-events?limit=100", locale);
    body = (
      <Card>
        <CardHeader>
          <CardTitle>{t("history")}</CardTitle>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          {!eventsRes.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : eventsRes.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noHistory")}</p>
          ) : (
            <table className="w-full text-sm" data-testid="admin-history">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-4 font-medium">{t("when")}</th>
                  <th className="py-2 pr-4 font-medium">{t("action")}</th>
                  <th className="py-2 pr-4 font-medium">{t("actor")}</th>
                  <th className="py-2 font-medium">{t("outcome")}</th>
                </tr>
              </thead>
              <tbody>
                {eventsRes.data.map((e) => (
                  <tr key={e.id} className="border-b last:border-0">
                    <td className="py-2 pr-4 whitespace-nowrap text-xs">{when(e.occurred_at)}</td>
                    <td className="py-2 pr-4 font-mono text-xs">{e.action}</td>
                    <td className="py-2 pr-4 text-xs break-all">{e.actor_email ?? "—"}</td>
                    <td className="py-2">
                      <Badge variant={e.outcome === "success" ? "success" : "danger"}>{e.outcome}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader title={t("title")} subtitle={t("subtitle")} />
      {cspReportOnly() && (
        <Alert variant="warning" data-testid="csp-report-only">
          {t("cspReportOnly")}
        </Alert>
      )}
      <nav aria-label={t("title")} className="-mb-px flex gap-1 overflow-x-auto border-b">
        {TABS.map((x) => (
          <Link
            key={x}
            href={`/app/admin?tab=${x}`}
            aria-current={x === tab ? "page" : undefined}
            className={cn(
              "whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium",
              x === tab ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {t(`tabs.${x}`)}
          </Link>
        ))}
        <Link href="/app/admin/people" className="whitespace-nowrap border-b-2 border-transparent px-3 py-2 text-sm font-medium text-muted-foreground hover:text-foreground">
          {t("tabs.people")}
        </Link>
      </nav>
      {body}
    </div>
  );
}
