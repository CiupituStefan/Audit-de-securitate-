import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Download, FileText } from "lucide-react";
import { load, loadAudit } from "@/lib/audit-data";
import { auditorMembers } from "@/lib/audits";
import type { Asset, Authorization, Member, Page, UserRef } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { AuthorizationActions } from "@/components/audits/authorization-actions";
import { AuthorizationForm } from "@/components/audits/authorization-form";
import { RescanButton } from "@/components/audits/rescan-button";
import { AuthorizationStatusBadge, ScanStatusBadge } from "@/components/audits/status-badges";
import { DisposedMark } from "@/components/retention/marks";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/authorizations">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Authorizations" });
  return { title: t("title"), robots: { index: false } };
}

function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export default async function AuthorizationsPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/authorizations">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Authorizations");
  const ts = await getTranslations("Scan");
  const ta = await getTranslations("Audits");
  const tt = await getTranslations("AssetType");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const canCreate = audit.permissions.manage_authorization && !closed;

  const listRes = await load<Authorization[]>(`/audits/${audit.id}/authorizations`, locale);
  let assets: Asset[] = [];
  let auditors: UserRef[] = [];
  let formDataError = false;
  if (canCreate && audit.scope.approved_version !== null) {
    const [assetsRes, membersRes] = await Promise.all([
      load<Page<Asset>>(`/organizations/${audit.client_organization.id}/assets?page_size=200`, locale),
      load<Member[]>(`/organizations/${audit.provider_organization.id}/members`, locale),
    ]);
    if (assetsRes.ok && membersRes.ok) {
      assets = assetsRes.data.items;
      auditors = auditorMembers(membersRes.data).map((m) => ({ id: m.user_id, full_name: m.full_name, email: m.email }));
    } else {
      formDataError = true;
    }
  }
  const day = (v: string) => format.dateTime(new Date(`${v}T00:00:00`), { dateStyle: "medium" });
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>

      {canCreate ? (
        audit.scope.approved_version === null ? (
          <Alert variant="info">{t("needsScope")}</Alert>
        ) : formDataError ? (
          <Alert variant="error">{ta("loadError")}</Alert>
        ) : (
          <AuthorizationForm auditId={audit.id} assets={assets} auditors={auditors} />
        )
      ) : null}

      {!listRes.ok ? (
        <Alert variant="error">{ta("loadError")}</Alert>
      ) : listRes.data.length === 0 ? (
        <Card>
          <CardContent className="pt-6 text-sm text-muted-foreground">{t("empty")}</CardContent>
        </Card>
      ) : (
        <ol className="flex flex-col gap-4" data-testid="authorization-list">
          {listRes.data.map((a) => {
            const isDraft = a.status === "DRAFT";
            const canRevoke =
              !closed && a.status !== "REVOKED" && (audit.permissions.manage_authorization || audit.permissions.approve_authorization);
            return (
              <li key={a.id}>
                <Card data-testid={`authorization-${a.version}`}>
                  <CardHeader>
                    <div className="flex flex-wrap items-center gap-2">
                      <CardTitle>{t("titleVersion", { version: a.version })}</CardTitle>
                      <AuthorizationStatusBadge status={a.effective_status} />
                    </div>
                    <CardDescription>
                      {t("validity", { from: day(a.valid_from), until: day(a.valid_until) })} · {t("coversScope", { version: a.scope_version })}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-4 text-sm">
                    <dl className="grid gap-3 sm:grid-cols-3">
                      <div>
                        <dt className="text-xs text-muted-foreground">{t("signatory")}</dt>
                        <dd className="font-medium">{a.client_signatory_name}</dd>
                        <dd className="text-xs text-muted-foreground break-all">
                          {[a.client_signatory_title, a.client_signatory_email].filter(Boolean).join(" · ")}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-xs text-muted-foreground">{t("responsible")}</dt>
                        <dd className="font-medium">{a.provider_responsible.full_name}</dd>
                        <dd className="text-xs text-muted-foreground break-all">{a.provider_responsible.email}</dd>
                      </div>
                      <div>
                        <dt className="text-xs text-muted-foreground">{t("issuedOn")}</dt>
                        <dd className="font-medium">{day(a.issued_on)}</dd>
                      </div>
                    </dl>
                    <div>
                      <h4 className="mb-1 text-xs font-medium text-muted-foreground">{t("assets")}</h4>
                      <ul className="flex flex-wrap gap-1.5">
                        {a.assets.map((asset) => (
                          <li key={asset.id} className="rounded-md border bg-muted/40 px-2 py-1 text-xs">
                            <span className="font-medium">{asset.name}</span>{" "}
                            <span className="text-muted-foreground">
                              ({tt(asset.asset_type)}
                              {asset.ip_address || asset.hostname ? ` · ${[asset.ip_address, asset.hostname].filter(Boolean).join(" · ")}` : ""})
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    {a.operational_restrictions ? (
                      <div>
                        <h4 className="mb-1 text-xs font-medium text-muted-foreground">{t("restrictions")}</h4>
                        <p className="whitespace-pre-line">{a.operational_restrictions}</p>
                      </div>
                    ) : null}
                    {a.notes ? (
                      <div>
                        <h4 className="mb-1 text-xs font-medium text-muted-foreground">{t("notes")}</h4>
                        <p className="whitespace-pre-line">{a.notes}</p>
                      </div>
                    ) : null}
                    <div>
                      <h4 className="mb-1 text-xs font-medium text-muted-foreground">{t("documents")}</h4>
                      {a.documents.length === 0 ? (
                        <p className="text-muted-foreground">{t("documentsEmpty")}</p>
                      ) : (
                        <ul className="flex flex-col divide-y rounded-md border" data-testid="authorization-documents">
                          {a.documents.map((d) => (
                            <li key={d.id} className="flex flex-col gap-1 p-2 sm:flex-row sm:items-center sm:justify-between">
                              <div className="flex min-w-0 items-start gap-2">
                                <FileText className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                                <div className="min-w-0">
                                  <p className="font-medium break-all">
                                    v{d.version} · {d.filename}
                                  </p>
                                  <p className="text-xs text-muted-foreground">
                                    {formatBytes(d.size_bytes)} · {when(d.uploaded_at)}
                                    {d.uploaded_by ? ` · ${t("uploaded", { name: d.uploaded_by.full_name })}` : ""}
                                  </p>
                                  <p className="font-mono text-[11px] text-muted-foreground break-all">{t("sha256", { hash: d.sha256 })}</p>
                                </div>
                              </div>
                              <div className="flex shrink-0 flex-col items-start gap-1 sm:items-end">
                                <ScanStatusBadge status={d.scan_status} />
                                {d.disposed_at ? (
                                  <DisposedMark at={d.disposed_at} />
                                ) : d.scan_status === "clean" ? (
                                  // Only documents that passed the antivirus scan are served by the API.
                                  <a
                                    href={`/api/v1/audits/${audit.id}/authorizations/${a.id}/documents/${d.id}/download`}
                                    className="inline-flex items-center gap-1 text-sm font-medium text-primary hover:underline"
                                  >
                                    <Download className="size-4" aria-hidden />
                                    {t("download")}
                                  </a>
                                ) : d.scan_status === "infected" ? (
                                  <p className="max-w-64 text-xs text-destructive">
                                    {ts("infectedHelp", { signature: d.scan_signature ?? "" })}
                                  </p>
                                ) : (
                                  <>
                                    <p className="max-w-64 text-xs text-muted-foreground">{ts(`${d.scan_status}Help`)}</p>
                                    {!closed && (audit.permissions.manage_authorization || audit.permissions.approve_authorization) ? (
                                      <RescanButton path={`/audits/${audit.id}/authorizations/${a.id}/documents/${d.id}`} />
                                    ) : null}
                                  </>
                                )}
                                {d.scanned_at && d.scan_engine ? (
                                  <p className="text-[11px] text-muted-foreground">
                                    {ts("scannedBy", { engine: d.scan_engine, when: when(d.scanned_at) })}
                                  </p>
                                ) : null}
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {[
                        a.submitted_by && a.submitted_at ? `${t("submittedBy", { name: a.submitted_by.full_name })} · ${when(a.submitted_at)}` : null,
                        a.approved_by && a.approved_at ? `${t("approvedBy", { name: a.approved_by.full_name })} · ${when(a.approved_at)}` : null,
                        a.revoked_by ? t("revokedBy", { name: a.revoked_by.full_name, reason: a.revocation_reason ?? "" }) : null,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </p>
                    {isDraft && !audit.permissions.approve_authorization && !closed ? (
                      <Alert variant="info">{t("awaitingClient")}</Alert>
                    ) : null}
                    {a.status === "APPROVED" && audit.permissions.manage_authorization ? (
                      <p className="text-xs text-muted-foreground">{t("immutable")}</p>
                    ) : null}
                    <AuthorizationActions
                      auditId={audit.id}
                      authorizationId={a.id}
                      canUpload={isDraft && !closed && (audit.permissions.manage_authorization || audit.permissions.approve_authorization)}
                      canApprove={isDraft && !closed && audit.permissions.approve_authorization}
                      canSubmit={
                        isDraft && !closed && audit.permissions.manage_authorization && a.submitted_at === null && a.documents.some((d) => d.scan_status === "clean")
                      }
                      canRevoke={canRevoke}
                    />
                  </CardContent>
                </Card>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
