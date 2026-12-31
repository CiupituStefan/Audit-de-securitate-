"use client";

import { useFormatter, useTranslations } from "next-intl";
import type { Member } from "@/lib/types";
import { signerCandidates, SIGNER_RULES, type SignerProfile, type SigningPolicy } from "@/lib/signing";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ActionForm } from "@/components/vuln/action-form";

/** Who signs the reports of an audit firm, and with whose certificate. */
export function SigningSettings({
  orgId,
  me,
  provider,
  policy,
  profiles,
  members,
}: {
  orgId: string;
  me: string;
  provider: string;
  policy: SigningPolicy;
  profiles: SignerProfile[];
  members: Member[];
}) {
  const t = useTranslations("Signing");
  const format = useFormatter();
  const base = `/organizations/${orgId}/signing`;
  const name = (id: string) => members.find((m) => m.user_id === id)?.full_name ?? t("formerMember");
  const candidates = signerCandidates(members, profiles, provider, me);
  const dt = (x: string) => format.dateTime(new Date(x), { dateStyle: "medium" });
  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>{t("certificates")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("certificatesNote")}</p>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          {profiles.length === 0 ? (
            <p className="text-muted-foreground">{t("noCertificates")}</p>
          ) : (
            <ul className="flex flex-col gap-2" data-testid="signer-profiles">
              {profiles.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3">
                  <div>
                    <p className="font-medium">{name(p.user_id)}</p>
                    <p className="text-xs text-muted-foreground">
                      {t("registered", { hint: p.identifier_hint, date: dt(p.registered_at), by: name(p.registered_by_user_id) })}
                    </p>
                  </div>
                  {p.revoked_at ? (
                    <Badge variant="neutral">{t("withdrawn", { date: dt(p.revoked_at) })}</Badge>
                  ) : (
                    <ActionForm testId={`withdraw-${p.user_id}`} path={`${base}/profiles/${p.id}/revoke`} submitLabel={t("withdraw", { name: name(p.user_id) })} variant="outline" fields={[]} className="" />
                  )}
                </li>
              ))}
            </ul>
          )}
          {candidates.length === 0 ? (
            <p className="text-muted-foreground">{t("nobodyLeft")}</p>
          ) : (
            <ActionForm
              testId="register-certificate"
              path={`${base}/profiles`}
              submitLabel={t("register")}
              fields={[
                { name: "user_id", label: t("person"), kind: "select", options: candidates.map((m) => ({ value: m.user_id, label: `${m.full_name} (${m.email})` })) },
                { name: "certificate_identifier", label: t("identifier"), required: true, maxLength: 64, help: t("identifierHelp"), placeholder: "PNORO-…" },
              ]}
              build={(v) => ({ ...v, provider })}
            />
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("rule")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("ruleNote")}</p>
        </CardHeader>
        <CardContent>
          <ActionForm
            key={policy.signer_rule}
            testId="signing-rule"
            method="PUT"
            path={`${base}/policy`}
            submitLabel={t("saveRule")}
            fields={[{ name: "signer_rule", label: t("whoSigns"), kind: "select", initial: policy.signer_rule, options: SIGNER_RULES.map((r) => ({ value: r, label: t(`rules.${r}`) })) }]}
            build={(v) => ({ signer_rule: v.signer_rule, require_signer_profile: true })}
          />
        </CardContent>
      </Card>
    </>
  );
}
