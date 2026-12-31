"use client";

import { useFormatter, useTranslations } from "next-intl";
import { useEffect } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { failedChecks, OWN_CERTIFICATE, signatureError, type Signature, type SignatureProviderStatus, type VersionDetail } from "@/lib/reports";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { ActionForm } from "@/components/vuln/action-form";

/** How reports are signed on this platform, in one sentence. */
export function SignatureProviderNotice({ status }: { status: SignatureProviderStatus }) {
  const t = useTranslations("Reports");
  const own = status.provider === OWN_CERTIFICATE;
  return (
    <Alert variant={status.available && !own ? "warning" : "info"} data-testid="signature-provider">
      {!status.available ? t("signatureUnavailable") : own ? t("signatureOwn") : t("signatureSandbox", { provider: status.provider ?? "" })}
    </Alert>
  );
}

/** What the signer does with the approved PDF on their own computer. */
export function UploadSignedCopy({ path }: { path: string }) {
  const t = useTranslations("Reports.own");
  return (
    <div className="flex flex-col gap-3 rounded-md border p-3" data-testid="own-signature">
      <h3 className="font-medium">{t("title")}</h3>
      <ol className="flex list-decimal flex-col gap-1.5 pl-5">
        <li>
          <a href={`/api/v1${path}/render?format=pdf`} className="text-primary underline" data-testid="download-to-sign">
            {t("download")}
          </a>
        </li>
        <li>{t("sign")}</li>
        <li>{t("upload")}</li>
      </ol>
      <p className="text-xs text-muted-foreground">{t("hint")}</p>
      <ActionForm
        testId="upload-signed"
        path={`${path}/signature/signed-copy`}
        multipart
        submitLabel={t("submit")}
        fields={[{ name: "file", label: t("file"), kind: "file", required: true }]}
      />
    </div>
  );
}

function SignatureItem({ s }: { s: Signature }) {
  const t = useTranslations("Reports");
  const format = useFormatter();
  const error = signatureError(s.error_code);
  const failed = failedChecks(s);
  const own = s.provider === OWN_CERTIFICATE;
  return (
    <li className="rounded-md border p-2">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={s.status === "SIGNED" ? "success" : s.status === "FAILED" ? "danger" : "warning"}>{t(`sigStatus.${s.status}`)}</Badge>
        <span>{own ? t("own.name") : `${s.provider} (${s.provider_version})`}</span>
        <Badge variant={s.qualified ? "success" : "neutral"} data-testid="sig-qualified">
          {s.qualified ? t("qualified") : t("notQualified")}
        </Badge>
      </div>
      {own ? null : (
        <p className="mt-1 text-xs text-muted-foreground">
          {t("legalEffect")}: {s.legal_effect} · {s.signature_algorithm ?? "—"} · {error ? "" : (s.error_code ?? "")}
        </p>
      )}
      <p className="font-mono text-xs break-all">{s.artifact_sha256}</p>
      {s.validation?.result && s.status !== "PENDING" ? (
        <p className="mt-1 text-xs" data-testid="sig-validation" data-result={s.validation.result}>
          {t("sigValidation", { result: s.validation.result })}
          {s.validated_at ? ` · ${format.dateTime(new Date(s.validated_at), { dateStyle: "medium", timeStyle: "short" })}` : ""}
        </p>
      ) : null}
      {error ? (
        <p className="mt-1 text-sm text-destructive" data-testid="sig-error" data-code={s.error_code}>
          {t(`sigError.${error}`)}
        </p>
      ) : null}
      {failed.length > 0 ? (
        <ul className="mt-1 list-disc pl-5 text-sm text-destructive" data-testid="sig-failed-checks">
          {failed.map((c) => (
            <li key={c}>{t(`sigCheck.${c}`)}</li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

/** Every request to sign this version and, for the person who asked, what is left to do. */
export function SignaturePanel({ path, version }: { path: string; version: VersionDetail }) {
  const t = useTranslations("Reports");
  const router = useRouter();
  const checking = version.signatures.some((s) => s.status === "PENDING" && s.stage === "SIGNATURE_PROCESSING");
  useEffect(() => {
    if (!checking) return;
    const timer = setInterval(() => router.refresh(), 4000);
    return () => clearInterval(timer);
  }, [checking, router]);
  const can = (a: VersionDetail["allowed_actions"][number]) => version.allowed_actions.includes(a);
  const waiting = version.signatures.some((s) => s.status === "PENDING" && s.provider === OWN_CERTIFICATE) && !checking && !can("upload_signed");
  return (
    <>
      {version.signatures.length === 0 ? (
        <p className="text-muted-foreground" data-testid="no-signature">
          {t("noSignature")}
        </p>
      ) : (
        <ul className="flex flex-col gap-2" data-testid="signatures">
          {version.signatures.map((s) => (
            <SignatureItem key={s.id} s={s} />
          ))}
        </ul>
      )}
      {checking ? (
        <p role="status" className="flex items-center gap-2" data-testid="signature-checking">
          <Loader2 className="size-4 animate-spin" aria-hidden />
          {t("own.checking")}
        </p>
      ) : null}
      {waiting && can("cancel_signature") ? <p className="text-muted-foreground">{t("own.waiting")}</p> : null}
      {can("upload_signed") ? <UploadSignedCopy path={path} /> : null}
      {can("cancel_signature") ? (
        <ActionForm testId="cancel-signature" path={`${path}/signature/cancel`} submitLabel={t("action.cancelSignature")} variant="outline" fields={[]} className="" />
      ) : null}
    </>
  );
}
