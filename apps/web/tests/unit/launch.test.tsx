import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NextIntlClientProvider } from "next-intl";
import { AppRouterContext } from "next/dist/shared/lib/app-router-context.shared-runtime";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import { legalText, type LegalPage } from "@/content/legal";
import { isComplete, operatorFromEnv } from "@/lib/operator";
import { failedChecks, OWN_CERTIFICATE, signatureError, signedCopy, type Signature, type VersionDetail } from "@/lib/reports";
import { signerCandidates, signingMemberships, type SignerProfile } from "@/lib/signing";
import type { Member, Membership } from "@/lib/types";
import { SignaturePanel, SignatureProviderNotice } from "@/components/reports/signature";
import { SigningSettings } from "@/components/signing/signing-settings";

const FULL = { OPERATOR_NAME: "Firma SRL", OPERATOR_REGISTRATION: "RO1", OPERATOR_ADDRESS: "Str. 1", OPERATOR_EMAIL: "a@firma.example", OPERATOR_DATA_LOCATION: "România" };
const router = { refresh() {}, push() {}, replace() {}, back() {}, forward() {}, prefetch() {} } as never;

const show = (node: React.ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <AppRouterContext.Provider value={router}>
      <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
        {node}
      </NextIntlClientProvider>
    </AppRouterContext.Provider>,
  );

describe("public texts", () => {
  it("never make up who runs the platform", () => {
    expect(isComplete(operatorFromEnv({}))).toBe(false);
    expect(isComplete(operatorFromEnv({ ...FULL, OPERATOR_ADDRESS: "  " }))).toBe(false);
    expect(isComplete(operatorFromEnv(FULL))).toBe(true);
    expect(JSON.stringify(legalText("privacy", "ro", operatorFromEnv({})))).toContain("[necompletat de operator]");
    expect(JSON.stringify(legalText("privacy", "ro", operatorFromEnv(FULL)))).not.toContain("necompletat");
  });

  it("are approved only on a real day", () => {
    expect(operatorFromEnv({ OPERATOR_TEXTS_APPROVED_ON: "yes" }).textsApprovedOn).toBe("");
    expect(operatorFromEnv({ OPERATOR_TEXTS_APPROVED_ON: "2027-01-15" }).textsApprovedOn).toBe("2027-01-15");
  });

  it.each(["privacy", "terms", "cookies"] as LegalPage[])("say the same in both languages: %s", (page) => {
    const shape = (l: "ro" | "en") => legalText(page, l, operatorFromEnv(FULL)).sections.map((s) => [s.text?.length ?? 0, s.list?.length ?? 0]);
    expect(shape("ro")).toEqual(shape("en"));
    for (const l of ["ro", "en"] as const) expect(JSON.stringify(legalText(page, l, operatorFromEnv(FULL)))).not.toContain('""');
  });
});

const signature = (over: Partial<Signature> = {}): Signature => ({
  id: "s1",
  provider: OWN_CERTIFICATE,
  provider_version: "own-certificate/1",
  status: "PENDING",
  artifact_sha256: "ab".repeat(32),
  signature_algorithm: null,
  certificate: {},
  qualified: false,
  legal_effect: "unknown_until_validated",
  error_code: null,
  requested_at: "2026-12-31T10:00:00Z",
  completed_at: null,
  policy: null,
  provider_status: null,
  validation: {},
  validated_at: null,
  signed_document_sha256: null,
  stage: "PROVIDER_AUTHORIZATION",
  ...over,
});
const version = (s: Signature[], allowed: string[] = []) => ({ signatures: s, allowed_actions: allowed }) as unknown as VersionDetail;
const panel = (s: Signature[], allowed: string[] = [], locale: "en" | "ro" = "en") => show(<SignaturePanel path="/x" version={version(s, allowed)} />, locale);

describe("signing with the auditor's own certificate", () => {
  it("tells the signer what to do, and nobody else", () => {
    const html = panel([signature()], ["cancel_signature", "upload_signed"]);
    expect(html).toContain('href="/api/v1/x/render?format=pdf"');
    expect(html).toContain("Your certificate and PIN never reach the platform");
    expect(html).toContain('type="file"');
    const other = panel([signature()], ["cancel_signature"]);
    expect(other).not.toContain('type="file"');
    expect(other).toContain("Waiting for the signed report");
  });

  it("says that the check is running, without offering a second upload", () => {
    const html = panel([signature({ stage: "SIGNATURE_PROCESSING" })]);
    expect(html).toContain("The signature is being checked");
    expect(html).not.toContain('type="file"');
  });

  it("explains a refusal in words", () => {
    const failed = signature({ status: "FAILED", error_code: "validation_failed", validation: { result: "FAILED", checks: { timestamp_trusted: false, intact: true } } });
    expect(failedChecks(failed)).toEqual(["timestamp_trusted"]);
    expect(panel([failed], ["sign"], "ro")).toContain("Lipsește o marcă temporală de încredere");
    expect(signatureError("independent_validation:INDETERMINATE")).toBe("independent_validation");
    expect(signatureError("something_new")).toBeNull();
    expect(signatureError(null)).toBeNull();
  });

  it("offers the signed file only when there is one", () => {
    expect(signedCopy([signature()])).toBeNull();
    expect(signedCopy([signature({ status: "SIGNED", signature_algorithm: "Ed25519" })])).toBeNull();
    expect(signedCopy([signature({ status: "FAILED" }), signature({ id: "s2", status: "SIGNED", signature_algorithm: "PAdES" })])?.id).toBe("s2");
  });

  it("does not call the test signer a real one", () => {
    expect(show(<SignatureProviderNotice status={{ available: true, provider: "sandbox", qualified: false, legal_effect: "none" }} />)).toContain("test only");
    expect(show(<SignatureProviderNotice status={{ available: true, provider: OWN_CERTIFICATE, qualified: false, legal_effect: null }} />)).toContain("own qualified certificate");
    expect(show(<SignatureProviderNotice status={{ available: false, provider: null, qualified: false, legal_effect: null }} />)).toContain("Signing is not available");
  });
});

describe("signing settings", () => {
  const member = (id: string, over: Partial<Member> = {}): Member => ({ user_id: id, email: `${id}@firm.example`, full_name: `Person ${id}`, role: "lead_auditor", mfa_enabled: true, is_active: true, joined_at: "2026-01-01T00:00:00Z", membership_active: true, invitation_pending: false, ...over });
  const profile = (user: string, over: Partial<SignerProfile> = {}): SignerProfile => ({ id: `p-${user}`, user_id: user, provider: OWN_CERTIFICATE, identifier_hint: "…0001", registered_by_user_id: "me", registered_at: "2026-12-01T00:00:00Z", revoked_at: null, ...over });
  const people = [member("me", { role: "org_admin" }), member("a"), member("b"), member("c", { role: "viewer" }), member("d", { membership_active: false })];

  it("are for the administrators of audit firms", () => {
    const m = (organization_kind: "provider" | "client", role: string) => ({ organization_id: role, organization_name: "x", organization_kind, role }) as Membership;
    expect(signingMemberships([m("provider", "org_admin"), m("provider", "lead_auditor"), m("client", "org_admin")])).toHaveLength(1);
  });

  it("offer only people who can be registered: never oneself", () => {
    expect(signerCandidates(people, [profile("a")], OWN_CERTIFICATE, "me").map((m) => m.user_id)).toEqual(["b"]);
    expect(signerCandidates(people, [profile("a", { revoked_at: "2026-12-02T00:00:00Z" })], OWN_CERTIFICATE, "me")).toHaveLength(2);
  });

  it("show who signs and with which certificate", () => {
    const html = show(
      <SigningSettings orgId="o" me="me" provider={OWN_CERTIFICATE} policy={{ signer_rule: "APPROVER", require_signer_profile: true, source: "organization" }} profiles={[profile("a"), profile("gone")]} members={people} />,
    );
    expect(html).toContain("Certificate …0001");
    expect(html).toContain("Former member");
    expect(html).toContain("Withdraw the certificate: Person a");
    expect(html).toContain("Only the person who approved the version");
  });
});
