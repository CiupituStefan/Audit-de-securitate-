import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import { SSO_ERRORS, SSO_EVENTS, connectionBody, deviceName, localRedirect, parseDomains, ssoMemberships } from "@/lib/sso";
import type { Membership, Role } from "@/lib/types";

describe("single sign-on helpers", () => {
  it("forwards only redirects that stay on this site", () => {
    for (const ok of ["/ro/mfa", "/en/login?sso=failed", "/ro/app/sso?org=1f&test=ok"]) expect(localRedirect(ok)).toBe(ok);
    for (const bad of [null, "", "https://evil.example", "//evil.example", "/\\evil.example", "/ro\\evil", "javascript:alert(1)", "ro/mfa", "/ro/a b", "/ro/\nx", "/\t/evil.example"]) {
      expect(localRedirect(bad), String(bad)).toBeNull();
    }
  });

  it("reads domains however they are typed", () => {
    expect(parseDomains(" Example.com, @firma.ro;firma.ro\n b.example ")).toEqual(["example.com", "firma.ro", "b.example"]);
    expect(parseDomains(" , ")).toEqual([]);
  });

  it("sends the secret only when it was typed", () => {
    const v = { display_name: "Dir", issuer: "https://a", client_id: "c", client_secret: "", secret_expires_on: "", domains: "a.ro", sso_required: "" };
    expect(connectionBody(v)).toEqual({ display_name: "Dir", issuer: "https://a", client_id: "c", secret_expires_on: null, domains: ["a.ro"], sso_required: false });
    const full = connectionBody({ ...v, client_secret: "s3cret-value", sso_required: "true", secret_expires_on: "2027-01-31" }, 4);
    expect(full).toMatchObject({ client_secret: "s3cret-value", sso_required: true, secret_expires_on: "2027-01-31", version: 4 });
  });

  it("offers the page to administrators only", () => {
    const m = (role: Role, organization_kind: "provider" | "client"): Membership => ({ organization_id: role + organization_kind, organization_name: "x", organization_kind, role });
    const all = [m("org_admin", "provider"), m("lead_auditor", "provider"), m("auditor", "provider"), m("viewer", "client"), m("client_user", "client"), m("client_admin", "client"), m("org_admin", "client")];
    expect(ssoMemberships(all).map((x) => x.role)).toEqual(["org_admin", "client_admin", "org_admin"]);
  });

  it("names the browser and the system", () => {
    expect(deviceName("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0")).toBe("Edge, Windows");
    expect(deviceName("Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Version/19.0 Safari/604.1")).toBe("Safari, iOS");
    expect(deviceName("curl/8")).toBeNull();
    expect(deviceName(null)).toBeNull();
  });

  it("explains every reason and names every event of the API", () => {
    expect(Object.keys(en.Sso.errors).sort()).toEqual([...SSO_ERRORS].sort());
    expect(Object.keys(en.Sso.events).sort()).toEqual([...SSO_EVENTS].sort());
  });
});
