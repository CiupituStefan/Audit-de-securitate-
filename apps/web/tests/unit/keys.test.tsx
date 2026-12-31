import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import { answerWithKey, createKey, KeyNotGiven, toBytes, toText, type CreateOptions, type Key, type Keys } from "@/lib/keys";
import type { MySession } from "@/lib/sso";

let path = "/app/admin";
vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined, replace: () => undefined }),
  usePathname: () => path,
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { KeyGate, KeysProvider } = await import("@/components/keys/context");
const { KeysSection } = await import("@/components/settings/keys-section");
const { SessionsSection } = await import("@/components/settings/sessions-section");
const { ConfirmForm } = await import("@/components/people/identity");
const { MfaFlow } = await import("@/components/auth/mfa-flow");
const { LoginForm } = await import("@/components/auth/login-form");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const at = "2026-12-31T10:00:00Z";
const key = (id: string, over: Partial<Key> = {}): Key => ({ id, name: `<b>${id}</b>`, alone: true, synced: false, created_at: at, last_used_at: null, ...over });
const state = (over: Partial<Keys> = {}): Keys => ({ keys: [], codes_off: false, can_add: true, can_turn_codes_off: false, can_remove: true, ...over });
const section = (over: Partial<Keys>, locale: "en" | "ro" = "en") => render(<KeysSection state={state(over)} hasPassword recovered={false} />, locale);

describe("bytes", () => {
  it("go there and back without padding, in the alphabet of addresses", () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    const text = toText(all.buffer);
    expect(text).toMatch(/^[A-Za-z0-9_-]+$/);
    expect([...toBytes(text)]).toEqual([...all]);
    expect(toText(new ArrayBuffer(0))).toBe("");
  });
});

describe("the browser's window", () => {
  afterEach(() => vi.unstubAllGlobals());

  const options = { challenge: "AAEC", user: { id: "AwQ", name: "a", displayName: "A" }, rp: { name: "x" }, pubKeyCredParams: [], excludeCredentials: [{ id: "BQ", type: "public-key" }] } as unknown as CreateOptions;
  const browser = (create: unknown, get: unknown = create) => {
    vi.stubGlobal("window", { PublicKeyCredential: class {} });
    vi.stubGlobal("navigator", { credentials: { create, get } });
  };

  it("gets buffers and gives back text", async () => {
    const buf = (...n: number[]) => Uint8Array.from(n).buffer;
    const create = vi.fn(async () => ({
      id: "BgcI",
      response: { clientDataJSON: buf(1), attestationObject: buf(2), getTransports: () => ["internal", "NOT ONE"] },
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
    }));
    browser(create);
    expect(await createKey(options)).toEqual({ id: "BgcI", client_data: "AQ", attestation: "Ag", transports: ["internal"], discoverable: true });
    const asked = (create.mock.calls[0] as unknown as [{ publicKey: PublicKeyCredentialCreationOptions }])[0].publicKey;
    expect([...(asked.challenge as Uint8Array)]).toEqual([0, 1, 2]);
    expect([...(asked.excludeCredentials![0]!.id as Uint8Array)]).toEqual([5]);
  });

  it("tells apart a key that is already there, a closed window and a browser without keys", async () => {
    const why = async (fail: unknown) => {
      browser(async () => {
        throw fail;
      });
      return ((await createKey(options).catch((e: unknown) => e)) as KeyNotGiven).why;
    };
    expect(await why(new DOMException("", "InvalidStateError"))).toBe("already");
    expect(await why(new DOMException("", "NotAllowedError"))).toBe("cancelled");
    expect(await why(new DOMException("", "NotSupportedError"))).toBe("unsupported");
    vi.unstubAllGlobals();
    vi.stubGlobal("window", {});
    await expect(answerWithKey({ challenge: "AA" })).rejects.toMatchObject({ why: "unsupported" });
  });
});

describe("the keys of the account", () => {
  it("are listed with what each can do, and names are text", () => {
    const html = section({ keys: [key("k1", { synced: true, last_used_at: at }), key("k2", { alone: false })], can_turn_codes_off: true });
    expect(html).toContain("&lt;b&gt;k1&lt;/b&gt;");
    expect(html).not.toContain("<b>k1");
    expect(html.match(/Signs in without a password/g)).toHaveLength(1);
    expect(html.match(/>Synced</g)).toHaveLength(1);
    expect(html).toContain("not used yet");
    expect(html).toContain("Turn codes off…");
  });

  it("two stay while codes are off, and codes stay on with fewer than two", () => {
    const off = section({ keys: [key("k1"), key("k2")], codes_off: true, can_remove: false }, "ro");
    expect(off).not.toContain("Șterge");
    expect(off).toContain("Repornește codurile…");
    const one = section({ keys: [key("k1")] });
    expect(one).toContain("you need two keys");
    expect(one).not.toContain("Turn codes off…");
    expect(section({ can_add: false })).not.toContain("Add a key");
  });
});

describe("who is there, asked again", () => {
  const form = (mine: { hasKeys: boolean; codesOff: boolean }, over: object = {}) =>
    render(
      <KeysProvider {...mine}>
        <ConfirmForm id="x" hasPassword submit="Do it" onConfirm={async () => undefined} {...over} />
      </KeysProvider>,
    );

  it("offers a key only to somebody who has one", () => {
    expect(form({ hasKeys: false, codesOff: false })).not.toContain("Confirm with a key");
    const both = form({ hasKeys: true, codesOff: false });
    expect(both).toContain("Confirm with a key");
    expect(both).toContain('id="x-code"');
  });

  it("asks for no code when codes are off, or when a code is not enough", () => {
    for (const html of [form({ hasKeys: true, codesOff: true }), form({ hasKeys: true, codesOff: false }, { onlyKey: true })]) {
      expect(html).not.toContain('id="x-code"');
      expect(html).toContain('id="x-password"');
      expect(html).toContain("the browser asks for one");
    }
    // Everything lost, in with a recovery code: neither is asked for.
    const lost = form({ hasKeys: true, codesOff: true }, { recovered: true });
    expect(lost).not.toContain('id="x-code"');
    expect(lost).not.toContain("the browser asks for one");
  });
});

describe("signing in", () => {
  it("offers a passkey, except while a company account waits to be linked", () => {
    expect(render(<LoginForm />)).toContain("Sign in with a passkey");
    expect(render(<LoginForm confirmLink />)).not.toContain("Sign in with a passkey");
  });

  it("offers a key next to the code, and first when codes are off", () => {
    expect(render(<MfaFlow status="mfa_required" />)).not.toContain("Use a passkey or a key");
    const both = render(<MfaFlow status="mfa_required" hasKeys />);
    expect(both).toContain("Use a passkey or a key");
    expect(both).toContain("Verification code");
    const off = render(<MfaFlow status="mfa_required" hasKeys codesOff />, "ro");
    expect(off).toContain("Cod de recuperare");
    expect(off).not.toContain("Cod de verificare");
  });

  it("leaves only the settings open to an administrator without a key", () => {
    const gate = (required: boolean) => render(<KeyGate required={required}>inside</KeyGate>);
    expect(gate(false)).toBe("inside");
    expect(gate(true)).toBe("");
    path = "/app/settings/data";
    expect(gate(true)).toBe("inside");
  });

  it("is told apart in the list of sessions", () => {
    const s: MySession = { id: "s", current: true, auth_method: "password", mfa_method: "passkey", organization_name: null, created_at: at, last_seen_at: at, expires_at: at, ip_address: null, user_agent: null };
    const html = render(<SessionsSection sessions={[s, { ...s, id: "t", mfa_method: "recovery_code" }, { ...s, id: "u", mfa_method: null }]} />);
    expect(html).toContain("With a passkey, no password");
    expect(html).toContain("With the password · recovery code");
    for (const m of [en.Settings.second, ro.Settings.second]) expect(Object.keys(m).sort()).toEqual(["key", "recovery_code", "totp"]);
  });
});
