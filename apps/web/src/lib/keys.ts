/** Sprint 22 — passkeys and security keys (apps/api/app/schemas/user_keys.py). The API's options
 * are WebAuthn's own, with bytes as base64url; the browser wants and gives them as buffers. */

export interface Key {
  id: string;
  name: string;
  /** Remembers the account and checks the person: signs in without a password. */
  alone: boolean;
  /** Its maker may copy it to the person's other devices. */
  synced: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface Keys {
  keys: Key[];
  codes_off: boolean;
  can_add: boolean;
  can_turn_codes_off: boolean;
  can_remove: boolean;
}

export interface KeyAnswer {
  id: string;
  client_data: string;
  authenticator_data: string;
  signature: string;
  user_handle: string | null;
}

interface Described {
  id: string;
  type: "public-key";
  transports?: AuthenticatorTransport[];
}
export interface CreateOptions extends Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: Described[];
}
export interface GetOptions extends Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> {
  challenge: string;
  allowCredentials?: Described[];
}

export function toBytes(text: string): Uint8Array<ArrayBuffer> {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(plain, (c) => c.charCodeAt(0));
}

export function toText(bytes: ArrayBuffer): string {
  let plain = "";
  for (const b of new Uint8Array(bytes)) plain += String.fromCharCode(b);
  return btoa(plain).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const described = (all: Described[] | undefined) => (all ?? []).map((c) => ({ ...c, id: toBytes(c.id) }));

/** The person closed the browser's window, waited too long, or the device has no such key. The
 * browser does not say which. */
export class KeyNotGiven extends Error {
  constructor(public readonly why: "cancelled" | "already" | "unsupported") {
    super(why);
  }
}

export const keysSupported = (): boolean => typeof window !== "undefined" && "PublicKeyCredential" in window;

async function given(ask: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  if (!keysSupported()) throw new KeyNotGiven("unsupported");
  try {
    const found = await ask();
    if (found) return found as PublicKeyCredential;
  } catch (err) {
    if (err instanceof DOMException && err.name === "InvalidStateError") throw new KeyNotGiven("already");
    if (err instanceof DOMException && err.name === "NotSupportedError") throw new KeyNotGiven("unsupported");
  }
  throw new KeyNotGiven("cancelled");
}

export async function createKey(options: CreateOptions) {
  const made = await given(() =>
    navigator.credentials.create({
      publicKey: {
        ...options,
        challenge: toBytes(options.challenge),
        user: { ...options.user, id: toBytes(options.user.id) },
        excludeCredentials: described(options.excludeCredentials),
      },
    }),
  );
  const response = made.response as AuthenticatorAttestationResponse;
  return {
    id: made.id,
    client_data: toText(response.clientDataJSON),
    attestation: toText(response.attestationObject),
    transports: (response.getTransports?.() ?? []).filter((t) => /^[a-z-]{1,20}$/.test(t)).slice(0, 6),
    discoverable: made.getClientExtensionResults().credProps?.rk ?? false,
  };
}

export async function answerWithKey(options: GetOptions): Promise<KeyAnswer> {
  const found = await given(() =>
    navigator.credentials.get({
      publicKey: { ...options, challenge: toBytes(options.challenge), allowCredentials: described(options.allowCredentials) },
    }),
  );
  const response = found.response as AuthenticatorAssertionResponse;
  return {
    id: found.id,
    client_data: toText(response.clientDataJSON),
    authenticator_data: toText(response.authenticatorData),
    signature: toText(response.signature),
    user_handle: response.userHandle ? toText(response.userHandle) : null,
  };
}
