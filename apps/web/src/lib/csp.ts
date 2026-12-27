/**
 * Content-Security-Policy of the pages (Sprint 15). A script runs only if it carries the
 * nonce of this very response, or was loaded by one that does; injected markup has neither.
 *
 * Inline styles stay allowed: components set widths and backgrounds with them, and so does
 * the report preview (a sandboxed frame that inherits this policy). They cannot run code.
 */
export const CSP_REPORT_PATH = "/api/v1/security/csp-reports";

export function buildCsp(nonce: string, { dev = false }: { dev?: boolean } = {}): string {
  return [
    "default-src 'none'",
    // React needs eval in development only, for its error overlays.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:", // data: is the QR code of the authenticator set-up
    "font-src 'self'",
    `connect-src 'self'${dev ? " ws:" : ""}`,
    "manifest-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    `report-uri ${CSP_REPORT_PATH}`,
  ].join("; ");
}

/** 128 random bits, base64. */
export function newNonce(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
}

/** For a first deployment: violations are reported and nothing is blocked. Read at run time. */
export function cspReportOnly(): boolean {
  return process.env.CSP_REPORT_ONLY === "true";
}
