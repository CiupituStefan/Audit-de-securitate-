/**
 * Derive the client IP from an X-Forwarded-For chain without trusting
 * client-supplied entries.
 *
 * Each proxy *appends* the address it received the connection from, so only the
 * right-most entries were written by infrastructure we control. With
 * `trustedHops` = number of trusted reverse proxies/load balancers in front of the
 * Next.js server (0 when browsers connect to it directly), the client address is
 * the entry `trustedHops` positions from the right. Anything to its left is
 * attacker-controlled and ignored.
 */
export function clientIpFromForwardedFor(header: string | null, trustedHops = 0): string | null {
  if (!header) return null;
  const chain = header
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  const index = chain.length - 1 - Math.max(0, Math.trunc(trustedHops));
  if (index < 0) return null;
  const candidate = chain[index];
  return isIpAddress(candidate) ? candidate : null;
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-fA-F:]+(%\w+)?$/;

function isIpAddress(value: string): boolean {
  return IPV4.test(value) || (value.includes(":") && IPV6.test(value));
}

export function trustedHopsFromEnv(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "0", 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}
