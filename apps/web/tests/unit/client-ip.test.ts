import { describe, expect, it } from "vitest";
import { clientIpFromForwardedFor, trustedHopsFromEnv } from "@/lib/client-ip";

describe("clientIpFromForwardedFor", () => {
  it("returns null without a header", () => {
    expect(clientIpFromForwardedFor(null)).toBeNull();
    expect(clientIpFromForwardedFor("")).toBeNull();
  });

  it("uses the right-most entry when no proxy sits in front", () => {
    expect(clientIpFromForwardedFor("203.0.113.7")).toBe("203.0.113.7");
  });

  it("ignores spoofed entries prepended by the client", () => {
    expect(clientIpFromForwardedFor("6.6.6.6, 203.0.113.7")).toBe("203.0.113.7");
    expect(clientIpFromForwardedFor("1.1.1.1, 6.6.6.6, 203.0.113.7")).toBe("203.0.113.7");
  });

  it("skips the configured number of trusted proxy hops", () => {
    // client -> load balancer (10.0.0.5) -> next.js
    expect(clientIpFromForwardedFor("6.6.6.6, 203.0.113.7, 10.0.0.5", 1)).toBe("203.0.113.7");
  });

  it("returns null when the chain is shorter than the trusted hops", () => {
    expect(clientIpFromForwardedFor("203.0.113.7", 2)).toBeNull();
  });

  it("rejects values that are not IP addresses", () => {
    expect(clientIpFromForwardedFor("<script>")).toBeNull();
    expect(clientIpFromForwardedFor("unknown")).toBeNull();
  });

  it("accepts IPv6", () => {
    expect(clientIpFromForwardedFor("2001:db8::1")).toBe("2001:db8::1");
  });
});

describe("trustedHopsFromEnv", () => {
  it("parses non-negative integers and defaults to 0", () => {
    expect(trustedHopsFromEnv(undefined)).toBe(0);
    expect(trustedHopsFromEnv("2")).toBe(2);
    expect(trustedHopsFromEnv("-1")).toBe(0);
    expect(trustedHopsFromEnv("abc")).toBe(0);
  });
});
