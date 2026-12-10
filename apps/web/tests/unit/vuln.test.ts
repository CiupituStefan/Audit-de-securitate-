import { describe, expect, it } from "vitest";
import { epssText, isCveId, paramText, scoreText } from "@/lib/vuln";

describe("vulnerability display helpers", () => {
  it("never turns a missing CVSS score into 0", () => {
    expect(scoreText(null)).toBeNull();
    expect(scoreText(undefined)).toBeNull();
    expect(scoreText("")).toBeNull();
    expect(scoreText("not-a-number")).toBeNull();
    expect(scoreText("0.0")).toBe("0.0");
    expect(scoreText("9.8")).toBe("9.8");
  });

  it("shows EPSS as a percentage or unknown", () => {
    expect(epssText(null)).toBeNull();
    expect(epssText("0.944620000")).toBe("94.46%");
    expect(epssText("0")).toBe("0.00%");
  });

  it("accepts only well-formed CVE identifiers", () => {
    expect(isCveId("CVE-2021-41773")).toBe(true);
    expect(isCveId("CVE-2021-123456")).toBe(true);
    expect(isCveId("cve-2021-41773")).toBe(false);
    expect(isCveId("CVE-2021-41773/../x")).toBe(false);
    expect(isCveId(undefined)).toBe(false);
  });

  it("renders justification parameters without inventing values", () => {
    expect(paramText(null)).toBe("—");
    expect(paramText(["exposure", "epss"])).toBe("exposure, epss");
    expect(paramText({ a: 1 })).toBe('{"a":1}');
  });
});
