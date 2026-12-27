import { existsSync, readFileSync } from "node:fs";
import { CSP_LOG, CSP_PROBE } from "./constants";

/**
 * Sprint 15: the whole suite ran under the enforced page policy. A violation anywhere
 * means that a feature was blocked, even where no test looked at it. The one deliberate
 * violation (security-headers.spec.ts) shows that reports do arrive here.
 */
export default function teardown(): void {
  if (!existsSync(CSP_LOG)) throw new Error(`no API log at ${CSP_LOG}`);
  const log = readFileSync(CSP_LOG, "utf8");
  const lines = log.split("\n").filter((l) => l.includes("csp violation"));
  const unexpected = lines.filter((l) => !l.includes(`page=${CSP_PROBE} `));
  if (unexpected.length) throw new Error(`pages broke their own policy:\n${[...new Set(unexpected)].slice(0, 20).join("\n")}`);
  console.log(`csp: no unexpected violation (${lines.length} from the deliberate probe)`);
}
