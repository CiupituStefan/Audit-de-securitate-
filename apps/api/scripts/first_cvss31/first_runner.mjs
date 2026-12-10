// Runs FIRST's official cvsscalc31.js on a list of vectors, isolated (Sprint 05.2).
// Usage: node --permission --allow-fs-read=<dir>/ first_runner.mjs <cvsscalc31.js> <vectors.json>
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const EXPECTED_SHA256 = "0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb";
const [calcPath, vectorsPath] = process.argv.slice(2);
const source = readFileSync(calcPath);
const digest = createHash("sha256").update(source).digest("hex");
if (digest !== EXPECTED_SHA256) {
  console.error(`refusing ${calcPath}: sha256 ${digest} is not the pinned FIRST artefact`);
  process.exit(2);
}
// Empty context: the reference code sees only the JavaScript built-ins.
const context = vm.createContext(Object.create(null));
vm.runInContext(`${source.toString("utf8")}\n;globalThis.CVSS31 = CVSS31;`, context, {
  filename: "cvsscalc31.js",
  timeout: 5000,
});
const calc = vm.runInContext("CVSS31.calculateCVSSFromVector", context);
const { vectors } = JSON.parse(readFileSync(vectorsPath, "utf8"));
const out = vectors.map(({ vector }) => {
  const r = calc(vector);
  if (!r.success) return { error: r.errorType };
  return {
    base: r.baseMetricScore,
    temporal: r.temporalMetricScore,
    environmental: r.environmentalMetricScore,
    vector: r.vectorString,
  };
});
process.stdout.write(JSON.stringify({ artefact_sha256: digest, node: process.version, results: out }));
