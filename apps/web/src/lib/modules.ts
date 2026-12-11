/**
 * Release status of the 18 platform modules — the honest, user-facing statement of what
 * exists (Sprint 05.1: states AVAILABLE / LIMITED / PLANNED / DISABLED).
 *
 * - AVAILABLE: usable end to end, with tests.
 * - LIMITED: usable, but only part of the module's intended scope exists (the `scope`
 *   message key says which part); never shown as AVAILABLE.
 * - PLANNED: not usable yet.
 * - DISABLED: implemented but switched off on this installation (decided at runtime, e.g.
 *   the technical engine feature flag) — see `effectiveStatus`.
 *
 * Update only when a module ships with tests.
 */
export type ModuleStatus = "available" | "limited" | "planned" | "disabled";

export const PLATFORM_MODULES: { key: string; status: Exclude<ModuleStatus, "disabled">; phase: number }[] = [
  { key: "publicWebsite", status: "limited", phase: 1 },
  { key: "auth", status: "available", phase: 1 },
  { key: "organizations", status: "limited", phase: 1 },
  { key: "clientPortal", status: "limited", phase: 1 },
  { key: "auditorDashboard", status: "limited", phase: 1 },
  { key: "projects", status: "available", phase: 2 },
  { key: "questionnaires", status: "planned", phase: 4 },
  { key: "documents", status: "limited", phase: 4 },
  // Passive profiles and read-only inventory only; ZAP off by default, Greenbone disabled.
  { key: "technicalAudit", status: "limited", phase: 6 },
  // Sprint 06: manual control assessments against a control catalog (identifiers only for
  // licensed standards); never a certification or legal opinion.
  { key: "compliance", status: "limited", phase: 5 },
  // CVE correlation, review workflow, exceptions, remediation and retest; agent inventory.
  { key: "vulnerabilities", status: "limited", phase: 6 },
  // Risk of vulnerabilities only (internal model, methodologically validated, not calibrated).
  { key: "risk", status: "limited", phase: 5 },
  { key: "aiAnalysis", status: "planned", phase: 7 },
  // Sprint 06: versioned reports with human review and four-eyes approval (PDF/HTML).
  { key: "reports", status: "limited", phase: 7 },
  // Only a test-only sandbox signer exists; no qualified (eIDAS) provider is integrated.
  { key: "signature", status: "planned", phase: 8 },
  { key: "notifications", status: "limited", phase: 2 },
  { key: "monitoring", status: "limited", phase: 2 },
  { key: "admin", status: "limited", phase: 2 },
];

/** Modules switched off at runtime by an installation flag. */
export function effectiveStatus(key: string, status: ModuleStatus, flags: { technicalEngine: boolean }): ModuleStatus {
  if (status === "planned") return status;
  if (key === "technicalAudit" && !flags.technicalEngine) return "disabled";
  return status;
}
