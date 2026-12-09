/**
 * Release status of the 18 platform modules. This list is the honest, user-facing
 * statement of what exists. Update it only when a module ships with tests.
 */
export type ModuleStatus = "operational" | "foundation" | "planned";

export const PLATFORM_MODULES: { key: string; status: ModuleStatus; phase: number }[] = [
  { key: "publicWebsite", status: "foundation", phase: 1 },
  { key: "auth", status: "operational", phase: 1 },
  { key: "organizations", status: "foundation", phase: 1 },
  { key: "clientPortal", status: "foundation", phase: 1 },
  { key: "auditorDashboard", status: "foundation", phase: 1 },
  { key: "projects", status: "operational", phase: 2 },
  { key: "questionnaires", status: "planned", phase: 4 },
  { key: "documents", status: "planned", phase: 4 },
  { key: "technicalAudit", status: "planned", phase: 6 },
  { key: "compliance", status: "planned", phase: 5 },
  { key: "vulnerabilities", status: "planned", phase: 6 },
  { key: "risk", status: "planned", phase: 5 },
  { key: "aiAnalysis", status: "planned", phase: 7 },
  { key: "reports", status: "planned", phase: 7 },
  { key: "signature", status: "planned", phase: 8 },
  { key: "notifications", status: "foundation", phase: 2 },
  { key: "monitoring", status: "foundation", phase: 2 },
  { key: "admin", status: "planned", phase: 2 },
];
