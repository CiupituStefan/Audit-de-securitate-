"use client";

import { useTranslations } from "next-intl";
import { Archive, ArchiveRestore, Bell, Bug, CalendarDays, ClipboardList, FileSignature, FileText, Fingerprint, FolderOpen, Gauge, Grid3x3, KeyRound, LayoutDashboard, ListChecks, ListTree, Radar, Scale, ScrollText, Server, Settings, ShieldHalf, TriangleAlert, UserCog, Users, Wrench } from "lucide-react";
import { Link, usePathname } from "@/i18n/navigation";
import { cn } from "@/lib/utils";

export interface NavItem {
  href:
    | "/app/auditor"
    | "/app/operations"
    | "/app/calendar"
    | "/app/client"
    | "/app/audits"
    | "/app/assets"
    | "/app/technical"
    | "/app/vulnerabilities"
    | "/app/reports"
    | "/app/questionnaires"
    | "/app/risk-methodologies"
    | "/app/client-risks"
    | "/app/client-fixes"
    | "/app/compliance"
    | "/app/control-lists"
    | "/app/documents"
    | "/app/retention"
    | "/app/data-export"
    | "/app/security-log"
    | "/app/ownership"
    | "/app/sso"
    | "/app/signing"
    | "/app/members"
    | "/app/notifications"
    | "/app/admin"
    | "/app/settings";
  label: "auditorDashboard" | "clientPortal" | "operations" | "calendar" | "audits" | "assets" | "technical" | "vulnerabilities" | "reports" | "questionnaires" | "riskMethodologies" | "clientRisks" | "clientFixes" | "compliance" | "controlLists" | "documents" | "retention" | "dataExport" | "securityLog" | "ownership" | "sso" | "signing" | "members" | "notifications" | "admin" | "settings";
}

const ICONS = {
  auditorDashboard: LayoutDashboard,
  clientPortal: Users,
  operations: Gauge,
  calendar: CalendarDays,
  audits: ClipboardList,
  assets: Server,
  technical: Radar,
  vulnerabilities: Bug,
  reports: FileText,
  questionnaires: ListChecks,
  riskMethodologies: Grid3x3,
  clientRisks: TriangleAlert,
  clientFixes: Wrench,
  compliance: Scale,
  controlLists: ListTree,
  documents: FolderOpen,
  retention: Archive,
  dataExport: ArchiveRestore,
  securityLog: ScrollText,
  ownership: Fingerprint,
  sso: KeyRound,
  signing: FileSignature,
  members: UserCog,
  notifications: Bell,
  admin: ShieldHalf,
  settings: Settings,
} as const;

export function AppNav({ items }: { items: NavItem[] }) {
  const t = useTranslations("Nav");
  const pathname = usePathname();
  return (
    <nav aria-label={t("dashboard")} className="-mx-1 flex gap-1 overflow-x-auto px-1 md:mx-0 md:flex-col md:overflow-visible md:px-0">
      {items.map((item) => {
        const Icon = ICONS[item.label];
        const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium transition-colors",
              active ? "bg-white/10 text-white" : "text-ink-muted hover:bg-white/5 hover:text-white",
            )}
          >
            <Icon aria-hidden className="size-4" />
            <span>{t(item.label)}</span>
          </Link>
        );
      })}
    </nav>
  );
}
