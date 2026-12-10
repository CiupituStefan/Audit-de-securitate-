import { useTranslations } from "next-intl";
import { Badge } from "@/components/ui/badge";
import { epssText, scoreText, type ExceptionStatus, type Freshness, type MatchClass, type RiskLevel, type VulnStatus } from "@/lib/vuln";

type Variant = "neutral" | "info" | "success" | "warning" | "danger";

const STATUS: Record<VulnStatus, Variant> = {
  DETECTED: "neutral",
  POTENTIAL_MATCH: "warning",
  REQUIRES_REVIEW: "warning",
  CONFIRMED: "danger",
  FALSE_POSITIVE: "neutral",
  RISK_ASSESSED: "danger",
  REMEDIATION_REQUIRED: "danger",
  REMEDIATION_IN_PROGRESS: "info",
  READY_FOR_RETEST: "info",
  RETESTED: "info",
  CLOSED: "success",
};

export function VulnStatusBadge({ status }: { status: VulnStatus }) {
  const t = useTranslations("Vuln.status");
  return (
    <Badge variant={STATUS[status]} data-testid="vuln-status">
      {t(status)}
    </Badge>
  );
}

const CLASS: Record<MatchClass, Variant> = {
  CONFIRMED_MATCH: "danger",
  POTENTIAL_MATCH: "warning",
  VERSION_AMBIGUOUS: "warning",
  NOT_AFFECTED: "success",
  INSUFFICIENT_EVIDENCE: "neutral",
  REQUIRES_REVIEW: "warning",
};

export function MatchClassBadge({ value }: { value: MatchClass }) {
  const t = useTranslations("Vuln.matchClass");
  return (
    <Badge variant={CLASS[value]} data-testid="match-class">
      {t(value)}
    </Badge>
  );
}

const RISK: Record<RiskLevel, Variant> = {
  CRITICAL: "danger",
  HIGH: "danger",
  MEDIUM: "warning",
  LOW: "info",
  NONE: "neutral",
  UNKNOWN: "neutral",
  INSUFFICIENT_DATA: "neutral",
};

export function RiskLevelBadge({ level }: { level: RiskLevel | null }) {
  const t = useTranslations("Vuln");
  if (!level) return <Badge variant="neutral">{t("notAssessed")}</Badge>;
  return (
    <Badge variant={RISK[level]} data-testid="risk-level">
      {t(`riskLevel.${level}`)}
    </Badge>
  );
}

/** CVSS base score exactly as published, or "unknown" (never 0). */
export function CvssValue({ score, version }: { score: string | null; version?: string | null }) {
  const t = useTranslations("Vuln");
  const s = scoreText(score);
  if (s === null) return <span className="text-muted-foreground" data-testid="cvss">{t("unknown")}</span>;
  return (
    <span className="font-mono tabular-nums" data-testid="cvss">
      {s}
      {version ? <span className="ml-1 text-xs text-muted-foreground">v{version}</span> : null}
    </span>
  );
}

export function EpssValue({ score }: { score: string | null }) {
  const t = useTranslations("Vuln");
  const s = epssText(score);
  return s === null ? <span className="text-muted-foreground">{t("unknown")}</span> : <span className="font-mono tabular-nums">{s}</span>;
}

export function KevBadge({ listed }: { listed: boolean }) {
  const t = useTranslations("Vuln");
  return listed ? (
    <Badge variant="danger" data-testid="kev">
      {t("kev")}
    </Badge>
  ) : null;
}

const EXC: Record<ExceptionStatus, Variant> = { PENDING: "warning", ACTIVE: "info", REJECTED: "neutral", EXPIRED: "warning", REVOKED: "neutral" };

export function ExceptionStatusBadge({ status }: { status: ExceptionStatus }) {
  const t = useTranslations("Vuln.exceptionStatus");
  return (
    <Badge variant={EXC[status]} data-testid="exception-status">
      {t(status)}
    </Badge>
  );
}

const FRESH: Record<Freshness, Variant> = { fresh: "success", stale: "warning", never_synced: "neutral" };

export function FreshnessBadge({ value }: { value: Freshness }) {
  const t = useTranslations("Vuln.freshness");
  return (
    <Badge variant={FRESH[value]} data-testid="freshness">
      {t(value)}
    </Badge>
  );
}
