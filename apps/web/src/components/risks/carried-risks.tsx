"use client";

import { useLocale, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { FOLLOW_VARIANT, SHARE_VARIANT, type BeforeCompletion, type OpenRiskRef, type SeenEntry, type SharedEntry } from "@/lib/client-risk";
import { localized } from "@/lib/risk";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useAction } from "@/components/operations/use-action";
import { LevelBadge } from "./level-badge";

/** Earlier levels of an entry and what the client declared since the last one. */
export function EarlierLevels({ entry }: { entry: SeenEntry }) {
  const t = useTranslations("ClientRisks");
  const locale = useLocale() as "ro" | "en";
  return (
    <div className="flex flex-col gap-2 text-sm">
      <ul className="flex flex-col gap-1">
        {entry.assessments.map((a, i) => (
          <li key={i} className="flex flex-wrap items-center gap-2">
            <LevelBadge level={a.level} />
            <span>{a.assessed_on}</span>
            {a.methodology_changed ? <Badge variant="warning">{t("methodologyChanged")}</Badge> : null}
            <span className="text-xs text-muted-foreground">
              {a.audit_reference ? `${a.audit_reference} · ${a.methodology ? `${localized(a.methodology.title, locale)} v${a.methodology.version}` : ""}` : t("otherFirm")}
            </span>
          </li>
        ))}
      </ul>
      {entry.updates.length > 0 ? (
        <>
          <p className="text-xs text-muted-foreground">{t("declaredSince")}</p>
          <ul className="flex flex-col gap-1">
            {entry.updates.map((u, i) => (
              <li key={i} className="break-words">
                <Badge>{t(`kinds.${u.kind}`)}</Badge> {u.on}
                {u.proposed_due_date ? <> · {u.proposed_due_date}</> : null} — {u.body}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

/** In the audit's risk tab: the entries the client shared, to be assessed again. */
export function CarriedRisks({ auditId, items, canPick, running }: { auditId: string; items: SharedEntry[]; canPick: boolean; running: boolean }) {
  const t = useTranslations("ClientRisks");
  const tr = useTranslations("Risks");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  if (items.length === 0) return null;
  return (
    <Card data-testid="carried-risks">
      <CardHeader>
        <CardTitle>{t("carriedTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <p className="text-sm text-muted-foreground">{running ? t("carriedHelp") : t("carriedFrozen")}</p>
        {error ? <Alert variant="error">{error}</Alert> : null}
        <ul className="flex flex-col divide-y">
          {items.map((x) => (
            <li key={x.share_id} className="flex flex-col gap-2 py-3" data-testid={`carried-${x.entry.label}`}>
              <span className="flex flex-wrap items-center gap-2">
                <strong className="break-words">
                  {x.entry.label} · {x.entry.title}
                </strong>
                <Badge variant={FOLLOW_VARIANT[x.entry.status]}>{t(`statuses.${x.entry.status}`)}</Badge>
                <Badge variant={SHARE_VARIANT[x.status]}>{t(`teamStatuses.${x.status}`)}</Badge>
              </span>
              <EarlierLevels entry={x.entry} />
              <p className="text-sm break-words">
                <span className="text-muted-foreground">{t("plan")}:</span> {x.entry.treatment ? tr(`treatments.${x.entry.treatment}`) : "—"}
                {x.entry.treatment_plan ? ` · ${x.entry.treatment_plan}` : ""}
              </p>
              {x.risk_id ? (
                <Link href={`/app/audits/${auditId}/risks?rid=${x.risk_id}`} className="text-sm text-primary hover:underline">
                  {t("assessedAs", { risk: x.risk ?? "" })}
                </Link>
              ) : canPick && x.status === "SHARED" ? (
                <Button
                  size="sm"
                  className="self-start"
                  disabled={busy !== null}
                  data-testid="pick-risk"
                  onClick={() => void run("pick", () => apiFetch(`/audits/${auditId}/client-risks/${x.share_id}/pick`, { method: "POST", locale }))}
                >
                  {t("pick")}
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function RiskRefs({ auditId, items }: { auditId: string; items: OpenRiskRef[] }) {
  const tr = useTranslations("Risks");
  return (
    <ul className="flex flex-col gap-1">
      {items.map((r) => (
        <li key={r.id} className="flex flex-wrap items-center gap-2">
          <LevelBadge level={r.level} />
          <Link href={`/app/audits/${auditId}/risks?rid=${r.id}`} className="break-words hover:underline">
            {r.label} · {r.title}
          </Link>
          <span className="text-xs text-muted-foreground">
            {tr(`statuses.${r.status}`)} · {r.owner ?? "—"} · {r.due_date ?? "—"}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Shown before an audit is completed: what stays open and where it goes. Not a condition. */
export function BeforeCompletionList({ auditId, data }: { auditId: string; data: BeforeCompletion }) {
  const t = useTranslations("ClientRisks");
  if (data.open_risks.length + data.unrated.length + data.unused.length === 0) return null;
  return (
    <div className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3 text-sm" data-testid="before-completion">
      <h3 className="font-medium">{t("beforeTitle")}</h3>
      {data.open_risks.length > 0 ? (
        <>
          <p className="text-muted-foreground">{data.register_shared ? t("beforeOpen") : t("beforeNotShared")}</p>
          <RiskRefs auditId={auditId} items={data.open_risks} />
        </>
      ) : null}
      {data.unrated.length > 0 ? (
        <>
          <p className="text-muted-foreground">{t("beforeUnrated")}</p>
          <RiskRefs auditId={auditId} items={data.unrated} />
        </>
      ) : null}
      {data.unused.length > 0 ? (
        <>
          <p className="font-medium text-warning">{t("beforeUnused")}</p>
          <ul>
            {data.unused.map((x) => (
              <li key={x.share_id} className="break-words">
                {x.entry.label} · {x.entry.title}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}
