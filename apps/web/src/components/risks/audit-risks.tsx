"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useMemo, useState } from "react";
import { Loader2, Plus, Share2 } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import {
  ACCEPTABLE_FROM,
  LEVEL_CLASS,
  RISK_TRANSITIONS,
  TREATMENTS,
  effectiveLevel,
  levelOf,
  localized,
  needsApproval,
  type HeatCell,
  type HistoryEntry,
  type MethodologyDefinition,
  type PublishedMethodology,
  type Rating,
  type RiskDetail,
  type RiskRegister,
  type RiskStatus,
  type Suggestion,
  type Treatment,
} from "@/lib/risk";
import type { SeenEntry } from "@/lib/client-risk";
import type { UserRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { EarlierLevels } from "./carried-risks";
import { LevelBadge } from "./level-badge";

type T = ReturnType<typeof useTranslations<"Risks">>;
const tk = (t: T, key: string, params?: Record<string, string | number>) => t(key as Parameters<T>[0], params as never);
type Loc = "ro" | "en";

export interface AuditRisksProps {
  auditId: string;
  register: RiskRegister | null;
  selected: RiskDetail | null;
  versions: PublishedMethodology[];
  suggestions: Suggestion[];
  history: HistoryEntry[];
  clientPeople: UserRef[];
  canManage: boolean;
  canApprove: boolean;
  canRespond: boolean;
  clientView: boolean;
  meId: string;
  today: string;
}

function RatingText({ rating }: { rating: Rating | null }) {
  if (!rating) return <LevelBadge level={null} />;
  return (
    <span className="inline-flex items-center gap-1">
      <LevelBadge level={rating.level} />
      <span className="text-xs text-muted-foreground">
        P{rating.likelihood} / I{rating.impact}
      </span>
    </span>
  );
}

/** Heat map read from the server (counts of open risks per cell; the level comes from the frozen matrix). */
export function HeatMap({ grid, title, testId }: { grid: HeatCell[][]; title: string; testId: string }) {
  const t = useTranslations("Risks");
  const rows = [...grid.keys()].reverse();
  return (
    <figure className="flex flex-col gap-1" data-testid={testId}>
      <figcaption className="text-sm font-medium">{title}</figcaption>
      <table className="border-collapse text-xs">
        <caption className="sr-only">{t("heatAxis")}</caption>
        <thead>
          <tr>
            <th scope="col" className="p-1 text-left font-normal text-muted-foreground">
              {t("likelihoodShort")} \ {t("impactShort")}
            </th>
            {(grid[0] ?? []).map((_, i) => (
              <th key={i} scope="col" className="p-1 font-normal text-muted-foreground">
                I{i + 1}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((li) => (
            <tr key={li}>
              <th scope="row" className="p-1 text-left font-normal text-muted-foreground">
                P{li + 1}
              </th>
              {grid[li].map((cell, ii) => (
                <td
                  key={ii}
                  className={`h-9 w-12 border border-background text-center ${LEVEL_CLASS[cell.level]}`}
                  title={`${tk(t, `levels.${cell.level}`)} · P${li + 1} / I${ii + 1}`}
                  data-cell={`${li + 1}-${ii + 1}`}
                >
                  {cell.count > 0 ? <strong>{cell.count}</strong> : <span className="opacity-40">·</span>}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

export function AuditRisks(props: AuditRisksProps) {
  const t = useTranslations("Risks");
  const { register, selected, clientView, canManage } = props;
  if (!register) {
    if (clientView) return <Alert variant="info">{t("clientNoRegister")}</Alert>;
    return <CreateRegister {...props} />;
  }
  const defn = register.methodology_version.definition;
  return (
    <div className="flex flex-col gap-6">
      <Alert variant="info">{clientView ? t("clientNotice") : t("providerNotice")}</Alert>
      <RegisterHeader {...props} register={register} />
      <div className="grid gap-4 md:grid-cols-2">
        <HeatMap grid={register.maps.inherent} title={t("inherentMap")} testId="heat-inherent" />
        <HeatMap grid={register.maps.residual} title={t("residualMap")} testId="heat-residual" />
      </div>
      {canManage && !clientView ? <NewRisk {...props} defn={defn} /> : null}
      <RiskList {...props} register={register} />
      {selected ? <RiskPanel {...props} risk={selected} defn={defn} register={register} /> : null}
      {!clientView && props.history.length > 0 ? <History entries={props.history} title={t("registerHistory")} /> : null}
    </div>
  );
}

function CreateRegister({ auditId, versions, canManage }: AuditRisksProps) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { busy, error, run } = useAction();
  const [vid, setVid] = useState(versions[0]?.id ?? "");
  if (!canManage) return <Alert variant="info">{t("noRegister")}</Alert>;
  if (versions.length === 0)
    return (
      <Alert variant="info">
        {t("noMethodology")}{" "}
        <Link href="/app/risk-methodologies" className="underline">
          {t("methodologyLibrary")}
        </Link>
      </Alert>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("createRegister")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">{t("createRegisterHelp")}</p>
        {error ? <Alert variant="error">{error}</Alert> : null}
        <Field id="rr-version" label={t("methodology")}>
          <Select value={vid} onChange={(e) => setVid(e.target.value)} data-testid="register-version">
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                {v.methodology_name} · v{v.number} · {localized(v.title, locale)}
              </option>
            ))}
          </Select>
        </Field>
        <Button
          className="self-start"
          disabled={busy !== null || !vid}
          data-testid="register-create"
          onClick={() =>
            void run("create", () =>
              apiFetch(`/audits/${auditId}/risk-register`, { method: "POST", locale, body: { methodology_version_id: vid } }),
            )
          }
        >
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Plus aria-hidden />} {t("createRegister")}
        </Button>
      </CardContent>
    </Card>
  );
}

function RegisterHeader({ auditId, register, canManage, clientView }: AuditRisksProps & { register: RiskRegister }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const mv = register.methodology_version;
  return (
    <section className="flex flex-col gap-2 rounded-lg border p-4" aria-labelledby="rr-title">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="rr-title" className="text-lg font-semibold">
          {t("register")}
        </h2>
        <Badge variant={register.status === "SHARED" ? "success" : "warning"} data-testid="register-status">
          {tk(t, `registerStatuses.${register.status}`)}
        </Badge>
      </div>
      <p className="text-sm text-muted-foreground">
        {t("methodologyLine", {
          name: register.methodology_name,
          version: mv.number,
          title: localized(mv.definition.title, locale),
        })}
        {mv.definition_sha256 ? <span className="ml-1 font-mono text-xs">SHA-256 {mv.definition_sha256.slice(0, 12)}…</span> : null}
      </p>
      <p className="text-sm">
        {t("threshold", { level: tk(t, `levels.${mv.definition.acceptance_threshold}`) })}
      </p>
      <p className="text-sm" data-testid="register-counts">
        {t("counts", register.counts)}
      </p>
      {register.shared_at ? (
        <p className="text-xs text-muted-foreground">
          {t("sharedAt", { at: format.dateTime(new Date(register.shared_at), { dateStyle: "medium", timeStyle: "short" }) })}
        </p>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {canManage && !clientView && register.status === "DRAFT" ? (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground">{t("shareHelp")}</p>
          <Button
            className="self-start"
            variant="outline"
            disabled={busy !== null}
            data-testid="register-share"
            onClick={() => {
              if (!window.confirm(t("shareConfirm"))) return;
              void run("share", () =>
                apiFetch(`/audits/${auditId}/risk-register/share`, { method: "POST", locale, body: { version: register.version } }),
              );
            }}
          >
            <Share2 aria-hidden /> {t("share")}
          </Button>
        </div>
      ) : null}
    </section>
  );
}

function CategoryChecks({
  defn,
  value,
  onChange,
}: {
  defn: MethodologyDefinition;
  value: string[];
  onChange: (v: string[]) => void;
}) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  return (
    <fieldset className="flex flex-col gap-1">
      <legend className="text-sm font-medium">{t("categories")}</legend>
      <div className="flex flex-wrap gap-3">
        {defn.categories.map((c) => (
          <label key={c.key} className="flex items-center gap-1 text-sm">
            <input
              type="checkbox"
              checked={value.includes(c.key)}
              onChange={(e) => onChange(e.target.checked ? [...value, c.key] : value.filter((k) => k !== c.key))}
            />
            {localized(c.label, locale)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function NewRisk({ auditId, defn }: AuditRisksProps & { defn: MethodologyDefinition }) {
  const t = useTranslations("Risks");
  const tc = useTranslations("Common");
  const locale = useLocale() as Loc;
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [threat, setThreat] = useState("");
  const [vulnerability, setVulnerability] = useState("");
  const [consequence, setConsequence] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [localError, setLocalError] = useState<string | null>(null);
  if (!open)
    return (
      <Button className="self-start" onClick={() => setOpen(true)} data-testid="risk-new">
        <Plus aria-hidden /> {t("newRisk")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newRisk")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            if (title.trim().length < 3) return setLocalError(t("errors.title"));
            setLocalError(null);
            const key = `risk-${crypto.randomUUID()}`;
            void run("create", async () => {
              await apiFetch(`/audits/${auditId}/risks`, {
                method: "POST",
                locale,
                idempotencyKey: key,
                body: {
                  title: title.trim(),
                  description: description.trim() || null,
                  threat: threat.trim() || null,
                  vulnerability: vulnerability.trim() || null,
                  consequence: consequence.trim() || null,
                  categories,
                },
              });
              setOpen(false);
              setTitle("");
            });
          }}
        >
          {error || localError ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error ?? localError}</Alert>
            </div>
          ) : null}
          <div className="sm:col-span-2">
            <Field id="risk-title" label={t("title")} error={fields.title}>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} data-testid="risk-title" />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <Field id="risk-description" label={t("description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} />
            </Field>
          </div>
          <Field id="risk-threat" label={t("threat")}>
            <Input value={threat} onChange={(e) => setThreat(e.target.value)} maxLength={4000} />
          </Field>
          <Field id="risk-vuln" label={t("vulnerability")}>
            <Input value={vulnerability} onChange={(e) => setVulnerability(e.target.value)} maxLength={4000} />
          </Field>
          <div className="sm:col-span-2">
            <Field id="risk-consequence" label={t("consequence")}>
              <Input value={consequence} onChange={(e) => setConsequence(e.target.value)} maxLength={4000} />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <CategoryChecks defn={defn} value={categories} onChange={setCategories} />
          </div>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="risk-create">
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("createRisk")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function RiskList({ auditId, register, selected, clientView }: AuditRisksProps & { register: RiskRegister }) {
  const t = useTranslations("Risks");
  if (register.risks.length === 0)
    return (
      <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="risks-empty">
        {clientView ? t("clientRisksEmpty") : t("risksEmpty")}
      </p>
    );
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm" data-testid="risk-list">
        <thead className="text-left text-xs text-muted-foreground">
          <tr>
            <th scope="col" className="p-2">{t("risk")}</th>
            <th scope="col" className="p-2">{t("inherent")}</th>
            <th scope="col" className="p-2">{t("residual")}</th>
            <th scope="col" className="p-2">{t("treatment")}</th>
            <th scope="col" className="p-2">{t("owner")}</th>
            <th scope="col" className="p-2">{t("dueDate")}</th>
            <th scope="col" className="p-2">{t("status")}</th>
          </tr>
        </thead>
        <tbody>
          {register.risks.map((r) => (
            <tr key={r.id} className={`border-t ${selected?.id === r.id ? "bg-muted/60" : ""}`} data-testid={`risk-row-${r.label}`}>
              <td className="p-2">
                <Link href={`/app/audits/${auditId}/risks?rid=${r.id}`} className="font-medium hover:underline">
                  {r.label} · {r.title}
                </Link>
                {r.pending_acceptance ? (
                  <Badge variant="warning" className="ml-2">
                    {t("acceptancePending")}
                  </Badge>
                ) : null}
                {r.open_proposals > 0 && !clientView ? (
                  <Badge variant="info" className="ml-2">
                    {t("openProposals", { count: r.open_proposals })}
                  </Badge>
                ) : null}
              </td>
              <td className="p-2"><RatingText rating={r.inherent} /></td>
              <td className="p-2"><RatingText rating={r.residual} /></td>
              <td className="p-2">{r.treatment ? tk(t, `treatments.${r.treatment}`) : "—"}</td>
              <td className="p-2">{r.owner?.full_name ?? "—"}</td>
              <td className="p-2">{r.due_date ?? "—"}</td>
              <td className="p-2"><Badge>{tk(t, `statuses.${r.status}`)}</Badge></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RiskPanel(props: AuditRisksProps & { risk: RiskDetail; defn: MethodologyDefinition; register: RiskRegister }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { risk, defn, clientView, canManage } = props;
  const closed = risk.status === "CLOSED";
  const cats = Object.fromEntries(defn.categories.map((c) => [c.key, localized(c.label, locale)]));
  return (
    <Card data-testid="risk-panel">
      <CardHeader>
        <CardTitle className="break-words">
          {risk.label} · {risk.title}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[12rem_1fr]">
          <dt className="text-muted-foreground">{t("status")}</dt>
          <dd data-testid="risk-status"><Badge>{tk(t, `statuses.${risk.status}`)}</Badge></dd>
          <dt className="text-muted-foreground">{t("inherent")}</dt>
          <dd data-testid="risk-inherent"><RatingText rating={risk.inherent} /></dd>
          <dt className="text-muted-foreground">{t("residual")}</dt>
          <dd data-testid="risk-residual"><RatingText rating={risk.residual} /></dd>
          {risk.description ? (<><dt className="text-muted-foreground">{t("description")}</dt><dd className="whitespace-pre-wrap break-words">{risk.description}</dd></>) : null}
          {risk.threat ? (<><dt className="text-muted-foreground">{t("threat")}</dt><dd className="break-words">{risk.threat}</dd></>) : null}
          {risk.vulnerability ? (<><dt className="text-muted-foreground">{t("vulnerability")}</dt><dd className="break-words">{risk.vulnerability}</dd></>) : null}
          {risk.consequence ? (<><dt className="text-muted-foreground">{t("consequence")}</dt><dd className="break-words">{risk.consequence}</dd></>) : null}
          {risk.categories.length ? (<><dt className="text-muted-foreground">{t("categories")}</dt><dd>{risk.categories.map((k) => cats[k] ?? k).join(", ")}</dd></>) : null}
          {risk.control_refs.length ? (<><dt className="text-muted-foreground">{t("controls")}</dt><dd>{risk.control_refs.map((c) => `${c.framework} ${c.control_id}`).join(", ")}</dd></>) : null}
          <dt className="text-muted-foreground">{t("treatment")}</dt>
          <dd>{risk.treatment ? tk(t, `treatments.${risk.treatment}`) : "—"}</dd>
          {risk.treatment_plan ? (<><dt className="text-muted-foreground">{t("plan")}</dt><dd className="whitespace-pre-wrap break-words" data-testid="risk-plan">{risk.treatment_plan}</dd></>) : null}
          <dt className="text-muted-foreground">{t("owner")}</dt>
          <dd>{risk.owner?.full_name ?? "—"}</dd>
          <dt className="text-muted-foreground">{t("dueDate")}</dt>
          <dd>{risk.due_date ?? "—"}</dd>
          {risk.closed_reason ? (<><dt className="text-muted-foreground">{t("closedReason")}</dt><dd className="break-words">{risk.closed_reason}</dd></>) : null}
        </dl>
        {risk.origin ? <Origin risk={risk} origin={risk.origin} /> : null}
        <Sources {...props} />
        {!clientView && canManage && !closed ? (
          <>
            <EditRisk {...props} />
            <RateRisk {...props} />
            <MoveRisk {...props} />
            <AddSource {...props} />
          </>
        ) : null}
        <Acceptances {...props} />
        <Updates {...props} />
        {!clientView && risk.ratings.length > 0 ? <Ratings risk={risk} /> : null}
      </CardContent>
    </Card>
  );
}

/** Sprint 14: the entry of the client's list this risk assesses again. */
function Origin({ risk, origin }: { risk: RiskDetail; origin: SeenEntry }) {
  const t = useTranslations("ClientRisks");
  return (
    <section className="flex flex-col gap-2 rounded-md border p-3" aria-labelledby="origin-title" data-testid="risk-origin">
      <h3 id="origin-title" className="font-medium">
        {t("originTitle", { entry: origin.label })}
      </h3>
      <EarlierLevels entry={origin} />
      {risk.origin_id ? (
        <Link href={`/app/client-risks/${risk.origin_id}`} className="text-sm text-primary hover:underline">
          {t("openEntry")}
        </Link>
      ) : null}
    </section>
  );
}

function Sources({ risk, auditId, canManage, clientView }: AuditRisksProps & { risk: RiskDetail }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const tct = useTranslations("Contestations");
  const { busy, error, run } = useAction();
  return (
    <section className="flex flex-col gap-2" aria-labelledby="src-title">
      <h3 id="src-title" className="font-medium">{t("sources")}</h3>
      <p className="text-xs text-muted-foreground">{t("sourcesHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {risk.sources.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noSources")}</p>
      ) : (
        <ul className="flex flex-col gap-1 text-sm" data-testid="risk-sources">
          {risk.sources.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-2">
              <Badge>{tk(t, `sourceKinds.${s.kind}`)}</Badge>
              <span className="break-words">{s.label}</span>
              {s.contested ? (
                <Badge variant="warning" data-testid="source-contested">
                  {tct("contestedShort")}
                </Badge>
              ) : null}
              {s.note ? <span className="text-xs text-muted-foreground">— {s.note}</span> : null}
              {canManage && !clientView && risk.status !== "CLOSED" ? (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("remove", () =>
                      apiFetch(`/audits/${auditId}/risks/${risk.id}/sources/${s.id}/remove`, { method: "POST", locale }),
                    )
                  }
                >
                  {t("removeSource")}
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function EditRisk({ risk, auditId, clientPeople, defn, today }: AuditRisksProps & { risk: RiskDetail; defn: MethodologyDefinition }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState(risk.title);
  const [existing, setExisting] = useState(risk.existing_controls ?? "");
  const [categories, setCategories] = useState(risk.categories);
  const [treatment, setTreatment] = useState<Treatment | "">(risk.treatment ?? "");
  const [plan, setPlan] = useState(risk.treatment_plan ?? "");
  const [owner, setOwner] = useState(risk.owner?.id ?? "");
  const [due, setDue] = useState(risk.due_date ?? "");
  if (!open)
    return (
      <Button variant="outline" className="self-start" onClick={() => setOpen(true)} data-testid="risk-edit">
        {t("editRisk")}
      </Button>
    );
  return (
    <form
      className="grid gap-3 rounded-md border p-3 sm:grid-cols-2"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        void run("save", async () => {
          await apiFetch(`/audits/${auditId}/risks/${risk.id}`, {
            method: "PATCH",
            locale,
            body: {
              version: risk.version,
              title: title.trim(),
              existing_controls: existing.trim() || null,
              categories,
              treatment: treatment || null,
              treatment_plan: plan.trim() || null,
              owner_user_id: owner || null,
              due_date: due || null,
            },
          });
          setOpen(false);
        });
      }}
    >
      {error ? <div className="sm:col-span-2"><Alert variant="error">{error}</Alert></div> : null}
      <div className="sm:col-span-2">
        <Field id="er-title" label={t("title")} error={fields.title}>
          <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
        </Field>
      </div>
      <div className="sm:col-span-2">
        <Field id="er-existing" label={t("existingControls")}>
          <Textarea value={existing} onChange={(e) => setExisting(e.target.value)} maxLength={4000} />
        </Field>
      </div>
      <div className="sm:col-span-2">
        <CategoryChecks defn={defn} value={categories} onChange={setCategories} />
      </div>
      <Field id="er-treatment" label={t("treatment")} error={fields.treatment}>
        <Select value={treatment} onChange={(e) => setTreatment(e.target.value as Treatment | "")} data-testid="risk-treatment">
          <option value="">—</option>
          {TREATMENTS.map((x) => (
            <option key={x} value={x}>{tk(t, `treatments.${x}`)}</option>
          ))}
        </Select>
      </Field>
      <Field id="er-owner" label={t("owner")} help={t("ownerHelp")} error={fields.owner_user_id}>
        <Select value={owner} onChange={(e) => setOwner(e.target.value)} data-testid="risk-owner">
          <option value="">—</option>
          {clientPeople.map((p) => (
            <option key={p.id} value={p.id}>{p.full_name}</option>
          ))}
        </Select>
      </Field>
      <div className="sm:col-span-2">
        <Field id="er-plan" label={t("plan")} error={fields.treatment_plan}>
          <Textarea value={plan} onChange={(e) => setPlan(e.target.value)} maxLength={4000} data-testid="risk-plan-input" />
        </Field>
      </div>
      <Field id="er-due" label={t("dueDate")} error={fields.due_date}>
        <Input type="date" min={today} value={due} onChange={(e) => setDue(e.target.value)} data-testid="risk-due" />
      </Field>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy !== null} data-testid="risk-save">
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("save")}
        </Button>
        <Button type="button" variant="ghost" onClick={() => setOpen(false)}>{t("cancel")}</Button>
      </div>
    </form>
  );
}

function RateRisk({ risk, auditId, defn }: AuditRisksProps & { risk: RiskDetail; defn: MethodologyDefinition }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { busy, error, fields, run } = useAction();
  const residualAllowed = !["IDENTIFIED", "ASSESSED"].includes(risk.status);
  const [kind, setKind] = useState<"inherent" | "residual">("inherent");
  const [li, setLi] = useState(1);
  const [im, setIm] = useState(1);
  const [rationale, setRationale] = useState("");
  const preview = levelOf(defn, li, im);
  return (
    <form
      className="grid gap-3 rounded-md border p-3 sm:grid-cols-3"
      noValidate
      aria-labelledby="rate-title"
      onSubmit={(e) => {
        e.preventDefault();
        void run("rate", async () => {
          await apiFetch(`/audits/${auditId}/risks/${risk.id}/ratings`, {
            method: "POST",
            locale,
            body: { version: risk.version, kind, likelihood: li, impact: im, rationale: rationale.trim() },
          });
          setRationale("");
        });
      }}
    >
      <h3 id="rate-title" className="font-medium sm:col-span-3">{t("rate")}</h3>
      <p className="text-xs text-muted-foreground sm:col-span-3">{t("rateHelp")}</p>
      {error ? <div className="sm:col-span-3"><Alert variant="error">{error}</Alert></div> : null}
      <Field id="rt-kind" label={t("ratingKind")}>
        <Select value={kind} onChange={(e) => setKind(e.target.value as "inherent" | "residual")} data-testid="rate-kind">
          <option value="inherent">{t("inherent")}</option>
          <option value="residual" disabled={!residualAllowed}>{t("residual")}</option>
        </Select>
      </Field>
      <Field id="rt-li" label={t("likelihood")}>
        <Select value={String(li)} onChange={(e) => setLi(Number(e.target.value))} data-testid="rate-likelihood">
          {defn.likelihood.map((x) => (
            <option key={x.value} value={x.value}>{x.value} · {localized(x.label, locale)}</option>
          ))}
        </Select>
      </Field>
      <Field id="rt-im" label={t("impact")}>
        <Select value={String(im)} onChange={(e) => setIm(Number(e.target.value))} data-testid="rate-impact">
          {defn.impact.map((x) => (
            <option key={x.value} value={x.value}>{x.value} · {localized(x.label, locale)}</option>
          ))}
        </Select>
      </Field>
      <p className="text-sm sm:col-span-3" data-testid="rate-preview" aria-live="polite">
        {t("matrixLevel")} <LevelBadge level={preview} />
      </p>
      <div className="sm:col-span-3">
        <Field id="rt-rationale" label={t("rationale")} error={fields.rationale}>
          <Textarea value={rationale} onChange={(e) => setRationale(e.target.value)} maxLength={2000} data-testid="rate-rationale" />
        </Field>
      </div>
      <Button type="submit" className="self-start" disabled={busy !== null || !rationale.trim()} data-testid="rate-submit">
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("saveRating")}
      </Button>
    </form>
  );
}

function MoveRisk({ risk, auditId }: AuditRisksProps & { risk: RiskDetail }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { busy, error, run } = useAction();
  // Nothing before the first rating: the API refuses every status for an unrated risk.
  const targets = risk.inherent ? RISK_TRANSITIONS[risk.status] : [];
  const [to, setTo] = useState<RiskStatus | "">(targets[0] ?? "");
  const [note, setNote] = useState("");
  if (targets.length === 0) return null;
  return (
    <form
      className="flex flex-col gap-2 rounded-md border p-3"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        if (!to) return;
        void run("move", () =>
          apiFetch(`/audits/${auditId}/risks/${risk.id}/status`, {
            method: "POST",
            locale,
            body: { version: risk.version, status: to, note: note.trim() || null },
          }),
        );
      }}
    >
      <h3 className="font-medium">{t("changeStatus")}</h3>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <div className="grid gap-2 sm:grid-cols-2">
        <Field id="mv-to" label={t("newStatus")}>
          <Select value={to} onChange={(e) => setTo(e.target.value as RiskStatus)} data-testid="risk-move-to">
            {targets.map((s) => (
              <option key={s} value={s}>{tk(t, `statuses.${s}`)}</option>
            ))}
          </Select>
        </Field>
        <Field id="mv-note" label={to === "CLOSED" ? t("closedReason") : t("note")}>
          <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} data-testid="risk-move-note" />
        </Field>
      </div>
      <Button type="submit" variant="outline" className="self-start" disabled={busy !== null} data-testid="risk-move">
        {t("applyStatus")}
      </Button>
    </form>
  );
}

function AddSource({ risk, auditId, suggestions }: AuditRisksProps & { risk: RiskDetail }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const { busy, error, run } = useAction();
  const [pick, setPick] = useState("");
  const [note, setNote] = useState("");
  const options = useMemo(() => suggestions.map((s) => ({ key: `${s.kind}:${s.source_id}`, s })), [suggestions]);
  return (
    <section className="flex flex-col gap-2 rounded-md border p-3" aria-labelledby="sugg-title">
      <h3 id="sugg-title" className="font-medium">{t("linkSource")}</h3>
      <p className="text-xs text-muted-foreground">{t("suggestionsHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {options.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noSuggestions")}</p>
      ) : (
        <div className="grid gap-2 sm:grid-cols-2">
          <Field id="src-pick" label={t("suggestion")}>
            <Select value={pick} onChange={(e) => setPick(e.target.value)} data-testid="source-pick">
              <option value="">—</option>
              {options.map(({ key, s }) => (
                <option key={key} value={key}>
                  {tk(t, `sourceKinds.${s.kind}`)} · {s.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="src-note" label={t("note")}>
            <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
          </Field>
          <Button
            type="button"
            variant="outline"
            className="self-start"
            disabled={busy !== null || !pick}
            data-testid="source-add"
            onClick={() => {
              const [kind, sourceId] = pick.split(":");
              void run("link", async () => {
                await apiFetch(`/audits/${auditId}/risks/${risk.id}/sources`, {
                  method: "POST",
                  locale,
                  body: { kind, source_id: sourceId, note: note.trim() || null },
                });
                setPick("");
                setNote("");
              });
            }}
          >
            {t("addSource")}
          </Button>
        </div>
      )}
    </section>
  );
}

function Acceptances({ risk, auditId, defn, canApprove, canRespond, clientView, meId }: AuditRisksProps & { risk: RiskDetail; defn: MethodologyDefinition }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [justification, setJustification] = useState("");
  const [reviewUntil, setReviewUntil] = useState("");
  const [note, setNote] = useState("");
  const level = effectiveLevel(risk);
  const isOwner = risk.owner?.id === meId;
  const canAsk = clientView && canRespond && isOwner && !risk.pending_acceptance && ACCEPTABLE_FROM.includes(risk.status) && level !== null;
  const pending = risk.pending_acceptance;
  return (
    <section className="flex flex-col gap-2" aria-labelledby="acc-title">
      <h3 id="acc-title" className="font-medium">{t("acceptance")}</h3>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {risk.acceptances.length > 0 ? (
        <ul className="flex flex-col gap-1 text-sm" data-testid="risk-acceptances">
          {risk.acceptances.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center gap-2">
              <Badge variant={a.status === "APPROVED" ? "success" : a.status === "PENDING" ? "warning" : "neutral"}>
                {tk(t, `acceptanceStatuses.${a.status}`)}
              </Badge>
              <LevelBadge level={a.level} />
              <span className="break-words">{a.justification}</span>
              <span className="text-xs text-muted-foreground">
                {a.requested_by?.full_name} · {format.dateTime(new Date(a.requested_at), { dateStyle: "medium" })}
                {a.decided_by ? <> · {t("decidedBy", { name: a.decided_by.full_name })}</> : null}
                {a.requires_approval ? null : <> · {t("withinThreshold")}</>}
              </span>
              {a.decision_note ? <span className="text-xs">— {a.decision_note}</span> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted-foreground">{t("noAcceptance")}</p>
      )}
      {canAsk ? (
        <form
          className="flex flex-col gap-2 rounded-md border p-3"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            void run("ask", async () => {
              await apiFetch(`/audits/${auditId}/risks/${risk.id}/acceptance`, {
                method: "POST",
                locale,
                body: { version: risk.version, justification: justification.trim(), review_until: reviewUntil || null },
              });
              setJustification("");
            });
          }}
        >
          <p className="text-xs text-muted-foreground">
            {level && needsApproval(defn, level) ? t("acceptNeedsReviewer") : t("acceptWithinThreshold")}
          </p>
          <Field id="acc-just" label={t("justification")}>
            <Textarea value={justification} onChange={(e) => setJustification(e.target.value)} maxLength={4000} data-testid="accept-justification" />
          </Field>
          <Field id="acc-until" label={t("reviewUntil")}>
            <Input type="date" value={reviewUntil} onChange={(e) => setReviewUntil(e.target.value)} />
          </Field>
          <Button type="submit" className="self-start" disabled={busy !== null || !justification.trim()} data-testid="accept-request">
            {t("requestAcceptance")}
          </Button>
        </form>
      ) : null}
      {pending && canApprove && !clientView ? (
        <div className="flex flex-col gap-2 rounded-md border p-3" data-testid="accept-decision">
          <p className="text-sm">{t("decisionHelp")}</p>
          <Field id="acc-note" label={t("decisionNote")}>
            <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} data-testid="accept-note" />
          </Field>
          <div className="flex gap-2">
            {(["approve", "reject"] as const).map((d) => (
              <Button
                key={d}
                variant={d === "approve" ? "default" : "outline"}
                disabled={busy !== null}
                data-testid={`accept-${d}`}
                onClick={() =>
                  void run(d, () =>
                    apiFetch(`/audits/${auditId}/risks/${risk.id}/acceptance/decision`, {
                      method: "POST",
                      locale,
                      body: { decision: d, note: note.trim() || null },
                    }),
                  )
                }
              >
                {tk(t, `decisions.${d}`)}
              </Button>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}

function Updates({ risk, auditId, canManage, canRespond, clientView, meId }: AuditRisksProps & { risk: RiskDetail }) {
  const t = useTranslations("Risks");
  const locale = useLocale() as Loc;
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const isOwner = risk.owner?.id === meId;
  const [kind, setKind] = useState<"comment" | "treatment_proposal" | "progress">("comment");
  const [body, setBody] = useState("");
  const [proposed, setProposed] = useState<Treatment | "">("");
  const [proposedDue, setProposedDue] = useState("");
  const [reviewNote, setReviewNote] = useState("");
  return (
    <section className="flex flex-col gap-2" aria-labelledby="upd-title">
      <h3 id="upd-title" className="font-medium">{t("updates")}</h3>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {risk.updates.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noUpdates")}</p>
      ) : (
        <ul className="flex flex-col gap-2 text-sm" data-testid="risk-updates">
          {risk.updates.map((u) => (
            <li key={u.id} className="rounded-md border p-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>{tk(t, `updateKinds.${u.kind}`)}</Badge>
                <Badge variant={u.status === "APPLIED" ? "success" : u.status === "OPEN" ? "warning" : "neutral"}>
                  {tk(t, `updateStatuses.${u.status}`)}
                </Badge>
                <span className="text-xs text-muted-foreground">
                  {u.author?.full_name} · {format.dateTime(new Date(u.created_at), { dateStyle: "medium", timeStyle: "short" })}
                </span>
              </div>
              <p className="mt-1 whitespace-pre-wrap break-words">{u.body}</p>
              {u.proposed_treatment || u.proposed_due_date ? (
                <p className="text-xs text-muted-foreground">
                  {u.proposed_treatment ? <>{t("treatment")}: {tk(t, `treatments.${u.proposed_treatment}`)} </> : null}
                  {u.proposed_due_date ? <>· {t("dueDate")}: {u.proposed_due_date}</> : null}
                </p>
              ) : null}
              {u.review_note ? <p className="text-xs">— {u.review_note}</p> : null}
              {!clientView && canManage && u.status === "OPEN" && risk.status !== "CLOSED" ? (
                <div className="mt-2 flex flex-wrap items-end gap-2">
                  <Field id={`rv-${u.id}`} label={t("reviewNote")}>
                    <Input value={reviewNote} onChange={(e) => setReviewNote(e.target.value)} maxLength={2000} />
                  </Field>
                  {(["apply", "decline"] as const).map((d) => (
                    <Button
                      key={d}
                      size="sm"
                      variant={d === "apply" ? "default" : "outline"}
                      disabled={busy !== null}
                      data-testid={`update-${d}`}
                      onClick={() =>
                        void run(d, () =>
                          apiFetch(`/audits/${auditId}/risks/${risk.id}/updates/${u.id}/review`, {
                            method: "POST",
                            locale,
                            body: { version: risk.version, decision: d, note: reviewNote.trim() || null },
                          }),
                        )
                      }
                    >
                      {tk(t, `reviewDecisions.${d}`)}
                    </Button>
                  ))}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {clientView && canRespond && risk.status !== "CLOSED" ? (
        <form
          className="grid gap-2 rounded-md border p-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            void run("post", async () => {
              await apiFetch(`/audits/${auditId}/risks/${risk.id}/updates`, {
                method: "POST",
                locale,
                body: {
                  kind,
                  body: body.trim(),
                  proposed_treatment: kind === "treatment_proposal" ? proposed || null : null,
                  proposed_due_date: kind === "comment" ? null : proposedDue || null,
                },
              });
              setBody("");
            });
          }}
        >
          <p className="text-xs text-muted-foreground sm:col-span-2">{isOwner ? t("ownerHelpClient") : t("commentHelpClient")}</p>
          <Field id="up-kind" label={t("updateKind")}>
            <Select value={kind} onChange={(e) => setKind(e.target.value as typeof kind)} data-testid="update-kind">
              <option value="comment">{t("updateKinds.comment")}</option>
              {isOwner ? <option value="treatment_proposal">{t("updateKinds.treatment_proposal")}</option> : null}
              {isOwner ? <option value="progress">{t("updateKinds.progress")}</option> : null}
            </Select>
          </Field>
          {kind === "treatment_proposal" ? (
            <Field id="up-treat" label={t("treatment")}>
              <Select value={proposed} onChange={(e) => setProposed(e.target.value as Treatment | "")} data-testid="update-treatment">
                <option value="">—</option>
                {TREATMENTS.map((x) => (
                  <option key={x} value={x}>{tk(t, `treatments.${x}`)}</option>
                ))}
              </Select>
            </Field>
          ) : null}
          <div className="sm:col-span-2">
            <Field id="up-body" label={t("message")}>
              <Textarea value={body} onChange={(e) => setBody(e.target.value)} maxLength={4000} data-testid="update-body" />
            </Field>
          </div>
          {kind !== "comment" ? (
            <Field id="up-due" label={t("dueDate")}>
              <Input type="date" value={proposedDue} onChange={(e) => setProposedDue(e.target.value)} />
            </Field>
          ) : null}
          <Button type="submit" className="self-start sm:col-span-2" disabled={busy !== null || !body.trim()} data-testid="update-submit">
            {t("send")}
          </Button>
        </form>
      ) : null}
    </section>
  );
}

function Ratings({ risk }: { risk: RiskDetail }) {
  const t = useTranslations("Risks");
  const format = useFormatter();
  return (
    <section className="flex flex-col gap-2" aria-labelledby="rat-title">
      <h3 id="rat-title" className="font-medium">{t("ratingHistory")}</h3>
      <ul className="flex flex-col gap-1 text-sm" data-testid="risk-ratings">
        {risk.ratings.map((r, i) => (
          <li key={i} className="flex flex-wrap items-center gap-2">
            <Badge>{r.kind === "inherent" ? t("inherent") : t("residual")}</Badge>
            <RatingText rating={r} />
            <span className="break-words">{r.rationale}</span>
            <span className="text-xs text-muted-foreground">
              {r.rated_by?.full_name} · {format.dateTime(new Date(r.created_at), { dateStyle: "medium", timeStyle: "short" })}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function History({ entries, title }: { entries: HistoryEntry[]; title: string }) {
  const t = useTranslations("Risks");
  const format = useFormatter();
  return (
    <details className="rounded-md border p-3">
      <summary className="cursor-pointer text-sm font-medium">{title}</summary>
      <ol className="mt-2 flex flex-col gap-1 text-xs" data-testid="risk-history">
        {entries.map((h) => (
          <li key={h.id}>
            <span className="text-muted-foreground">
              {format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}
            </span>{" "}
            · {h.actor?.full_name ?? t("system")} · <span className="font-mono">{h.action}</span>
            {h.to_status ? <> → {h.to_status}</> : null}
            {h.note ? <> — {h.note}</> : null}
          </li>
        ))}
      </ol>
    </details>
  );
}
