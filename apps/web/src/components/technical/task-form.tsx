"use client";

import { useLocale, useTranslations } from "next-intl";
import { useMemo, useState } from "react";
import { Loader2, ShieldCheck, ShieldX } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { Agent, Eligibility, ExecutionLocation, Profile } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { tx } from "@/lib/technical";

interface AssetOption {
  id: string;
  label: string;
}

/**
 * Request form for a technical task. It only chooses among platform-defined profiles,
 * authorized assets and registered agents: there is no free-form command, port or
 * argument. The API re-runs the full authorization gate on submit.
 */
export function TaskForm({ auditId, profiles, assets, agents }: { auditId: string; profiles: Profile[]; assets: AssetOption[]; agents: Agent[] }) {
  const t = useTranslations("Technical");
  const locale = useLocale();
  const router = useRouter();
  const usable = profiles.filter((p) => p.enabled);
  const [profileKey, setProfileKey] = useState(usable[0]?.key ?? "");
  const profile = usable.find((p) => p.key === profileKey);
  const locations = profile?.locations ?? [];
  const [location, setLocation] = useState<ExecutionLocation>(locations[0] ?? "cloud");
  const effectiveLocation: ExecutionLocation = locations.includes(location) ? location : (locations[0] ?? "cloud");
  const [assetId, setAssetId] = useState("");
  const [network, setNetwork] = useState("");
  const [agentId, setAgentId] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [eligibility, setEligibility] = useState<Eligibility | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [created, setCreated] = useState(false);
  const activeAgents = useMemo(() => agents.filter((a) => a.status === "active" && a.allowed_profiles.includes(profileKey)), [agents, profileKey]);

  const target = () => ({
    profile_key: profileKey,
    location: effectiveLocation,
    ...(profile?.network_target ? { target_network: network.trim() || undefined } : { asset_id: assetId || undefined }),
    ...(effectiveLocation === "agent" ? { agent_id: agentId || undefined } : {}),
  });

  const reset = () => {
    setEligibility(null);
    setCreated(false);
    setError(null);
  };

  async function check() {
    setBusy(true);
    setError(null);
    try {
      const q = new URLSearchParams(Object.entries(target()).filter(([, v]) => v !== undefined) as [string, string][]);
      setEligibility(await apiFetch<Eligibility>(`/audits/${auditId}/technical/eligibility?${q}`, { locale }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("loadError"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="flex flex-col gap-4"
      data-testid="task-form"
      onSubmit={async (e) => {
        e.preventDefault();
        const missing: Record<string, string> = {};
        if (!profile?.network_target && !assetId) missing.asset = t("required");
        if (profile?.network_target && !network.trim()) missing.network = t("required");
        if (effectiveLocation === "agent" && !agentId) missing.agent = t("required");
        setFields(missing);
        if (Object.keys(missing).length > 0 || !confirm) return;
        setBusy(true);
        setError(null);
        try {
          await apiFetch(`/audits/${auditId}/technical/tasks`, { method: "POST", locale, body: { ...target(), confirm: true } });
          setCreated(true);
          setConfirm(false);
          setEligibility(null);
          router.refresh();
        } catch (err) {
          setError(err instanceof ApiError ? err.message : t("loadError"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="task-profile" label={t("profile")}>
          <Select value={profileKey} onChange={(e) => { setProfileKey(e.target.value); reset(); }}>
            {usable.map((p) => (
              <option key={p.key} value={p.key}>
                {tx(t, `profileName.${p.key}`)} (v{p.version})
              </option>
            ))}
          </Select>
        </Field>
        <Field id="task-location" label={t("location")}>
          <Select value={effectiveLocation} onChange={(e) => { setLocation(e.target.value as ExecutionLocation); reset(); }}>
            {locations.map((l) => (
              <option key={l} value={l}>
                {tx(t, `locationName.${l}`)}
              </option>
            ))}
          </Select>
        </Field>
        {profile?.network_target ? (
          <Field id="task-network" label={t("network")} help={t("networkHelp")} error={fields.network}>
            <Input value={network} maxLength={64} placeholder="10.0.0.0/24" onChange={(e) => { setNetwork(e.target.value); reset(); }} />
          </Field>
        ) : (
          <Field id="task-asset" label={t("asset")} error={fields.asset}>
            <Select value={assetId} onChange={(e) => { setAssetId(e.target.value); reset(); }}>
              <option value="">{t("selectAsset")}</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        {effectiveLocation === "agent" ? (
          <Field id="task-agent" label={t("agent")} error={fields.agent}>
            <Select value={agentId} onChange={(e) => { setAgentId(e.target.value); reset(); }}>
              <option value="">{t("selectAgent")}</option>
              {activeAgents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} {a.online ? `(${t("online")})` : `(${t("offline")})`}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}
      </div>
      {profile ? (
        <p className="text-xs text-muted-foreground">
          {t("operations")}: {profile.operations.join(", ")} · {t("impactLabel")}: {tx(t, `impact.${profile.impact}`)}
          {profile.requires_additional_approval ? ` · ${t("extraApproval")}` : ""}
        </p>
      ) : null}

      <div>
        <Button type="button" variant="outline" size="sm" disabled={busy || !profile} onClick={check}>
          {t("checkEligibility")}
        </Button>
      </div>
      {eligibility ? (
        eligibility.allowed ? (
          <Alert variant="success" data-testid="eligibility">
            <ShieldCheck aria-hidden />
            <span>{t("eligible")}</span>
          </Alert>
        ) : (
          <Alert variant="error" data-testid="eligibility">
            <ShieldX aria-hidden />
            <div>
              <p>{t("notEligible")}</p>
              <ul className="mt-1 list-disc pl-5">
                {eligibility.checks.filter((c) => !c.passed).map((c) => (
                  <li key={c.code}>{tx(t, `checks.${c.code}`, c.code)}</li>
                ))}
              </ul>
            </div>
          </Alert>
        )
      ) : null}

      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-1" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
        <span>{t("confirmLabel")}</span>
      </label>
      {error ? (
        <Alert variant="error" data-testid="task-error">
          {error}
        </Alert>
      ) : null}
      {created ? <Alert variant="success">{t("taskCreated")}</Alert> : null}
      <div>
        <Button type="submit" disabled={busy || !confirm || !profile}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("createTask")}
        </Button>
      </div>
    </form>
  );
}
