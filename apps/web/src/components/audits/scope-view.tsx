import { useTranslations } from "next-intl";
import type { ScopeFramework } from "@/lib/compliance";
import { SCOPE_LIST_FIELDS, type ScopeVersion } from "@/lib/types";
import { Alert } from "@/components/ui/alert";

/** A scope names the framework, not the list it will be assessed with. */
export function useFrameworkName(available: ScopeFramework[]) {
  const t = useTranslations("Frameworks");
  return (key: string) => (t.has(key as never) ? t(key as never) : (available.find((f) => f.key === key)?.name ?? key));
}

/** Frameworks nobody can assess in this audit: said to whoever submits or approves. */
export function WithoutList({ chosen, available }: { chosen: string[]; available: ScopeFramework[] }) {
  const t = useTranslations("Compliance");
  const name = useFrameworkName(available);
  const names = available.filter((f) => !f.has_list && chosen.includes(f.key)).map((f) => name(f.key));
  if (names.length === 0) return null;
  return (
    <Alert variant="warning" data-testid="frameworks-without-list">
      {t("scopeWithoutList", { frameworks: names.join(", ") })}
    </Alert>
  );
}

/** Read-only rendering of one scope version. */
export function ScopeView({ version, available, warn = false }: { version: ScopeVersion; available: ScopeFramework[]; warn?: boolean }) {
  const t = useTranslations("Scope");
  const name = useFrameworkName(available);
  const text = (v: string | null) => (v ? <p className="whitespace-pre-line">{v}</p> : <p className="text-muted-foreground">—</p>);
  return (
    <div className="flex flex-col gap-4">
    {warn ? <WithoutList chosen={version.frameworks} available={available} /> : null}
    <dl className="grid gap-x-8 gap-y-4 text-sm md:grid-cols-2">
      <div className="flex flex-col gap-1 md:col-span-2">
        <dt className="font-medium">{t("fields.objectives")}</dt>
        <dd>{text(version.objectives)}</dd>
      </div>
      {SCOPE_LIST_FIELDS.map((field) => (
        <div key={field} className="flex min-w-0 flex-col gap-1">
          <dt className="font-medium">{t(`fields.${field}`)}</dt>
          <dd>
            {version[field].length === 0 ? (
              <p className="text-muted-foreground">—</p>
            ) : (
              <ul className="flex flex-col gap-0.5">
                {version[field].map((item) => (
                  <li key={item} className={field === "networks" || field === "domains" ? "font-mono text-xs break-all" : "break-words"}>
                    {item}
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </div>
      ))}
      <div className="flex flex-col gap-1">
        <dt className="font-medium">{t("fields.frameworks")}</dt>
        <dd>{version.frameworks.length ? version.frameworks.map(name).join(", ") : <span className="text-muted-foreground">—</span>}</dd>
      </div>
      <div className="flex flex-col gap-1">
        <dt className="font-medium">{t("fields.methodology")}</dt>
        <dd>{text(version.methodology)}</dd>
      </div>
      <div className="flex flex-col gap-1 md:col-span-2">
        <dt className="font-medium">{t("fields.limitations")}</dt>
        <dd>{text(version.limitations)}</dd>
      </div>
      {version.change_summary ? (
        <div className="flex flex-col gap-1 md:col-span-2">
          <dt className="font-medium">{t("fields.change_summary")}</dt>
          <dd>{text(version.change_summary)}</dd>
        </div>
      ) : null}
    </dl>
    </div>
  );
}
