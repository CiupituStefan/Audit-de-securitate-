import { useTranslations } from "next-intl";
import { SCOPE_LIST_FIELDS, type ScopeVersion } from "@/lib/types";

/** Read-only rendering of one scope version. */
export function ScopeView({ version }: { version: ScopeVersion }) {
  const t = useTranslations("Scope");
  const tf = useTranslations("Frameworks");
  const text = (v: string | null) => (v ? <p className="whitespace-pre-line">{v}</p> : <p className="text-muted-foreground">—</p>);
  return (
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
        <dd>{version.frameworks.length ? version.frameworks.map((f) => tf(f)).join(", ") : <span className="text-muted-foreground">—</span>}</dd>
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
  );
}
