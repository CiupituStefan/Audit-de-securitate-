import { useFormatter, useTranslations } from "next-intl";
import { earlierFiles, filesState, type StoredFiles } from "@/lib/stored-files";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const TONE = { problems: "error", late: "warning", waiting: "info", empty: "info", fine: "success" } as const;

/** Sprint 23: whether the stored files are still what they were, and which keys they need. */
export function StoredFilesView({ data }: { data: StoredFiles }) {
  const t = useTranslations("StoredFiles");
  const format = useFormatter();
  const when = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : t("never"));
  const state = filesState(data);
  const wrong = data.problems.reduce((n, p) => n + p.count, 0);
  const earlier = earlierFiles(data);
  const numbers: [string, string][] = [
    [t("total"), format.number(data.total)],
    [t("neverChecked"), format.number(data.never_checked)],
    [t("late", { days: data.days }), format.number(data.late)],
    [t("oldest"), when(data.oldest_check_at)],
    [t("last"), when(data.last_check_at)],
  ];
  return (
    <div className="flex flex-col gap-6">
      <Alert variant={TONE[state]} data-testid="files-state" data-state={state}>
        {t(`states.${state}`, { count: state === "problems" ? wrong : state === "late" ? data.late : data.never_checked, days: data.days })}
      </Alert>
      {data.problems.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("problems")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <ul className="flex flex-col divide-y" data-testid="file-problems">
              {data.problems.map((p) => (
                <li key={`${p.source}-${p.result}`} className="flex flex-col gap-0.5 py-2">
                  <span className="font-medium">
                    {t(`kinds.${p.source}`)}: {t(`results.${p.result}`, { count: p.count })}
                  </span>
                  <span className="text-muted-foreground">{t("since", { when: when(p.since) })}</span>
                </li>
              ))}
            </ul>
            <p>{t("problemsHelp")}</p>
          </CardContent>
        </Card>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("check")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[auto_1fr]" data-testid="file-numbers">
            {numbers.map(([label, value]) => (
              <div key={label} className="contents">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="font-medium tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>
          <p>{t("checkHelp", { days: data.days })}</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("keys")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <div className="overflow-x-auto">
            <table className="w-full max-w-md" data-testid="file-keys">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th scope="col" className="py-2 pr-4 font-medium">{t("keyName")}</th>
                  <th scope="col" className="py-2 font-medium">{t("keyFiles")}</th>
                </tr>
              </thead>
              <tbody>
                {data.keys.map((k) => (
                  <tr key={k.name} className="border-b last:border-0">
                    <td className="py-2 pr-4">
                      <span className="font-mono">{k.name}</span> {k.current ? <Badge variant="info">{t("current")}</Badge> : null}
                    </td>
                    <td className="py-2 tabular-nums">{format.number(k.files)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p>{earlier > 0 ? t("keysEarlier", { count: earlier }) : t("keysHelp")}</p>
        </CardContent>
      </Card>
    </div>
  );
}
