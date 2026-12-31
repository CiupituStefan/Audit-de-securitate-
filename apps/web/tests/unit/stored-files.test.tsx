import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import { earlierFiles, FILE_KINDS, FILE_PROBLEMS, filesState, type StoredFiles } from "@/lib/stored-files";
import { StoredFilesView } from "@/components/admin/stored-files";

const files = (over: Partial<StoredFiles> = {}): StoredFiles => ({
  total: 1200,
  never_checked: 0,
  late: 0,
  days: 30,
  oldest_check_at: "2026-12-03T01:19:00Z",
  last_check_at: "2026-12-30T01:19:00Z",
  keys: [{ name: "k2", files: 1200, current: true }],
  problems: [],
  ...over,
});
const PROBLEM = { source: "report_pdf", result: "damaged", count: 2, since: "2026-12-30T01:19:00Z" } as const;

const show = (data: StoredFiles, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      <StoredFilesView data={data} />
    </NextIntlClientProvider>,
  );

describe("Sprint 23 — stored files", () => {
  it("says the most important thing first", () => {
    expect(filesState(files())).toBe("fine");
    expect(filesState(files({ never_checked: 5 }))).toBe("waiting");
    expect(filesState(files({ total: 0 }))).toBe("empty");
    expect(filesState(files({ late: 1, never_checked: 5 }))).toBe("late");
    expect(filesState(files({ late: 1, problems: [PROBLEM] }))).toBe("problems");
  });

  it("does not say all is well about files nobody looked at", () => {
    const html = show(files({ never_checked: 3 }));
    expect(html).toContain("3 files wait for the first check");
    expect(html).not.toContain("found whole");
    expect(show(files())).toContain("found whole");
  });

  it("shows the problems by kind, and that nothing repairs itself", () => {
    const html = show(files({ problems: [PROBLEM, { ...PROBLEM, source: "operation_files", result: "missing", count: 1 }] }));
    expect(html).toContain('data-state="problems"');
    expect(html).toContain("3 files have a problem");
    expect(html).toContain("Reports (PDF): 2 damaged files");
    expect(html).toContain("one file is missing");
    expect(html).toContain("Nothing is repaired or deleted by itself");
    expect(show(files())).not.toContain("file-problems");
  });

  it("warns against removing an earlier key while files were seen with it", () => {
    const two = files({ keys: [{ name: "k2", files: 1000, current: true }, { name: "k1", files: 200, current: false }] });
    expect(earlierFiles(two)).toBe(200);
    expect(show(two)).toContain("200 files still had an earlier key");
    expect(show(files())).not.toContain("earlier key at the last check");
  });

  it.each(["en", "ro"] as const)("has a text for every kind, result and state (%s)", (locale) => {
    const m = (locale === "en" ? en : ro).StoredFiles;
    expect(Object.keys(m.kinds).sort()).toEqual([...FILE_KINDS].sort());
    expect(Object.keys(m.results).sort()).toEqual([...FILE_PROBLEMS].sort());
    const all = FILE_KINDS.flatMap((source) => FILE_PROBLEMS.map((result) => ({ ...PROBLEM, source, result, count: 21 })));
    for (const data of [files({ problems: all }), files({ late: 21 }), files({ never_checked: 21 }), files({ total: 0, last_check_at: null })]) {
      expect(show(data, locale)).not.toContain("StoredFiles.");
    }
  });

  it("knows the kinds the API knows", async () => {
    const { readFileSync } = await import("node:fs");
    const api = readFileSync("../api/app/services/stored_files/sources.py", "utf8");
    for (const kind of FILE_KINDS) expect(api).toContain(`"${kind}"`);
  });
});
