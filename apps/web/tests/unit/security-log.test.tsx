import { createFormatter, createTranslator, NextIntlClientProvider } from "next-intl";
import type { ReactNode } from "react";
import { prerenderToNodeStream } from "react-dom/static";
import { text } from "node:stream/consumers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiDownload } from "@/lib/api";
import { dayStart, detailLines, fileRequest, LOG_ACTORS, LOG_CATEGORIES, LOG_OUTCOMES, logMemberships, PAGE_SIZE, readFilter, recordHref, today, toApi, toSearch, type LogEvent } from "@/lib/security-log";
import type { Membership } from "@/lib/types";
import { NOTIFICATION_KINDS } from "@/lib/types";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";

vi.mock("@/i18n/navigation", () => ({ Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a> }));
vi.mock("next-intl/server", () => ({
  getTranslations: async (namespace: "SecurityLog") => createTranslator({ locale: "ro", messages: ro, namespace }),
  getFormatter: async () => createFormatter({ locale: "ro", timeZone: "Europe/Bucharest" }),
}));

const { EventList } = await import("@/components/security-log/event-list");
const { LogView } = await import("@/components/security-log/log-view");
const { LogFile } = await import("@/components/security-log/log-file");

const AUDIT = "8d1f3a52-0c77-4f0e-8a44-5b6c7d8e9f00";
const ID = "3f0c1b8e-6a51-4d6f-9d0e-0b8a2f1c7d11";
const member = (role: Membership["role"], organization_kind: Membership["organization_kind"]): Membership => ({ organization_id: ID, organization_name: "Org", organization_kind, role });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("the search of the log", () => {
  it("keeps what makes sense and leaves out the rest", () => {
    const sp = { from: "2026-02-30", to: "2026-03-01", category: "files", outcome: "maybe", person: ID, audit: "1 or 1=1", before: "-4", other: "x" };
    expect(readFilter(sp)).toEqual({ to: "2026-03-01", category: "files", person: ID });
    expect(readFilter({ before: ["120", "7"], outcome: "denied" })).toEqual({ before: "120", outcome: "denied" });
    expect(readFilter({})).toEqual({});
  });

  it("includes the last day whole, in Romanian time, in winter and in summer", () => {
    expect(toApi({ from: "2026-01-10", to: "2026-01-10" })).toEqual({ since: "2026-01-10T00:00:00+02:00", until: "2026-01-11T00:00:00+02:00" });
    expect(toApi({ from: "2026-07-01", to: "2026-07-31" })).toEqual({ since: "2026-07-01T00:00:00+03:00", until: "2026-08-01T00:00:00+03:00" });
    // The day on which the clocks change has 23 hours.
    expect(Date.parse(dayStart("2026-03-29", 1)!) - Date.parse(dayStart("2026-03-29")!)).toBe(23 * 3_600_000);
    expect(dayStart("2026-13-01")).toBeNull();
    expect(today(new Date("2026-06-30T22:30:00Z"))).toBe("2026-07-01");
  });

  it("goes to older events with the same search and forgets the place when it changes", () => {
    const filter = readFilter({ outcome: "failure", person: ID });
    expect(toSearch({ org: "o" }, filter, { before: "41" })).toBe(`org=o&outcome=failure&person=${ID}&before=41`);
    expect(toSearch({ org: "o" }, {})).toBe("org=o");
    expect(toApi({ ...filter, before: "41" })).toEqual({ outcome: "failure", person_id: ID, before_id: "41" });
  });
});

describe("who sees the page and where a line leads", () => {
  it("is offered to those who may read the log", () => {
    const all = [member("org_admin", "provider"), member("lead_auditor", "provider"), member("auditor", "provider"), member("viewer", "client"), member("client_user", "client"), member("client_admin", "client")];
    expect(logMemberships(all).map((m) => m.role)).toEqual(["org_admin", "lead_auditor", "client_admin"]);
  });

  it("links only records with a page the reader has", () => {
    expect(recordHref({ target_type: "asset", target_id: ID, target_name: "Server" }, "o1")).toBe(`/app/assets/${ID}?org=o1`);
    expect(recordHref({ target_type: "asset", target_id: ID, target_name: "Server" }, null)).toBeNull();
    expect(recordHref({ target_type: "asset", target_id: ID, target_name: null }, "o1")).toBeNull();
    expect(recordHref({ target_type: "user", target_id: ID, target_name: "Ana" }, "o1")).toBeNull();
  });

  it("writes details as lines", () => {
    expect(detailLines({ role: { from: "viewer", to: "client_admin" }, ids: [1, 2], empty: null, nested: { a: 1, b: [] } })).toEqual([
      ["role", "viewer → client_admin"],
      ["ids", "1, 2"],
      ["empty", "—"],
      ["nested", "a: 1; b: "],
    ]);
  });
});

describe("the words", () => {
  it("exist for every category, result, actor and notice, in both languages", () => {
    for (const m of [ro, en]) {
      expect(Object.keys(m.SecurityLog.categories).sort()).toEqual([...LOG_CATEGORIES].sort());
      expect(Object.keys(m.SecurityLog.outcomes).sort()).toEqual([...LOG_OUTCOMES].sort());
      expect(["person", ...Object.keys(m.SecurityLog.actors)].sort()).toEqual([...LOG_ACTORS].sort());
      const kinds = Object.values(m).flatMap((s) => (typeof s === "object" && "kinds" in s && "many_downloads" in (s.kinds as object) ? [s.kinds as Record<string, string>] : []));
      expect(kinds).toHaveLength(1);
      expect(NOTIFICATION_KINDS.filter((k) => !kinds[0][k])).toEqual([]);
    }
  });
});

const event = (over: Partial<LogEvent> = {}): LogEvent => ({
  id: 41,
  occurred_at: "2026-12-30T10:00:00Z",
  category: "files",
  action: "report.download",
  what: "A descărcat un raport",
  outcome: "success",
  actor_kind: "person",
  actor_name: "<b>Lia</b>",
  actor_email: null,
  actor_organization: "Firma",
  organization: null,
  target_type: "asset",
  target_id: ID,
  target_name: "Server <1>",
  audit_id: AUDIT,
  audit_reference: "AUD-1",
  ip_address: null,
  browser: null,
  details: { reason: "<script>x</script>" },
  ...over,
});
/** Waits for the server components inside, as the page does. */
const wrap = async (node: ReactNode) => {
  const { prelude } = await prerenderToNodeStream(
    <NextIntlClientProvider locale="ro" messages={ro} timeZone="Europe/Bucharest">
      {node}
    </NextIntlClientProvider>,
  );
  return (await text(prelude)).replaceAll("<!-- -->", "");
};

describe("the list", () => {
  it("shows the server's words as text, who it was and the way to the record", async () => {
    const html = await wrap(await EventList({ events: [event()], clientId: "o1" }));
    expect(html).toContain("A descărcat un raport");
    expect(html).toContain("&lt;b&gt;Lia&lt;/b&gt;");
    expect(html).toContain("&lt;script&gt;x&lt;/script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain(`href="/app/assets/${ID}?org=o1"`);
    expect(html).toContain(`href="/app/audits/${AUDIT}"`);
    expect(html).toContain("Firma");
  });

  it("shows the name of that moment, and today's beside it when it is another", async () => {
    const html = await wrap(await EventList({ events: [event({ actor_name: "Ana Marin", actor_name_now: "Dan <Lupu>", target_name: "Ion A", target_name_now: "Ion B" })] }));
    expect(html).toContain("Ana Marin");
    expect(html).toContain("astăzi Dan &lt;Lupu&gt;");
    expect(html).toContain("astăzi Ion B");
    expect(html).not.toContain(ro.SecurityLog.nameUnsure);
    expect(await wrap(await EventList({ events: [event({ actor_name_unsure: true })] }))).toContain(ro.SecurityLog.nameUnsure);
  });

  it("names nobody where the server names nobody, and links nothing for the platform", async () => {
    const html = await wrap(await EventList({ events: [event({ actor_kind: "platform_admin", actor_name: null, organization: { id: ID, name: "Client SRL" } })], platform: true }));
    expect(html).toContain(ro.SecurityLog.actors.platform_admin);
    expect(html).toContain("Client SRL");
    expect(html).not.toContain("href=");
  });

  const view = async (count: number, filter = {}) =>
    wrap(await LogView({ path: "/app/security-log", base: { org: "o" }, filter, events: { ok: true, data: Array.from({ length: count }, (_, i) => event({ id: 1000 - i })) }, filePath: "/x", hasPassword: true }));

  it("offers older events only when there are some, after the last one shown", async () => {
    expect(await view(PAGE_SIZE)).not.toContain("before=");
    const html = await view(PAGE_SIZE + 1, { outcome: "success" });
    expect(html).toContain("org=o&amp;outcome=success&amp;before=951");
    expect(html.match(/data-action=/g)).toHaveLength(PAGE_SIZE);
    expect(await view(3, { before: "80" })).toContain(ro.SecurityLog.newest);
  });

  it("tells an empty log from a search that finds nothing, and both from an error", async () => {
    expect(await view(0)).toContain(ro.SecurityLog.none);
    expect(await view(0, { outcome: "denied" })).toContain(ro.SecurityLog.noneFound);
    const failed = await wrap(await LogView({ path: "/x", base: {}, filter: {}, events: { ok: false, status: 503 }, filePath: "/x", hasPassword: true }));
    expect(failed).toContain(ro.SecurityLog.loadError);
    expect(failed).not.toContain(ro.SecurityLog.none);
  });
});

describe("the log as a file", () => {
  it("is asked for with the search on the page and a period that makes sense", () => {
    expect(fileRequest({ outcome: "denied", from: "2020-01-01", before: "4" }, "2026-12-01", "2026-12-30", "csv")).toEqual({ format: "csv", outcome: "denied", since: "2026-12-01T00:00:00+02:00", until: "2026-12-31T00:00:00+02:00" });
    expect(fileRequest({}, "2026-12-31", "2026-12-30", "csv")).toBeNull();
    expect(fileRequest({}, "", "2026-12-30", "csv")).toBeNull();
  });

  it("asks for nothing before it is wanted", async () => {
    const html = await wrap(<LogFile path="/x" filter={{}} hasPassword today="2026-12-30" />);
    expect(html).toContain(ro.SecurityLog.file.prepare);
    expect(html).not.toContain("password");
  });

  it("keeps the name and the checksum the API gives", async () => {
    const a = { href: "", download: "", click: vi.fn() };
    vi.stubGlobal("document", { cookie: "ca_csrf=t", createElement: () => a });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:x");
    const headers = { "X-Content-SHA256": "ab12", "Content-Disposition": 'attachment; filename="security-log-acme-2026-12-01-2026-12-31.csv"' };
    vi.stubGlobal("fetch", async () => new Response("x", { headers }));
    expect((await apiDownload("/x", {}, null, "ro")).get("X-Content-SHA256")).toBe("ab12");
    expect(a.download).toBe("security-log-acme-2026-12-01-2026-12-31.csv");
    vi.stubGlobal("fetch", async () => new Response("x", { headers: { "Content-Disposition": 'attachment; filename="../a b"' } }));
    await apiDownload("/x", {}, null, "ro");
    expect(a.download).toBe("download");
  });
});
