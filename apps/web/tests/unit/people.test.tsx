import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import {
  AREAS,
  BLOCKERS,
  CATEGORIES,
  decisions,
  EACH,
  isOpen,
  NOBODY,
  OUTCOMES,
  REMOVAL_EVENTS,
  REMOVAL_STATUSES,
  SOURCES,
  successors,
  WORK_KINDS,
  type AdminRemoval,
  type MyData,
  type OpenWork,
  type Place,
  type RemovalStatus,
} from "@/lib/people";
import type { Member } from "@/lib/types";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { MyDataView } = await import("@/components/people/my-data");
const { RemovalsView } = await import("@/components/people/removals");
const { DepartureResult } = await import("@/components/people/leave");
const { MemberManager } = await import("@/components/members/member-manager");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const at = "2026-12-30T10:00:00Z";
const who = (id: string, name = id) => ({ id, full_name: name, email: `${id}@example.test` });
const org = { id: "o1", name: "<b>Acme</b>" };
const removal = (status: RemovalStatus, over: Partial<AdminRemoval> = {}): AdminRemoval => ({
  id: "r1",
  status,
  requested_at: at,
  execute_after: status === "SCHEDULED" ? "2027-01-13T10:00:00Z" : null,
  ended_at: null,
  can_cancel: ["REQUESTED", "PREPARED", "SCHEDULED"].includes(status),
  user: who("ana", "<i>Ana</i>"),
  code: "ABCD2345",
  reason: "Asked in writing",
  requested_by: who("root1"),
  organization: org,
  prepared_by: status === "REQUESTED" ? null : who("root1"),
  approved_by: null,
  decision_note: null,
  standing: [],
  result: null,
  events: [{ kind: "requested", occurred_at: at, actor: who("root1") }],
  ...over,
});
const admin = (items: AdminRemoval[], administrators = 2, me = "root2", locale: "en" | "ro" = "en") =>
  render(<RemovalsView initial={{ items, administrators, wait_days: 14 }} me={me} hasPassword />, locale);

describe("words", () => {
  it("exist in both languages for every value the API can send", () => {
    for (const m of [en.People, ro.People]) {
      expect(Object.keys(m.work).sort()).toEqual([...WORK_KINDS].sort());
      expect(Object.keys(m.categories).sort()).toEqual([...CATEGORIES].sort());
      expect(Object.keys(m.why).sort()).toEqual([...CATEGORIES].sort());
      expect(Object.keys(m.areas).sort()).toEqual([...AREAS].sort());
      expect(Object.keys(m.outcomes).sort()).toEqual([...OUTCOMES].sort());
      expect(Object.keys(m.statuses).sort()).toEqual([...REMOVAL_STATUSES].sort());
      expect(Object.keys(m.blockers).sort()).toEqual([...BLOCKERS].sort());
      expect(Object.keys(m.events).sort()).toEqual([...REMOVAL_EVENTS].sort());
      expect(Object.keys(m.sources).sort()).toEqual([...SOURCES].sort());
    }
  });
});

describe("handing over", () => {
  const work: OpenWork = {
    total: 3,
    last_admin: false,
    kinds: [
      { kind: "requests", count: 2, items: [] },
      { kind: "documents", count: 1, items: [] },
    ],
  };

  it("sends one person for everything, one for each kind, or nobody", () => {
    expect(successors(work, NOBODY, {})).toEqual({ requests: null, documents: null });
    expect(successors(work, "u2", { requests: "ignored" })).toEqual({ requests: "u2", documents: "u2" });
    expect(successors(work, EACH, { requests: "u2" })).toEqual({ requests: "u2", documents: null });
  });

  it("says what went to whom and what nobody has", () => {
    const html = render(
      <DepartureResult
        name="Ana"
        departure={{
          items: [
            { kind: "requests", count: 2, given: 1, successor: who("u2", "Dan") },
            { kind: "documents", count: 1, given: 0, successor: null },
          ],
        }}
      />,
    );
    expect(html).toContain("1 of 2 to Dan");
    expect(html).toContain("Library documents: 1 without an owner");
    expect(html).toContain("were told");
    expect(render(<DepartureResult name="Ana" departure={{ items: [] }} />)).toContain("Nothing was open");
  });
});

describe("the list of members", () => {
  const member = (id: string, over: Partial<Member> = {}) =>
    ({ user_id: id, full_name: id, email: `${id}@example.test`, role: "client_user", is_active: true, membership_active: true, invitation_pending: false, mfa_enabled: true, ...over }) as Member;
  const list = (members: Member[], canManage = true) =>
    render(<MemberManager orgId="o1" orgName="Acme" members={members} canManage={canManage} grantableRoles={["client_admin", "client_user"]} currentUserId="me" hasPassword />);

  it("offers an end of access, never at one click, and nothing for oneself", () => {
    const html = list([member("me"), member("ana")]);
    expect(html.match(/End access…/g)).toHaveLength(1);
    expect(html.match(/Removal from the platform…/g)).toHaveLength(1);
    expect(html).not.toContain("Reactivate");
  });

  it("offers the open work of somebody who left, and the withdrawal of an invitation", () => {
    expect(list([member("ana", { membership_active: false })])).toMatch(/Open work…[^]*Reactivate/);
    const pending = list([member("ana", { invitation_pending: true })]);
    expect(pending).toContain("Withdraw the invitation…");
    expect(pending).not.toContain("End access…");
  });

  it("offers nothing, the search included, to whoever only reads", () => {
    const html = list([member("ana")], false);
    expect(html).not.toContain("End access…");
    expect(html).not.toContain("People without an account");
  });
});

describe("a request for removal", () => {
  it("is decided by two people, neither of them the person", () => {
    const may = (r: AdminRemoval, me: string, n = 2) => {
      const d = decisions(r, me, n);
      return (["prepare", "approve", "refuse", "cancel"] as const).filter((k) => d[k]);
    };
    expect(may(removal("REQUESTED"), "root2")).toEqual(["prepare", "refuse", "cancel"]);
    expect(may(removal("PREPARED"), "root2")).toEqual(["approve", "refuse", "cancel"]);
    expect(may(removal("PREPARED"), "root1")).toEqual(["refuse", "cancel"]); // prepared it
    expect(may(removal("REQUESTED"), "ana")).toEqual(["cancel"]); // is about them
    expect(may(removal("REQUESTED"), "root2", 1)).toEqual(["refuse", "cancel"]);
    expect(may(removal("SCHEDULED"), "root2")).toEqual(["cancel"]);
    const held = removal("PREPARED", { standing: [{ blocker: "legal_hold", organization: org, count: 1 }] });
    expect(may(held, "root2")).toEqual(["refuse", "cancel"]);
    for (const s of ["DONE", "REFUSED", "CANCELLED"] as const) expect(may(removal(s), "root2")).toEqual([]);
    expect(isOpen(removal("SCHEDULED"))).toBe(true);
    expect(isOpen(removal("DONE"))).toBe(false);
    expect(isOpen(null)).toBe(false);
  });

  it("shows what stands in the way and escapes what people wrote", () => {
    const html = admin([removal("REQUESTED", { reason: "<script>x</script>", standing: [{ blocker: "open_work", organization: org, count: 3 }] })]);
    expect(html).toContain("3 open items");
    expect(html).toContain("&lt;b&gt;Acme&lt;/b&gt;");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("Prepare…");
  });

  it("says why nothing is possible with one administrator", () => {
    expect(admin([removal("REQUESTED")], 1)).toContain("only one active platform administrator");
    expect(admin([])).toContain("No requests.");
  });

  it("shows the result without the address", () => {
    const html = admin([removal("DONE", { user: { ...who("gone", "Former user ABCD2345"), email: "former-abcd2345@removed.invalid" }, result: { sessions: 2, unknown_key: 9 } })]);
    expect(html).toContain("sessions deleted: 2");
    expect(html).not.toContain("removed.invalid");
    expect(html).not.toContain("unknown_key");
  });
});

describe("my data", () => {
  const places: Place[] = [
    { category: "sessions", outcome: "deleted", count: 2, area: null },
    { category: "records", outcome: "replaced", count: 1, area: "audits" },
    { category: "log", outcome: "kept", count: 40, area: null },
    { category: "texts", outcome: "kept", count: null, area: null },
  ];
  const mine = (over: Partial<MyData> = {}, locale: "en" | "ro" = "en", hasPassword = true) =>
    render(<MyDataView initial={{ places, removal: null, standing: [], wait_days: 14, ...over }} hasPassword={hasPassword} />, locale);

  it("names what stays and never promises a complete erasure", () => {
    for (const [locale, words] of [
      ["en", ["not a complete erasure", "Nobody can change the log", "not counted", "14 days"]],
      ["ro", ["Nu este o ștergere completă", "Jurnalul nu poate fi schimbat", "nenumărat", "14 zile"]],
    ] as const) {
      const html = mine({}, locale);
      for (const w of words) expect(html).toContain(w);
    }
  });

  it("asks for the password only when there is one", () => {
    expect(mine()).toContain('type="password"');
    expect(mine({}, "en", false)).not.toContain('type="password"');
  });

  it("offers to stop an open request and not to ask twice", () => {
    const open = mine({ removal: removal("SCHEDULED") });
    expect(open).toContain("Stop the removal");
    expect(open).toContain("January 13, 2027");
    expect(open).not.toContain("Ask for the removal");
    const refused = mine({ removal: removal("REFUSED") });
    expect(refused).not.toContain("Stop the removal");
    expect(refused).toContain("Ask for the removal");
  });
});
