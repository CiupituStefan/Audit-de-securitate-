import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import {
  CLASSIFICATIONS,
  DOC_STATUSES,
  DOC_TRANSITIONS,
  DOC_TYPES,
  LINK_KINDS,
  REVIEW_STATUSES,
  SHARE_STATUSES,
  addDays,
  cleanTags,
  dateState,
  libraryMemberships,
  needsApproval,
  reviewNeedsNote,
  sizeLabel,
  tagsError,
} from "@/lib/library";
import { NOTIFICATION_KINDS } from "@/lib/types";

describe("library rules (mirror app/core/library.py)", () => {
  it("transitions: archive is the only way out, nothing is deleted", () => {
    expect(DOC_TRANSITIONS.DRAFT).toEqual(["ACTIVE", "ARCHIVED"]);
    expect(DOC_TRANSITIONS.ACTIVE).toEqual(["ARCHIVED"]);
    expect(DOC_TRANSITIONS.ARCHIVED).toEqual(["ACTIVE"]);
  });

  it("dates: past, soon (30 days), later, none", () => {
    expect(addDays("2026-12-25", 7)).toBe("2027-01-01");
    expect(dateState(null, "2026-12-25")).toBe("none");
    expect(dateState("2026-12-24", "2026-12-25")).toBe("past");
    expect(dateState("2026-12-25", "2026-12-25")).toBe("soon");
    expect(dateState("2027-01-24", "2026-12-25")).toBe("soon");
    expect(dateState("2027-01-25", "2026-12-25")).toBe("later");
  });

  it("tags: trimmed, inner spaces collapsed, case-insensitive dedupe, limits", () => {
    expect(cleanTags(" iso ,ISO, access  control ,, ")).toEqual(["iso", "access control"]);
    expect(tagsError(cleanTags("a,b,c,d,e,f,g,h,i,j"))).toBeNull();
    expect(tagsError(cleanTags("a,b,c,d,e,f,g,h,i,j,k"))).toBe("tooMany");
    expect(tagsError(["x".repeat(41)])).toBe("tooLong");
  });

  it("four eyes only for restricted documents; notes for non-accepted reviews", () => {
    expect(CLASSIFICATIONS.filter(needsApproval)).toEqual(["restricted"]);
    expect(REVIEW_STATUSES.filter(reviewNeedsNote)).toEqual(["outdated", "insufficient"]);
  });

  it("library is for client admins and client users, not viewers or providers", () => {
    const m = (organization_kind: string, role: string) => ({ organization_kind, role });
    expect(
      libraryMemberships([m("client", "client_admin"), m("client", "client_user"), m("client", "viewer"), m("provider", "lead_auditor")]).map((x) => x.role),
    ).toEqual(["client_admin", "client_user"]);
  });

  it("sizes", () => {
    expect(sizeLabel(512)).toBe("512 B");
    expect(sizeLabel(2048)).toBe("2.0 KB");
    expect(sizeLabel(3 * 1024 * 1024)).toBe("3.0 MB");
  });

  it("every value has a label in both languages", () => {
    for (const m of [en, ro]) {
      const d = m.Documents;
      for (const k of DOC_TYPES) expect(d.types[k]).toBeTruthy();
      for (const k of CLASSIFICATIONS) expect(d.classifications[k]).toBeTruthy();
      for (const k of DOC_STATUSES) expect(d.statuses[k]).toBeTruthy();
      for (const k of SHARE_STATUSES) expect(d.shareStatuses[k]).toBeTruthy();
      for (const k of REVIEW_STATUSES) expect(d.reviews[k]).toBeTruthy();
      for (const k of LINK_KINDS) expect(d.linkKinds[k]).toBeTruthy();
      for (const k of NOTIFICATION_KINDS) expect((m.Notifications.kinds as Record<string, string>)[k], k).toBeTruthy();
      expect(m.Risks.sourceKinds.document).toBeTruthy();
    }
    expect(Object.keys(en.Documents).sort()).toEqual(Object.keys(ro.Documents).sort());
  });
});
