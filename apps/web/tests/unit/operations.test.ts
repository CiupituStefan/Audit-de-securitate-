import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import {
  CALENDAR_KINDS,
  REMEDIATION_LIFECYCLE,
  REQUEST_STATUSES,
  TASK_STATUSES,
  TECHNICAL_DOMAINS,
  canAnswer,
  counterMap,
  formatInZone,
  isMeeting,
  isValidTimeZone,
  lifecycleTone,
  needsNote,
  newIdempotencyKey,
  parseTab,
  requestTone,
  taskTone,
  tzOffsetMinutes,
  validateEvent,
  validateRequest,
  validateTask,
  zonedToIso,
} from "@/lib/operations";
import { NOTIFICATION_KINDS } from "@/lib/types";

describe("operations tabs", () => {
  it("falls back to tasks for unknown or missing values", () => {
    expect(parseTab(undefined)).toBe("tasks");
    expect(parseTab("calendar")).toBe("calendar");
    expect(parseTab(["requests", "x"])).toBe("requests");
    expect(parseTab("<script>")).toBe("tasks");
  });
});

describe("status rules mirrored from the API", () => {
  it("requires a note for blocked and cancelled tasks only", () => {
    expect(TASK_STATUSES.filter(needsNote)).toEqual(["BLOCKED", "CANCELLED"]);
  });
  it("lets the client answer open, responded and rejected requests only", () => {
    expect(REQUEST_STATUSES.filter(canAnswer)).toEqual(["OPEN", "CLIENT_RESPONDED", "REJECTED"]);
  });
  it("treats the four meeting kinds as meetings and deadlines as points in time", () => {
    expect(CALENDAR_KINDS.filter(isMeeting)).toEqual(["opening_meeting", "technical_meeting", "results_meeting", "other_meeting"]);
  });
  it("gives every status a tone and only VERIFIED is success in the lifecycle", () => {
    for (const s of TASK_STATUSES) expect(taskTone(s)).toBeTruthy();
    for (const s of REQUEST_STATUSES) expect(requestTone(s)).toBeTruthy();
    expect(REMEDIATION_LIFECYCLE.filter((s) => lifecycleTone(s) === "success")).toEqual(["VERIFIED"]);
  });
});

describe("time zones", () => {
  it("converts wall time in Bucharest to an ISO instant with the right offset (summer and winter)", () => {
    expect(zonedToIso("2027-07-01T10:00", "Europe/Bucharest")).toBe("2027-07-01T10:00:00+03:00");
    expect(zonedToIso("2027-01-15T10:00", "Europe/Bucharest")).toBe("2027-01-15T10:00:00+02:00");
    expect(zonedToIso("2027-01-15T10:00", "UTC")).toBe("2027-01-15T10:00:00+00:00");
    expect(zonedToIso("2027-01-15T10:00", "America/New_York")).toBe("2027-01-15T10:00:00-05:00");
  });
  it("rejects malformed input and unknown zones", () => {
    expect(zonedToIso("15/01/2027 10:00", "UTC")).toBeNull();
    expect(zonedToIso("2027-01-15T10:00", "Mars/Olympus")).toBeNull();
    expect(isValidTimeZone("Europe/Bucharest")).toBe(true);
    expect(isValidTimeZone("Mars/Olympus")).toBe(false);
    expect(isValidTimeZone("")).toBe(false);
  });
  it("computes offsets and formats in the event's own zone", () => {
    expect(tzOffsetMinutes(new Date("2027-07-01T12:00:00Z"), "Europe/Bucharest")).toBe(180);
    expect(formatInZone("2027-07-01T07:00:00Z", "Europe/Bucharest", "en")).toContain("10:00");
    expect(formatInZone("2027-07-01T07:00:00Z", "UTC", "ro")).toContain("07:00");
  });
});

describe("form validation", () => {
  const today = "2027-03-10";
  it("checks task titles and dates", () => {
    expect(validateTask({ title: "ok" }, today)).toEqual({ title: "titleLength" });
    expect(validateTask({ title: "Collect firewall rules", due_date: "10.03.2027" }, today)).toEqual({ due_date: "invalidDate" });
    expect(validateTask({ title: "Collect firewall rules", due_date: "2027-03-12" }, today)).toEqual({});
  });
  it("refuses request deadlines in the past", () => {
    expect(validateRequest({ title: "Network diagram", due_date: "2027-03-09" }, today)).toEqual({ due_date: "dueInPast" });
    expect(validateRequest({ title: "Network diagram", due_date: today }, today)).toEqual({});
  });
  it("requires an end after the start for meetings, not for deadlines", () => {
    const base = { title: "Opening", timezone: "Europe/Bucharest", starts_local: "2027-03-12T10:00" };
    expect(validateEvent({ ...base, kind: "opening_meeting", ends_local: "2027-03-12T09:00" })).toEqual({ ends_local: "endBeforeStart" });
    expect(validateEvent({ ...base, kind: "opening_meeting", ends_local: "" })).toEqual({ ends_local: "required" });
    expect(validateEvent({ ...base, kind: "delivery_deadline", ends_local: "" })).toEqual({});
    expect(validateEvent({ ...base, kind: "milestone", ends_local: "", timezone: "Nowhere/City" })).toEqual({ timezone: "invalidTimezone" });
  });
});

describe("idempotency keys", () => {
  it("are unique and match the API's accepted format", () => {
    const keys = new Set(Array.from({ length: 50 }, newIdempotencyKey));
    expect(keys.size).toBe(50);
    for (const k of keys) expect(k).toMatch(/^[A-Za-z0-9._:-]{8,100}$/);
  });
});

describe("dashboards", () => {
  it("maps counters by key", () => {
    expect(
      counterMap({ role: "lead", generated_at: "", counters: [{ key: "open_tasks", value: 3 }], items: {}, limitations: [] }),
    ).toEqual({ open_tasks: 3 });
  });
});

describe("translations of operations values", () => {
  const dicts = { en, ro } as const;
  for (const [lang, d] of Object.entries(dicts)) {
    it(`${lang}: every status, kind, domain and notification has a label`, () => {
      for (const s of TASK_STATUSES) expect(d.Operations.tasks.statuses[s]).toBeTruthy();
      for (const s of REQUEST_STATUSES) expect(d.Operations.requests.statuses[s]).toBeTruthy();
      for (const k of CALENDAR_KINDS) expect(d.Operations.calendar.kinds[k]).toBeTruthy();
      for (const s of REMEDIATION_LIFECYCLE) expect(d.Remediation.statuses[s]).toBeTruthy();
      for (const x of TECHNICAL_DOMAINS) expect(d.Team.domainNames[x]).toBeTruthy();
      for (const n of NOTIFICATION_KINDS) expect((d.Notifications.kinds as Record<string, string>)[n]).toBeTruthy();
    });
  }
});
