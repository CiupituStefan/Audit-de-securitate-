import { createHash } from "node:crypto";
import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { TestAgent } from "./agent";
import { API_URL, CLIENT_FIX_ADMIN_EMAIL, E2E_PASSWORD, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 16 — a client's problems to fix across two audits, through the UI and against
 * the real stack (synthetic data; the findings come from results submitted by an enrolled
 * test agent, nothing is scanned).
 *
 * The first firm confirms a finding and a vulnerability; completing the audit shows what
 * stays unfixed and puts both in the client's list. The administrator names an owner, who
 * declares the fix and adds a file. The problems are shown to a second firm's audit: that
 * team verifies one with its own evidence and finds the other not fixed. The client can
 * never verify, the first firm learns nothing of it, the second one never learns the first
 * one's name, and an outsider gets nothing.
 */

const RUN = `x${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Ana Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rita Reviewer" };
const LEAD2 = { email: `lead2.${RUN}@second-e2e.example.com`, name: "Dan Lead" };
const REVIEWER2 = { email: `rev2.${RUN}@second-e2e.example.com`, name: "Ioana Reviewer" };
const ADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Corina Admin" };
const ADMIN2 = { email: `admin2.${RUN}@client-e2e.example.com`, name: "Mihai Admin" };
const OWNER = { email: `owner.${RUN}@client-e2e.example.com`, name: "Oana Owner" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Otto Extern" };
const FIRM = `E2E Firma X ${RUN}`;
const CVE = "CVE-2021-41773";
const IP = "10.20.0.8";
const HSTS = "http_missing_hsts";
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const XSS = `<img src=x onerror="window.__xss=1"> Antetul este activ ${RUN}`;

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000)
    .toISOString()
    .slice(0, 10);
}

async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(data !== undefined ? { data } : {}),
    ...(multipart ? { multipart: multipart as never } : {}),
  });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (res.status() === 204 ? {} : await res.json()) as T;
}

async function status(
  page: Page,
  method: string,
  path: string,
  data?: unknown,
): Promise<number> {
  const csrf =
    (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ??
    "";
  const res = await page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(data !== undefined ? { data } : {}),
  });
  return res.status();
}

async function signInAndEnroll(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page
    .getByRole("button", { name: "Autentificare", exact: true })
    .click();
  await expect(page).toHaveURL(/\/ro\/mfa$/);
  await page
    .getByRole("button", { name: "Generează cheia de configurare" })
    .click();
  const secret = (await page.getByTestId("mfa-secret").textContent())!.trim();
  await page.getByLabel("Cod de verificare").fill(totp(secret));
  await page.getByRole("button", { name: "Confirmă și activează" }).click();
  await page.getByLabel("Am salvat codurile de recuperare").check();
  await page.getByRole("button", { name: "Continuă către platformă" }).click();
  await expect(page).toHaveURL(/\/ro\/app\/(auditor|client|settings)$/);
  page.on("dialog", (d) => void d.accept());
  return page;
}

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page
    .getByRole("button", { name: "Autentificare", exact: true })
    .click();
  await completeMfa(page, email);
  return page;
}

/** One result as an executor submits it: the hash covers the canonical (sorted) JSON. */
function rawResult(operation: string, target: string, raw: Record<string, unknown>) {
  // Nested objects (the headers) are sorted too.
  const sorted = JSON.stringify(raw, (_, v: unknown) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)))
      : v,
  );
  return {
    operation,
    target,
    outcome: "success",
    collected_at: new Date().toISOString(),
    scanner_name: "cyberaudit-agent",
    scanner_version: "0.4.0",
    raw,
    raw_sha256: createHash("sha256").update(sorted).digest("hex"),
  };
}

test.describe.serial("Sprint 16 — a client's problems to fix across audits", () => {
  let lead: Page;
  let reviewer: Page;
  let lead2: Page;
  let reviewer2: Page;
  let admin: Page;
  let admin2: Page;
  let owner: Page;
  let outsider: Page;
  let clientId = "";
  let first = "";
  let second = "";
  const agent = new TestAgent();
  const ids: Record<string, string> = {};
  const entries: Record<string, string> = {};

  /** An audit with an approved scope and authorization, moved to IN_PROGRESS. */
  async function runningAudit(by: Page, rev: Page, providerId: string, title: string): Promise<string> {
    const leadId = (await call<{ user: { id: string } }>(by, "GET", "auth/session")).user.id;
    const reviewerId = (await call<{ user: { id: string } }>(rev, "GET", "auth/session")).user.id;
    const audit = await call<{ id: string }>(by, "POST", "audits", {
      provider_organization_id: providerId,
      client_organization_id: clientId,
      title,
      lead_auditor_id: leadId,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    const base = `audits/${audit.id}`;
    await call(by, "POST", `${base}/team`, { user_id: reviewerId, role: "reviewer" });
    const scope = await call<{ id: string }>(by, "POST", `${base}/scope/versions`, {
      objectives: "Verificarea serverului web.",
      systems: [],
      networks: ["10.20.0.0/24"],
      domains: [],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "NIST SP 800-115",
    });
    await call(by, "POST", `${base}/scope/versions/${scope.id}/submit`);
    await call(admin, "POST", `${base}/scope/versions/${scope.id}/approve`, {});
    const authz = await call<{ id: string }>(by, "POST", `${base}/authorizations`, {
      client_signatory_name: ADMIN.name,
      provider_responsible_user_id: leadId,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [ids.asset],
    });
    await call(by, "POST", `${base}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(admin, "POST", `${base}/authorizations/${authz.id}/approve`);
    if (!ids.range) {
      const [{ documents }] = await call<{ documents: { id: string }[] }[]>(by, "GET", `${base}/authorizations`);
      ids.range = (
        await call<{ id: string }>(admin, "POST", `organizations/${clientId}/ownership/ip-ranges`, {
          cidr: "10.20.0.0/24",
          document_id: documents[0].id,
          authorized_person_name: ADMIN.name,
          authorized_person_title: "Director general",
          statement: "Confirm că intervalul este operat de organizația noastră.",
        })
      ).id;
      await call(admin2, "POST", `organizations/${clientId}/ownership/ip-ranges/${ids.range}/confirm`, {});
    }
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) await call(by, "POST", `${base}/transitions`, { to_status: to });
    return audit.id;
  }

  /** One header check of the test agent, with the headers the server would answer. */
  async function headerCheck(by: Page, auditId: string, headers: Record<string, string>): Promise<void> {
    await call(by, "POST", `audits/${auditId}/technical/tasks`, { profile_key: "HTTP_SECURITY", location: "agent", asset_id: ids.asset, agent_id: agent.agentId, confirm: true });
    const task = (await agent.post("/tasks/claim")).body.task.payload;
    expect((await agent.post(`/tasks/${task.task_id}/start`, { execution_id: task.execution_id })).body.go).toBe(true);
    const url = `https://${IP}/`;
    const sent = await agent.post(`/tasks/${task.task_id}/results`, {
      execution_id: task.execution_id,
      results: [
        rawResult("http.headers", IP, {
          url,
          final_url: url,
          status: 200,
          headers: { "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "x-frame-options": "DENY", ...headers },
          cookies: [],
        }),
      ],
    });
    expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  }

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    const session = await (await api.post("auth/login", { data: { email: CLIENT_FIX_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
    }
    csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const firm = await post("organizations", { name: FIRM, slug: `e2e-xfirm-${RUN}`, kind: "provider" });
    const firm2 = await post("organizations", { name: `E2E Altă firmă X ${RUN}`, slug: `e2e-xfirm2-${RUN}`, kind: "provider" });
    const client = await post("organizations", { name: `E2E Client X ${RUN}`, slug: `e2e-xclient-${RUN}`, kind: "client" });
    const other = await post("organizations", { name: `E2E Alt Client X ${RUN}`, slug: `e2e-xother-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [firm, LEAD, "lead_auditor"],
      [firm, REVIEWER, "auditor"],
      [firm2, LEAD2, "lead_auditor"],
      [firm2, REVIEWER2, "auditor"],
      [client, ADMIN, "client_admin"],
      [client, ADMIN2, "client_admin"],
      [client, OWNER, "client_user"],
      [other, OUTSIDER, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    for (const p of [firm, firm2]) await post(`organizations/${p.id}/clients`, { client_organization_id: client.id });
    await api.dispose();
    clientId = client.id;
    ids.firm = firm.id;
    ids.firm2 = firm2.id;
    [lead, reviewer, lead2] = await Promise.all([LEAD, REVIEWER, LEAD2].map((u) => signInAndEnroll(browser, u.email)));
    [reviewer2, admin, admin2] = await Promise.all([REVIEWER2, ADMIN, ADMIN2].map((u) => signInAndEnroll(browser, u.email)));
    [outsider, owner] = await Promise.all([signInAndEnroll(browser, OUTSIDER.email), signIn(browser, OWNER.email)]);
    ids.owner = (await call<{ user: { id: string } }>(owner, "GET", "auth/session")).user.id;
    ids.asset = (
      await call<{ id: string }>(admin, "POST", `organizations/${clientId}/assets`, { name: `web-${RUN}`, asset_type: "server", ip_address: IP, environment: "production", criticality: "high" })
    ).id;
    const { token } = await call<{ token: string }>(admin, "POST", `organizations/${clientId}/agent-tokens`, { name: "Agent remedieri", allowed_profiles: ["HTTP_SECURITY"] });
    await agent.enroll(token);
    expect((await agent.post("/heartbeat", { version: "0.4.0", hostname: "srv-agent-e2e" })).status).toBe(200);

    first = await runningAudit(lead, reviewer, ids.firm, `Primul audit ${RUN}`);
    await headerCheck(lead, first, {}); // HSTS is missing
    const findings = await call<{ id: string; rule_id: string }[]>(lead, "GET", `audits/${first}/technical/findings`);
    await call(lead, "POST", `audits/${first}/technical/findings/${findings.find((f) => f.rule_id === "http.missing_hsts")!.id}/review`, { status: "CONFIRMED", note: "Antetul lipsește." });
    await call(admin, "POST", `organizations/${clientId}/assets/${ids.asset}/software`, {
      vendor: "Apache",
      product: "HTTP Server",
      version: "2.4.49",
      cpe: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
      source: "client_declared",
    });
    await call(lead, "POST", `audits/${first}/vulnerabilities/correlate`);
    const matches = await call<{ items: { id: string; cve_id: string }[] }>(lead, "GET", `audits/${first}/vulnerabilities`);
    ids.match = matches.items.find((m) => m.cve_id === CVE)!.id;
    await call(lead, "POST", `audits/${first}/vulnerabilities/${ids.match}/decision`, { status: "CONFIRMED", note: "Versiunea este confirmată din configurație." });
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${first}/transitions`, { to_status: to });
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, lead2, reviewer2, admin, admin2, owner, outsider]) await p?.context().close();
  });

  test("completing the audit shows what stays unfixed, fills the list and freezes the audit", async () => {
    await admin.goto("/ro/app/client-fixes");
    await expect(admin.getByTestId("client-fixes-empty")).toBeVisible();
    await reviewer.goto(`/ro/app/audits/${first}`);
    const before = reviewer.getByTestId("fixes-before-completion");
    await expect(before).toContainText("intră în lista clientului „De remediat”");
    await expect(before).toContainText(CVE);
    await reviewer.getByRole("button", { name: "Treci la: Finalizat" }).click();
    await expect.poll(async () => (await call<{ status: string }>(reviewer, "GET", `audits/${first}`)).status).toBe("COMPLETED");

    await admin.reload();
    await expect(admin.getByTestId("client-fixes").getByRole("row")).toHaveCount(3); // and the header
    for (const e of (await call<{ entries: { id: string; kind: string }[] }>(admin, "GET", `organizations/${clientId}/client-fixes`)).entries) entries[e.kind] = e.id;
    const vulnerability = admin.getByTestId("client-fixes").getByRole("row").filter({ hasText: CVE });
    await expect(vulnerability).toContainText("exploatată în practică");
    await expect(vulnerability).toContainText("Neevaluată"); // no risk assessment: not shown as low

    // The conclusions are final: no review form, and the API refuses one as well.
    await lead.goto(`/ro/app/audits/${first}/technical/findings`);
    await expect(lead.getByTestId(`finding-${HSTS}`)).toBeVisible();
    await expect(lead.getByRole("button", { name: "Salvează analiza" })).toHaveCount(0);
    const [f] = await call<{ id: string }[]>(lead, "GET", `audits/${first}/technical/findings`);
    expect(await status(lead, "POST", `audits/${first}/technical/findings/${f.id}/review`, { status: "REJECTED", note: "După încheiere." })).toBe(409);
  });

  test("the administrator plans; the owner reports, adds a file and declares the fix", async () => {
    await admin.goto("/ro/app/client-fixes");
    await admin.getByTestId("client-fixes").getByRole("row").filter({ hasNotText: CVE }).getByRole("link").click();
    await expect(admin).toHaveURL(new RegExp(`/client-fixes/${entries.finding}$`));
    const edit = admin.getByTestId("client-fix-edit");
    await edit.getByLabel("Responsabil").selectOption({ label: OWNER.name });
    await edit.getByLabel("Termen").fill(isoDate(20));
    await edit.getByLabel("Plan").fill("Activăm HSTS la următoarea fereastră.");
    await edit.getByRole("button", { name: "Salvează" }).click();
    await expect(admin.getByTestId("client-fix-owner")).toHaveText(OWNER.name);
    await expect(admin.getByTestId("client-fix-due")).toHaveText(isoDate(20));

    await owner.goto(`/ro/app/client-fixes/${entries.finding}`);
    await expect(owner.getByTestId("client-fix-plan")).toHaveText("Activăm HSTS la următoarea fereastră.");
    await expect(owner.getByTestId("client-fix-edit")).toHaveCount(0);
    const upload = owner.getByTestId("client-fix-upload");
    await upload.getByLabel("Fișier *").setInputFiles({ name: "config.pdf", mimeType: "application/pdf", buffer: PDF });
    await upload.getByRole("button", { name: "Încarcă" }).click();
    await expect(owner.getByTestId("client-fix-files")).toContainText("config.pdf");
    await expect(owner.getByTestId("client-fix-files")).toContainText("Curat");
    const form = owner.getByTestId("client-fix-update");
    await form.getByLabel("Ce consemnați").selectOption("done");
    await form.getByLabel("Descriere *").fill(XSS);
    await form.getByRole("button", { name: "Consemnează" }).click();
    // A declaration, not a verification.
    await expect(owner.getByTestId("fix-status")).toHaveText("declarată remediată, neverificată");
    await expect(owner.getByTestId("client-fix-updates")).toContainText(XSS);
    expect(await owner.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();

    // The team of the finished audit follows its own problems.
    await lead.goto(`/ro/app/audits/${first}/technical/earlier`);
    await expect(lead.getByTestId("earlier-group-own")).toContainText("declarată remediată, neverificată");
  });

  test("the second firm verifies with its own evidence what the client showed it", async () => {
    test.setTimeout(150_000);
    second = await runningAudit(lead2, reviewer2, ids.firm2, `Al doilea audit ${RUN}`);
    await lead2.goto(`/ro/app/audits/${second}/technical/earlier`);
    await expect(lead2.getByTestId("earlier-empty")).toBeVisible();
    await admin.goto("/ro/app/client-fixes");
    for (const label of ["REM-001", "REM-002"]) await admin.getByLabel(`Alege ${label}`).check();
    await admin.getByTestId("share-audit").selectOption(second);
    await admin.getByTestId("share-submit").click();
    await expect.poll(async () => (await call<unknown[]>(lead2, "GET", `audits/${second}/client-fixes`)).length).toBe(2);

    // The header is there now: the check leaves evidence and no finding.
    await headerCheck(lead2, second, { "strict-transport-security": "max-age=63072000; includeSubDomains" });
    expect(await call<unknown[]>(lead2, "GET", `audits/${second}/technical/findings`)).toEqual([]);

    await lead2.reload();
    const group = lead2.getByTestId("earlier-group-shared");
    await expect(group).toContainText("auditul altei firme");
    await expect(group).toContainText("config.pdf");
    await expect(lead2.getByText(FIRM)).toHaveCount(0);
    const item = group.getByRole("listitem").filter({ hasText: "config.pdf" }).first();
    await item.getByText("Consemnează o verificare").click();
    const form = item.getByTestId("fix-verify");
    await form.getByLabel("Rezultat").selectOption("FIXED");
    await form.getByLabel("Ce ați verificat").fill("Antetul este prezent în răspuns.");
    // "Fixed" asks for evidence of the team; the client's file is not offered.
    await expect(form.getByRole("button", { name: "Salvează verificarea" })).toBeDisabled();
    await expect(form.getByText("config.pdf")).toHaveCount(0);
    await form.getByLabel("http.headers", { exact: false }).check();
    await form.getByRole("button", { name: "Salvează verificarea" }).click();
    await expect(item.getByTestId("fix-status").first()).toHaveText("remediere verificată");

    const vuln = group.getByRole("listitem").filter({ hasText: CVE }).first();
    await vuln.getByText("Consemnează o verificare").click();
    await vuln.getByTestId("fix-verify").getByLabel("Ce ați verificat").fill("Versiunea este tot 2.4.49.");
    await vuln.getByTestId("fix-verify").getByRole("button", { name: "Salvează verificarea" }).click();
    await expect(vuln).toContainText("Neremediată");

    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead2, "POST", `audits/${second}/transitions`, { to_status: to });
    await call(reviewer2, "POST", `audits/${second}/transitions`, { to_status: "COMPLETED" });

    await admin.goto(`/ro/app/client-fixes/${entries.finding}`);
    await expect(admin.getByTestId("fix-status")).toHaveText("remediere verificată");
    await expect(admin.getByTestId("client-fix-verifications")).toContainText("Antetul este prezent în răspuns.");
    await expect(admin.getByTestId("client-fix-edit")).toHaveCount(0);
    await admin.goto(`/ro/app/client-fixes/${entries.vulnerability}`);
    await expect(admin.getByTestId("fix-status")).toHaveText("deschisă");
    // The first firm is not told what the second one found.
    const own = await call<{ entry_id: string; entry: { status: string } }[]>(lead, "GET", `audits/${first}/client-fixes`);
    expect(own.find((x) => x.entry_id === entries.finding)!.entry.status).toBe("DECLARED_FIXED");
  });

  test("the client downloads its list; nobody else reaches it, and the client cannot verify", async () => {
    const res = await owner.request.get(`/api/v1/organizations/${clientId}/client-fixes/record?locale=ro`);
    expect(res.status()).toBe(200);
    const html = await res.text();
    expect(html).toContain("REM-001");
    expect(html).not.toContain("<img src=x");
    const base = `organizations/${clientId}/client-fixes`;
    for (const p of [lead, lead2, outsider]) {
      for (const path of [base, `${base}/${entries.finding}`, `${base}/record`]) expect([403, 404]).toContain(await status(p, "GET", path));
    }
    for (const a of [first, second]) {
      expect(await status(outsider, "GET", `audits/${a}/client-fixes`)).toBe(404);
      for (const p of [admin, owner]) {
        expect(await status(p, "POST", `audits/${a}/client-fixes/${entries.vulnerability}/verifications`, { result: "FIXED", note: "Declarat de client." })).toBe(404);
      }
    }
    await outsider.goto(`/ro/app/client-fixes/${entries.finding}`);
    await expect(outsider.getByTestId("client-fix-severity")).toHaveCount(0);
    await admin.goto(`/ro/app/audits/${first}/technical/earlier`);
    await expect(admin.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    // The owner of one problem does not plan, and works only on what is theirs.
    const v = await call<{ version: number }>(owner, "GET", `${base}/${entries.vulnerability}`);
    expect(await status(owner, "PATCH", `${base}/${entries.vulnerability}`, { version: v.version, plan: "x" })).toBe(403);
    expect(await status(owner, "POST", `${base}/${entries.vulnerability}/updates`, { version: v.version, kind: "done", body: "Nu este a mea." })).toBe(403);
    expect(await status(admin, "PATCH", `${base}/${entries.vulnerability}`, { version: v.version, severity: "low" })).toBe(422);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(admin, { only: /client-fixes/, atLeast: 2 });
    await crawlAccessible(owner, { only: /client-fixes/, atLeast: 2 });
    await crawlAccessible(lead2, { only: /technical/, atLeast: 3 });
  });
});
