import { createHash } from "node:crypto";
import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { TestAgent } from "./agent";
import { crawlAccessible } from "./a11y";
import { API_URL, CONTEST_ADMIN_EMAIL, E2E_PASSWORD, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 11 — formal contestation of findings through the UI, against the real stack
 * (synthetic data).
 *
 * A client administrator contests a confirmed technical finding with a hostile statement
 * and a document of the client's library; nothing about the finding changes. The lead
 * responds but cannot decide; the independent reviewer upholds it by lowering the
 * severity. A contested vulnerability is dismissed and stays as it was; while it is open
 * the report cannot be approved. A client user cannot contest and other tenants get 404.
 *
 * Setup goes through the public API. The finding comes from results submitted by an
 * enrolled test agent; no scan is executed. The CVE comes from the offline import.
 */

const RUN = `c${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Corina Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Radu Reviewer" };
const ADMIN = { email: `adm.${RUN}@client-e2e.example.com`, name: "Alina Admin" };
const ADMIN2 = { email: `adm2.${RUN}@client-e2e.example.com`, name: "Barbu Admin" };
const USER = { email: `user.${RUN}@client-e2e.example.com`, name: "Vlad User" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Oana Extern" };
const CVE = "CVE-2021-41773";
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const XSS = `<img src=x onerror="window.__xss=1"> Serviciul este accesibil doar din rețeaua de administrare ${RUN}`;

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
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

async function status(page: Page, method: string, path: string, data?: unknown): Promise<number> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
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
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await expect(page).toHaveURL(/\/ro\/mfa$/);
  await page.getByRole("button", { name: "Generează cheia de configurare" }).click();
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
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await completeMfa(page, email);
  return page;
}

const xss = (p: Page) => p.evaluate(() => (window as unknown as { __xss?: number }).__xss);

/** One result as an executor submits it: the hash covers the canonical (sorted) JSON. */
function rawResult(operation: string, target: string, raw: Record<string, unknown>) {
  const sorted = JSON.stringify(Object.fromEntries(Object.entries(raw).sort(([a], [b]) => (a < b ? -1 : 1))));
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

test.describe.serial("Sprint 11 — contestation of findings", () => {
  let lead: Page;
  let reviewer: Page;
  let admin: Page;
  let admin2: Page;
  let user: Page;
  let outsider: Page;
  let auditId = "";
  let matchId = "";
  let findingContestation = "";
  let versionUrl = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await api.post("auth/login", { data: { email: CONTEST_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
      session = await (await api.get("auth/session")).json();
    }
    csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma C ${RUN}`, slug: `e2e-cfirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client C ${RUN}`, slug: `e2e-cother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Contestații SA ${RUN}`, slug: `e2e-cclient-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, REVIEWER, "auditor"],
      [clientOrg, ADMIN, "client_admin"],
      [clientOrg, ADMIN2, "client_admin"],
      [clientOrg, USER, "client_user"],
      [other, OUTSIDER, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await api.dispose();

    lead = await signInAndEnroll(browser, LEAD.email);
    reviewer = await signInAndEnroll(browser, REVIEWER.email);
    admin = await signInAndEnroll(browser, ADMIN.email);
    admin2 = await signInAndEnroll(browser, ADMIN2.email);
    user = await signIn(browser, USER.email);
    outsider = await signInAndEnroll(browser, OUTSIDER.email);
    const me = async (p: Page) => (await call<{ user: { id: string } }>(p, "GET", "auth/session")).user.id;
    const leadId = await me(lead);

    // An audit in progress: approved scope, authorization and network ownership.
    auditId = (
      await call<{ id: string }>(lead, "POST", "audits", {
        provider_organization_id: provider.id,
        client_organization_id: clientOrg.id,
        title: `Audit contestații ${RUN}`,
        lead_auditor_id: leadId,
        start_date: isoDate(),
        end_date: isoDate(30),
      })
    ).id;
    await call(lead, "POST", `audits/${auditId}/team`, { user_id: await me(reviewer), role: "reviewer" });
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Verificarea serverului web.",
      systems: [],
      networks: ["10.20.0.0/24"],
      domains: [],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "NIST SP 800-115",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(admin, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    const asset = await call<{ id: string }>(admin, "POST", `organizations/${clientOrg.id}/assets`, {
      name: `web-${RUN}`,
      asset_type: "server",
      ip_address: "10.20.0.7",
      environment: "production",
      criticality: "high",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: ADMIN.name,
      provider_responsible_user_id: leadId,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [asset.id],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(admin, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    const [{ documents }] = await call<{ documents: { id: string }[] }[]>(lead, "GET", `audits/${auditId}/authorizations`);
    const att = await call<{ id: string }>(admin, "POST", `organizations/${clientOrg.id}/ownership/ip-ranges`, {
      cidr: "10.20.0.0/24",
      document_id: documents[0].id,
      authorized_person_name: ADMIN.name,
      authorized_person_title: "Director general",
      statement: "Confirm că intervalul este operat de organizația noastră.",
    });
    await call(admin2, "POST", `organizations/${clientOrg.id}/ownership/ip-ranges/${att.id}/confirm`, {});
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });

    // A technical finding, from results submitted by an enrolled agent; the lead confirms it.
    const { token } = await call<{ token: string }>(admin, "POST", `organizations/${clientOrg.id}/agent-tokens`, { name: "Agent contestații", allowed_profiles: ["HTTP_SECURITY"] });
    const agent = new TestAgent();
    await agent.enroll(token);
    expect((await agent.post("/heartbeat", { version: "0.4.0", hostname: "srv-agent-e2e" })).status).toBe(200);
    await call(lead, "POST", `audits/${auditId}/technical/tasks`, {
      profile_key: "HTTP_SECURITY",
      location: "agent",
      asset_id: asset.id,
      agent_id: agent.agentId,
      confirm: true,
    });
    const claimed = (await agent.post("/tasks/claim")).body.task.payload;
    expect((await agent.post(`/tasks/${claimed.task_id}/start`, { execution_id: claimed.execution_id })).body.go).toBe(true);
    const url = "https://10.20.0.7/";
    const sent = await agent.post(`/tasks/${claimed.task_id}/results`, {
      execution_id: claimed.execution_id,
      results: [
        rawResult("http.headers", "10.20.0.7", {
          url,
          final_url: url,
          status: 200,
          // Only HSTS is missing: an unreviewed finding would block the report's review.
          headers: { "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "x-frame-options": "DENY" },
          cookies: [],
        }),
      ],
    });
    expect(sent.status, JSON.stringify(sent.body)).toBe(200);
    const findings = await call<{ id: string; rule_id: string }[]>(lead, "GET", `audits/${auditId}/technical/findings`);
    const hsts = findings.find((f) => f.rule_id === "http.missing_hsts")!;
    await call(lead, "POST", `audits/${auditId}/technical/findings/${hsts.id}/review`, { status: "CONFIRMED", note: "Antetul lipsește." });
    const evidence = await call<{ id: string }[]>(lead, "GET", `audits/${auditId}/technical/evidence`);
    for (const e of evidence) await call(lead, "POST", `audits/${auditId}/technical/evidence/${e.id}/review`, { validation: "reviewed", note: "Verificată." });

    // A vulnerability from declared software, confirmed by the lead.
    await call(admin, "POST", `organizations/${clientOrg.id}/assets/${asset.id}/software`, {
      vendor: "Apache",
      product: "HTTP Server",
      version: "2.4.49",
      cpe: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
      source: "client_declared",
    });
    await call(lead, "POST", `audits/${auditId}/vulnerabilities/correlate`);
    const matches = await call<{ items: { id: string; cve_id: string }[] }>(lead, "GET", `audits/${auditId}/vulnerabilities`);
    matchId = matches.items.find((m) => m.cve_id === CVE)!.id;
    await call(lead, "POST", `audits/${auditId}/vulnerabilities/${matchId}/decision`, { status: "CONFIRMED", note: "Versiunea este confirmată din configurație." });

    // A document in the client's library.
    const doc = await call<{ id: string }>(admin, "POST", `organizations/${clientOrg.id}/library/documents`, { title: `Schema rețelei ${RUN}`, doc_type: "record", classification: "internal" });
    await call(admin, "POST", `library/documents/${doc.id}/versions`, undefined, { file: { name: "retea.pdf", mimeType: "application/pdf", buffer: PDF } });
    const { version } = await call<{ version: number }>(admin, "GET", `library/documents/${doc.id}`);
    await call(admin, "POST", `library/documents/${doc.id}/status`, { version, status: "ACTIVE" });
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, admin, admin2, user, outsider]) await p?.context().close();
  });

  test("a client administrator contests a finding; the finding does not change", async () => {
    // A client user sees the finding but is not offered the action.
    await user.goto(`/ro/app/audits/${auditId}/technical/findings`);
    await expect(user.getByTestId("finding-http_missing_hsts")).toBeVisible();
    await expect(user.getByTestId("contest-open")).toHaveCount(0);

    await admin.goto(`/ro/app/audits/${auditId}/technical/findings`);
    const card = admin.getByTestId("finding-http_missing_hsts");
    await expect(card).toContainText("Medie");
    await card.getByTestId("contest-open").click();
    await card.getByTestId("contest-grounds").selectOption("severity");
    await card.getByTestId("contest-statement").fill("Prea scurt");
    await card.getByTestId("contest-submit").click();
    await expect(card.getByText("Scrieți cel puțin 20 caractere.")).toBeVisible();
    await card.getByTestId("contest-statement").fill(XSS);
    await card.getByTestId("contest-submit").click();
    await expect(admin).toHaveURL(/\/contestations\/[0-9a-f-]{36}$/);
    findingContestation = admin.url().split("/").pop()!;
    await expect(admin.getByTestId("contestation-heading")).toContainText("CTS-001");
    await expect(admin.getByTestId("contestation-status")).toHaveText("Așteaptă echipa");
    await expect(admin.getByTestId("contestation-statement")).toHaveText(XSS);
    await expect(admin.getByTestId("contestation-item")).toContainText("Confirmată · Medie");

    // Evidence: an uploaded file and a version from the client's library.
    const upload = admin.getByTestId("evidence-form");
    await upload.locator('input[type="file"]').setInputFiles({ name: "firewall.pdf", mimeType: "application/pdf", buffer: PDF });
    await upload.getByRole("button", { name: "Încarcă" }).click();
    const evidence = admin.getByTestId("contestation-evidence");
    await expect(evidence).toContainText("firewall.pdf");
    await expect(evidence).toContainText("Curat");
    await admin.getByTestId("contest-library-open").click();
    await admin.getByTestId("contest-library-submit").click();
    await expect(evidence).toContainText("DOC-001");
    expect(await xss(admin)).toBeUndefined();

    await admin.goto(`/ro/app/audits/${auditId}/technical/findings`);
    await expect(card).toContainText("Medie");
    await expect(card.getByTestId("finding-status")).toHaveText("Confirmată");
    await expect(card.getByTestId("contested-badge")).toHaveText("Contestată CTS-001");
    await expect(card.getByTestId("contest-open")).toHaveCount(0);
  });

  test("the lead responds but cannot decide; the reviewer lowers the severity", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/contestations`);
    await lead.getByTestId("contestation-CTS-001").getByRole("link").click();
    await expect(lead.getByTestId("contestation-statement")).toHaveText(XSS);
    expect(await xss(lead)).toBeUndefined();
    const respond = lead.getByTestId("respond-form");
    await respond.getByLabel("Răspunsul către client *").fill("Antetul lipsește, dar expunerea este limitată la rețeaua de administrare.");
    await respond.getByLabel("Notă internă").fill("De verificat regulile de firewall.");
    await respond.getByRole("button", { name: "Trimite răspunsul" }).click();
    await expect(lead.getByTestId("contestation-status")).toHaveText("Așteaptă decizia");
    await expect(lead.getByTestId("decision-form")).toHaveCount(0);
    await expect(lead.getByTestId("cannot-decide")).toBeVisible();
    const { version } = await call<{ version: number }>(lead, "GET", `audits/${auditId}/contestations/${findingContestation}`);
    expect(
      await status(lead, "POST", `audits/${auditId}/contestations/${findingContestation}/decide`, {
        version,
        outcome: "DISMISSED",
        note: "Încercare de decizie a auditorului coordonator.",
      }),
    ).toBe(403);

    await reviewer.goto(`/ro/app/audits/${auditId}/contestations/${findingContestation}`);
    const form = reviewer.getByTestId("decision-form");
    await form.getByTestId("decision-note").fill("Dovezile arată că serviciul nu este expus public.");
    await form.getByTestId("decision-submit").click();
    await expect(form.getByText("Obligatoriu.")).toBeVisible();
    await form.getByTestId("decision-kind").selectOption("severity");
    // Only levels below the current one are offered.
    await expect(form.getByTestId("decision-severity").locator("option")).toHaveText(["Selectați…", "Scăzută", "Informativ"]);
    await form.getByTestId("decision-severity").selectOption("low");
    await form.getByTestId("decision-submit").click();
    await expect(reviewer.getByTestId("contestation-status")).toHaveText("Admisă");
    await expect(reviewer.getByTestId("contestation-change")).toContainText("Medie → Scăzută");

    // The client sees the decision, but neither who decided nor the internal note.
    await admin.goto(`/ro/app/audits/${auditId}/contestations/${findingContestation}`);
    await expect(admin.getByTestId("contestation-decision")).toContainText("nu este expus public");
    await expect(admin.getByText(REVIEWER.name)).toHaveCount(0);
    await expect(admin.getByText("De verificat regulile de firewall.")).toHaveCount(0);
    await admin.goto(`/ro/app/audits/${auditId}/technical/findings`);
    const card = admin.getByTestId("finding-http_missing_hsts");
    await expect(card).toContainText("Scăzută");
    await expect(card.getByTestId("finding-status")).toHaveText("Confirmată");
    await expect(card.getByTestId("contest-open")).toHaveCount(0);
  });

  test("a report is not approved while a vulnerability is contested; dismissal changes nothing", async () => {
    await admin.goto(`/ro/app/audits/${auditId}/vulnerabilities/${matchId}`);
    await admin.getByTestId("contest-open").click();
    await admin.getByTestId("contest-statement").fill("Modulul vulnerabil nu este activat pe acest server.");
    await admin.getByTestId("contest-submit").click();
    await expect(admin.getByTestId("contestation-heading")).toContainText("CTS-002");
    const second = admin.url().split("/").pop()!;
    await lead.goto(`/ro/app/audits/${auditId}/vulnerabilities`);
    await expect(lead.getByTestId(`match-${CVE}`).getByTestId("contested-badge")).toHaveText("Contestată CTS-002");

    const generate = async () => {
      await lead.goto(`/ro/app/audits/${auditId}/reports`);
      await lead.getByTestId("report-technical").getByRole("link", { name: "Raport tehnic" }).click();
      await lead.getByTestId("generate-version").getByRole("button", { name: "Generează versiunea" }).click();
    };
    const toApproval = async (n: number) => {
      await lead.getByTestId(`version-${n}`).getByRole("link", { name: new RegExp(`v${n}`) }).click();
      await expect(lead).toHaveURL(/\/versions\/[0-9a-f-]{36}$/);
      versionUrl = lead.url().replace(/^https?:\/\/[^/]+\/ro/, "");
      await lead.getByTestId("action-submit").getByRole("button").click();
      await expect(lead.getByTestId("version-status")).toHaveText("Revizia auditorului");
      await lead.getByTestId("action-complete_review").getByRole("button").click();
      await expect(lead.getByTestId("version-status")).toHaveText("Aprobare reviewer");
    };
    await lead.goto(`/ro/app/audits/${auditId}/reports`);
    const create = lead.getByTestId("create-report");
    await create.getByLabel("Tip de raport").selectOption("technical");
    await create.getByRole("button", { name: "Creează raportul" }).click();
    await generate();
    await toApproval(1);
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    await reviewer.goto(`/ro${versionUrl}`);
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    await expect(reviewer.getByTestId("action-approve")).toContainText("contestație deschisă");
    await expect(reviewer.getByTestId("version-status")).toHaveText("Aprobare reviewer");

    // Response, then dismissal by the reviewer: the vulnerability stays confirmed.
    await lead.goto(`/ro/app/audits/${auditId}/contestations/${second}`);
    const respond = lead.getByTestId("respond-form");
    await respond.getByLabel("Răspunsul către client *").fill("Configurația primită arată modulul activat.");
    await respond.getByRole("button", { name: "Trimite răspunsul" }).click();
    await expect(lead.getByTestId("contestation-status")).toHaveText("Așteaptă decizia");
    await reviewer.goto(`/ro/app/audits/${auditId}/contestations/${second}`);
    await reviewer.getByTestId("decision-outcome").selectOption("DISMISSED");
    await expect(reviewer.getByTestId("decision-kind")).toHaveCount(0);
    await reviewer.getByTestId("decision-note").fill("Configurația contrazice afirmația clientului.");
    await reviewer.getByTestId("decision-submit").click();
    await expect(reviewer.getByTestId("contestation-status")).toHaveText("Respinsă");
    await admin.goto(`/ro/app/audits/${auditId}/vulnerabilities/${matchId}`);
    await expect(admin.getByTestId("vuln-status").first()).toHaveText("Confirmată");
    await expect(admin.getByTestId("contested-badge")).toHaveCount(0);
    await expect(admin.getByTestId("contest-open")).toHaveCount(0);

    // The old version predates the decision: a new one is needed, and it can be approved.
    await reviewer.goto(`/ro${versionUrl}`);
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    await expect(reviewer.getByTestId("action-approve")).toContainText("Generați o versiune nouă");
    await generate();
    await toApproval(2);
    await reviewer.goto(`/ro${versionUrl}`);
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    await expect(reviewer.getByTestId("version-status")).toHaveText("Aprobată", { timeout: 30_000 });
  });

  test("other tenants get 404 and the English UI works", async () => {
    expect(await status(outsider, "GET", `audits/${auditId}/contestations`)).toBe(404);
    expect(await status(outsider, "GET", `audits/${auditId}/contestations/${findingContestation}`)).toBe(404);
    for (const path of ["", `/${findingContestation}`]) {
      await outsider.goto(`/ro/app/audits/${auditId}/contestations${path}`);
      await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    }
    await lead.goto(`/en/app/audits/${auditId}/contestations`);
    await expect(lead.getByRole("heading", { name: "Contestations", level: 2 })).toBeVisible();
    await expect(lead.getByTestId("contestation-CTS-001")).toContainText("Upheld");
    await expect(lead.getByTestId("contestation-CTS-002")).toContainText("Dismissed");
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(lead, { only: /contestations/, atLeast: 2 });
    await crawlAccessible(admin, { only: /contestations/, atLeast: 2 });
  });
});
