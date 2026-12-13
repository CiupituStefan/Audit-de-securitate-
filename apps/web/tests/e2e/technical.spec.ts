import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { AGENT_GATEWAY_SECRET, API_URL, E2E_PASSWORD, TECH_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 04 — technical audit engine through the UI, against the real stack.
 *
 * Setup (organisations, users, an audit IN_PROGRESS with an approved scope, an approved
 * authorization and a confirmed IP attestation) goes through the public API with each
 * party's own browser session. The technical flows are then driven through the UI.
 *
 * The target network 10.20.0.0/24 is declared "public" for the cloud scanner only via
 * CA_TECHNICAL_TEST_PUBLIC_CIDRS (test environments only; refused in production).
 * No scan is executed against any real host: no executor claims the cloud tasks here,
 * and the local agent below only enrols and sends heartbeats. Real execution through
 * the mTLS gateway is covered by apps/api/tests/test_agent_e2e.py.
 */

const RUN = `t${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Tudor Tehnic" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Irina Client" };
const CADMIN2 = { email: `ciso.${RUN}@client-e2e.example.com`, name: "Paul Securitate" };
const CUSER = { email: `user.${RUN}@client-e2e.example.com`, name: "Dan Utilizator" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Alex Extern" };
const CLIENT_NAME = `E2E Tehnic SA ${RUN}`;
const ASSET = `srv-tehnic-${RUN}`;
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

/** Calls the API with the page's own session (same-origin proxy, CSRF header). */
async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(multipart ? { multipart: multipart as never } : data !== undefined ? { data } : {}),
  });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (res.status() === 204 ? {} : await res.json()) as T;
}

async function signInAndEnroll(browser: Browser, email: string): Promise<Page> {
  const context = await browser.newContext();
  const page = await context.newPage();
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
  return page;
}

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await completeMfa(page, email); // R34: MFA for every account
  return page;
}

/** Minimal executor identity: local EC key + CSR (openssl), enrolment, signed heartbeat. */
class TestAgent {
  key = "";
  cert = "";
  agentId = "";

  async enroll(token: string) {
    const dir = mkdtempSync(join(tmpdir(), "ca-e2e-agent-"));
    try {
      execFileSync("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", join(dir, "k.pem")]);
      execFileSync("openssl", ["req", "-new", "-key", join(dir, "k.pem"), "-subj", "/CN=agent-request", "-out", join(dir, "r.csr")]);
      this.key = readFileSync(join(dir, "k.pem"), "utf8");
      const csr = readFileSync(join(dir, "r.csr"), "utf8");
      const api = await request.newContext({ baseURL: API_URL });
      const res = await api.post("/api/v1/agent/enroll", {
        headers: { "X-Agent-Gateway-Secret": AGENT_GATEWAY_SECRET },
        data: { token, csr_pem: csr, version: "0.4.0", hostname: "srv-agent-e2e" },
      });
      expect(res.status(), await res.text()).toBe(201);
      const body = await res.json();
      this.cert = body.certificate_pem;
      this.agentId = body.agent_id;
      await api.dispose();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  /** Signed exactly like apps/agent/cyberaudit_agent/client.py (what the gateway forwards). */
  async post(path: string, payload: unknown = {}) {
    const full = `/api/v1/agent${path}`;
    const body = JSON.stringify(payload);
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = randomBytes(16).toString("hex");
    const message = `POST\n${full}\n${ts}\n${nonce}\n${createHash("sha256").update(body).digest("hex")}`;
    // Padded URL-safe base64, as base64.urlsafe_b64encode in the Python agent.
    const signature = sign("sha256", Buffer.from(message), createPrivateKey(this.key)).toString("base64").replace(/\+/g, "-").replace(/\//g, "_");
    const api = await request.newContext({ baseURL: API_URL });
    const res = await api.post(full, {
      headers: {
        "Content-Type": "application/json",
        "X-Agent-Gateway-Secret": AGENT_GATEWAY_SECRET,
        "X-Client-Cert": encodeURIComponent(this.cert),
        "X-Agent-Timestamp": ts,
        "X-Agent-Nonce": nonce,
        "X-Agent-Signature": signature,
      },
      data: body,
    });
    const out = { status: res.status(), body: await res.json().catch(() => null) };
    await api.dispose();
    return out;
  }
}

test.describe.serial("technical audit engine", () => {
  let lead: Page;
  let client: Page;
  let auditId = "";
  let clientOrgId = "";
  const agent = new TestAgent();

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    // Platform administrator: organisations, members, provider↔client link.
    const admin = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await admin.post("auth/login", { data: { email: TECH_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status, "the technical-suite administrator is created fresh for each run").toBe("mfa_enrollment_required");
      const start = await (await admin.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await admin.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
      session = await (await admin.get("auth/session")).json();
    }
    csrf = (await admin.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await admin.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma Tehnic ${RUN}`, slug: `e2e-tfirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client ${RUN}`, slug: `e2e-tother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: CLIENT_NAME, slug: `e2e-tclient-${RUN}`, kind: "client" });
    clientOrgId = clientOrg.id;
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [clientOrg, CADMIN2, "client_admin"],
      [clientOrg, CUSER, "client_user"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await admin.dispose();

    lead = await signInAndEnroll(browser, LEAD.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    const second = await signInAndEnroll(browser, CADMIN2.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;

    // Audit with an approved scope covering 10.20.0.0/24.
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit tehnic ${RUN}`,
      lead_auditor_id: leadUser.id,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Verificări tehnice cu impact redus.",
      systems: [],
      networks: ["10.20.0.0/24"],
      domains: [],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "NIST SP 800-115",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(client, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    const asset = await call<{ id: string }>(client, "POST", `organizations/${clientOrg.id}/assets`, {
      name: ASSET,
      asset_type: "server",
      ip_address: "10.20.0.5",
      environment: "production",
      criticality: "high",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: "Ioana Director",
      provider_responsible_user_id: leadUser.id,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [asset.id],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(client, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    const [{ documents }] = await call<{ documents: { id: string }[] }[]>(lead, "GET", `audits/${auditId}/authorizations`);
    const doc = documents[0];
    // Proof of control of the range, confirmed by a second client administrator.
    const att = await call<{ id: string }>(client, "POST", `organizations/${clientOrg.id}/ownership/ip-ranges`, {
      cidr: "10.20.0.0/24",
      document_id: doc.id,
      authorized_person_name: "Ioana Director",
      authorized_person_title: "Director general",
      statement: "Confirm că intervalul este operat de organizația noastră.",
    });
    await call(second, "POST", `organizations/${clientOrg.id}/ownership/ip-ranges/${att.id}/confirm`, {});
    await second.context().close();
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) {
      await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    }
  });

  test.afterAll(async () => {
    await lead?.context().close();
    await client?.context().close();
  });

  test("profiles and dashboard are listed in Romanian", async () => {
    await lead.getByRole("link", { name: "Audit tehnic", exact: true }).click();
    await expect(lead).toHaveURL(/\/ro\/app\/technical$/);
    await expect(lead.getByRole("heading", { level: 1, name: "Audit tehnic" })).toBeVisible();
    await expect(lead.getByText("Nu a fost solicitată încă nicio sarcină tehnică.", { exact: false })).toBeVisible();
    await expect(lead.getByText("Integrare INCOMPLETĂ")).toBeVisible();
    await lead.getByRole("link", { name: "Profiluri de scanare" }).click();
    const tcp = lead.getByTestId("profile-LIMITED_TCP_CONNECTIVITY");
    await expect(tcp).toContainText("Conectivitate TCP limitată");
    await expect(tcp).toContainText("Necesită aprobare suplimentară din partea clientului");
    await expect(tcp).toContainText("tcp.connect");
    // Cloud scanner administration is not offered to a non-administrator.
    await expect(lead.getByRole("link", { name: "Scanner cloud" })).toHaveCount(0);
    await lead.goto("/ro/app/technical/cloud");
    await expect(lead.getByText("Doar administratorii platformei gestionează scannerele cloud.")).toBeVisible();
  });

  test("cloud flow: the gate refuses until the client approves the profile, then the task is queued", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    await expect(lead.getByRole("heading", { name: "Audit tehnic", exact: true })).toBeVisible();
    const form = lead.getByTestId("task-form");
    await form.getByLabel("Profil").selectOption({ label: "Conectivitate TCP limitată (v1)" });
    await form.getByLabel("Executor").selectOption({ label: "Scanner cloud" });
    await form.getByLabel("Activ", { exact: true }).selectOption({ label: `${ASSET} (10.20.0.5)` });
    await form.getByRole("button", { name: "Verifică autorizarea" }).click();
    await expect(form.getByTestId("eligibility")).toContainText("Controlul de autorizare refuză această sarcină.");
    await expect(form.getByTestId("eligibility")).toContainText("Clientul a acordat aprobarea suplimentară");
    // Queuing needs an explicit confirmation.
    await expect(form.getByRole("button", { name: "Pune sarcina în coadă" })).toBeDisabled();

    await client.goto(`/ro/app/audits/${auditId}/technical`);
    await expect(client.getByTestId("task-form")).toHaveCount(0);
    const consents = client.getByTestId("consents");
    await consents.getByRole("listitem").filter({ hasText: "Conectivitate TCP limitată" }).getByRole("button", { name: "Aprobă profilul" }).click();
    await expect(consents.getByRole("listitem").filter({ hasText: "Conectivitate TCP limitată" })).toContainText(`Aprobat de ${CADMIN.name}`);

    await form.getByRole("button", { name: "Verifică autorizarea" }).click();
    await expect(form.getByTestId("eligibility")).toContainText("Controlul de autorizare permite această sarcină.");
    await form.getByLabel("Confirm că această verificare", { exact: false }).check();
    await form.getByRole("button", { name: "Pune sarcina în coadă" }).click();
    await expect(form.getByText("Sarcina a fost pusă în coadă.", { exact: false })).toBeVisible();
    const row = lead.getByTestId("task-table").getByRole("row").filter({ hasText: "Conectivitate TCP limitată" });
    await expect(row.getByTestId("task-status")).toHaveText("În coadă");
    await expect(row).toContainText("coadă (nepreluată încă)");
  });

  test("errors: the API's gate refusal and missing fields are shown", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    const form = lead.getByTestId("task-form");
    // A DNS profile on a server without host name: refused by the server, not by the browser.
    await form.getByLabel("Profil").selectOption({ label: "Securitate DNS (v1)" });
    await form.getByLabel("Executor").selectOption({ label: "Scanner cloud" });
    // The passive web (ZAP) profile is disabled by its feature flag: not offered at all.
    await expect(form.getByLabel("Profil").locator("option", { hasText: "Analiză web pasivă" })).toHaveCount(0);
    await form.getByLabel("Activ", { exact: true }).selectOption({ label: `${ASSET} (10.20.0.5)` });
    await form.getByLabel("Confirm că această verificare", { exact: false }).check();
    await form.getByRole("button", { name: "Pune sarcina în coadă" }).click();
    await expect(form.getByTestId("task-error")).toBeVisible();
    // Local agent without an agent selected: field error, nothing sent.
    await form.getByLabel("Profil").selectOption({ label: "Securitate TLS (v1)" });
    await form.getByLabel("Executor").selectOption({ label: "Agent local" });
    await form.getByLabel("Confirm că această verificare", { exact: false }).check();
    await form.getByRole("button", { name: "Pune sarcina în coadă" }).click();
    await expect(form.locator("#task-agent-error")).toHaveText("Câmpul este obligatoriu.");
  });

  test("stop task: details show the signed task and its events; a stopped task is never restarted", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    await lead.getByTestId("task-table").getByRole("link", { name: "Conectivitate TCP limitată" }).click();
    await expect(lead.getByRole("heading", { name: "Detalii sarcină" })).toBeVisible();
    await expect(lead.getByTestId("task-events")).toContainText("Creată (autorizare verificată)");
    // The envelope is signed only when an executor claims the task (bound to that executor).
    await expect(lead.getByText("SHA-256 al sarcinii semnate")).toHaveCount(0);
    await lead.getByRole("button", { name: "Oprește sarcina" }).click();
    // A reason is required.
    await lead.getByRole("button", { name: "Confirmă oprirea" }).click();
    await expect(lead.getByRole("alert").filter({ hasText: "Câmpul este obligatoriu." })).toBeVisible();
    await lead.getByLabel("Motiv").fill("Fereastră de mentenanță anunțată de client");
    await lead.getByRole("button", { name: "Confirmă oprirea" }).click();
    await expect(lead.getByTestId("task-status")).toHaveText("Oprită");
    await expect(lead.getByTestId("stop-reason")).toContainText("Fereastră de mentenanță");
    await expect(lead.getByTestId("task-events")).toContainText("Oprită");
    await expect(lead.getByRole("button", { name: "Oprește sarcina" })).toHaveCount(0);
  });

  test("emergency stop of the audit by the client blocks new tasks until it is lifted", async () => {
    await client.goto(`/ro/app/audits/${auditId}/technical`);
    await client.getByRole("button", { name: "Oprește toate execuțiile tehnice pentru acest audit" }).click();
    await client.getByLabel("Motiv").fill("Incident în curs pe infrastructură");
    await client.getByRole("button", { name: "Confirmă oprirea" }).click();
    const stops = client.getByTestId("stops-list");
    await expect(stops).toContainText("Incident în curs pe infrastructură");
    await expect(stops.getByRole("listitem").filter({ hasText: "Incident în curs pe infrastructură" })).toContainText("Activă");

    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    const form = lead.getByTestId("task-form");
    await form.getByLabel("Profil").selectOption({ label: "Securitate HTTP (v1)" });
    await form.getByLabel("Executor").selectOption({ label: "Scanner cloud" });
    await form.getByLabel("Activ", { exact: true }).selectOption({ label: `${ASSET} (10.20.0.5)` });
    await form.getByRole("button", { name: "Verifică autorizarea" }).click();
    await expect(form.getByTestId("eligibility")).toContainText("Nu se aplică nicio oprire de urgență");

    const auditStop = stops.getByRole("listitem").filter({ hasText: "Incident în curs pe infrastructură" });
    await auditStop.getByRole("button", { name: "Ridică oprirea" }).click();
    await auditStop.getByLabel("Motiv").fill("Incident închis");
    await auditStop.getByRole("button", { name: "Ridică oprirea" }).click();
    await expect(auditStop).toContainText("Ridicată");
    await form.getByRole("button", { name: "Verifică autorizarea" }).click();
    await expect(form.getByTestId("eligibility")).toContainText("Controlul de autorizare permite această sarcină.");
  });

  test("agent flow: single-use token, enrolment, agent task, revocation stops it", async () => {
    await client.goto("/ro/app/technical/agents");
    await expect(client.getByRole("heading", { level: 1, name: "Agenți locali" })).toBeVisible();
    await expect(client.getByText("Nu este înregistrat niciun agent pentru această organizație.")).toBeVisible();
    const tokenForm = client.getByTestId("token-form");
    // Client-side validation before anything is sent.
    await tokenForm.getByRole("button", { name: "Creează token de înregistrare" }).click();
    await expect(tokenForm.locator("#token-name-error")).toHaveText("Câmpul este obligatoriu.");
    await tokenForm.getByLabel("Nume").fill("Agent datacenter");
    await tokenForm.getByLabel("Securitate TLS").check();
    await tokenForm.getByRole("button", { name: "Creează token de înregistrare" }).click();
    await expect(tokenForm.getByTestId("token-created")).toContainText("este afișat o singură dată");
    const token = (await tokenForm.getByTestId("token-value").textContent())!.trim();
    expect(token).toMatch(/^car_/);
    await expect(client.getByTestId("agent-tokens")).toContainText("Neutilizat");

    await agent.enroll(token);
    // The token is burned: a second enrolment with it is refused.
    const again = await (await request.newContext({ baseURL: API_URL })).post("/api/v1/agent/enroll", {
      headers: { "X-Agent-Gateway-Secret": AGENT_GATEWAY_SECRET },
      data: { token, csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\n" + "A".repeat(120) + "\n-----END CERTIFICATE REQUEST-----\n" },
    });
    expect([400, 401, 403, 422]).toContain(again.status());
    const hb = await agent.post("/heartbeat", { version: "0.4.0", hostname: "srv-agent-e2e" });
    expect(hb.status).toBe(200);
    expect(hb.body.status).toBe("active");

    await client.reload();
    await expect(client.getByTestId("agent-tokens")).toContainText("Utilizat");
    const agentRow = client.getByTestId("agents").getByRole("listitem").filter({ hasText: "Agent datacenter" });
    await expect(agentRow).toContainText("Conectat");
    await expect(agentRow).toContainText("srv-agent-e2e");

    // The lead queues a TLS check on the agent (no hostname needed for the server asset).
    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    const form = lead.getByTestId("task-form");
    await form.getByLabel("Profil").selectOption({ label: "Securitate TLS (v1)" });
    await form.getByLabel("Executor").selectOption({ label: "Agent local" });
    await form.getByLabel("Activ", { exact: true }).selectOption({ label: `${ASSET} (10.20.0.5)` });
    await form.getByLabel("Agent", { exact: true }).selectOption({ label: "Agent datacenter (Conectat)" });
    await form.getByLabel("Confirm că această verificare", { exact: false }).check();
    await form.getByRole("button", { name: "Pune sarcina în coadă" }).click();
    await expect(form.getByText("Sarcina a fost pusă în coadă.", { exact: false })).toBeVisible();

    // Agent details: the task is visible; revocation stops it and the identity is refused.
    await agentRow.getByRole("link", { name: "Agent datacenter" }).click();
    await expect(client.getByTestId("agent-name")).toHaveText("Agent datacenter");
    const agentTasks = client.getByTestId("task-table");
    await expect(agentTasks.getByTestId("task-status")).toHaveText("În coadă");
    await client.getByRole("button", { name: "Revocă agentul" }).click();
    await client.getByLabel("Motiv").fill("Server scos din funcțiune");
    await client.getByRole("button", { name: "Revocă agentul" }).click();
    await expect(client.getByText("Revocat").first()).toBeVisible();
    await expect(agentTasks.getByTestId("task-status")).toHaveText("Oprită");
    const refused = await agent.post("/heartbeat", {});
    expect(refused.status).toBe(401);
  });

  test("English UI for the same technical pages", async () => {
    await lead.getByRole("group", { name: "Schimbă limba" }).getByRole("button", { name: "en" }).click();
    await lead.goto(`/en/app/audits/${auditId}/technical`);
    await expect(lead.getByRole("heading", { name: "Technical audit", exact: true })).toBeVisible();
    await expect(lead.getByRole("button", { name: "Queue the task" })).toBeVisible();
    await expect(lead.getByTestId("task-table").getByTestId("task-status").first()).toHaveText("Stopped");
    await lead.getByRole("link", { name: "Findings" }).click();
    await expect(lead.getByText("No finding.")).toBeVisible();
    await lead.goto("/en/app/technical/history");
    await expect(lead.getByRole("heading", { level: 1, name: "Execution history" })).toBeVisible();
    await lead.getByLabel("Status").selectOption({ label: "Stopped" });
    await lead.getByRole("button", { name: "Show" }).click();
    await expect(lead).toHaveURL(/status=STOPPED/);
    await expect(lead.getByTestId("history-table").getByTestId("task-status").first()).toHaveText("Stopped");
    // Restore Romanian for the account.
    await lead.getByRole("group", { name: "Switch language" }).getByRole("button", { name: "ro" }).click();
  });

  test("insufficient permissions: client user and outsider", async ({ browser }) => {
    const user = await signIn(browser, CUSER.email);
    const locale = new URL(user.url()).pathname.split("/")[1];
    await user.goto(`/${locale}/app/audits/${auditId}/technical`);
    await expect(user.getByTestId("task-table")).toBeVisible();
    // No request form, no stop, no raw evidence for a client user.
    await expect(user.getByTestId("task-form")).toHaveCount(0);
    await expect(user.getByRole("button", { name: /Oprește toate|Stop all/ })).toHaveCount(0);
    await expect(user.getByRole("link", { name: /Depozit de dovezi|Evidence repository/ })).toHaveCount(0);
    await user.goto(`/${locale}/app/audits/${auditId}/technical/evidence`);
    await expect(user.getByText(/disponibile doar firmei de audit|available to the audit firm only/)).toBeVisible();
    // The API refuses raw evidence too (not only the UI).
    const res = await user.request.get(`/api/v1/audits/${auditId}/technical/evidence`);
    expect(res.status()).toBe(403);
    await user.goto(`/${locale}/app/technical/agents`);
    await expect(user.getByText(/Doar administratorii clientului pot înregistra agenți|Only client administrators can register agents/)).toBeVisible();
    await expect(user.getByTestId("token-form")).toHaveCount(0);
    const tokenRes = await user.request.post(`/api/v1/organizations/${clientOrgId}/agent-tokens`, {
      headers: { "X-CSRF-Token": (await user.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "", Origin: WEB_URL },
      data: { name: "x-agent", allowed_profiles: ["TLS_SECURITY"] },
    });
    expect(tokenRes.status()).toBe(403);
    await user.context().close();

    const outsider = await signIn(browser, OUTSIDER.email);
    const loc2 = new URL(outsider.url()).pathname.split("/")[1];
    for (const path of ["technical", "technical/findings", "technical/evidence"]) {
      await outsider.goto(`/${loc2}/app/audits/${auditId}/${path}`);
      await expect(outsider.getByRole("heading", { name: /Pagina nu a fost găsită|Page not found/ })).toBeVisible();
    }
    const direct = await outsider.request.get(`/api/v1/audits/${auditId}/technical/tasks`);
    expect(direct.status()).toBe(404);
    await outsider.context().close();
  });
});
