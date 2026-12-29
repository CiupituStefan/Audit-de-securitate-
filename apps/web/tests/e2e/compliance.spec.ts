import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, COMPLIANCE_ADMIN_EMAIL, E2E_PASSWORD, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 17 — compliance that can be proven and followed, through the UI and against the
 * real stack (synthetic data; the list of controls is made up for the test and is not the
 * text of any standard).
 *
 * The scope contains a framework nobody has a list for: the lead and the client are told.
 * The firm imports its own list; the team assesses with sources; the non-compliance
 * reaches the client only after the audit is completed and the report published; the
 * client declares it fixed; the next audit assesses it again and records the verification.
 * The client's own list stays invisible until it is offered. An outsider gets nothing.
 */

const RUN = `y${Date.now().toString(36)}`;
const FIRM_ADMIN = { email: `fadmin.${RUN}@firm-e2e.example.com`, name: "Fina Admin" };
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Ana Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rita Reviewer" };
const ADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Corina Admin" };
const USER = { email: `user.${RUN}@client-e2e.example.com`, name: "Ugo User" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Otto Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const XSS = `<img src=x onerror="window.__xss=1">`;
const HEAD = "control_id,title,title_ro,description,parent,kind\n";
const LIST = `${HEAD}G,Governance,Guvernanță,,,heading
G.1,ICT risk framework,Cadru de risc TIC,=1+1 ${XSS},G,requirement
G.2,Incident register,Registrul incidentelor,,G,requirement
G.3,Exercises,Exerciții,,G,recommendation
G.4,Suppliers,Furnizori,,G,requirement
`;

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


test.describe.serial("Sprint 17 — compliance, from the scope to the next audit", () => {
  let firmAdmin: Page;
  let lead: Page;
  let reviewer: Page;
  let admin: Page;
  let user: Page;
  let outsider: Page;
  let clientId = "";
  let first = "";
  let second = "";
  const ids: Record<string, string> = {};

  async function newAudit(title: string): Promise<string> {
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: ids.firm,
      client_organization_id: clientId,
      title,
      lead_auditor_id: ids.lead,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    await call(lead, "POST", `audits/${audit.id}/team`, { user_id: ids.reviewer, role: "reviewer" });
    return audit.id;
  }

  /** From an approved scope to IN_PROGRESS. */
  async function start(auditId: string): Promise<void> {
    const base = `audits/${auditId}`;
    const authz = await call<{ id: string }>(lead, "POST", `${base}/authorizations`, {
      client_signatory_name: ADMIN.name,
      provider_responsible_user_id: ids.lead,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [ids.asset],
    });
    await call(lead, "POST", `${base}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(admin, "POST", `${base}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) await call(lead, "POST", `${base}/transitions`, { to_status: to });
  }

  /** A compliance report, from draft to publication (its own pages: reports.spec.ts). */
  async function publishReport(auditId: string): Promise<void> {
    const base = `audits/${auditId}/reports`;
    const report = await call<{ id: string }>(lead, "POST", base, { kind: "compliance" });
    const version = `${base}/${report.id}/versions/${(await call<{ id: string }>(lead, "POST", `${base}/${report.id}/versions`, {})).id}`;
    const move = (by: Page, action: string) => call(by, "POST", `${version}/transition`, { action, note: "Verificat." });
    await move(lead, "submit");
    await move(lead, "complete_review");
    await move(reviewer, "approve");
    const read = () => call<{ status: string; artifact_pdf_sha256: string }>(lead, "GET", version);
    await expect.poll(async () => (await read()).status, { timeout: 60_000 }).toBe("APPROVED");
    await call(lead, "POST", `${version}/signature`, { document_sha256: (await read()).artifact_pdf_sha256 });
    await move(lead, "publish");
  }

  const controlUrl = (auditId: string, control: string) => `/ro/app/audits/${auditId}/reports/compliance/control?framework=dora&control=${control}`;

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    const session = await (await api.post("auth/login", { data: { email: COMPLIANCE_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const begun = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(begun.secret) } });
    }
    csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const firm = await post("organizations", { name: `E2E Firma Y ${RUN}`, slug: `e2e-yfirm-${RUN}`, kind: "provider" });
    const client = await post("organizations", { name: `E2E Client Y ${RUN}`, slug: `e2e-yclient-${RUN}`, kind: "client" });
    const other = await post("organizations", { name: `E2E Alt Client Y ${RUN}`, slug: `e2e-yother-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [firm, FIRM_ADMIN, "org_admin"],
      [firm, LEAD, "lead_auditor"],
      [firm, REVIEWER, "auditor"],
      [client, ADMIN, "client_admin"],
      [client, USER, "client_user"],
      [other, OUTSIDER, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${firm.id}/clients`, { client_organization_id: client.id });
    await api.dispose();
    clientId = client.id;
    ids.firm = firm.id;
    [firmAdmin, lead, reviewer] = await Promise.all([FIRM_ADMIN, LEAD, REVIEWER].map((u) => signInAndEnroll(browser, u.email)));
    [admin, outsider, user] = await Promise.all([signInAndEnroll(browser, ADMIN.email), signInAndEnroll(browser, OUTSIDER.email), signIn(browser, USER.email)]);
    ids.lead = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user.id;
    ids.reviewer = (await call<{ user: { id: string } }>(reviewer, "GET", "auth/session")).user.id;
    ids.asset = (await call<{ id: string }>(admin, "POST", `organizations/${clientId}/assets`, { name: `app-${RUN}`, asset_type: "server", ip_address: "10.20.0.9", environment: "production", criticality: "high" })).id;
    first = await newAudit(`Primul audit ${RUN}`);
  });

  test.afterAll(async () => {
    for (const p of [firmAdmin, lead, reviewer, admin, user, outsider]) await p?.context().close();
  });

  test("a framework without a list is announced to the lead and to the client", async () => {
    await lead.goto(`/ro/app/audits/${first}/scope`);
    await lead.getByRole("button", { name: "Începe o versiune nouă" }).click();
    const warning = lead.getByTestId("frameworks-without-list");
    await lead.getByLabel("NIS2").check();
    await expect(warning).toHaveCount(0);
    await lead.getByLabel("DORA").check();
    await expect(warning).toContainText("DORA");
    await lead.getByLabel("Obiectivele auditului").fill("Conformitatea aplicației de plăți.");
    await lead.getByLabel("Sisteme și aplicații incluse").fill("Aplicația de plăți");
    await lead.getByRole("button", { name: "Trimite spre aprobarea clientului" }).click();
    await expect(lead.getByText("În așteptarea deciziei clientului", { exact: false }).or(lead.getByTestId("scope-open-version")).first()).toBeVisible();
    await expect.poll(async () => (await call<{ status: string }[]>(lead, "GET", `audits/${first}/scope/versions`))[0].status).toBe("SUBMITTED");

    await admin.goto(`/ro/app/audits/${first}/scope`);
    await expect(admin.getByTestId("scope-open-version").getByTestId("frameworks-without-list")).toContainText("DORA");
    // A warning, not a refusal.
    await admin.getByRole("button", { name: "Aprobă domeniul" }).click();
    await expect.poll(async () => (await call<{ status: string }[]>(lead, "GET", `audits/${first}/scope/versions`))[0].status).toBe("APPROVED");
    await start(first);
    await lead.goto(`/ro/app/audits/${first}/reports/compliance`);
    await expect(lead.getByTestId("framework-dora")).toContainText("nu are o listă de controale");
  });

  test("the firm's administrator imports a list; a file with errors stores nothing", async () => {
    await firmAdmin.goto("/ro/app/control-lists");
    await expect(firmAdmin.getByTestId("lists-empty")).toBeVisible();
    const form = firmAdmin.getByTestId("list-import");
    const choose = (content: string) => form.getByLabel("Fișier CSV sau JSON *").setInputFiles({ name: "lista.csv", mimeType: "text/csv", buffer: Buffer.from(content) });
    await form.getByLabel("Cadru *").selectOption("dora");
    await form.getByLabel("Numele listei *").fill("Lista DORA a firmei");
    await form.getByLabel("Versiune *").fill("2026.1");
    await form.getByLabel("Cine a scris lista *").fill("Firma E2E");
    await form.getByLabel("De unde provine *").fill("Document intern de lucru");
    await form.getByLabel("Licență *").fill("Text propriu");
    await form.getByLabel("Drepturi de folosire *").fill("Scrisă de firmă; nu reproduce un text extern.");
    await choose(`${HEAD}G.1,Unu,,,,\nG.1,Doi,,,,\nG.2,Trei,,,Z,\n`);
    await form.getByRole("button", { name: "Verifică fișierul" }).click();
    await expect(firmAdmin.getByTestId("list-errors")).toContainText("Rândul 2: identificatorul apare de două ori");
    await expect(firmAdmin.getByTestId("list-errors")).toContainText("Rândul 3: controlul de deasupra nu există");
    await expect(firmAdmin.getByTestId("list-import-submit")).toBeDisabled();
    await choose(LIST);
    await form.getByRole("button", { name: "Verifică fișierul" }).click();
    await expect(firmAdmin.getByTestId("list-preview")).toContainText("4 controale și 1 titluri. Nimic nu este salvat încă.");
    await expect(firmAdmin.getByTestId("lists-empty")).toBeVisible();
    await firmAdmin.getByTestId("list-import-submit").click();
    const card = firmAdmin.getByTestId("list-dora-r1");
    await expect(card).toContainText("4 controale");
    await expect(card.getByTestId("list-status")).toHaveText("neverificată");
    await card.getByText("Consemnează o verificare a listei").click();
    await card.getByLabel("Ce s-a comparat *").fill("Comparată cu documentul intern.");
    await card.getByRole("button", { name: "Salvează" }).click();
    await expect(card.getByTestId("list-status")).toHaveText("verificată");
    // A formula in the file is text in the export.
    const csv = await firmAdmin.request.get((await card.getByRole("link", { name: "Descarcă lista (CSV)" }).getAttribute("href"))!);
    expect(await csv.text()).toContain("'=1+1");
  });

  test("the team assesses with sources; several controls are not applicable at once", async () => {
    await lead.goto(`/ro/app/audits/${first}/reports/compliance`);
    await lead.getByTestId("framework-dora").getByRole("link").click();
    await expect(lead.getByTestId("framework-progress")).toHaveText("0 din 4 controale evaluate");
    for (const id of ["G.3", "G.4"]) await lead.getByLabel(`Alege ${id}`).check();
    await lead.getByTestId("not-applicable").getByLabel("Motiv").fill("Entitatea nu are furnizori critici.");
    await lead.getByTestId("bulk-submit").click();
    await expect(lead.getByTestId("framework-progress")).toHaveText("2 din 4 controale evaluate");
    await expect(lead.getByTestId("control-G.4").getByTestId("conclusion")).toHaveText("Neaplicabil");
    await expect(lead.getByTestId("list-fixed")).toBeVisible();

    await lead.getByTestId("control-G.1").getByRole("link").click();
    await expect(lead.getByRole("heading", { name: "G.1 — Cadru de risc TIC" })).toBeVisible();
    const form = lead.getByTestId("assess-control");
    const save = form.getByRole("button", { name: "Salvează evaluarea" });
    await form.getByLabel("Stare").selectOption("NON_COMPLIANT");
    await form.getByLabel("Justificare *").fill(`Cadrul nu este aprobat. ${XSS}`);
    await expect(lead.getByTestId("assess-missing")).toContainText("cere o recomandare");
    await expect(save).toBeDisabled();
    await form.getByLabel("Recomandare *").fill("Aprobați cadrul de risc în conducere.");
    await save.click();
    await expect(lead.getByTestId("assessments")).toContainText("Neconform");
    expect(await lead.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();

    await lead.goto(controlUrl(first, "G.2"));
    await form.getByLabel("Stare").selectOption("COMPLIANT");
    await form.getByLabel("Justificare *").fill("Registrul este ținut la zi.");
    await expect(lead.getByTestId("assess-missing")).toContainText("cel puțin o sursă");
    await expect(save).toBeDisabled();
    await form.getByRole("button", { name: "Adaugă un interviu sau o inspecție" }).click();
    await form.getByLabel("Cum").selectOption("inspection");
    await form.getByLabel("Când").fill(isoDate(-1));
    await form.getByLabel("Cu cine sau unde").fill("Responsabil IT, la sediu");
    await form.getByLabel("Ce ați constatat").fill("Registrul are toate incidentele din ultimul an.");
    await save.click();
    await expect(lead.getByTestId("sources")).toContainText("Responsabil IT, la sediu");
    // The API has the same rule.
    expect(await status(lead, "POST", `audits/${first}/compliance/assessments`, { framework: "dora", control_id: "G.2", status: "COMPLIANT", justification: "Fără nicio sursă." })).toBe(422);
  });

  test("the client sees the non-compliance after completion and publication, not before", async () => {
    test.setTimeout(150_000);
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${first}/transitions`, { to_status: to });
    await reviewer.goto(`/ro/app/audits/${first}`);
    const before = reviewer.getByTestId("compliance-before-completion");
    await expect(before.getByTestId("before-dora")).toContainText("G.1 — Cadru de risc TIC");
    await expect(before.getByTestId("before-dora")).toContainText("încă nepublicată");
    await expect(before.getByTestId("before-nis2")).toContainText("Niciun control nu a fost evaluat");
    await reviewer.getByRole("button", { name: "Treci la: Finalizat" }).click();
    await expect.poll(async () => (await call<{ status: string }>(reviewer, "GET", `audits/${first}`)).status).toBe("COMPLETED");
    await admin.goto("/ro/app/client-fixes");
    await expect(admin.getByTestId("client-fixes-empty")).toBeVisible();
    await admin.goto("/ro/app/compliance");
    await expect(admin.getByTestId("overview-empty")).toBeVisible();

    await publishReport(first);
    await admin.reload();
    const row = admin.getByTestId("published-control-G.1");
    await expect(row.getByTestId("conclusion")).toHaveText("Neconform");
    await expect(row).toContainText("Aprobați cadrul de risc în conducere.");
    await admin.goto("/ro/app/client-fixes");
    await admin.getByTestId("client-fixes-view").selectOption("compliance");
    await admin.getByTestId("client-fixes").getByRole("link").click();
    await expect(admin.getByTestId("client-fix-severity")).toHaveText("Neconform");
    const update = admin.getByTestId("client-fix-update");
    await update.getByLabel("Ce consemnați").selectOption("done");
    await update.getByLabel("Descriere *").fill("Cadrul a fost aprobat de conducere.");
    await update.getByRole("button", { name: "Consemnează" }).click();
    await expect(admin.getByTestId("fix-status")).toHaveText("declarată remediată, neverificată");
    // The published conclusion is still the audit's.
    await user.goto("/ro/app/compliance");
    await expect(user.getByTestId("published-control-G.1").getByTestId("conclusion")).toHaveText("Neconform");
  });

  test("the next audit assesses it again and records the verification", async () => {
    test.setTimeout(150_000);
    second = await newAudit(`Al doilea audit ${RUN}`);
    const scope = await call<{ id: string }>(lead, "POST", `audits/${second}/scope/versions`, {
      objectives: "Verificarea remedierii.",
      systems: ["Aplicația de plăți"],
      networks: [],
      domains: [],
      exclusions: [],
      frameworks: ["dora"],
      methodology: "Interviuri",
    });
    await call(lead, "POST", `audits/${second}/scope/versions/${scope.id}/submit`);
    await call(admin, "POST", `audits/${second}/scope/versions/${scope.id}/approve`, {});
    await start(second);
    await lead.goto(controlUrl(second, "G.1"));
    await expect(lead.getByTestId("known-gap")).toHaveCount(0); // not shown by the client yet
    await admin.goto("/ro/app/client-fixes");
    await admin.getByLabel("Alege REM-001").check();
    await admin.getByTestId("share-audit").selectOption(second);
    await admin.getByTestId("share-submit").click();
    await expect.poll(async () => (await call<unknown[]>(lead, "GET", `audits/${second}/client-fixes`)).length).toBe(1);

    await lead.reload();
    const known = lead.getByTestId("known-gap");
    await expect(known).toContainText("Cadrul a fost aprobat de conducere.");
    await expect(known.getByTestId("verify-from-conclusion")).toHaveCount(0); // nothing assessed yet
    const form = lead.getByTestId("assess-control");
    await form.getByLabel("Stare").selectOption("COMPLIANT");
    await form.getByLabel("Justificare *").fill("Cadrul este aprobat și aplicat.");
    await form.getByRole("button", { name: "Adaugă un interviu sau o inspecție" }).click();
    await form.getByLabel("Când").fill(isoDate(-1));
    await form.getByLabel("Cu cine sau unde").fill("Director de risc");
    await form.getByLabel("Ce ați constatat").fill("Hotărârea de aprobare a fost arătată.");
    await form.getByRole("button", { name: "Salvează evaluarea" }).click();
    await expect(lead.getByTestId("assessments")).toContainText("Director de risc");
    // The conclusion closed nothing by itself.
    await expect(known.getByTestId("fix-status")).toHaveText("declarată remediată, neverificată");
    await known.getByLabel("Ce ați verificat").fill("Aprobarea a fost văzută la inspecție.");
    await known.getByRole("button", { name: "Consemnează: Remediată" }).click();
    await expect(known.getByTestId("fix-status")).toHaveText("remediere verificată");

    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${second}/transitions`, { to_status: to });
    await publishReport(second);
    await call(reviewer, "POST", `audits/${second}/transitions`, { to_status: "COMPLETED" });
    await admin.goto("/ro/app/compliance");
    await expect(admin.getByTestId("published-control-G.1").getByTestId("conclusion")).toHaveText(["Neconform", "Conform"]);
    await admin.goto("/ro/app/client-fixes");
    await admin.getByTestId("client-fixes-view").selectOption("verified");
    await expect(admin.getByTestId("client-fix-REM-001")).toContainText("remediere verificată");
  });

  test("the client's own list is invisible until offered; nobody else reaches anything", async () => {
    const third = await newAudit(`Al treilea audit ${RUN}`);
    const res = await call<{ catalog_id: string }>(admin, "POST", `organizations/${clientId}/compliance/catalogs/import-file`, undefined, {
      file: { name: "politica.csv", mimeType: "text/csv", buffer: Buffer.from("control_id,title\nP.1,Parole\n") },
      metadata: JSON.stringify({ framework: "politica_interna", name: "Politica internă", version: "1", language: "ro", content_class: "CLIENT_PROVIDED", publisher: "Client E2E", source: "Politica internă", licence: "Text propriu", usage_rights: "Scrisă de client.", complete: true }),
      dry_run: "false",
    });
    const seen = async () => (await call<{ key: string }[]>(lead, "GET", `audits/${third}/scope/frameworks`)).some((f) => f.key === "politica_interna");
    expect(await seen()).toBe(false);
    await admin.goto("/ro/app/control-lists");
    const card = admin.getByTestId("list-politica_interna-r1");
    await expect(card).toContainText("Fără această ofertă, nicio firmă de audit nu vede lista.");
    await card.getByLabel("Audit în desfășurare").selectOption(third);
    await card.getByRole("button", { name: "Oferă lista" }).click();
    await expect(card.getByRole("button", { name: /^Retrage de la/ })).toBeVisible();
    expect(await seen()).toBe(true);
    await lead.goto("/ro/app/notifications");
    await expect(lead.getByText("listă de controale oferită de client", { exact: false }).first()).toBeVisible();
    await card.getByRole("button", { name: /^Retrage de la/ }).click();
    await expect(card).toContainText("Fără această ofertă");
    expect(await seen()).toBe(false);

    const own = `organizations/${clientId}/compliance`;
    const team = `audits/${first}/compliance`;
    for (const p of [lead, firmAdmin, outsider]) for (const path of [`${own}/lists`, `${own}/overview`, `${own}/catalogs/${res.catalog_id}/export`]) expect([403, 404], path).toContain(await status(p, "GET", path));
    for (const p of [admin, user, outsider]) for (const path of [team, `${team}/framework?framework=dora`, `${team}/control?framework=dora&control_id=G.1`, `${team}/sources`, `${team}/before-completion`]) expect(await status(p, "GET", path), path).toBe(404);
    expect(await status(user, "POST", `${own}/catalogs/${res.catalog_id}/offers`, { audit_id: third })).toBe(403);
    // The first audit is over: its conclusions are final.
    expect(await status(lead, "POST", `${team}/not-applicable`, { framework: "dora", control_ids: ["G.2"], justification: "După încheierea auditului." })).toBe(409);
    await admin.goto(controlUrl(first, "G.1"));
    await expect(admin.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    await outsider.goto("/ro/app/compliance");
    await expect(outsider.getByTestId("overview-empty")).toBeVisible();
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(admin, { only: /\/compliance|control-lists/, atLeast: 2 });
    await crawlAccessible(firmAdmin, { only: /control-lists/, atLeast: 1 });
    // A running audit: its pages have the forms; the first one is read only.
    const running = await newAudit(`Al patrulea audit ${RUN}`);
    const scope = await call<{ id: string }>(lead, "POST", `audits/${running}/scope/versions`, { objectives: "Accesibilitate.", systems: ["Aplicația de plăți"], networks: [], domains: [], exclusions: [], frameworks: ["dora", "soc2"], methodology: "Interviuri" });
    await call(lead, "POST", `audits/${running}/scope/versions/${scope.id}/submit`);
    await call(admin, "POST", `audits/${running}/scope/versions/${scope.id}/approve`, {});
    await start(running);
    const pages = (auditId: string) => [`/ro/app/audits/${auditId}/scope`, `/ro/app/audits/${auditId}/reports/compliance`, controlUrl(auditId, "G.1").replace("/control?", "/framework?").replace("&control=G.1", ""), controlUrl(auditId, "G.1")];
    await crawlAccessible(lead, { only: /\/scope$|\/reports\/compliance/, atLeast: 4, first: pages(running) });
    await crawlAccessible(reviewer, { only: /\/scope$|\/reports\/compliance/, atLeast: 4, first: pages(first) });
  });
});
