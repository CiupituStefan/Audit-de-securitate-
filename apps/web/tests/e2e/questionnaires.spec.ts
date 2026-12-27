import {
  expect,
  request,
  test,
  type Browser,
  type Page,
} from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, QST_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 08 — questionnaires through the UI, against the real stack (synthetic data).
 *
 * The lead builds and publishes a template (from the synthetic starter questionnaire)
 * and sends it to an audit; the client answers it with conditional questions and an
 * antivirus-scanned upload and submits; the lead asks for a clarification, the client
 * answers, the lead accepts and completes the review; the compliance page shows the
 * linked answers while no compliance status is set; the compliance report contains the
 * client-provided section; another tenant gets 404.
 */

const RUN = `q${Date.now().toString(36)}`;
const LEAD = {
  email: `lead.${RUN}@firm-e2e.example.com`,
  name: "Lavinia Lead",
};
const CADMIN = {
  email: `admin.${RUN}@client-e2e.example.com`,
  name: "Cezar Client",
};
const OUTSIDER = {
  email: `out.${RUN}@other-e2e.example.com`,
  name: "Otilia Extern",
};
const PDF = Buffer.from(
  "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
);
const XSS = `<img src=x onerror="window.__xss=1"> Dan ${RUN}`;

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

type Detail = {
  id: string;
  status: string;
  answers: {
    question_key: string;
    version: number;
    answered: boolean;
    visible: boolean;
    review_status: string | null;
  }[];
};

test.describe.serial("Sprint 08 — questionnaires", () => {
  let lead: Page;
  let client: Page;
  let outsider: Page;
  let auditId = "";
  let templateId = "";
  let qid = "";
  let clientOrgId = "";
  let leadUserId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await request.newContext({
      baseURL: `${API_URL}/api/v1/`,
      extraHTTPHeaders: { Origin: WEB_URL },
    });
    let session = await (
      await admin.post("auth/login", {
        data: { email: QST_ADMIN_EMAIL, password: E2E_PASSWORD },
      })
    ).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (
        await admin.post("auth/mfa/enroll/start", {
          headers: { "X-CSRF-Token": csrf },
        })
      ).json();
      await admin.post("auth/mfa/enroll/confirm", {
        headers: { "X-CSRF-Token": csrf },
        data: { code: totp(start.secret) },
      });
      session = await (await admin.get("auth/session")).json();
    }
    csrf =
      (await admin.storageState()).cookies.find((c) => c.name === "ca_csrf")
        ?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await admin.post(path, {
        headers: { "X-CSRF-Token": csrf },
        data,
      });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", {
      name: `E2E Firma Q ${RUN}`,
      slug: `e2e-qfirm-${RUN}`,
      kind: "provider",
    });
    const other = await post("organizations", {
      name: `E2E Alt Client Q ${RUN}`,
      slug: `e2e-qother-${RUN}`,
      kind: "client",
    });
    const clientOrg = await post("organizations", {
      name: `E2E Chestionar SA ${RUN}`,
      slug: `e2e-qclient-${RUN}`,
      kind: "client",
    });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, {
        email: u.email,
        full_name: u.name,
        role,
        initial_password: E2E_PASSWORD,
      });
    }
    await post(`organizations/${provider.id}/clients`, {
      client_organization_id: clientOrg.id,
    });
    await admin.dispose();
    clientOrgId = clientOrg.id;

    lead = await signInAndEnroll(browser, LEAD.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (
      await call<{ user: { id: string } }>(lead, "GET", "auth/session")
    ).user;
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit chestionare ${RUN}`,
      lead_auditor_id: leadUser.id,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
    leadUserId = leadUser.id;
  });

  test.afterAll(async () => {
    for (const p of [lead, client, outsider]) await p?.context().close();
  });

  test("the lead builds a template from the starter questionnaire and publishes it", async () => {
    await lead.goto("/ro/app/questionnaires");
    await expect(
      lead.getByRole("heading", { name: "Șabloane de chestionare", level: 1 }),
    ).toBeVisible();
    await lead.getByTestId("template-new").click();
    await lead.getByTestId("template-name").fill(`Chestionar inițial ${RUN}`);
    await expect(lead.getByTestId("template-starter")).toBeChecked();
    await lead.getByTestId("template-create").click();
    await expect(lead).toHaveURL(/\/ro\/app\/questionnaires\/[0-9a-f-]{36}$/);
    templateId = lead.url().split("/").pop()!;
    await expect(lead.getByTestId("version-status")).toHaveText("Ciornă");
    // Edit the draft: a new optional question, then save.
    await lead.getByTestId("add-question-incidents").click();
    const added = lead.getByTestId("edit-question-q13");
    await added
      .getByTestId("qt-q13-ro")
      .fill("Aveți un responsabil cu securitatea informației?");
    await added
      .getByTestId("qt-q13-en")
      .fill("Do you have an information security officer?");
    await lead.getByTestId("template-save").click();
    await expect(lead.getByTestId("template-save")).toBeDisabled();
    // Preview in English, then publish (confirmation dialog accepted).
    await lead.getByTestId("template-preview").click();
    await expect(lead.getByTestId("template-preview-pane")).toContainText(
      "Aveți un responsabil cu securitatea informației?",
    );
    await lead.getByLabel("Limba previzualizării").selectOption("en");
    await expect(lead.getByTestId("template-preview-pane")).toContainText(
      "Do you have an information security officer?",
    );
    await lead.getByTestId("template-publish").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Publicată");
    await expect(lead.getByText("nu mai poate fi modificată")).toBeVisible();
    // Frozen: the API refuses any change to the published version.
    const tpl = await call<{ versions: { id: string; status: string }[] }>(
      lead,
      "GET",
      `questionnaire-templates/${templateId}`,
    );
    const v1 = tpl.versions.find((v) => v.status === "PUBLISHED")!;
    expect(
      await status(
        lead,
        "PUT",
        `questionnaire-templates/${templateId}/versions/${v1.id}`,
        {
          revision: 3,
          definition: { title: { ro: "x", en: "x" }, sections: [] },
        },
      ),
    ).toBe(409);
  });

  test("the lead sends the questionnaire to the audit", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=questionnaires`);
    await expect(lead.getByTestId("questionnaires-empty")).toBeVisible();
    await lead.getByTestId("questionnaire-new").click();
    await lead.getByTestId("questionnaire-due").fill(isoDate(10));
    await lead.getByTestId("questionnaire-create").click();
    const row = lead.getByTestId("questionnaire-QST-001");
    await expect(row.getByTestId("questionnaire-status")).toHaveText("Trimis");
    const list = await call<{ id: string }[]>(
      lead,
      "GET",
      `audits/${auditId}/questionnaires`,
    );
    qid = list[0].id;
  });

  test("the client answers with conditional questions and an evidence upload, then submits", async () => {
    await client.goto(
      `/ro/app/audits/${auditId}/operations?tab=questionnaires`,
    );
    await client.getByTestId("questionnaire-QST-001").getByRole("link").click();
    await expect(client.getByTestId("questionnaire-detail")).toBeVisible();
    // A conditional question appears only once its condition holds.
    await expect(client.getByTestId("question-access_policy_doc")).toHaveCount(
      0,
    );
    await client.getByTestId("answer-access_policy-yes").check();
    await expect(
      client.getByTestId("answer-access_policy-saved"),
    ).toBeVisible();
    const doc = client.getByTestId("question-access_policy_doc");
    await expect(doc).toBeVisible();
    await doc
      .getByTestId("answer-access_policy_doc-file")
      .setInputFiles({
        name: "politica-acces.pdf",
        mimeType: "application/pdf",
        buffer: PDF,
      });
    await doc.getByTestId("answer-access_policy_doc-upload").click();
    await expect(doc.getByTestId("answer-file-scan")).toHaveText("Curat");
    await client
      .getByTestId("answer-access_review_frequency-quarterly")
      .check();
    await expect(
      client.getByTestId("answer-access_review_frequency-saved"),
    ).toBeVisible();
    // MFA for administrators hides the "exceptions" question.
    await expect(client.getByTestId("question-mfa_exceptions")).toBeVisible();
    await client.getByTestId("answer-mfa_scope-remote").check();
    await expect(client.getByTestId("answer-mfa_scope-saved")).toBeVisible();
    await client.getByTestId("answer-mfa_scope-admin").check();
    await expect(client.getByTestId("question-mfa_exceptions")).toHaveCount(0);
    await client.getByTestId("answer-backup_exists-no").check();
    await expect(
      client.getByTestId("answer-backup_exists-saved"),
    ).toBeVisible();
    await expect(
      client.getByTestId("question-backup_last_restore_test"),
    ).toHaveCount(0);
    await client.getByTestId("answer-incident_plan-yes").check();
    await expect(
      client.getByTestId("answer-incident_plan-saved"),
    ).toBeVisible();
    await client.getByTestId("answer-incident_contact").fill(XSS);
    await client.getByTestId("answer-incident_contact-save").click();
    await expect(
      client.getByTestId("answer-incident_contact-saved"),
    ).toBeVisible();
    await client.getByTestId("questionnaire-submit").click();
    await expect(client.getByTestId("questionnaire-detail-status")).toHaveText(
      "Transmis",
    );
    // Answers are rendered as text, never as HTML.
    await expect(
      client
        .getByTestId("question-incident_contact")
        .getByTestId("answer-value"),
    ).toContainText(`<img src=x`);
    expect(
      await client.evaluate(
        () => (window as unknown as { __xss?: number }).__xss,
      ),
    ).toBeUndefined();
  });

  test("the lead asks for a clarification; the client answers; the lead accepts and completes", async () => {
    await lead.goto(
      `/ro/app/audits/${auditId}/operations?tab=questionnaires&qid=${qid}`,
    );
    await expect(lead.getByTestId("questionnaire-detail-status")).toHaveText(
      "Transmis",
    );
    const contact = lead.getByTestId("question-incident_contact");
    await contact
      .getByTestId("review-incident_contact-decision")
      .selectOption("CLARIFICATION_NEEDED");
    await contact
      .getByTestId("review-incident_contact-note")
      .fill("Adăugați și persoana înlocuitoare.");
    await contact.getByTestId("review-incident_contact-request").check();
    await contact.getByTestId("review-incident_contact-save").click();
    await expect(
      lead
        .getByTestId("question-incident_contact")
        .getByTestId("answer-review"),
    ).toHaveText("Necesită clarificări");
    await expect(lead.getByTestId("questionnaire-detail-status")).toHaveText(
      "În revizuire",
    );
    // The other answers are accepted (the access policy through the UI).
    await lead.getByTestId("review-access_policy-save").click();
    await expect(
      lead.getByTestId("question-access_policy").getByTestId("answer-review"),
    ).toHaveText("Acceptat");
    const detail = await call<Detail>(
      lead,
      "GET",
      `audits/${auditId}/questionnaires/${qid}`,
    );
    for (const a of detail.answers.filter(
      (x) => x.visible && x.answered && !x.review_status,
    )) {
      await call(
        lead,
        "POST",
        `audits/${auditId}/questionnaires/${qid}/answers/${a.question_key}/review`,
        { version: a.version, decision: "ACCEPTED" },
      );
    }
    // The clarification request exists in the Sprint 07 requests list.
    const requests = await call<{ items: { title: string; kind: string }[] }>(
      lead,
      "GET",
      `audits/${auditId}/requests`,
    );
    expect(
      requests.items.some(
        (r) => r.kind === "clarification" && r.title.startsWith("QST-001 · "),
      ),
    ).toBeTruthy();
    await lead.reload();
    await lead
      .getByTestId("questionnaire-return-note-input")
      .fill("Vă rugăm să completați persoana de contact.");
    await lead.getByTestId("questionnaire-return").click();
    await expect(lead.getByTestId("questionnaire-detail-status")).toHaveText(
      "Returnat pentru clarificări",
    );

    await client.goto(
      `/ro/app/audits/${auditId}/operations?tab=questionnaires&qid=${qid}`,
    );
    await expect(client.getByTestId("questionnaire-return-note")).toContainText(
      "persoana de contact",
    );
    const mine = client.getByTestId("question-incident_contact");
    await expect(mine.getByTestId("answer-review-note")).toHaveText(
      "Adăugați și persoana înlocuitoare.",
    );
    await mine
      .getByTestId("answer-incident_contact")
      .fill(`Dan Ionescu; înlocuitor Ana Pop ${RUN}`);
    await mine.getByTestId("answer-incident_contact-save").click();
    await expect(
      mine.getByTestId("answer-incident_contact-saved"),
    ).toBeVisible();
    await client.getByTestId("questionnaire-submit").click();
    await expect(client.getByTestId("questionnaire-detail-status")).toHaveText(
      "Transmis",
    );

    await lead.goto(
      `/ro/app/audits/${auditId}/operations?tab=questionnaires&qid=${qid}`,
    );
    await expect(
      lead.getByTestId("question-incident_contact").getByTestId("answer-value"),
    ).toContainText("Ana Pop");
    await lead
      .getByTestId("review-incident_contact-decision")
      .selectOption("ACCEPTED");
    await lead.getByTestId("review-incident_contact-save").click();
    await expect(
      lead
        .getByTestId("question-incident_contact")
        .getByTestId("answer-review"),
    ).toHaveText("Acceptat");
    await lead.getByTestId("questionnaire-complete").click();
    await expect(lead.getByTestId("questionnaire-detail-status")).toHaveText(
      "Finalizat",
    );
    await lead.getByRole("button", { name: "Istoric" }).click();
    await expect(lead.getByTestId("history-list")).toContainText(
      "Răspuns revizuit",
    );
  });

  test("compliance shows the linked answers; the status stays the auditor's decision", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/reports/compliance`);
    await expect(lead.getByTestId("linked-answers-card")).toBeVisible();
    await lead.getByTestId("linked-control").selectOption("iso_27001|A.5.15");
    const linked = lead.getByTestId("linked-answers");
    await expect(linked).toContainText("Da");
    await expect(linked).toContainText("politica-acces.pdf");
    // Nothing was assessed automatically.
    await expect(lead.getByTestId("assessments-empty")).toBeVisible();
    expect(
      await call<unknown[]>(
        lead,
        "GET",
        `audits/${auditId}/compliance/assessments`,
      ),
    ).toEqual([]);
  });

  test("the compliance report contains the client-provided section", async () => {
    test.setTimeout(90_000);
    // A report is generated once the audit is in progress (approved scope + authorization).
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Evaluarea controalelor organizaționale declarate de client.",
      systems: ["Portal"],
      networks: [],
      domains: ["portal.chestionare.example"],
      exclusions: [],
      frameworks: ["iso_27001", "nis2"],
      methodology: "Interviuri și chestionare",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(client, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    const asset = await call<{ id: string }>(client, "POST", `organizations/${clientOrgId}/assets`, {
      name: `portal-${RUN}`,
      asset_type: "web_application",
      hostname: "portal.chestionare.example",
      environment: "production",
      criticality: "high",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: "Dana Client",
      provider_responsible_user_id: leadUserId,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [asset.id],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(client, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) {
      await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    }
    await lead.goto(`/ro/app/audits/${auditId}/reports`);
    const create = lead.getByTestId("create-report");
    await create.getByLabel("Tip de raport").selectOption("compliance");
    await create.getByRole("button", { name: "Creează raportul" }).click();
    await lead
      .getByTestId("report-compliance")
      .getByRole("link")
      .first()
      .click();
    await lead
      .getByTestId("generate-version")
      .getByRole("button", { name: "Generează versiunea" })
      .click();
    await lead
      .getByTestId("version-1")
      .getByRole("link", { name: /v1/ })
      .click();
    const preview = lead.frameLocator('[data-testid="report-preview"]');
    await expect(
      preview.getByText("Informații furnizate de client (chestionare)").first(),
    ).toBeVisible();
    await expect(
      preview.getByText("Nu sunt dovezi verificate", { exact: false }).first(),
    ).toBeVisible();
  });

  test("dashboards count questionnaires; other tenants get 404", async () => {
    await lead.goto("/ro/app/operations");
    await expect(lead.getByTestId("counter-questionnaires_open")).toBeVisible();
    // Another tenant: nothing about the questionnaire exists for them.
    expect(
      await status(outsider, "GET", `audits/${auditId}/questionnaires`),
    ).toBe(404);
    expect(
      await status(outsider, "GET", `audits/${auditId}/questionnaires/${qid}`),
    ).toBe(404);
    expect(
      await status(outsider, "GET", `questionnaire-templates/${templateId}`),
    ).toBe(404);
    // The client never sees provider-only views or the template library.
    expect(
      await status(
        client,
        "GET",
        `audits/${auditId}/questionnaires/linked?framework=iso_27001&control_id=A.5.15`,
      ),
    ).toBe(404);
    expect(
      await status(client, "GET", `questionnaire-templates/${templateId}`),
    ).toBe(404);
    expect(
      await status(
        client,
        "GET",
        `audits/${auditId}/questionnaires/${qid}/history`,
      ),
    ).toBe(404);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    // Inside an audit they are a tab of "Operations" and the compliance page of "Reports".
    await crawlAccessible(lead, { only: /questionnaires|operations$|reports$|compliance/, atLeast: 6 });
    await crawlAccessible(client, { only: /questionnaires|operations$/, atLeast: 3 });
  });
});
