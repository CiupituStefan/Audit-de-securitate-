import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests run the real stack: FastAPI (fresh, migrated, seeded database
 * `cyberaudit_e2e`) + the production Next.js build. Requires PostgreSQL and `uv`.
 * Override the database with E2E_DATABASE_URL.
 */
const DB = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_e2e";
import { A11Y_ADMIN_EMAIL,
  ACCOUNT_ADMIN_EMAIL,
  ACCOUNT_ADMIN2_EMAIL,
  KEYS_ADMIN_EMAIL,
  FILES_ADMIN_EMAIL,
  MAIL_PORT,
  MAILBOX, AGENT_GATEWAY_SECRET, API_PORT, CLIENT_FIX_ADMIN_EMAIL, CLIENT_RISK_ADMIN_EMAIL, COMPLIANCE_ADMIN_EMAIL, EXPORT_ADMIN_EMAIL, LOG_ADMIN_EMAIL, PEOPLE_ADMIN_EMAIL, PEOPLE_ADMIN2_EMAIL, CONTEST_ADMIN_EMAIL, CSP_LOG, DOC_ADMIN_EMAIL, E2E_PASSWORD, INTEL_ADMIN_EMAIL, REPORTS_ADMIN_EMAIL, OPS_ADMIN_EMAIL, FLOW_ADMIN_EMAIL, PLATFORM_ADMIN_EMAIL, QST_ADMIN_EMAIL, RETENTION_ADMIN_EMAIL, RISK_ADMIN_EMAIL, SSO_ADMIN_EMAIL, IDP_CLIENT_ID, IDP_CLIENT_SECRET, IDP_ISSUER, IDP_PORT, TECH_ADMIN_EMAIL, VULN_ADMIN_EMAIL, WEB_PORT } from "./tests/e2e/constants";

const CLAMD_HOST = process.env.E2E_CLAMD_HOST ?? "127.0.0.1";
const CLAMD_PORT = Number(process.env.E2E_CLAMD_PORT ?? 13311);
const fakeClamd = process.env.E2E_CLAMD_HOST
  ? []
  : [
      {
        command: `uv run python tests/fake_clamd.py --port ${CLAMD_PORT}`,
        cwd: "../api",
        port: CLAMD_PORT,
        reuseExistingServer: false,
        timeout: 60_000,
      },
    ];

const apiEnv = {
  CA_ENVIRONMENT: "test",
  // Sprint 06: test-only Ed25519 report signer (no legal effect); refused outside test/dev.
  CA_REPORT_SIGNATURE_PROVIDER: "sandbox",
  // Sprint 06.1: rendering goes through the real render-job task (Celery, eager here),
  // in a resource-limited child process; the approved PDF is validated as PDF/A-2b by
  // veraPDF (installed in CI). E2E_PDFA_VALIDATION=off only where veraPDF is missing.
  CA_REPORT_RENDER_MODE: "worker",
  CA_REPORT_RENDER_ISOLATION: "subprocess",
  CA_REPORT_PDFA_VALIDATION: process.env.E2E_PDFA_VALIDATION ?? "verapdf",
  ...(process.env.E2E_VERAPDF_PATH ? { CA_REPORT_PDFA_VALIDATOR_PATH: process.env.E2E_VERAPDF_PATH } : {}),
  CA_DATABASE_URL: DB,
  CA_COOKIE_SECURE: "false",
  CA_RATE_LIMIT_BACKEND: "memory",
  // Every browser in the suite signs in from 127.0.0.1; the default per-IP login budget
  // (10/min, unchanged for every other environment) is sized for real users, not for a
  // test run that opens ~15 sessions within a minute. Rate limiting itself stays on and
  // is covered by the API test-suite.
  CA_LOGIN_RATE_LIMIT_PER_MINUTE: "60",
  CA_CELERY_TASK_ALWAYS_EAGER: "true",
  // Sprint 21: messages go to a file on this machine, so that a test can open a link from one.
  CA_SMTP_HOST: "127.0.0.1",
  CA_SMTP_PORT: String(MAIL_PORT),
  CA_ALLOWED_ORIGINS: JSON.stringify([`http://localhost:${WEB_PORT}`, `http://127.0.0.1:${WEB_PORT}`]),
  CA_BOOTSTRAP_PASSWORD: E2E_PASSWORD,
  CA_APP_BASE_URL: `http://localhost:${WEB_PORT}`,
  // Sprint 03: every upload is scanned before it can be downloaded or approved.
  // Inline mode keeps the flow synchronous; the engine is the real ClamAV when
  // E2E_CLAMD_HOST/E2E_CLAMD_PORT are set, otherwise the EICAR-only test double.
  CA_AV_SCAN_MODE: "inline",
  CA_AV_CLAMD_HOST: CLAMD_HOST,
  CA_AV_CLAMD_PORT: String(CLAMD_PORT),
  // Sprint 04: the agent gateway's shared secret (test value) and the isolated test
  // network the cloud scanner may treat as public. Both are refused in production.
  CA_AGENT_GATEWAY_SECRET: AGENT_GATEWAY_SECRET,
  // Sprint 13: the test identity provider runs on this machine over http; refused outside
  // development and test.
  CA_SSO_TEST_ISSUERS: JSON.stringify([IDP_ISSUER]),
  CA_TECHNICAL_TEST_PUBLIC_CIDRS: JSON.stringify(["10.20.0.0/24"]),
};

export default defineConfig({
  testDir: "./tests/e2e",
  globalTeardown: "./tests/e2e/csp-teardown.ts",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  use: {
    baseURL: `http://localhost:${WEB_PORT}`,
    trace: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    ...fakeClamd,
    {
      command: `uv run python -m tests.fake_smtp ${MAIL_PORT} ${MAILBOX}`,
      cwd: "../api",
      port: MAIL_PORT,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `uv run python -m tests.fake_idp ${IDP_PORT} ${IDP_CLIENT_ID} ${IDP_CLIENT_SECRET}`,
      cwd: "../api",
      url: `${IDP_ISSUER}/.well-known/openid-configuration`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command:
        // Sprint 18: migration 0023 refuses to go down while a data export of an earlier run is stored.
        "uv run alembic upgrade head && uv run python -m app.cli exports-erase && " +
        "uv run alembic downgrade base && uv run alembic upgrade head && uv run python -m app.cli seed-dev && " +
        `uv run python -m app.cli create-platform-admin --email ${PLATFORM_ADMIN_EMAIL} --name "E2E Platform Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${TECH_ADMIN_EMAIL} --name "E2E Technical Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${VULN_ADMIN_EMAIL} --name "E2E Vulnerability Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${INTEL_ADMIN_EMAIL} --name "E2E Intelligence Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${REPORTS_ADMIN_EMAIL} --name "E2E Reports Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${OPS_ADMIN_EMAIL} --name "E2E Operations Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${FLOW_ADMIN_EMAIL} --name "E2E Flow Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${QST_ADMIN_EMAIL} --name "E2E Questionnaire Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${RISK_ADMIN_EMAIL} --name "E2E Risk Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${DOC_ADMIN_EMAIL} --name "E2E Document Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${CONTEST_ADMIN_EMAIL} --name "E2E Contestation Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${RETENTION_ADMIN_EMAIL} --name "E2E Retention Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${SSO_ADMIN_EMAIL} --name "E2E SSO Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${CLIENT_RISK_ADMIN_EMAIL} --name "E2E Client Risk Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${CLIENT_FIX_ADMIN_EMAIL} --name "E2E Client Fix Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${COMPLIANCE_ADMIN_EMAIL} --name "E2E Compliance Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${EXPORT_ADMIN_EMAIL} --name "E2E Export Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${PEOPLE_ADMIN_EMAIL} --name "E2E People Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${PEOPLE_ADMIN2_EMAIL} --name "E2E Second People Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${LOG_ADMIN_EMAIL} --name "E2E Log Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${ACCOUNT_ADMIN_EMAIL} --name "E2E Account Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${ACCOUNT_ADMIN2_EMAIL} --name "E2E Second Account Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${KEYS_ADMIN_EMAIL} --name "E2E Keys Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${FILES_ADMIN_EMAIL} --name "E2E Files Admin" && ` +
        `uv run python -m app.cli create-platform-admin --email ${A11Y_ADMIN_EMAIL} --name "E2E Accessibility Admin" && ` +
        // Sprint 05: real NVD / CISA KEV records (versioned fixtures, see tests/fixtures/vuln/README.md)
        // imported offline exactly like an air-gapped installation; no feed is contacted.
        "uv run python -m app.cli vuln-import --source nvd --file tests/fixtures/vuln/nvd_cve_2021_41773.json && " +
        "uv run python -m app.cli vuln-import --source kev --file tests/fixtures/vuln/cisa_kev_subset.json && " +
        // Sprint 15: the log is kept for the check in csp-teardown.ts.
        `uv run uvicorn app.main:app --port ${API_PORT} 2>&1 | tee ${CSP_LOG}`,
      cwd: "../api",
      env: apiEnv,
      url: `http://127.0.0.1:${API_PORT}/api/v1/health/ready`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: `npx next start -p ${WEB_PORT}`,
      env: { API_INTERNAL_URL: `http://127.0.0.1:${API_PORT}` },
      url: `http://localhost:${WEB_PORT}/ro`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
});
