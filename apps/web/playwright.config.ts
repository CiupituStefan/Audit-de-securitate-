import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests run the real stack: FastAPI (fresh, migrated, seeded database
 * `cyberaudit_e2e`) + the production Next.js build. Requires PostgreSQL and `uv`.
 * Override the database with E2E_DATABASE_URL.
 */
const DB = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_e2e";
import { API_PORT, E2E_PASSWORD, PLATFORM_ADMIN_EMAIL, WEB_PORT } from "./tests/e2e/constants";

const apiEnv = {
  CA_ENVIRONMENT: "test",
  CA_DATABASE_URL: DB,
  CA_COOKIE_SECURE: "false",
  CA_RATE_LIMIT_BACKEND: "memory",
  CA_CELERY_TASK_ALWAYS_EAGER: "true",
  CA_ALLOWED_ORIGINS: JSON.stringify([`http://localhost:${WEB_PORT}`, `http://127.0.0.1:${WEB_PORT}`]),
  CA_BOOTSTRAP_PASSWORD: E2E_PASSWORD,
};

export default defineConfig({
  testDir: "./tests/e2e",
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
    {
      command:
        "uv run alembic downgrade base && uv run alembic upgrade head && uv run python -m app.cli seed-dev && " +
        `uv run python -m app.cli create-platform-admin --email ${PLATFORM_ADMIN_EMAIL} --name "E2E Platform Admin" && ` +
        `uv run uvicorn app.main:app --port ${API_PORT}`,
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
