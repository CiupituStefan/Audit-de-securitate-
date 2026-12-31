import { tmpdir } from "node:os";
import { join } from "node:path";

export const E2E_PASSWORD = "E2e-Demo-Passw0rd!";
export const API_PORT = 8100;
export const WEB_PORT = 3100;
export const API_URL = `http://127.0.0.1:${API_PORT}`;
export const WEB_URL = `http://localhost:${WEB_PORT}`;
/** Created by the webServer command with `app.cli create-platform-admin` (Sprint 02 workflow setup). */
export const PLATFORM_ADMIN_EMAIL = "platform.admin@e2e.example.com";
/** Sprint 04: separate administrator so this suite's MFA enrolment is independent of workflow.spec.ts. */
export const TECH_ADMIN_EMAIL = "platform.tech@e2e.example.com";
/** Test value of CA_AGENT_GATEWAY_SECRET (what the mTLS gateway would add); test stack only. */
export const AGENT_GATEWAY_SECRET = "e2e-gateway-secret-not-for-production-0001";
/** Sprint 05: administrator of the vulnerability suite (independent MFA enrolment). */
export const VULN_ADMIN_EMAIL = "platform.vuln@e2e.example.com";
/** Sprint 05.1: administrator of the EPSS-import / risk-validation suite (independent MFA enrolment). */
export const INTEL_ADMIN_EMAIL = "platform.intel@e2e.example.com";
/** Sprint 06: administrator of the reporting suite (independent MFA enrolment). */
export const REPORTS_ADMIN_EMAIL = "platform.reports@e2e.example.com";
/** Sprint 07: administrator of the audit-operations suite (independent MFA enrolment). */
export const OPS_ADMIN_EMAIL = "platform.ops@e2e.example.com";
/** Sprint 07.1: administrator of the continuous-engagement suite (independent MFA enrolment). */
export const FLOW_ADMIN_EMAIL = "platform.flow@e2e.example.com";
/** Sprint 08: administrator of the questionnaire suite (independent MFA enrolment). */
export const QST_ADMIN_EMAIL = "platform.qst@e2e.example.com";
/** Sprint 09: administrator of the risk-register suite (independent MFA enrolment). */
export const RISK_ADMIN_EMAIL = "platform.risk@e2e.example.com";
/** Sprint 10: administrator of the document-library suite (independent MFA enrolment). */
export const DOC_ADMIN_EMAIL = "platform.doc@e2e.example.com";
/** Sprint 11: administrator of the contestation suite (independent MFA enrolment). */
export const CONTEST_ADMIN_EMAIL = "platform.contest@e2e.example.com";
/** Sprint 12: administrator of the retention suite (independent MFA enrolment). */
export const RETENTION_ADMIN_EMAIL = "platform.retention@e2e.example.com";
/** Sprint 13: administrator of the single sign-on suite (independent MFA enrolment). */
export const SSO_ADMIN_EMAIL = "platform.sso@e2e.example.com";
/** Sprint 14: administrator of the client-risks suite (independent MFA enrolment). */
export const CLIENT_RISK_ADMIN_EMAIL = "platform.crisk@e2e.example.com";
/** Sprint 16: administrator of the client-fixes suite (independent MFA enrolment). */
export const CLIENT_FIX_ADMIN_EMAIL = "platform.cfix@e2e.example.com";
/** Sprint 17: administrator of the compliance suite (independent MFA enrolment). */
export const COMPLIANCE_ADMIN_EMAIL = "platform.compliance@e2e.example.com";
/** Sprint 18: administrator of the data-export suite (independent MFA enrolment). */
export const EXPORT_ADMIN_EMAIL = "platform.export@e2e.example.com";
/** Sprint 19: the two administrators a removal needs (independent MFA enrolment). */
export const PEOPLE_ADMIN_EMAIL = "platform.people@e2e.example.com";
export const PEOPLE_ADMIN2_EMAIL = "platform.people2@e2e.example.com";
/** Sprint 20: administrator of the security-log suite (independent MFA enrolment). */
export const LOG_ADMIN_EMAIL = "platform.log@e2e.example.com";
/** Sprint 21: the two administrators a proposal needs (independent MFA enrolment). */
export const ACCOUNT_ADMIN_EMAIL = "platform.account@e2e.example.com";
export const KEYS_ADMIN_EMAIL = "platform.keys@e2e.example.com";
export const ACCOUNT_ADMIN2_EMAIL = "platform.account2@e2e.example.com";
/** Sprint 21: every message of the platform, one JSON object a line (apps/api/tests/fake_smtp.py). */
export const MAIL_PORT = 9425;
export const MAILBOX = join(tmpdir(), "cyberaudit-e2e-mail.jsonl");
/** Sprint 23: administrator of the stored-files suite (independent MFA enrolment). */
export const FILES_ADMIN_EMAIL = "platform.files@e2e.example.com";
/** Sprint 15: administrator of the accessibility suite (independent MFA enrolment). */
export const A11Y_ADMIN_EMAIL = "platform.a11y@e2e.example.com";
/** Sprint 15: the API's log, read at the end for policy violations, and the page of the deliberate one. */
export const CSP_LOG = join(tmpdir(), "cyberaudit-e2e-api.log");
export const CSP_PROBE = "/ro/csp-probe";
/** Sprint 13: the test identity provider (apps/api/tests/fake_idp.py); test values. */
export const IDP_PORT = 9400;
export const IDP_ISSUER = `http://127.0.0.1:${IDP_PORT}`;
export const IDP_CLIENT_ID = "e2e-client";
export const IDP_CLIENT_SECRET = "e2e-idp-secret-not-for-production";
