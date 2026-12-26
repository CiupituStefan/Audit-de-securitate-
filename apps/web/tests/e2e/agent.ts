import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, request } from "@playwright/test";
import { AGENT_GATEWAY_SECRET, API_URL } from "./constants";

/** Minimal executor identity: local EC key + CSR (openssl), enrolment, signed heartbeat. */
export class TestAgent {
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
