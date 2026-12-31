"""Application configuration.

All settings are read from environment variables (prefix ``CA_``). Secrets are never
hard-coded: in production the process refuses to start when required secrets are
missing or still set to development placeholders.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from functools import lru_cache
from typing import Any, Literal

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "staging", "production"]

_DEV_PLACEHOLDER = "dev-insecure-change-me"
_KEY_NAME = r"[A-Za-z0-9_-]{1,32}"  # of the keys of the stored files


class _Pairs(list[tuple[str, Any]]):
    """A JSON object as it was written, names given twice included."""


class Settings(BaseSettings):
    # hide_input_in_errors: a configuration error must never echo the raw environment
    # (pydantic would otherwise print a truncated dict that can end with a secret).
    model_config = SettingsConfigDict(
        env_prefix="CA_", env_file=".env", extra="ignore", hide_input_in_errors=True
    )

    environment: Environment = "development"
    app_name: str = "CYBERAUDIT PRO"
    api_prefix: str = "/api/v1"

    database_url: str = "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit"
    redis_url: str = "redis://localhost:6379/0"

    # Secret used to derive the field-encryption key (Fernet) for MFA secrets etc.
    # Must be a urlsafe base64-encoded 32-byte key in staging/production.
    encryption_key: SecretStr = SecretStr(_DEV_PLACEHOLDER)
    # Sprint 15: other keys accepted for reading only, comma separated, while the key above
    # is being replaced (docs/OPERATIONS.md §35). Empty the rest of the time.
    encryption_previous_keys: SecretStr | None = None

    # Sessions
    session_cookie_name: str = "ca_session"
    csrf_cookie_name: str = "ca_csrf"
    session_idle_timeout_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_timeout_hours: int = Field(default=12, ge=1, le=7 * 24)
    cookie_secure: bool = True
    cookie_domain: str | None = None

    # Origins allowed to perform state-changing requests (CSRF origin check + CORS).
    allowed_origins: list[str] = ["http://localhost:3000"]

    # Brute-force protection (Sprint 06.4 review, R35; Sprint 06.5, R42; rationale in
    # SECURITY.md). Per source (account + IP): 5 wrong passwords block that source;
    # every further block within 24 h doubles (15, 30, 60 ... min, capped). Blocked
    # sources and locked accounts answer exactly like a wrong password (no
    # enumeration) and the owner gets a security e-mail.
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    lockout_max_minutes: int = Field(default=1440, ge=1)
    # Sprint 06.5 (R42, lockout DoS): wrong passwords lock the *source* (account + IP,
    # IPv6 per /64), not the account, so nobody can lock a colleague out by typing
    # wrong passwords for their address. Many failures from many sources (distributed
    # guessing) switch the account into attack mode: only sources where the user has
    # completed a sign-in with MFA (or a password reset) are accepted, for
    # login_attack_mode_minutes. The account lock remains for wrong MFA codes (whoever
    # sends them already has the password) and for an administrator.
    login_distributed_threshold: int = Field(default=20, ge=2)
    login_attack_mode_minutes: int = Field(default=60, ge=1)
    login_known_source_days: int = Field(default=90, ge=1)
    rate_limit_backend: Literal["redis", "memory"] = "redis"
    # Per e-mail address (whatever the IP: distributed guessing of one account). Known
    # sources of the account have their own budget of the same size (R42): flooding
    # the address does not throttle the owner.
    login_rate_limit_per_minute: int = 10
    # Per client IP: large enough for an office behind one NAT signing in at 9:00.
    login_ip_rate_limit_per_minute: int = Field(default=60, ge=1)
    # MFA codes: per user per minute, per IP per minute, and wrong codes per user per
    # hour; reaching the last one revokes the user's sessions and locks the account
    # (TOTP: 5/min alone would still allow ~7 200 guesses a day).
    mfa_rate_limit_per_minute: int = Field(default=5, ge=1)
    mfa_ip_rate_limit_per_minute: int = Field(default=30, ge=1)
    mfa_max_failures_per_hour: int = Field(default=10, ge=1)
    # Administrator MFA resets: per administrator per hour.
    rate_limit_webhook_per_minute: int = 120  # Sprint 06.4: email provider callbacks
    rate_limit_mfa_reset_per_hour: int = Field(default=10, ge=1)
    # Sprint 15: reports of the pages' Content-Security-Policy, per client address (no session).
    rate_limit_csp_reports_per_minute: int = Field(default=30, ge=1)

    # MFA
    mfa_issuer: str = "CYBERAUDIT PRO"

    # Email
    smtp_host: str | None = None
    smtp_port: int = 1025
    smtp_from: str = "no-reply@cyberaudit.example.com"
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = False
    # CA bundle that verifies the relay's certificate after STARTTLS (system store if
    # unset). The certificate and host name are always verified.
    smtp_ca_file: str | None = None
    # Sprint 06.4 (R32): envelope sender (bounce mailbox) and the webhook secret shared
    # with the email provider (bounces, complaints). Webhook disabled while unset.
    smtp_return_path: str | None = None
    email_webhook_secret: SecretStr | None = None
    # Messages per minute per worker process (Celery rate limit of send_email).
    smtp_rate_limit: str = "60/m"
    # Sprint 07: per-user e-mail budget for notifications (beyond it: in-app only).
    notification_email_per_hour: int = 30
    # DKIM signing (all three, or none): key from the secret manager, PEM RSA >= 2048.
    smtp_dkim_selector: str | None = None
    smtp_dkim_domain: str | None = None
    smtp_dkim_key: SecretStr | None = None

    # Celery
    celery_task_always_eager: bool = False

    default_locale: Literal["ro", "en"] = "ro"

    # File storage for uploaded documents (authorization letters).
    #   local: files under storage_local_dir (development/test, single node only)
    #   s3:    any S3-compatible service (SeaweedFS in docker compose, S3 in production)
    storage_backend: Literal["local", "s3"] = "local"
    storage_local_dir: str = "var/storage"
    s3_endpoint_url: str | None = None
    s3_region: str = "us-east-1"
    s3_bucket: str = "cyberaudit-documents"
    s3_access_key: SecretStr | None = None
    s3_secret_key: SecretStr | None = None
    upload_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    # Sprint 03 — storage hardening.
    # Documents are encrypted by the application (AES-256-GCM, one data key per object)
    # before they reach the storage backend. The key-encryption key is a urlsafe base64
    # 32-byte value supplied by the environment / secret manager; previous keys stay
    # available for decryption during rotation (JSON object {"key_id": "base64key"}).
    storage_encryption_key: SecretStr = SecretStr(_DEV_PLACEHOLDER)
    storage_encryption_key_id: str = Field(default="k1", pattern=f"^{_KEY_NAME}$")
    storage_previous_keys: SecretStr | None = None
    # The application never creates buckets in production (least privilege); enable
    # only for local SeaweedFS / tests.
    s3_manage_bucket: bool = False
    s3_server_side_encryption: Literal["none", "AES256", "aws:kms"] = "none"
    s3_kms_key_id: str | None = None
    # S3 Object Lock (COMPLIANCE) retention on every object; the bucket must be created
    # with Object Lock enabled.
    s3_object_lock: bool = False
    document_retention_days: int = Field(default=3650, ge=1, le=36500)
    # Sprint 23: every stored file is read and compared with its SHA-256 within so many days.
    stored_file_check_days: int = Field(default=30, ge=3, le=365)

    # Sprint 03 — antivirus (ClamAV clamd over TCP).
    av_backend: Literal["clamd", "disabled"] = "clamd"
    av_clamd_host: str = "localhost"
    av_clamd_port: int = 3310
    av_timeout_seconds: float = Field(default=60, gt=0, le=600)
    # inline: scan during the upload request; async: Celery task (production).
    av_scan_mode: Literal["inline", "async"] = "async"
    # Sprint 12: an approved disposal list is executed by the worker; ``inline`` (in the
    # request that approves it) is for development and tests.
    disposal_mode: Literal["inline", "worker"] = "worker"

    # Sprint 20: the security log. A file covers at most so many days; how many files one
    # person may take in how many minutes before the administrators are told.
    security_log_file_max_days: int = Field(default=366, ge=1, le=3660)
    # Prepared while the person waits; the servers in front wait at most a minute.
    security_log_file_max_events: int = Field(default=200_000, ge=1, le=5_000_000)
    many_downloads_files: int = Field(default=30, ge=2, le=10_000)
    many_downloads_minutes: int = Field(default=60, ge=5, le=1440)

    # Sprint 18: a client's data export. Produced by the worker; ``inline`` (in the request
    # that asks for it) is for development and tests. The file store works with whole
    # objects in memory, so a part must fit in the memory of the API and of the worker.
    data_export_mode: Literal["inline", "worker"] = "worker"
    data_export_part_mb: int = Field(default=64, ge=1, le=1024)
    # Above this the export fails and says so; nothing is left out in silence.
    data_export_max_mb: int = Field(default=8192, ge=1, le=1_048_576)
    data_export_ttl_days: int = Field(default=7, ge=1, le=30)
    data_export_max_per_day: int = Field(default=5, ge=1, le=100)  # per organisation
    data_export_max_running: int = Field(default=1, ge=1, le=20)  # all organisations
    data_export_timeout_seconds: int = Field(default=3600, ge=60, le=86400)
    data_export_max_attempts: int = Field(default=3, ge=1, le=10)
    # Where the worker prepares an export (removed when done); empty: the system's
    # temporary directory. Needs room for the client's text data and two parts.
    data_export_work_dir: str = ""

    # Sprint 19: ended sessions and used links are of no use after a while; a removal
    # waits, so that a mistake can still be stopped.
    technical_data_days: int = Field(default=90, ge=7, le=1095)
    person_removal_wait_days: int = Field(default=14, ge=1, le=90)

    # Sprint 21: how long the link to a new address works, and how long a proposed platform
    # administrator waits for the decision, then for the person to accept.
    email_change_hours: int = Field(default=24, ge=1, le=168)
    platform_admin_offer_days: int = Field(default=7, ge=1, le=30)

    # Sprint 03 — rate limits per operation class (per user and per IP).
    rate_limit_write_per_minute: int = Field(default=120, ge=1)
    rate_limit_upload_per_hour: int = Field(default=60, ge=1)
    rate_limit_download_per_minute: int = Field(default=120, ge=1)
    rate_limit_admin_per_minute: int = Field(default=60, ge=1)
    rate_limit_sensitive_per_minute: int = Field(default=20, ge=1)
    rate_limit_recovery_per_hour: int = Field(default=5, ge=1)

    # Sprint 03 — account lifecycle, notifications, ownership verification.
    # Also the address passkeys belong to: when its host changes, all of them stop working
    # (OPERATIONS.md §42).
    app_base_url: str = "http://localhost:3000"
    # Sprint 22: platform administrators open the administration only when they signed in
    # with a passkey or a security key. The API does not start with this on until one of
    # them has two keys.
    platform_admin_key_required: bool = False
    password_reset_token_minutes: int = Field(default=30, ge=5, le=24 * 60)
    invitation_token_hours: int = Field(default=72, ge=1, le=30 * 24)
    authorization_expiry_warning_days: int = Field(default=14, ge=1, le=90)
    dns_verification_token_hours: int = Field(default=72, ge=1, le=30 * 24)
    dns_verification_validity_days: int = Field(default=90, ge=1, le=365)
    dns_resolvers: list[str] = []
    dns_timeout_seconds: float = Field(default=5, gt=0, le=30)
    ip_attestation_validity_days: int = Field(default=365, ge=1, le=3 * 365)

    # Sprint 04 — hybrid technical audit engine.
    # Global switch (configuration level); the platform emergency stop is the runtime one.
    technical_engine_enabled: bool = True
    # Ed25519 private key (urlsafe base64 of the 32-byte seed) used to sign task envelopes.
    task_signing_key: SecretStr = SecretStr(_DEV_PLACEHOLDER)
    task_signing_key_id: str = Field(default="t1", pattern=r"^[A-Za-z0-9_-]{1,32}$")
    # Previous public keys still accepted by executors are distributed with enrolment.
    # Internal CA issuing agent client certificates (PEM). Secret manager only.
    agent_ca_key: SecretStr = SecretStr(_DEV_PLACEHOLDER)
    agent_ca_certificate: str = ""
    # Shared secret the mTLS agent gateway adds to every forwarded request.
    agent_gateway_secret: SecretStr = SecretStr(_DEV_PLACEHOLDER)
    # Sprint 04.2: where signing keys live. Only "local" (environment / secret manager)
    # is implemented; "kms" and "hsm" are reserved and refused at start-up.
    key_provider: Literal["local", "kms", "hsm"] = "local"
    agent_certificate_days: int = Field(default=30, ge=1, le=397)
    agent_registration_token_minutes: int = Field(default=60, ge=5, le=7 * 24 * 60)
    agent_heartbeat_seconds: int = Field(default=30, ge=5, le=600)
    agent_offline_after_seconds: int = Field(default=120, ge=15, le=3600)
    agent_request_max_skew_seconds: int = Field(default=300, ge=30, le=900)
    agent_latest_version: str | None = None
    rate_limit_agent_per_minute: int = Field(default=120, ge=1)
    task_ttl_minutes: int = Field(default=60, ge=5, le=24 * 60)
    task_lease_seconds: int = Field(default=180, ge=30, le=3600)
    technical_max_live_tasks_per_audit: int = Field(default=3, ge=1, le=50)
    technical_max_tasks_per_audit_per_day: int = Field(default=100, ge=1, le=5000)
    # Test/development only: networks the cloud scanner may treat as "public" so the
    # engine can be exercised against isolated local targets. Refused in staging/production.
    technical_test_public_cidrs: list[str] = []
    # External scanner integrations, off until validated in the target environment.
    zap_enabled: bool = False
    # Greenbone/OpenVAS is INCOMPLETE (integration boundary only): enabling it is refused.
    greenbone_enabled: bool = False
    # Report signatures. "own_certificate": the auditor signs the approved PDF on their own
    # computer with their own qualified certificate and uploads the signed copy; it needs
    # the EU trusted lists and the DSS validator. "sandbox" is a test-only Ed25519 signer
    # without legal effect, refused outside tests. "remote_qes" is not integrated.
    report_signature_provider: Literal["disabled", "sandbox", "own_certificate", "remote_qes"] = (
        "disabled"
    )
    # Sprint 06.1 (R24): a remote qualified signature service (QTSP). No contract or
    # credentials exist yet: "remote_qes" is refused until every setting below is set,
    # and real integration is INCOMPLETE. Trust anchors are certificates the operator
    # loads from the EU trusted lists, with their provenance (docs/REPORTING_ARCHITECTURE.md).
    report_qes_base_url: str = ""
    report_qes_client_id: str = ""
    report_qes_client_secret: SecretStr = SecretStr("")
    report_qes_callback_secret: SecretStr = SecretStr("")
    report_qes_trust_anchors_file: str = ""
    report_qes_signer_policy: Literal["qes-pades-b-lt"] = "qes-pades-b-lt"
    # Sprint 06.2: pending remote signatures are polled (a lost callback, an outage)
    # and expire locally after the timeout (the provider is asked to cancel).
    report_signature_poll_minutes: int = Field(default=5, ge=1, le=120)
    report_signature_pending_timeout_hours: int = Field(default=72, ge=1, le=720)
    report_signature_callback_max_skew_seconds: int = Field(default=300, ge=30, le=900)
    # Sprint 06.1: PDF/A-2b validation of final artifacts with veraPDF. "off" is allowed
    # in the test environment only (the stored result then says NOT_EXECUTED).
    report_pdfa_validation: Literal["verapdf", "off"] = "verapdf"
    report_pdfa_validator_path: str = "/opt/verapdf/verapdf"
    report_pdfa_validator_timeout_seconds: int = Field(default=180, ge=10, le=1800)
    # Sprint 06.1 (R29): asynchronous rendering. "worker": a Celery worker renders;
    # "inline": the API process runs the job right away (development / test only).
    # Rendering itself runs in a child process with memory / CPU limits ("subprocess");
    # "in_process" is for the test suite only.
    report_render_mode: Literal["worker", "inline"] = "worker"
    report_render_isolation: Literal["subprocess", "in_process"] = "subprocess"
    report_render_timeout_seconds: int = Field(default=300, ge=5, le=3600)
    report_render_memory_mb: int = Field(default=1536, ge=256, le=16384)
    report_render_cpu_seconds: int = Field(default=240, ge=5, le=3600)
    report_render_max_attempts: int = Field(default=3, ge=1, le=10)
    report_render_max_active_per_org: int = Field(default=4, ge=1, le=100)
    report_render_max_active_total: int = Field(default=16, ge=1, le=1000)
    report_draft_ttl_minutes: int = Field(default=60, ge=5, le=24 * 60)

    # Sprint 06.2: EU trusted lists. The LOTL is accepted only if signed by a
    # certificate published in the Official Journal (pinned in app/services/trust/
    # anchors); each national list only if signed by a certificate the verified LOTL
    # announces for it. Scheduled sync runs when enabled; the CLI works regardless.
    # Sprint 06.2 (R10): structured logs. None = JSON outside development / test.
    log_format: Literal["json", "text"] | None = None
    log_level: str = "INFO"
    trust_lists_enabled: bool = False
    trust_lotl_url: str = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
    trust_territories: str = "RO"
    trust_timeout_seconds: float = Field(default=60, gt=0, le=300)
    trust_max_list_bytes: int = Field(default=32 * 1024 * 1024, ge=1024, le=128 * 1024**2)
    # Sprint 06.3: the lists are fetched only through this egress proxy when set
    # (an allow-listed forward proxy); process-wide HTTP(S)_PROXY variables are never
    # used. Authenticity comes from the XML signatures, not from TLS: a CA bundle for
    # an intercepting egress proxy (CA_TRUST_CA_BUNDLE) does not weaken the checks.
    trust_proxy_url: str = Field(default="", pattern=r"^(https?://[^\s]+)?$")
    trust_ca_bundle: str = ""
    # Sprint 06.2: independent PAdES validation with the EU DSS library
    # (apps/validator). Required for every signature of a real provider; "off" is for
    # the test suite only (a real provider's signature then cannot complete).
    report_independent_validator: Literal["dss", "off"] = "dss"
    report_dss_validator_cmd: str = "/opt/cyberaudit-validator/bin/cyberaudit-validator"
    report_dss_timeout_seconds: int = Field(default=300, ge=10, le=1800)
    report_dss_cache_dir: str = "/var/lib/cyberaudit/dss-cache"

    # Sprint 06.1 (R27): PostgreSQL role separation (app/db/roles.py). When
    # CA_DB_OWNER_ROLE is set, migrations run "SET ROLE <owner>" and the API / workers
    # connect with roles that own nothing. Required in staging/production, where the
    # API and the workers also refuse to start if their own role has more privileges
    # than normal operation needs.
    db_owner_role: str = ""
    db_migrator_role: str = "cyberaudit_migrator"
    db_runtime_role: str = "cyberaudit_runtime"
    db_worker_role: str = "cyberaudit_worker"
    # Read-only backup login (pg_read_all_data), created by the database platform;
    # db-roles-bootstrap only grants it CONNECT (infra/backup, docs/OPERATIONS.md).
    db_backup_role: str = ""
    db_privilege_check: bool = False

    # Sprint 13 — single sign-on (OpenID Connect). The addresses come from customers:
    # https and public addresses only, no redirects, bounded in time and size. With an
    # egress proxy (allow-listed, forward) the proxy resolves the names and is the one
    # that must refuse internal addresses.
    sso_timeout_seconds: float = Field(default=10, gt=0, le=60)
    sso_max_response_bytes: int = Field(default=512 * 1024, ge=1024, le=8 * 1024**2)
    sso_attempt_minutes: int = Field(default=10, ge=1, le=60)
    sso_key_cache_seconds: int = Field(default=3600, ge=60, le=24 * 3600)
    sso_key_refresh_seconds: int = Field(default=60, ge=5, le=3600)
    sso_proxy_url: str = Field(default="", pattern=r"^(https?://[^\s]+)?$")
    sso_ca_bundle: str = ""
    # Development and tests only: exact issuers that may use http or a private address.
    sso_test_issuers: list[str] = []

    # Sprint 05 — vulnerability intelligence feeds (official sources only).
    # Scheduled synchronisation runs only when enabled; manual sync (platform admin)
    # works regardless. Feeds are read-only public data; no scan is ever started.
    vuln_feeds_enabled: bool = False
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    # Optional NVD API key (raises the public rate limit from 5 to 50 requests / 30 s).
    # Sent only in the "apiKey" header, never logged or stored in sync runs.
    nvd_api_key: SecretStr | None = None
    nvd_results_per_page: int = Field(default=2000, ge=1, le=2000)
    nvd_max_pages_per_run: int = Field(default=10, ge=1, le=200)
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    epss_batch_size: int = Field(default=100, ge=1, le=100)
    epss_max_cves_per_run: int = Field(default=5000, ge=1, le=100_000)
    feed_timeout_seconds: float = Field(default=30, gt=0, le=120)
    feed_max_retries: int = Field(default=3, ge=0, le=6)
    feed_max_response_bytes: int = Field(default=64 * 1024 * 1024, ge=1024, le=512 * 1024**2)
    # Initial window for the first incremental NVD sync (NVD allows at most 120 days).
    nvd_initial_window_days: int = Field(default=7, ge=1, le=120)

    @model_validator(mode="after")
    def _enforce_secure_defaults(self) -> Settings:
        self._check_test_only_switches()
        self.storage_previous_key_map()
        if self.key_provider != "local":
            raise ValueError(f"CA_KEY_PROVIDER={self.key_provider} is not implemented")
        if self.greenbone_enabled:
            # Sprint 04.2: the flag must not suggest a capability that does not exist.
            raise ValueError("CA_GREENBONE_ENABLED: the Greenbone integration is not implemented")
        if self.environment in ("staging", "production"):
            key = self.encryption_key.get_secret_value()
            if key == _DEV_PLACEHOLDER:
                raise ValueError("CA_ENCRYPTION_KEY must be set in staging/production")
            try:
                Fernet(key.encode())
            except (ValueError, TypeError):
                # Never derive a key from an arbitrary string outside development.
                raise ValueError(
                    "CA_ENCRYPTION_KEY must be a urlsafe base64-encoded 32-byte Fernet key"
                ) from None
            self._check_previous_keys(key)
            for name, value in self.storage_previous_key_map().items():
                if not _is_32_byte_key(value):
                    raise ValueError(
                        f"CA_STORAGE_PREVIOUS_KEYS: the key named {name} must be a urlsafe "
                        "base64-encoded 32-byte key"
                    )
            if not self.cookie_secure:
                raise ValueError("CA_COOKIE_SECURE must be true in staging/production")
            storage_key = self.storage_encryption_key.get_secret_value()
            if storage_key == _DEV_PLACEHOLDER or not _is_32_byte_key(storage_key):
                raise ValueError(
                    "CA_STORAGE_ENCRYPTION_KEY must be a urlsafe base64-encoded 32-byte key"
                )
            if self.av_backend == "disabled":
                raise ValueError("Antivirus scanning cannot be disabled in staging/production")
            if self.task_signing_key.get_secret_value() == _DEV_PLACEHOLDER or not (
                _is_32_byte_key(self.task_signing_key.get_secret_value())
            ):
                raise ValueError("CA_TASK_SIGNING_KEY must be a urlsafe base64 32-byte seed")
            if (
                self.agent_ca_key.get_secret_value() == _DEV_PLACEHOLDER
                or "PRIVATE KEY" not in self.agent_ca_key.get_secret_value()
                or "BEGIN CERTIFICATE" not in self.agent_ca_certificate
            ):
                raise ValueError("CA_AGENT_CA_KEY / CA_AGENT_CA_CERTIFICATE must be set")
            gateway = self.agent_gateway_secret.get_secret_value()
            if gateway == _DEV_PLACEHOLDER or len(gateway) < 32:
                raise ValueError("CA_AGENT_GATEWAY_SECRET must be at least 32 characters")
            if self.report_pdfa_validation != "verapdf":
                raise ValueError("CA_REPORT_PDFA_VALIDATION must be verapdf in staging/production")
            if self.report_render_mode != "worker" or self.report_render_isolation != "subprocess":
                raise ValueError(
                    "Reports are rendered by workers in child processes in staging/production"
                )
            if self.technical_test_public_cidrs:
                raise ValueError("CA_TECHNICAL_TEST_PUBLIC_CIDRS is for test environments only")
            if not self.db_owner_role:
                raise ValueError("CA_DB_OWNER_ROLE must be set in staging/production (R27)")
            # Sprint 04.2: public dev keys, key/cert mismatch, expired CA, reused secrets.
            from app.core.keys import validate_production_key_material

            validate_production_key_material(self)
            if not self.app_base_url.startswith("https://"):
                raise ValueError("CA_APP_BASE_URL must use https in staging/production")
            if not self.allowed_origins or any(
                not o.startswith("https://") or "*" in o for o in self.allowed_origins
            ):
                raise ValueError("Only explicit https origins are allowed in staging/production")
        return self

    @property
    def encryption_previous_key_list(self) -> list[str]:
        raw = self.encryption_previous_keys
        return [k.strip() for k in raw.get_secret_value().split(",") if k.strip()] if raw else []

    def storage_previous_key_map(self) -> dict[str, str]:
        """The earlier keys of the stored files by name. A mistake here would leave files
        that no longer open, so it stops the start (Sprint 23); no value is repeated."""
        raw = self.storage_previous_keys.get_secret_value() if self.storage_previous_keys else ""
        if not raw.strip():
            return {}
        name = "CA_STORAGE_PREVIOUS_KEYS"
        try:
            pairs = json.loads(raw, object_pairs_hook=_Pairs)
        except ValueError:
            pairs = None
        if not isinstance(pairs, _Pairs) or not all(isinstance(v, str) for _, v in pairs):
            raise ValueError(f'{name} must be a JSON object: {{"<name>": "<key>"}}')
        keys: dict[str, str] = {}
        for kid, value in pairs:
            if not re.fullmatch(_KEY_NAME, kid):
                raise ValueError(f"{name}: a name has 1 to 32 letters, digits, - or _")
            if kid == self.storage_encryption_key_id:
                raise ValueError(
                    f"{name} repeats the name {kid}: give the new key a name of its own in "
                    "CA_STORAGE_ENCRYPTION_KEY_ID"
                )
            if kid in keys:
                raise ValueError(f"{name} gives the name {kid} twice")
            keys[kid] = value
        return keys

    def _check_previous_keys(self, current: str) -> None:
        for previous in self.encryption_previous_key_list:
            if previous == current:
                raise ValueError("CA_ENCRYPTION_PREVIOUS_KEYS repeats CA_ENCRYPTION_KEY")
            if not _is_32_byte_key(previous):
                raise ValueError(
                    "CA_ENCRYPTION_PREVIOUS_KEYS must be urlsafe base64-encoded 32-byte keys"
                )

    def _check_test_only_switches(self) -> None:
        """R26: the sandbox signer and the switches that skip a safeguard exist for the
        test suite only; any other environment refuses to start with them."""
        if self.environment not in ("development", "test") and self.sso_test_issuers:
            raise ValueError("CA_SSO_TEST_ISSUERS is for development and tests only")
        if self.environment != "test":
            if self.report_signature_provider == "sandbox":
                raise ValueError("CA_REPORT_SIGNATURE_PROVIDER=sandbox is for tests only (R26)")
            if self.report_pdfa_validation == "off":
                raise ValueError("CA_REPORT_PDFA_VALIDATION=off is for tests only")
            if self.report_independent_validator == "off":
                raise ValueError("CA_REPORT_INDEPENDENT_VALIDATOR=off is for tests only")
            if self.report_render_isolation == "in_process":
                raise ValueError("CA_REPORT_RENDER_ISOLATION=in_process is for tests only")
        if self.environment not in ("development", "test") and self.report_render_mode != "worker":
            raise ValueError("CA_REPORT_RENDER_MODE=inline is for development and tests only")
        if self.environment not in ("development", "test") and self.disposal_mode != "worker":
            raise ValueError("CA_DISPOSAL_MODE=inline is for development and tests only")
        if self.environment not in ("development", "test") and self.data_export_mode != "worker":
            raise ValueError("CA_DATA_EXPORT_MODE=inline is for development and tests only")
        if self.report_signature_provider == "own_certificate" and not (
            self.trust_lists_enabled or self.environment in ("development", "test")
        ):
            raise ValueError(
                "CA_REPORT_SIGNATURE_PROVIDER=own_certificate needs CA_TRUST_LISTS_ENABLED=true: "
                "without the EU trusted lists no certificate can be recognised as qualified"
            )
        if self.report_signature_provider == "remote_qes" and not (
            self.report_qes_base_url.startswith("https://")
            and self.report_qes_client_id
            and self.report_qes_client_secret.get_secret_value()
            and len(self.report_qes_callback_secret.get_secret_value()) >= 32
            and self.report_qes_trust_anchors_file
        ):
            raise ValueError(
                "CA_REPORT_SIGNATURE_PROVIDER=remote_qes needs the QES endpoint, client "
                "credentials, a callback secret (32+ characters) and a trust anchors file"
            )

    @property
    def enforce_db_privilege_check(self) -> bool:
        return self.db_privilege_check or self.environment in ("staging", "production")

    @property
    def is_dev_like(self) -> bool:
        return self.environment in ("development", "test")


def _is_32_byte_key(value: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(value.encode())) == 32
    except (binascii.Error, ValueError):
        return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
