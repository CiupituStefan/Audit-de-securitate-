"""Executor configuration and persistent state (``<state-dir>/agent.json``)."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_STATE_DIR = "/var/lib/cyberaudit-agent"


class ConfigError(Exception):
    pass


@dataclass
class AgentState:
    server_url: str  # https://agents.example.com/api/v1/agent
    mode: str  # "cloud" | "local"
    agent_id: str
    kind: str
    organization_id: str | None
    task_issuer: str
    task_signing_keys: dict[str, str]
    allowed_profiles: list[str]
    heartbeat_seconds: int = 30
    server_ca_file: str | None = None  # CA bundle for the gateway's server certificate
    certificate_not_after: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def save(self, state_dir: Path) -> None:
        path = state_dir / "agent.json"
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(asdict(self), fh, indent=2, sort_keys=True)
        tmp.replace(path)

    @classmethod
    def load(cls, state_dir: Path) -> AgentState:
        path = state_dir / "agent.json"
        if not path.is_file():
            raise ConfigError(f"not enrolled: {path} missing")
        data = json.loads(path.read_text())
        return cls(**data)


@dataclass(frozen=True)
class Paths:
    state_dir: Path

    @property
    def key(self) -> Path:
        return self.state_dir / "agent.key"

    @property
    def cert(self) -> Path:
        return self.state_dir / "agent.crt"

    @property
    def platform_ca(self) -> Path:
        return self.state_dir / "platform-ca.crt"

    @property
    def server_ca(self) -> Path:
        """Private copy of the gateway CA bundle given at enrolment."""
        return self.state_dir / "gateway-ca.pem"

    @property
    def nonces(self) -> Path:
        return self.state_dir / "nonces.sqlite"

    @property
    def log(self) -> Path:
        return self.state_dir / "agent.log"

    @property
    def log_spool(self) -> Path:
        """Sprint 06.4 (R10): events waiting to be forwarded (only if enabled)."""
        return self.state_dir / "logspool.sqlite"


def _zap_api_key() -> str | None:
    """ZAP API key from ``CA_AGENT_ZAP_API_KEY_FILE`` (preferred: a secret file, not
    visible in ``docker inspect``) or ``CA_AGENT_ZAP_API_KEY``. Never logged."""
    direct = os.environ.get("CA_AGENT_ZAP_API_KEY") or None
    path = os.environ.get("CA_AGENT_ZAP_API_KEY_FILE") or None
    if direct and path:
        raise ConfigError("set CA_AGENT_ZAP_API_KEY or CA_AGENT_ZAP_API_KEY_FILE, not both")
    if path is None:
        return direct
    try:
        with open(path, encoding="utf-8") as fh:
            value = fh.readline().strip()
    except OSError:
        raise ConfigError("CA_AGENT_ZAP_API_KEY_FILE is not readable") from None
    # An empty secret means ZAP is not configured (compose without the "zap" profile);
    # the ZAP operation then reports itself unavailable instead of running unauthenticated.
    return value or None


@dataclass(frozen=True)
class RuntimeOptions:
    """Environment-level options (never received from the platform)."""

    environment: str = "production"
    dns_servers: tuple[str, ...] = ()  # empty = system resolver
    dns_port: int = 53
    zap_url: str | None = None
    zap_api_key: str | None = None
    nmap_path: str = "nmap"
    rpm_path: str = "rpm"
    # Test environments only: read the package databases below this directory instead of
    # "/" (fixtures). Refused outside CA_AGENT_ENVIRONMENT=test.
    inventory_root: str | None = None
    # Test environments only: extra networks treated as public by the cloud guard.
    test_allow_cidrs: tuple[str, ...] = ()
    # Test environments only: map a target hostname's ports to local test ports.
    test_port_map: dict[int, int] = field(default_factory=dict)
    # Sprint 06.4 (R10): forward this agent's own operational log to the platform.
    # Off by default; the platform must also accept it (organisation opt-in).
    log_forwarding: bool = False

    @classmethod
    def from_env(cls) -> RuntimeOptions:
        env = os.environ.get("CA_AGENT_ENVIRONMENT", "production")
        allow = tuple(c for c in os.environ.get("CA_AGENT_TEST_ALLOW_CIDRS", "").split(",") if c)
        port_map: dict[int, int] = {}
        for pair in os.environ.get("CA_AGENT_TEST_PORT_MAP", "").split(","):
            if ":" in pair:
                a, b = pair.split(":", 1)
                port_map[int(a)] = int(b)
        inventory_root = os.environ.get("CA_AGENT_INVENTORY_ROOT") or None
        if (allow or port_map or inventory_root) and env != "test":
            raise ConfigError("test overrides are refused outside CA_AGENT_ENVIRONMENT=test")
        dns = tuple(s for s in os.environ.get("CA_AGENT_DNS_SERVERS", "").split(",") if s)
        forwarding = os.environ.get("CA_AGENT_LOG_FORWARDING", "off").strip().lower()
        if forwarding not in ("on", "off"):
            raise ConfigError("CA_AGENT_LOG_FORWARDING must be on or off")
        return cls(
            environment=env,
            dns_servers=dns,
            dns_port=int(os.environ.get("CA_AGENT_DNS_PORT", "53")),
            zap_url=os.environ.get("CA_AGENT_ZAP_URL") or None,
            zap_api_key=_zap_api_key(),
            nmap_path=os.environ.get("CA_AGENT_NMAP_PATH", "nmap"),
            rpm_path=os.environ.get("CA_AGENT_RPM_PATH", "rpm"),
            inventory_root=inventory_root,
            test_allow_cidrs=allow,
            test_port_map=port_map,
            log_forwarding=forwarding == "on",
        )
