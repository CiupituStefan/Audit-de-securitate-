"""The Nmap command line is built internally and can never carry arbitrary arguments."""

from __future__ import annotations

import pytest

from cyberaudit_agent.operations.tcp_ops import FORBIDDEN_FLAGS, build_command, parse
from cyberaudit_agent.profiles import LIMITED_TCP_PORTS


def test_command_is_a_fixed_tcp_connect_scan() -> None:
    cmd = build_command("/usr/bin/nmap", "10.99.0.10", list(LIMITED_TCP_PORTS), 120, 20)
    assert cmd[:4] == ["/usr/bin/nmap", "-sT", "-Pn", "-n"]
    assert cmd[-1] == "10.99.0.10" and "-oX" in cmd
    assert not any(flag in cmd for flag in FORBIDDEN_FLAGS)
    assert cmd[cmd.index("--max-rate") + 1] == "20"


@pytest.mark.parametrize(
    "target", ["portal.acme.example", "10.0.0.0/24", "10.0.0.1 --script vuln", "-iL /etc/passwd"]
)
def test_only_single_literal_addresses(target: str) -> None:
    with pytest.raises(ValueError):
        build_command("nmap", target, [80], 60, 10)


def test_only_profile_ports_and_bounded_rate() -> None:
    with pytest.raises(ValueError):
        build_command("nmap", "10.99.0.10", [80, 31337], 60, 10)
    cmd = build_command("nmap", "10.99.0.10", [80], 60, 10_000)
    assert cmd[cmd.index("--max-rate") + 1] == "50"


def test_parse_xml() -> None:
    xml = """<nmaprun><host><ports>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
    </ports></host></nmaprun>"""
    assert parse(xml) == [
        {"port": 22, "protocol": "tcp", "state": "closed", "service": "ssh"},
        {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-proxy"},
    ]
