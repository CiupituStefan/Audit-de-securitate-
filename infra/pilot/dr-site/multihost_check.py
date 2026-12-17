"""Multi-host readiness check of the Vault raft cluster (Sprint 06.6, R30 / R39).

A DR or HA claim needs the raft voters on DIFFERENT physical hosts (and sites), such
that the loss of any one host leaves a quorum. Containers on one machine do not count.

Inputs:
  --cluster FILE   output of ``vaultctl.py cluster --user ADMIN`` (JSON; ``-`` = stdin)
  --hosts FILE     the operator's inventory: {"nodes": {"vault": {"host": "<host id>",
                   "site": "A"}, ...}}. A host id is the machine's identity as its
                   administrator records it (e.g. /etc/machine-id or the provider's
                   instance id), never a container name.
  --detect-local   instead of an inventory: every node that is a container on THIS
                   Docker host is assigned this machine's /etc/machine-id (what the
                   pilot actually is); a node not found locally is "unknown".

Checks: every voter has a host; voters per host / per site; quorum after the loss of
each host and of each site; cluster healthy; autopilot failure tolerance >= 1.
Output: one JSON object; exit 0 = multi-host ready, 1 = not ready, 2 = input error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path


def evaluate(cluster: dict, nodes: dict[str, dict]) -> dict:
    voters = [p["id"] for p in cluster.get("peers", []) if p.get("voter")]
    problems: list[str] = []
    unknown = [v for v in voters if not nodes.get(v, {}).get("host")]
    if unknown:
        problems.append(f"no host recorded for {', '.join(unknown)}")
    hosts = Counter(nodes.get(v, {}).get("host", f"unknown:{v}") for v in voters)
    sites = Counter(nodes.get(v, {}).get("site", f"unknown:{v}") for v in voters)
    quorum = len(voters) // 2 + 1
    lose_host = {h: len(voters) - n >= quorum for h, n in hosts.items()}
    lose_site = {s: len(voters) - n >= quorum for s, n in sites.items()}
    if len(voters) < 3:
        problems.append(f"{len(voters)} voters: no fault tolerance")
    for h, ok in lose_host.items():
        if not ok:
            problems.append(f"loss of host {h} ({hosts[h]} of {len(voters)} voters) loses the quorum")
    for s, ok in lose_site.items():
        if not ok:
            problems.append(f"loss of site {s} ({sites[s]} of {len(voters)} voters) loses the quorum")
    if not cluster.get("healthy"):
        problems.append("autopilot reports the cluster unhealthy")
    if int(cluster.get("failure_tolerance", 0)) < 1:
        problems.append(f"autopilot failure tolerance {cluster.get('failure_tolerance')}")
    return {"voters": len(voters), "quorum": quorum, "distinct_hosts": len(hosts), "distinct_sites": len(sites),
            "voters_per_host": dict(hosts), "survives_loss_of_host": lose_host,
            "survives_loss_of_site": lose_site, "leader": cluster.get("leader"),
            "multi_host_ready": not problems, "problems": problems}


def detect_local(voters: list[str], project: str) -> dict[str, dict]:
    machine = Path("/etc/machine-id").read_text().strip() if Path("/etc/machine-id").exists() else "this-host"
    names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, check=True).stdout.split()
    out: dict[str, dict] = {}
    for v in voters:
        # raft node id vault-1 is the service "vault" (container <project>-vault-1);
        # vault-2 is the service "vault-2" (container <project>-vault-2-1).
        for name in (f"{project}-{v}-1", f"{project}-{v}"):
            if name in names:
                out[v] = {"host": f"machine-id:{machine[:12]}", "site": "local", "detected": f"container {name}"}
                break
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Vault multi-host readiness check")
    p.add_argument("--cluster", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--hosts")
    g.add_argument("--detect-local", action="store_true")
    p.add_argument("--project", default="cyberaudit-pilot")
    a = p.parse_args()
    try:
        raw = sys.stdin.read() if a.cluster == "-" else Path(a.cluster).read_text()
        cluster = json.loads(raw[raw.index("{"):])
        voters = [x["id"] for x in cluster.get("peers", []) if x.get("voter")]
        nodes = detect_local(voters, a.project) if a.detect_local else json.loads(Path(a.hosts).read_text())["nodes"]
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 2
    result = evaluate(cluster, nodes)
    result["inventory"] = nodes
    print(json.dumps(result, indent=1))
    return 0 if result["multi_host_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())
