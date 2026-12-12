"""R27: database integrity watchdog.

The append-only and four-eyes guarantees of the platform live in PostgreSQL triggers,
functions and privileges. Whoever holds the owner (or a superuser) can change them.
The watchdog cannot prevent that; it makes it visible:

* ``fingerprint`` describes the protected objects as plain data: every function in
  ``public`` (body hash, SECURITY DEFINER, search_path, owner), every trigger (table,
  function, enabled state), every table's owner, ACL and RLS flags, and the attributes
  and memberships of the platform roles.
* ``record_baseline`` stores that description after a migration, as the migrator
  (the runtime and worker roles can only read ``db_integrity_baselines``).
* ``check`` compares the live database with the latest baseline and lists every
  difference: a disabled trigger, a replaced function, a new grant, a role that became
  superuser. The worker runs it periodically; any drift is logged at CRITICAL and
  recorded as an audit event, so the alert pipeline (docs/OPERATIONS.md) fires.

Nothing here reads table contents.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

FINGERPRINT_VERSION = 1

_FUNCTIONS = """
SELECT p.oid::regprocedure::text AS signature,
       md5(p.prosrc) AS body_md5,
       p.prosecdef AS security_definer,
       coalesce(array_to_string(p.proconfig, ','), '') AS config,
       pg_get_userbyid(p.proowner) AS owner,
       coalesce(array_to_string(p.proacl, ','), '') AS acl
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
ORDER BY 1
"""

_TRIGGERS = """
SELECT c.relname AS table_name, t.tgname AS trigger, t.tgenabled::text AS enabled,
       t.tgfoid::regprocedure::text AS function, t.tgtype AS type
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND NOT t.tgisinternal
ORDER BY 1, 2
"""

_EVENT_TRIGGERS = """
SELECT evtname AS name, evtevent AS event, evtenabled::text AS enabled,
       evtfoid::regprocedure::text AS function
FROM pg_event_trigger ORDER BY 1
"""

_TABLES = """
SELECT c.relname AS table_name, pg_get_userbyid(c.relowner) AS owner,
       coalesce(array_to_string(c.relacl, ','), '') AS acl,
       c.relrowsecurity AS rls, c.relforcerowsecurity AS force_rls
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'S')
ORDER BY 1
"""

_SCHEMA = """
SELECT pg_get_userbyid(nspowner) AS owner, coalesce(array_to_string(nspacl, ','), '') AS acl
FROM pg_namespace WHERE nspname = 'public'
"""

_ROLES = """
SELECT r.rolname AS role, r.rolsuper AS super, r.rolcreaterole AS createrole,
       r.rolcreatedb AS createdb, r.rolreplication AS replication,
       r.rolbypassrls AS bypassrls, r.rolinherit AS inherit, r.rolcanlogin AS login,
       coalesce((SELECT string_agg(g.rolname, ',' ORDER BY g.rolname)
                 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
                 WHERE m.member = r.oid), '') AS member_of
FROM pg_roles r WHERE r.rolname = ANY(:names)
ORDER BY 1
"""


def _rows(conn: Connection, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(text(sql), params or {}).mappings()]


def fingerprint(conn: Connection, roles: list[str]) -> dict[str, Any]:
    """The protected objects of the database, as canonical data."""
    schema = _rows(conn, _SCHEMA)
    return {
        "version": FINGERPRINT_VERSION,
        "functions": {r.pop("signature"): r for r in _rows(conn, _FUNCTIONS)},
        "triggers": {
            f"{r.pop('table_name')}.{r.pop('trigger')}": r for r in _rows(conn, _TRIGGERS)
        },
        "event_triggers": {r.pop("name"): r for r in _rows(conn, _EVENT_TRIGGERS)},
        "tables": {r.pop("table_name"): r for r in _rows(conn, _TABLES)},
        "schema": schema[0] if schema else {},
        "roles": {r.pop("role"): r for r in _rows(conn, _ROLES, {"names": sorted(set(roles))})},
    }


def digest(objects: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(objects, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


@dataclass
class IntegrityResult:
    baseline_id: str | None
    baseline_digest: str | None
    live_digest: str
    drift: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.baseline_id is not None and not self.drift

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "baseline_id": self.baseline_id,
            "baseline_digest": self.baseline_digest,
            "live_digest": self.live_digest,
            "drift": self.drift,
        }


def compare(baseline: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """Human-readable differences, one line per changed object."""
    out: list[str] = []
    for section in sorted(set(baseline) | set(live)):
        before, after = baseline.get(section), live.get(section)
        if before == after:
            continue
        if not isinstance(before, dict) or not isinstance(after, dict):
            out.append(f"{section}: {before!r} -> {after!r}")
            continue
        if section in ("schema",):
            for key in sorted(set(before) | set(after)):
                if before.get(key) != after.get(key):
                    out.append(f"schema.{key}: {before.get(key)!r} -> {after.get(key)!r}")
            continue
        for name in sorted(set(before) - set(after)):
            out.append(f"{section}: removed {name}")
        for name in sorted(set(after) - set(before)):
            out.append(f"{section}: added {name}")
        for name in sorted(set(before) & set(after)):
            b, a = before[name], after[name]
            if b == a:
                continue
            changed = [k for k in sorted(set(b) | set(a)) if b.get(k) != a.get(k)]
            detail = ", ".join(f"{k}: {b.get(k)!r} -> {a.get(k)!r}" for k in changed)
            out.append(f"{section}: changed {name} ({detail})")
    return out


def latest_baseline(conn: Connection) -> dict[str, Any] | None:
    row = (
        conn.execute(
            text(
                "SELECT id::text AS id, digest, objects FROM db_integrity_baselines "
                "ORDER BY recorded_at DESC, id DESC LIMIT 1"
            )
        )
        .mappings()
        .first()
    )
    return dict(row) if row else None


def record_baseline(conn: Connection, roles: list[str], schema_revision: str | None) -> str:
    """Store the live fingerprint as the new baseline (migrator / owner connection)."""
    objects = fingerprint(conn, roles)
    value = digest(objects)
    conn.execute(
        text(
            "INSERT INTO db_integrity_baselines (id, digest, objects, recorded_by, schema_revision)"
            " VALUES (gen_random_uuid(), :d, CAST(:o AS jsonb), current_user, :r)"
        ),
        {"d": value, "o": json.dumps(objects, default=str), "r": schema_revision},
    )
    return value


def check(conn: Connection, roles: list[str]) -> IntegrityResult:
    live = fingerprint(conn, roles)
    live_digest = digest(live)
    base = latest_baseline(conn)
    if base is None:
        return IntegrityResult(None, None, live_digest, ["no baseline recorded"])
    drift = [] if base["digest"] == live_digest else compare(base["objects"], live)
    if base["digest"] != live_digest and not drift:
        drift = ["fingerprint digest differs"]
    return IntegrityResult(base["id"], base["digest"], live_digest, drift)
