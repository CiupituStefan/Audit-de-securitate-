"""Synthetic data volume for the disaster-recovery drill (Sprint 06.4, R8).

Prints SQL that multiplies existing rows of selected tables (``INSERT ... SELECT`` from
a sample row with ``generate_series``): primary keys and unique columns get new values,
foreign keys keep pointing at existing rows, every other value is copied. Text in
unique columns is marked ``syn-<n>`` and CVE ids use the reserved-looking range
``CVE-2099-*`` so that synthetic rows can never be mistaken for real ones. No real
customer data is involved: the pilot holds only demo data.

Run as the database owner (break-glass credential, audited) on a PILOT only:
    python3 synthetic_volume.py [--scale 1.0] | psql ... -v ON_ERROR_STOP=1

Targets at scale 1.0 (a mid-size tenant base):
    audit_events 500,000   vulnerabilities 100,000   vulnerability_history 100,000
    asset_software 200,000 assets 20,000             notifications 50,000
"""

from __future__ import annotations

import argparse

TARGETS = {
    "audit_events": 500_000,
    "vulnerabilities": 100_000,
    "vulnerability_history": 100_000,
    "assets": 20_000,
    "asset_software": 200_000,
    "notifications": 50_000,
}

# Executed server-side: builds and runs one INSERT per table from the catalogue, so the
# column lists, types and unique columns are always those of the live schema.
TEMPLATE = r"""
DO $syn$
DECLARE
  t text := %(table)L; n int := %(rows)s;
  cols text := ''; exprs text := ''; c record; pk text[]; uq text[]; uq1 text[];
BEGIN
  IF current_setting('cyberaudit.synthetic_ok', true) IS DISTINCT FROM 'pilot' THEN
    RAISE EXCEPTION 'refused: SET cyberaudit.synthetic_ok = pilot first (pilot only)';
  END IF;
  SELECT array_agg(a.attname) INTO pk FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
    WHERE i.indrelid = ('public.' || t)::regclass AND i.indisprimary;
  SELECT array_agg(DISTINCT a.attname) INTO uq FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
    WHERE i.indrelid = ('public.' || t)::regclass AND i.indisunique AND NOT i.indisprimary;
  -- Single-column unique indexes: a uuid there gets a new value. In a composite unique
  -- index (often "organisation + id" for tenant-safe foreign keys) uuids are kept and
  -- only text members are made unique.
  SELECT array_agg(DISTINCT a.attname) INTO uq1 FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
    WHERE i.indrelid = ('public.' || t)::regclass AND i.indisunique AND NOT i.indisprimary
      AND i.indnatts = 1;
  FOR c IN SELECT a.attname, format_type(a.atttypid, a.atttypmod) AS typ,
                  a.attidentity, pg_get_expr(d.adbin, d.adrelid) AS def
           FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
           WHERE a.attrelid = ('public.' || t)::regclass AND a.attnum > 0 AND NOT a.attisdropped
             AND a.attgenerated = ''
           ORDER BY a.attnum LOOP
    IF c.attname = ANY(pk) AND (c.attidentity <> '' OR c.def LIKE 'nextval%%') THEN
      CONTINUE;  -- bigint sequence / identity: let the default fill it
    END IF;
    cols := cols || quote_ident(c.attname) || ',';
    IF (c.attname = ANY(pk) OR c.attname = ANY(coalesce(uq1, '{}'))) AND c.typ = 'uuid' THEN
      exprs := exprs || 'gen_random_uuid(),';
    ELSIF c.attname = 'cve_id' THEN
      exprs := exprs || format('''CVE-2099-'' || lpad((g + %%s)::text, 7, ''0''),', 0);
    ELSIF c.attname = ANY(coalesce(uq, '{}')) AND c.typ LIKE 'character varying%%' THEN
      exprs := exprs || format('left(''syn-'' || g || ''-'' || coalesce(s.%%I::text, ''''), 60),', c.attname);
    ELSIF c.attname = ANY(coalesce(uq, '{}')) AND c.typ = 'text' THEN
      exprs := exprs || format('''syn-'' || g || ''-'' || coalesce(s.%%I, ''''),', c.attname);
    ELSIF c.attname = 'details' AND t = 'audit_events' THEN
      exprs := exprs || '(s.details || jsonb_build_object(''synthetic'', true, ''n'', g)),';
    ELSE
      exprs := exprs || format('s.%%I,', c.attname);
    END IF;
  END LOOP;
  cols := rtrim(cols, ','); exprs := rtrim(exprs, ',');
  EXECUTE format('INSERT INTO public.%%I (%%s) SELECT %%s FROM (SELECT * FROM public.%%I %%s LIMIT 1) s '
                 'CROSS JOIN generate_series(1, %%s) g',
                 t, cols, exprs, t,
                 CASE WHEN t = 'vulnerabilities' THEN 'WHERE cve_id NOT LIKE ''CVE-2099-%%''' ELSE '' END, n);
  RAISE NOTICE 'synthetic: % +% rows', t, n;
END
$syn$;
"""


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scale", type=float, default=1.0)
    p.add_argument("--dry-run", action="store_true", help="end with ROLLBACK")
    args = p.parse_args()
    print("SET cyberaudit.synthetic_ok = 'pilot';")
    print("BEGIN;")
    for table, rows in TARGETS.items():
        n = max(1, int(rows * args.scale))
        sql = TEMPLATE.replace("%(table)L", "'" + table + "'").replace("%(rows)s", str(n))
        print(sql.replace("%%", "%"))
    print("ROLLBACK;" if args.dry_run else "COMMIT;")


if __name__ == "__main__":
    main()
