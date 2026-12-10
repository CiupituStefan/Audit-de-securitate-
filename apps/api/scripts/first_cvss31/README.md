# Comparison with FIRST's official CVSS v3.1 calculator (Sprint 05.2)

Reproducible procedure that compares the CVSS v3.1 Base, Temporal and Environmental scores
produced by CYBERAUDIT PRO (`app.services.vuln.cvss` and `app.services.vuln.cvss_context`)
with the reference JavaScript published by FIRST. The FIRST code is the reference; our
own specification-text implementation (`tests/cvss3_spec.py`) is **not** used as a
reference here.

Reference artefact (not vendored in the repository; downloaded and checked by hash):

| | |
|---|---|
| URL | https://www.first.org/cvss/calculator/cvsscalc31.js |
| SHA-256 | `0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb` |
| Size | 39 814 bytes |
| Last-Modified (server) | Fri, 07 Jun 2024 06:38:06 GMT |
| Header | Copyright (c) 2019, FIRST.ORG, INC., BSD 3-clause; changelog 2019-06-01 "Updates for CVSS version 3.1" |

Steps (from `apps/api`):

```bash
mkdir -p /tmp/first-ref && curl -sSf -o /tmp/first-ref/cvsscalc31.js https://www.first.org/cvss/calculator/cvsscalc31.js
python scripts/first_cvss31/generate_vectors.py > /tmp/first-ref/vectors.json
python scripts/first_cvss31/ours.py /tmp/first-ref/vectors.json > /tmp/first-ref/ours.json
node --permission --allow-fs-read=/tmp/first-ref/ scripts/first_cvss31/first_runner.mjs \
     /tmp/first-ref/cvsscalc31.js /tmp/first-ref/vectors.json > /tmp/first-ref/first.json
python scripts/first_cvss31/compare.py /tmp/first-ref/vectors.json /tmp/first-ref/ours.json /tmp/first-ref/first.json
```

Isolation of the reference code (`first_runner.mjs`):

* the runner refuses the file unless its SHA-256 is the one above;
* the code is evaluated with `vm.runInNewContext` in an **empty** context: no `require`,
  `process`, `globalThis` of the runner, file system or network objects are reachable
  from it; evaluation has a time limit;
* Node runs with the permission model (`--permission`): file reads are limited to the
  directory given with `--allow-fs-read`; writing files, child processes and worker threads
  are refused by Node itself;
* the runner writes the results to standard output only.

Comparison rule: CVSS v3.1 scores are defined to one decimal (specification §7.4,
Roundup). FIRST's calculator returns them as strings with one decimal (`toFixed(1)`). The
comparison is **exact** on those strings — no tolerance is applied, because the
specification defines a single value for each vector.
