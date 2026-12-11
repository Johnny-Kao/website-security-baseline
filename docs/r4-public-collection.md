# R4 Public Mode — collection-only v0.1

## Decision

R4 v0.1 uses **one Python CLI and only public, unauthenticated sources**. It does **not** call local/Cloud/CI/GitHub APIs, authenticate to a target, crawl sites, guess paths, test vulnerabilities, or decide PASS/FAIL. A later phase may add internal evidence import with separate authorization.

The per-ID [public coverage matrix](../controls/r4-public-coverage.tsv) is explicit for all **130 original WSB controls**:

| Coverage class | Count | Meaning |
|---|---:|---|
| `observable` | 10 | A publicly visible field/header/certificate can be captured, but not proof the entire security control is satisfied. |
| `indicator` | 24 | Some external footprint is visible; backend/process evidence remains unavailable. |
| `unavailable` | 96 | No reliable data from these bounded public endpoints. The underlying control is **not assessed**, not failed, and not N/A. |
| **Total** | **130** | Every original control is present in the report. |

Examples: D03 certificate metadata, D07 HSTS header, E01 CSP, B05 CAA. I01 MFA, J02 authorization, O04 backups and N05 CI secrets require internal or authenticated evidence and are marked `unavailable`.

The counts above describe this **initial implementation**, not theoretical impossibility of ever collecting more publicly.

## Terminal usage

With Python 3.12+ and from the repository root:

```sh
# No network: show the 130-ID source matrix.
python3 -m r4_public --list-coverage

# Optional extended CAA / NS / MX / DS / DNSKEY queries
# in a project-local virtual environment.
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-public.txt

# Only a domain you own or have permission to assess.
.venv/bin/python -m r4_public --target your-authorized-domain.example.org --ack-authorized

# Optional: one plain-HTTP root request to observe status/Location without following.
.venv/bin/python -m r4_public --target your-authorized-domain.example.org --ack-authorized --include-http-redirect
```

The command creates `results/r4-public-observations.json`. The `results/` directory is **gitignored**. The repository itself contains no actual scan results.

Only **two HTTPS requests** are attempted per hostname: `GET /` and `GET /.well-known/security.txt`. An additional `GET /` on port 80 is **opt-in only**. No cross-host redirects are followed; only the first resolved globally routable IP is contacted on those ports. Extended DNS uses bounded resolver queries if `dnspython` is installed. Limits: 5-second timeouts by default, 256 KiB root response, 16 KiB security.txt, up to 80 referenced URLs per category. No JavaScript execution or linked asset downloading.

No local/private/reserved IP address, local DNS hostname, custom port, path, URL credentials, or URL query is accepted as a target. DNS answers are validated before connecting; HTTP and TLS connections are **pinned to the validated IP**, preventing DNS rebinding between resolution and connection. The flag `--ack-authorized` records the operator's responsibility to choose an authorized hostname; it does not independently prove ownership.

## Data model

The JSON report has:

- `schema_version`, `report_kind`, `collected_at_utc`, `target`, `safety`.
- `collectors`: actual bounded DNS, TLS, HTTP root response, HTML resource references, `security.txt`, optional root HTTP redirect response. Each collector reports whether data was obtained or an error/skip occurred.
- `controls`: exactly 130 entries with WSB ID, source type, observable scope, `collection_status`, evidence source references and explicit limitations.
- `summary`: counts only **collection** statuses, never compliance scores.

Collection statuses: `collected`, `partial`, `unavailable`, `not_attempted`, `error`. A missing CSP/HSTS header is a **collected observation of an absent header at that response**, not FAIL. An unattested backend control is `unavailable`, not PASS, FAIL or N/A.

Privacy: session cookie **values are always redacted**; HTTP Location and HTML resource URLs are stored **without query strings or fragments**. Raw HTML bodies, tokens and credentials are not stored. Because publicly displayed pages can still contain personal information, generated reports stay under `results/` and must be reviewed before sharing.

## Deterministic QC

```sh
python3 tools/verify_r4_public.py
python3 -m unittest discover -s tests -v
python3 tools/run_quality_gates.py
```

GitHub Actions runs **offline tests only**. It must never send requests to real public hosts. Explicit owner-initiated Terminal execution is separate from research CI.

## Deferred work

Public Mode v0.1 intentionally omits automatic RDAP, DNSSEC chain validation, full TLS configuration enumeration, website crawling, endpoint guessing, threat-intelligence integrations, authenticated tests and internal providers. Any future mode or increased collection intensity requires a separate design and permission review. R5 remains the place for compliance/security verdicts.
