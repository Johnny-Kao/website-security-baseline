# R4 Public Mode — external black-box information gathering

R4 is a bounded, unauthenticated public-information collector for one domain
the operator owns or is authorized to assess. It produces observations and
finding context only. It does not determine security, compliance, ASVS, or
PASS/FAIL status; R2 and R3 semantics are unchanged.

## Scope and safety boundary

The collector accepts a public hostname or a pasted `http://` or `https://`
website URL, including ordinary paths and query parameters. It scans **only
the origin**: supplied paths, queries and fragments are discarded without
being fetched or stored. It rejects IP literals, private/local/reserved DNS
answers, custom ports and credentials. A syntactically valid but unresolvable
public hostname produces a **DNS-unavailable factual report** with 130
control rows and missing-evidence reasons; a hostname resolving to any
private/non-global IP address is refused without connecting. Each HTTP/TLS connection is pinned to a
previously validated globally-routable address while retaining TLS hostname
verification. This prevents DNS rebinding between resolution and connection.

By default it sends only bounded `GET` requests. It does not execute JavaScript,
submit a form, log in, guess sensitive paths, fuzz, brute-force, sweep ports,
send exploit payloads, or follow page-discovered external links.
An explicitly supplied owner-authored probe profile can request `HEAD`, a
single harmless-marker `GET`, or a single TCP connect per declared port
(maximum four ports in total). Response HTML and asset text are discarded.
Cookie values, CSP nonces, marker contents and URL query/fragment values
are redacted. Output must remain below gitignored `results/`.

Default fixed HTTPS paths are `/`, `/.well-known/security.txt`, `/robots.txt`,
and `/sitemap.xml`. When the default sitemap provides no public page URLs,
the collector may fetch at most two additional **same-host** sitemap paths
explicitly declared by the observed `robots.txt`, with their response status
and truncation preserved. Sitemap indexes are not mistaken for web pages and
are not followed recursively. HTTPS/HTTP document, crawl, artifact and opt-in profile
requests share a 36-request budget; DNS has a fixed 11-record lookup set.
RDAP performs one registry request for .com/.net; other TLDs can use the pinned
IANA bootstrap plus one explicitly selected RDAP registry request. External
public CT and archive lookups are separate opt-in requests (at most three:
crt.sh, a Cert Spotter fallback only if crt.sh fails, and the Internet Archive).
Individual requests have a
0.5–20 second timeout. HTML is capped at 256 KiB, public text at 64 KiB,
sitemaps at 128 KiB, and opt-in assets at 128 KiB. These are collection caps,
not a claim that a site has no other public surface.

DNS obtains A, AAAA, CAA, NS, MX, TXT, SPF, DMARC, DS, DNSKEY and CNAME with
per-record `answered`, `no_answer`, `nxdomain`, or `error` status when optional
`dnspython` is present. A/AAAA target resolution still works using the standard
library. Generic TXT content is redacted rather than retained. `.com` and `.net`
use fixed Verisign RDAP endpoints. For other TLDs, the collector uses the
official [IANA RFC 9224 RDAP bootstrap](https://data.iana.org/rdap/dns.json),
only accepting HTTPS services with validated public hostnames, ports and
paths. Every registry server address is separately revalidated and pinned,
and no response redirect is followed. If the authoritative registry cannot
be discovered or its response is invalid, evidence remains unavailable.

The HTML inventory retains at most 80 links, but preserves high-signal footer
disclosure links (privacy, security, suppliers, audits) when many ordinary
article links precede them. Public-link classification recognizes Japanese and
English labels. These links are published *by* the observed page, not proof
that the linked organization's governance applies to that particular website.
No external links are fetched by this classifier.

From existing public HTTP, DNS and HTML responses the collector also derives
bounded **indirect hints** for edge providers, CMS/generator/plugin path clues,
front-end filename version references, SRI attributes, and published links to
privacy/supplier disclosures, status pages, source repositories, advisories,
release notes and audit reports. No additional requests are sent for these
hints. A hint is emitted only if the relevant public field is actually present;
none establishes the control's internal governance or technical correctness.
The current 130-ID implementation matrix includes **10 direct-field controls,
77 indicator controls and 43 controls requiring nonpublic or authenticated evidence**.
The 77 indicators include optional provider lookups and owner-declared probe
profiles, not 77 successful scans.

## Optional reuse of existing public data services

Use `--public-indexes` to ask **urlscan.io public Search** and the latest
**Common Crawl CDX URL Index** for already-published historic observations.
This is read-only: WSB never submits a urlscan job, never downloads archived
WARC content and never follows a returned target URL. There are at most
four additional external HTTP GETs (one urlscan search, one public result
details request, one Common Crawl catalogue request and one CDX lookup);
these are separate from the
36-request on-target budget. Provider access is rate-limited and may
require a key or fail; each adapter returns a separate `collected` or
`error` state. No credentials or API keys are sent.

These results live under `collectors.public_indexes` with bounded
source-specific metadata, source result links or query URL, and historical
timestamps. Raw indexed paths, query strings and response bodies are not retained.
For one available public urlscan result, the adapter also reads already
computed Wappalyzer technology names and outward-linked hostnames; both
remain explicitly historical with a link to the original public scan.
The result-detail endpoint may return HTTP 403/429 without credentials;
this is recorded as an optional provider limitation, not a failed report. They do **not** automatically turn
`no_evidence` controls into observations; current-site evidence remains
distinct from indexed third-party history. Providers:
https://docs.urlscan.io/apis/urlscan-openapi/search and
https://index.commoncrawl.org/.

## R4 external-only acceptance contract

**The R4 Public Scanner's denominator is 87, not 130.** Each report keeps all
130 control IDs for catalog traceability but excludes 22
`authenticated_blackbox` and 21 `owner_required` controls from external
scanner coverage and engineering acceptance.

The JSON `summary.external_acceptance` explicitly separates:

1. `implemented_source_paths`: 87/87 controls have a mapped collector path;
   this is capability wiring, **not** proof that the check ran or was verified.
2. `collector_attempted`: external controls with at least one collector
   executed, including source errors. This can be a *passive observation of an
   authorized-probe-class control*, **not necessarily an active probe**.
   `active_probe_attempted` separately counts the actual, control-specific
   profile operations; no configured probe means **not run (0/28)**.
3. `with_public_evidence`: external controls with at least one report-local,
   verifiable observation or indirect hint. This is **not security PASS/FAIL**.
4. `without_public_evidence` and `no_evidence_reasons`: separately
   `not_requested`, `source_error`, or `no_matching_public_field`.

The report additionally provides `summary.external_acceptance.by_mode` for
27 passive, 28 owner-authorized probe and 32 public-clue controls. Each
`controls[]` row has `external_scope`, `collection_attempted`,
`active_probe_attempted`, per-ID `source_attempts`, `evidence_refs` and
`evidence_gap_reason`. One configured active probe never marks the other
unexecuted IDs as attempted.
`summary.excluded_from_external_denominator` reports the remaining 43 without
pretending they were scanned.

When `--crawl-pages` is enabled, collected same-host page responses now add
source-specific HTTP header observations and bounded public-policy, status,
security-advisory and technology clues to the same evidence projection.
Requests still come only from explicitly observed same-host links or sitemap
entries, within the existing budgets. An eligible page or static asset not
actually fetched remains `not_attempted`, not a successful collection.
Static assets contribute downloaded-content evidence only when they return
HTTP 200, nonzero bytes, a matching JavaScript/CSS content type and a SHA-256.

Plain HTTP root observation is opt-in and never follows its redirect. A
redirect may be observed once more only with
`--allow-same-registrable-redirect`; it must be HTTPS, change only between
a host and its canonical `www.` variant, and undergo fresh DNS validation
and pinning. This exists for canonical redirects such as `google.com` to
`www.google.com`; it is never automatic. Nothing probes Google or any other
live target in tests or CI.

**HTTPS canonical collection:** `--follow-https-canonical` independently
permits one 301/302/307/308 root redirect between an origin and its exact
`www.` variant, such as `google.com` to `www.google.com`. It revalidates
the destination's publicly routable DNS addresses, pins the HTTPS connection,
verifies the certificate and collects the destination's root HTML, TLS,
Headers, `security.txt`, `robots.txt`, and `sitemap.xml`. It uses four
of the shared 36-request budget. The original origin observations are
preserved, and the new results are separately attributed to
`collectors.canonical.hostname`. Paths, login, other subdomains, query
parameters and recursive redirect chains are not followed. Public crawl or
static-asset options, if enabled, operate on the canonical host and only
within its observed scope; the default remains no crawl and no downloads.

## CLI

```sh
# Offline: all planned methods and implemented mapping fields.
python3 -m r4_public --list-coverage

# Explicitly authorized target only. Both inputs inspect only example.com's
# public origin, never the /some/page URL path or its query parameters.
python3 -m r4_public --target authorized.example.com --ack-authorized
python3 -m r4_public --target "https://authorized.example.com/some/page?q=ignored" --ack-authorized

# Optional low-impact additions.
python3 -m r4_public --target authorized.example.com --ack-authorized \
  --include-http-redirect --allow-same-registrable-redirect \
  --crawl-pages 5 --collect-static-assets --asset-bytes 65536

# Optional HTTPS canonical collection and public CT/archive lookups:
python3 -m r4_public --target authorized.example.com --ack-authorized \
  --follow-https-canonical --public-intel

# After saving a public hostname feed under results/public-threat-indicators.txt:
python3 -m r4_public --target authorized.example.com --ack-authorized \
  --threat-feed-file results/public-threat-indicators.txt \
  --threat-feed-category phishing

# Explicitly authorized, operator-declared probe targets only.
# Copy and edit the example plan's target and known paths first.
cp examples/r4-public-probe-plan.example.json results/probe-plan.json
python3 -m r4_public --target authorized.example.com --ack-authorized \
  --probe-plan results/probe-plan.json
```

`--crawl-pages` defaults to zero and is limited to 20. It follows only observed
same-host HTTPS links and same-host sitemap entries, skips account/admin,
purchase/subscription, user settings and transaction paths, removes query strings,
and records page metadata rather
than bodies. `--collect-static-assets` defaults off and only retrieves observed
same-host HTTPS scripts/stylesheets. It stores status, content type, size and a
SHA-256 digest—not source text. Neither feature follows external origins.

Optional extended DNS support uses `requirements-public.txt`; it is not
installed or used by offline CI.

**Output:** Each CLI run writes three private files under `results/`:
`r4-public-observations.json` (the complete machine-readable evidence graph)
and `r4-public-observations.csv` (all 130 control rows), plus
`r4-public-observations-external-87.csv` (the 87 external controls only).
Custom `--output results/my-scan.json` similarly creates
`results/my-scan.csv` and `results/my-scan-external-87.csv`.
Columns include observed values, source-attempt status, evidence state,
external-scope inclusion, missing-evidence reason, scoped evidence JSON
pointers, limitations and planned acquisition methods. An explicitly absent
header is described as absent on
that particular response, never a security FAIL. Cells are CSV-escaped to
prevent spreadsheet formulas from executing. No raw HTML, cookies or
authentication material is intentionally saved; review files before sharing.

## Optional external sources and controlled probes

`--public-intel` performs exact-hostname metadata lookups through fixed,
public CT (`crt.sh`) and Internet Archive CDX (`web.archive.org`) endpoints.
If `crt.sh` fails (including HTTP 502), a single bounded
[SSLMate Cert Spotter API v1](https://sslmate.com/help/reference/ct_search_api_v1)
lookup may be attempted. The fallback is restricted to **currently unexpired
certificates**, so historical coverage is not equivalent to crt.sh.
Each is resolved and IP-pinned with HTTPS certificate verification. Results
are limited to observed hostnames, archive timestamps and coarse public
path classes/depth counts (never historical raw URL paths).
Upstream errors, rate limits and incomplete records are recorded as errors,
not evidence of safety. Neither provider's URL redirects are followed.

`--threat-feed-file` accepts a pre-downloaded **public** newline-separated
hostname or URL indicator list (up to 4 MiB). The feed must be inside
`results/`, and the report records its SHA-256, entry count and *exact*
hostname hit count; it does not copy the feed. The project does not imply
that a missing hit proves the site is free of phishing or malware.
Use `--threat-feed-category phishing` or `malware` to identify the
specific evidence category. The default `unspecified` cannot imply
phishing- or malware-specific evidence, even when a domain matches.
Users must check the feed's license, freshness, usage rights and provenance.

`--probe-plan` accepts a JSON profile under `results/` only. A starting
template is in [examples/r4-public-probe-plan.example.json](../examples/r4-public-probe-plan.example.json).
The target must match the CLI hostname. No profile is used by default.
It is limited to 28 explicitly declared operations, 4 TCP ports, HTTPS on
prevalidated IPs, and simple absolute paths without query strings or
encoded traversal. No cookies or credentials are sent. Supported operations
are HEAD (status/headers only), one GET with a **harmless random marker**
(reflection boolean, never injection verdict), and one TCP connect to a
specified port (reachability observation, not a network policy verdict).
No response bodies, marker contents or source code are saved.

Some security controls (SQL parameterization, authorization, MFA, tenant
isolation, backup integrity, audit logs) still cannot be *verified* by
these probes. A configured endpoint probe only demonstrates an external
observation relevant to that control; it does not claim its implementation
or absence of a vulnerability. No probe profile should be applied to a
third-party site without explicit scope authorization.

## 130-ID evidence mapping

[`controls/r4-public-coverage.tsv`](../controls/r4-public-coverage.tsv) is the
strict 130-row implementation table: each ID names its current source(s) and
limitation. [`research/r4-external-test-capability.tsv`](../research/r4-external-test-capability.tsv)
is also exactly 130 rows and supplies, per ID, the planned method and what it
cannot prove. The JSON report merges both into every `controls[]` row with:

- `planned_method`, `external_assessment_mode`, and `evidence_limit`;
- implementation sources and report-local `evidence_refs` JSON pointers;
- actual `source_attempts`; and
- exactly one non-verdict `evidence_state`: `observed`, `hint_only`,
  `no_evidence`, `not_implemented`, `requires_auth`, or `requires_owner`.

`observed` means a scoped public field (including an explicit absent-header
field) was collected. `hint_only` means the public footprint is only an
indicator. For example, B02 uses actual allowlisted RDAP registration events;
it does not prove renewal ownership. D07 has a pointer to the root response’s
HSTS value even when that value is `null`; the absence is recorded, not judged.
I07 has cookie evidence only when a `Set-Cookie` response was actually seen.
An errored or skipped source creates `no_evidence`, never a synthetic success.

The public collector can inventory robots/sitemap, resource links/scripts/forms,
candidate public legal/policy links, and bounded public pages, but those data do
not imply owner-side implementation. Controls needing test accounts retain
`requires_auth`; controls depending on configuration, operations, contracts or
records retain `requires_owner`.

## Offline verification

```sh
python3 tools/verify_r4_public.py
python3 -m unittest discover -s tests -v
python3 tools/run_quality_gates.py
```

All R4 tests mock resolver/fetch functions and use synthetic bodies. The GitHub
workflow runs only these offline checks and the established R2/R3 gates.
