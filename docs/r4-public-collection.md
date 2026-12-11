# R4 Public Mode — external black-box information gathering

R4 is a bounded, unauthenticated public-information collector for one domain
the operator owns or is authorized to assess. It produces observations and
finding context only. It does not determine security, compliance, ASVS, or
PASS/FAIL status; R2 and R3 semantics are unchanged.

## Scope and safety boundary

The collector accepts only a bare public hostname or `https://hostname/`. It
rejects IP literals, private/local/reserved DNS answers, custom ports, paths,
credentials and query strings. Each HTTP/TLS connection is pinned to a
previously validated globally-routable address while retaining TLS hostname
verification. This prevents DNS rebinding between resolution and connection.

It sends only bounded `GET` requests, does not execute JavaScript, submit a
form, log in, guess sensitive paths, fuzz, brute-force, scan ports, send
exploit payloads, or follow page-discovered external links. Response HTML and
asset text are discarded. Cookie values, CSP nonces and URL query/fragment
values are redacted. Output must remain below gitignored `results/`.

Default fixed HTTPS paths are `/`, `/.well-known/security.txt`, `/robots.txt`,
and `/sitemap.xml`. HTTPS/HTTP document, crawl, and artifact requests share a
36-request budget; DNS has a fixed 11-record lookup set and RDAP has at most
one fixed registry request. Individual requests have a 0.5–20 second timeout. HTML is capped at 256 KiB, public text at 64 KiB,
sitemaps at 128 KiB, and opt-in assets at 128 KiB. These are collection caps,
not a claim that a site has no other public surface.

DNS obtains A, AAAA, CAA, NS, MX, TXT, SPF, DMARC, DS, DNSKEY and CNAME with
per-record `answered`, `no_answer`, `nxdomain`, or `error` status when optional
`dnspython` is present. A/AAAA target resolution still works using the standard
library. Generic TXT content is redacted rather than retained. For `.com` and
`.net`, RDAP is obtained only through hard-coded Verisign RDAP bootstrap
endpoints, whose own addresses are also revalidated and pinned. No RDAP URL
received from a server is followed.

From existing public HTTP, DNS and HTML responses the collector also derives
bounded **indirect hints** for edge providers, CMS/generator/plugin path clues,
front-end filename version references, SRI attributes, and published links to
privacy/supplier disclosures, status pages, source repositories, advisories,
release notes and audit reports. No additional requests are sent for these
hints. A hint is emitted only if the relevant public field is actually present;
none establishes the control's internal governance or technical correctness.
The current 130-ID implementation matrix includes **10 direct-field controls,
45 indicator controls and 75 IDs without an implemented public source**.

Plain HTTP root observation is opt-in and never follows its redirect. A
redirect may be observed once more only with
`--allow-same-registrable-redirect`; it must be HTTPS, change only between
a host and its canonical `www.` variant, and undergo fresh DNS validation
and pinning. This exists for canonical redirects such as `google.com` to
`www.google.com`; it is never automatic. Nothing probes Google or any other
live target in tests or CI.

## CLI

```sh
# Offline: all planned methods and implemented mapping fields.
python3 -m r4_public --list-coverage

# Explicitly authorized target only.
python3 -m r4_public --target authorized.example.com --ack-authorized

# Optional low-impact additions.
python3 -m r4_public --target authorized.example.com --ack-authorized \
  --include-http-redirect --allow-same-registrable-redirect \
  --crawl-pages 5 --collect-static-assets --asset-bytes 65536
```

`--crawl-pages` defaults to zero and is limited to 20. It follows only observed
same-host HTTPS links and same-host sitemap entries, skips obvious account/admin
and transaction paths, removes query strings, and records page metadata rather
than bodies. `--collect-static-assets` defaults off and only retrieves observed
same-host HTTPS scripts/stylesheets. It stores status, content type, size and a
SHA-256 digest—not source text. Neither feature follows external origins.

Optional extended DNS support uses `requirements-public.txt`; it is not
installed or used by offline CI.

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
