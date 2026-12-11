# Decision and gap log

2026-12-12: initial 16-domain catalog contains 130 items, correcting the prior stated total of 120; existing IDs retained. The catalog is a normalized English draft, not verbatim source clauses. Candidate source IDs are category-level hints only; no claim of exact mapping. R0 landing pages checked, full source review still pending. Repo starts private; no license selected yet. No active scanner or attack automation implemented.

Open issues:
- Reconcile source versions, individual clauses, missing requirements and overlapping controls (notably DNS/TLS, identity/API, logging/monitoring and patch management).
- Determine applicability and evidence requirements for each control, including delegated hosting and static sites.
- Assess additional gaps: domain email protection as optional scope, certificate lifecycle, accessibility of security contacts, cryptographic key lifecycle, client data collection and retention, incident handling responsibilities.
- Review conditionality of WAF, HSTS and DNSSEC; avoid treating technology choice as proof of security.
- Validate severity policy, denominators, evidence freshness and exception expiry; require unknown status for missing evidence.
- Choose toolchain and report format after criteria are established. Initial scope is local evidence processing and owner-side defensive assurance only.
