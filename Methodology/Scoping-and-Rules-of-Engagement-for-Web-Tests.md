# Scoping and Rules of Engagement for Web Tests

Web engagements inherit the whole general framework from Scoping and Rules of Engagement — written authorization, PTES phases, legal caveats, the questionnaire — none of that is repeated here. What follows is only the handful of decisions specific to a web application that a generic ROE template does not force anyone to make.

## Domain and subdomain scope, and the wildcard trap

A scope line reading `*.example.com` feels generous but is rarely what the client meant. A wildcard resolves to whatever DNS says today, and certificate-transparency logs routinely surface forgotten subdomains — an old dev environment, a marketing microsite, a partner portal the client no longer administers. Testing them under a wildcard grant is technically in-scope and practically reckless — the client cannot vouch for what they don't operate. Before testing starts, resolve the wildcard to an explicit host list, confirm who owns each one, and get anything ambiguous struck or added in writing rather than assumed covered.

## Credentials across roles

A single test account proves the application enforces authentication; it proves nothing about authorization. Testing for horizontal and vertical privilege escalation — the object-level and function-level access-control cases later in this module — requires at least two peer accounts per tenant or role tier: two standard users to attempt reaching each other's records, plus a lower-privileged account to test against admin-only functions. Agree the full role matrix (anonymous, standard, elevated, cross-tenant) and get every credential provisioned before testing begins; discovering mid-engagement that no second user exists stalls the whole authorization phase.

## Rate-limit and lockout constraints

Agree a rate-limit ceiling and a lockout budget before any authentication testing starts, not after. **WSTG-ATHN-03** — testing for a weak lockout mechanism — means deliberately driving failed logins to the threshold, and running that probe against a shared or production account locks out a real user. Fix which accounts absorb that risk, how many attempts are acceptable, and whether the client wants advance notice, before the module reaches authentication testing.

## Third-party and CDN-hosted components

Two traps live here. A CNAME'd subdomain or CDN edge can answer as `assets.example.com` on infrastructure the client doesn't control — same hostname, vendor-owned — and needs naming at scoping time. Third-party scripts and payment iframes are the reverse: a widget or checkout form loads from the vendor's origin (`js.stripe.com`, `widget.intercom.io`), out of scope by hostname yet running inside the page — worth noting what it can reach.

## Production versus staging data

Decide, per feature, whether tests run against production with real customer data or a staging copy with synthetic data. Staging often runs with rate limits or WAF rules relaxed relative to production, which can mask findings that only manifest live; production carries the opposite risk of exposing genuine PII in evidence. Where production is unavoidable, use marker accounts and avoid any write that isn't reversible.

## Related

- Scoping and Rules of Engagement
- [[WSTG-Authentication-Testing]]
- [[WSTG-Authorization-Testing]]

## Navigation

Previous: [[Methodology/Readme|Readme]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Information-Gathering]]
