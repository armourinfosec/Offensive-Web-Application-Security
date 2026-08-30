# Security Response Header Testing

This sub-module covers the defensive HTTP response headers a server can set, the request-side `Sec-Fetch-*` family a server can act on, and how to enumerate and assess them against a live target.

> [!info] Sub-module hub
> Part of the **[[Crypto-and-Configuration/Readme|Cryptography & Configuration]]** module.

## Overview

Security response headers are instructions a server sends to the browser about how to handle a response: force HTTPS for future visits, refuse to be framed, stop MIME sniffing, restrict which origins may supply scripts, limit what leaks in the `Referer`, constrain which device APIs a page can reach, sever the window relationships that carry cross-site leaks, and keep private responses out of shared caches. They do not fix vulnerabilities — they reduce the blast radius of ones that already exist. A strict `Content-Security-Policy` blunts a reflected XSS; a frame-blocking policy removes clickjacking; HSTS closes the downgrade window that makes network interception practical.

For a tester this is a fast, non-invasive, early-engagement check. You send one request, read the response headers, and immediately know several things about the target's security posture — including, often, that the developers configured nothing at all. The finding is only worth reporting when you can name the attack the missing header re-enables, which means header testing belongs *next to* the client-side attack modules rather than as a standalone scanner grade.

Two structural facts run through every note here. **Headers are per-response, not per-application** — a perfect set on `/` proves nothing about `/admin`, `/api`, a 404 or a file download, and the inconsistency is usually the finding. And **presence is not strength** — `unsafe-none`, `cross-origin`, `unsafe-url`, `max-age=10` and `'unsafe-inline'` are all values that read as configuration and mean nothing.

You should already be comfortable reading a raw HTTP response and using a proxy to view headers per route.

## Learning Objectives

By the end of this sub-module you will be able to:

- Name the common security response headers and state precisely which attack each one constrains.
- Read a response's header set and identify what is missing, weak, or self-defeating — grading on the value, not the name.
- Attribute a header to the correct hop in a redirect chain, and explain why HSTS on a plaintext 301 is meaningless.
- Test coverage across authenticated routes, API endpoints, error pages, uploads and static assets rather than the front page.
- Demonstrate the concrete effect of each header in a browser — a blocked script, a dead frame-counting oracle, a suppressed `Referer`, a denied device API.
- Design a server-side resource isolation policy from the `Sec-Fetch-*` request headers, and explain why forging them from `curl` is not a bypass.
- Distinguish `no-cache` from `no-store` and prove a shared-cache disclosure with two test accounts.
- Recognise legacy and superseded headers and avoid recommending them as current controls.
- Write a header finding that leads with the enabled attack rather than with a scanner grade.

## Topics Covered

This sub-module contains **9 notes**: a hub, a testing workflow, and one note per header family. The last row below is [[Content-Security-Policy]], which is listed here for completeness but is filed with the client-side attack material.

| Note | Topic |
| --- | --- |
| [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] | **Start here.** The hub: the full header inventory with links, why coverage fails per route, the nginx `add_header` inheritance trap, the permissive values that read as configuration, how to grade and word a header finding, the legacy/superseded table, and the consolidated PHP / Apache / nginx configuration. |
| [[Analyse-HTTP-Response-Security-Headers]] | The practical enumeration workflow: `curl` redirect chains and authenticated routes, a scripted per-route comparison, `nuclei`'s missing-headers template, bulk triage with `httpx`, proxy-driven inspection, and the TLS half of the same review. |
| [[HSTS]] | `Strict-Transport-Security` — `max-age`, `includeSubDomains`, `preload` and the preload-list requirements, the trust-on-first-use gap, a tested header-stripping demonstration with `mitmproxy`, related-domain cookie injection, and why preloading is a one-way door. |
| [[Referrer-Policy]] | Every policy value and exactly what it leaks, the `<meta>` / `referrerpolicy` / `rel=noreferrer` overrides, comma-separated fallback lists, measured `Referer` output under four policies, and the token-disclosure chain into [[OAuth-Token-Leakage]] and [[Password-Reset]]. |
| [[Permissions-Policy]] | The successor to `Feature-Policy`: `feature=(allowlist)` syntax, the per-directive default-allowlist trap, iframe `allow` inheritance and the one-way toggle, `document.featurePolicy` for querying the live policy, and the silent failure when Feature-Policy syntax is used. |
| [[Cross-Origin-Isolation-Headers]] | COOP, COEP and CORP together — what each restricts, what cross-origin isolation buys, a measured frame-counting oracle before and after COOP, measured CORP blocking with the exact Chromium error strings, and the relationship to [[XS-Leaks]]. |
| [[X-Content-Type-Options-and-Sniffing]] | MIME sniffing and `nosniff` — measured browser behaviour for missing, wrong and correct `Content-Type`, why SVG defeats it entirely, and the full upload → sniff → stored XSS chain. |
| [[Fetch-Metadata-Headers]] | `Sec-Fetch-Site` / `-Mode` / `-Dest` / `-User` as a server-side resource isolation policy, with a runnable implementation and its measured allow/reject decisions, the `same-site` blast radius, and the `Vary` requirement. |
| [[Cache-Control-for-Sensitive-Responses]] | Why `no-cache` is not `no-store`, the four kinds of cache, RFC 9111's `Authorization`-only rule and the cookie gap it leaves, proving a shared-cache disclosure with two accounts, and `Clear-Site-Data` on logout. |
| [[Content-Security-Policy]] *(in the Client-Side module)* | The one header here that can stop an already-injected payload; kept with the XSS material it belongs to, alongside [[Content-Security-Policy-Bypass]]. |

## Practical Labs

> [!note] Hands-on labs
> Several of the notes in this sub-module ship a runnable lab origin — a short Python server whose headers are driven from the query string — so you can flip one header and watch the behaviour change. Build them in this order: serve the PHP snippet from the hub and scan it, then remove one header at a time and demonstrate the concrete consequence. Frame the page in an iframe with framing protection off; serve a text file with no `Content-Type` and watch the browser sniff it into HTML ([[X-Content-Type-Options-and-Sniffing]]); strip `Strict-Transport-Security` on the wire with `mitmdump` ([[HSTS]]); count a cross-origin popup's child frames before and after `COOP: same-origin` ([[Cross-Origin-Isolation-Headers]]); capture the `Referer` on a listener under four policies ([[Referrer-Policy]]); probe a resource isolation policy with five `curl` shapes ([[Fetch-Metadata-Headers]]). Then compare the header sets of DVWA-Lab-Setup and Owasp-Juice-Shop across login, authenticated, and error responses to see how inconsistent real coverage is. The course-wide vulnerable application catalogue is the wider target list, and [[Content-Security-Policy-Bypass]] is the follow-on once a policy is actually present.

## Best Practices

- Check headers on the responses that matter — authenticated pages, error pages, API responses, upload paths, file downloads — not just the front page, since policy is frequently applied only to some routes.
- Read the header values, not just their presence: a policy containing `unsafe-inline` and `unsafe-eval`, an HSTS `max-age` of a few seconds, `COOP: unsafe-none` or `CORP: cross-origin` are present and useless.
- Verify what the browser actually receives at the end of the redirect chain; a header on the HTTP-to-HTTPS redirect is not a header on the application.
- Demonstrate the effect in a real browser, not only in `curl`. `curl` does not sniff, render, execute or cache — the finding is not real until an engine shows it.
- Cross-check the scanner against a manual request through your proxy — intermediaries such as CDNs and WAFs can add, rewrite or strip headers.
- Do not recommend superseded headers as current controls; where a note lists legacy variants, treat them as historical context.
- Rank the finding by exploitability in the target: a missing framing protection on a read-only page is noise, on a fund-transfer page it is a real clickjacking issue.
- Note browser support honestly. `Permissions-Policy` is not honoured by Firefox or Safari; `Sec-Fetch-*` reaches around 95% of traffic. Neither fact stops you recommending them, and stating them builds credibility.
- Pair every header finding with the underlying vulnerability it would have mitigated — headers are defence in depth, and reporting them alone overstates their value.

## Security Considerations

> [!warning] Missing headers are a mitigation gap, not a breach
> These findings are almost always low severity on their own, and inflating a scanner grade into a critical undermines the credibility of a report. Conversely, dismissing them entirely hides real risk when a matching client-side vulnerability exists in the same application. Report the pair, and state the exploitability honestly.

- Header scanning is passive and low-impact, but it is still active traffic against the client's infrastructure and belongs inside the authorised scope and window.
- Automated online checkers submit the target URL to a third party; for internal, staging, or sensitive hosts use a local scanner instead of a hosted service.
- Several demonstrations in this sub-module are *not* passive: stripping HSTS on the wire, capturing a `Referer` containing a live token, and retrieving another account's cached response all touch real data. Use test accounts, keep the proof to a single retrieval, and destroy captured values afterwards.
- The defensive guidance to give: a strict `Content-Security-Policy` without `unsafe-inline`/`unsafe-eval`, framing restrictions, MIME-sniffing protection, a long-lived HSTS policy on HTTPS-only sites, a conservative `Referrer-Policy`, a restrictive permissions policy, `CORP` on sensitive resources, `no-store` on authenticated responses, and a `Sec-Fetch-*` isolation policy in middleware — all applied centrally at the edge or in middleware so no route is missed.
- Warn the client before recommending an aggressive HSTS `max-age` or preloading; it is difficult to reverse and will break any host that still needs plain HTTP. The same caution applies to `COEP: require-corp`, which breaks every third-party embed that has not opted in.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Scanner reports headers the browser never applies | The scan hit a redirect or error response; follow the chain and inspect the final application response. |
| Headers appear on one page and not another | Policy is set per-route in application code, or an nginx `location {}` with its own `add_header` discarded the inherited set — document the gap, since that inconsistency is the finding. |
| A policy is present but the payload still fires | The policy is permissive (`unsafe-inline`, wildcard sources) or bypassable — see [[Content-Security-Policy-Bypass]]. |
| HSTS shows no effect during testing | HSTS applies only over HTTPS and only after a successful secure visit; it is also ignored for hosts reached by IP address. See [[HSTS]]. |
| `Permissions-Policy` is present but the feature still works | The value is in deprecated `Feature-Policy` syntax and was discarded, or the directive is not in the policy and its per-directive default allows it. Check the browser console. See [[Permissions-Policy]]. |
| `crossOriginIsolated` is `false` despite COOP and COEP being set | Both headers are required, with `COOP: same-origin` and `COEP: require-corp`/`credentialless`, and the document must not be blocked by `Permissions-Policy: cross-origin-isolated`. See [[Cross-Origin-Isolation-Headers]]. |
| A third-party embed broke after a header change | `COEP: require-corp` blocks cross-origin `no-cors` subresources that send no `CORP`; look for `ERR_BLOCKED_BY_RESPONSE.NotSame*` in the console. |
| `nosniff` is set but an uploaded file still executes | The declared `Content-Type` is `text/html` or `image/svg+xml`, so nothing is being guessed. See [[X-Content-Type-Options-and-Sniffing]]. |
| A `Sec-Fetch-*` policy blocks nothing | Middleware runs after routing, a proxy is stripping `Sec-` headers, or the rule denylists `cross-site` instead of allowlisting expected values. See [[Fetch-Metadata-Headers]]. |
| Headers are duplicated with conflicting values | Both the application and a proxy or CDN are setting them; identify which layer wins before recommending a change. |
| A header is set but the browser ignores it | The header is deprecated in current browsers, the engine does not implement it, or the value is malformed — validate the syntax and the compatibility data before reporting a configuration error. |

## References

- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN — HTTP headers reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)
- [MDN — Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
- [W3C — Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [W3C — Permissions Policy](https://www.w3.org/TR/permissions-policy/)
- [W3C — Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/)
- [IETF RFC 6797 — HTTP Strict Transport Security](https://datatracker.ietf.org/doc/html/rfc6797)
- [IETF RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [securityheaders.com — online header checker](https://securityheaders.com/)

## Related Notes

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the hub note and the consolidated configuration examples.
- [[Analyse-HTTP-Response-Security-Headers]] — the testing tooling for those headers.
- [[HSTS]] — transport enforcement and the trust-on-first-use gap.
- [[Referrer-Policy]] — URL leakage in the `Referer` header.
- [[Permissions-Policy]] — device APIs and embedded-frame capabilities.
- [[Cross-Origin-Isolation-Headers]] — COOP, COEP and CORP.
- [[X-Content-Type-Options-and-Sniffing]] — MIME sniffing and uploads.
- [[Fetch-Metadata-Headers]] — the request-side isolation policy.
- [[Cache-Control-for-Sensitive-Responses]] — keeping private responses out of caches.
- [[Content-Security-Policy]] — the primary anti-XSS header, covered with the client-side attacks.
- [[Cross-Site-Scripting(XSS)]] — the primary attack a content policy is meant to contain.
- [[XS-Leaks]] — the class the cross-origin isolation headers exist to close.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — the other response-header policy family, covered under client-side attacks.
- [[Cookie-Attributes]] — the cookie-flag counterpart to these response headers.
- [[Misconfiguration-Vulnerabilities]] — where missing headers appear in the wider configuration checklist.
- [[Web-Application-Fundamentals/HTTP-(HyperText-Transfer-Protocol)|HTTP (HyperText Transfer Protocol)]] — protocol fundamentals underlying every header here.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub

## Navigation

- **Home:** [[Crypto-and-Configuration/Readme|Cryptography & Configuration]]
