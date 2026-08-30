# HTTP Desync & Caching Attacks

This module covers the attack classes that arise when two systems on the same request path — a front-end proxy and a back-end server, or a cache and an origin — disagree about how to parse a single HTTP message.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Almost every production web application is served through at least one intermediary: a CDN, a reverse proxy, a load balancer, a WAF, or a caching layer. Each hop re-parses the HTTP message before forwarding it. HTTP desync and caching attacks exploit the fact that these hops do not always agree on where one request ends and the next begins, on which header determines the response, or on which parts of a request form the cache key. That disagreement is the entire attack surface — the payload is rarely "malicious" in isolation, it is only malicious because two parsers read it differently.

The module groups four related families. **HTTP request smuggling** desynchronises the request boundary between a front-end and a back-end, letting an attacker prepend bytes onto somebody else's request; the `HTTP-Request-Smuggling/` subfolder covers it variant by variant. **Browser-powered desync** removes smuggling's shared-connection prerequisite entirely by making the victim's own browser desynchronise its socket, and **request tunnelling** is the fallback for front-ends that refuse to pool connections at all. **CRLF injection** (HTTP response splitting) does the same thing one layer up, in the response, by getting carriage-return/line-feed characters into a header the application builds from user input. **Web cache poisoning** and **web cache deception** turn a parser or keying discrepancy into a stored, persistent attack — poisoning writes attacker content into an entry every later visitor is served, deception reads a victim's private response out of an entry the attacker can fetch.

The notes here are deliberately connected: smuggling is a *delivery vector* for cache poisoning, CRLF injection is a *cause* of it, tunnelling and browser-powered desync are what you reach for when the classic shared-connection primitive is unavailable, and the host-header attacks covered elsewhere in the course share the same "ambiguity equals attack surface" root cause. Read them as one family rather than a set of isolated bugs.

The folder is now **complete across its scope**. The `HTTP-Request-Smuggling/` subfolder holds a hub note plus dedicated per-technique notes for CL.TE, TE.CL, TE.TE and the HTTP/2 desync family, together with detection methodology, exploitation chains and tooling. At module level, [[Web-Cache-Poisoning]] covers the unkeyed-input methodology end to end, [[Web-Cache-Deception]] covers the path-confusion read primitive, [[Request-Tunnelling]] covers non-blind and blind tunnelling with `HEAD` over-read, [[Browser-Powered-Desync]] covers CL.0, client-side and pause-based desync, and [[CRLF-injection]] covers the response-splitting counterpart. Before starting, you should be comfortable reading raw HTTP on the wire, hand-editing requests in a proxy, and reasoning about chunked transfer encoding.

## Learning Objectives

By the end of this module you will be able to:

- Explain how message framing (`Content-Length` versus `Transfer-Encoding`) creates the desync condition between two HTTP parsers.
- Identify CL.TE, TE.CL and TE.TE smuggling candidates using timing-based and differential-response detection.
- Recognise HTTP/2-specific desync surfaces, including h2-to-h1 downgrade points and `h2c` upgrade smuggling.
- Spot unsanitised user input reaching an HTTP response header and demonstrate the CRLF injection impact.
- Determine whether a response is cached, find the unkeyed input that influences it, and demonstrate a cache-poisoning chain end to end.
- Distinguish cache poisoning from cache deception, and identify the path-mapping and delimiter discrepancies that make the latter possible.
- Apply the desync techniques that do not need a shared upstream connection — request tunnelling, CL.0, client-side desync and pause-based desync.
- Write a remediation recommendation that addresses the parser disagreement itself, not just the individual payload.

## Topics Covered

This module contains **7 notes** plus **1 subfolder** of **10 notes**.

| Note | Topic |
| --- | --- |
| [[Web-Cache-Poisoning]] | The full cache-poisoning methodology: cache-buster discipline, finding unkeyed inputs by hand and with automation, eliciting a harmful response (unkeyed-header XSS, resource-import hijack, cacheable redirect), design versus implementation flaws, internal versus external caches, chaining to stored XSS, and the Youstin / Tediosi / Next.js (CVE-2024-46982) case studies |
| [[Web-Cache-Deception]] | The read primitive: tricking a shared cache into storing a victim's authenticated response under an attacker-fetchable URL, via path-mapping, delimiter, delimiter-decoding and normalisation discrepancies, the ChatGPT wildcard-deception case study — plus how to test it without breaching real users |
| [[Request-Tunnelling]] | The fallback when the front-end will not share a back-end connection: making one request elicit two responses, non-blind tunnelling, blind tunnelling read out with a `HEAD` over-read, leaking front-end-injected headers, and tunnelling-driven cache poisoning |
| [[Browser-Powered-Desync]] | Desync without a shared upstream connection — CL.0, client-side desync driven by the victim's own browser, and server-side and client-side pause-based desync, including delivery constraints and why intranet targets matter most |
| [[CRLF-injection]] | HTTP response splitting: how injected CR/LF characters into a response header enable header injection, XSS, cache poisoning and deceptive redirects, with a vulnerable PHP example |
| [[Web-Cache-Poisoning-via-Ambiguous-Requests]] | Worked PortSwigger lab: identifying cache hit/miss behaviour, finding host-header reflection, and poisoning the cache via conflicting `Host` / `X-Forwarded-Host` headers |
| [[Netlify-NextJS-Image-Optimizer-Chain]] | Worked case study: Sam Curry and Shubham Shah's chained open redirect, URL-parser host-confusion SSRF/XSS and unkeyed-header cache poisoning across Netlify's Next.js image-optimizer stack |
| [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Readme\|HTTP Request Smuggling]] | Subfolder covering the full desync family — the framing root cause, CL.TE, TE.CL, TE.TE, HTTP/2 desync, parser inconsistencies, parser differentials, detection methodology, exploitation chains and tooling |

## Practical Labs

> [!note] Hands-on labs
> Practise against the PortSwigger Web Security Academy request-smuggling and web-cache-poisoning lab tracks — they are the only reliably safe targets for this class, because a successful desync affects *other users* of the target. For CRLF injection, the vulnerable PHP snippet in [[CRLF-injection]] can be dropped into a local LAMP container. Two guided labs in the course-wide collection cover the module: [[Lab-Request-Smuggling-Detection]] measures the CL.TE and TE.CL timing signatures with a raw-socket probe, and [[Lab-Cache-Deception]] builds a Flask origin behind an `nginx:alpine` proxy and makes the cache store a victim's authenticated page. Whichever target you use, use Burp Repeater with automatic `Content-Length` recalculation disabled, and always verify with a second, clean connection before claiming a finding.

## Best Practices

- Always establish a baseline: send a single clean request and record status, length and latency before you send anything ambiguous.
- Disable your proxy's automatic `Content-Length` and header-normalisation features — the whole point is to send bytes the tooling considers malformed.
- Prefer timing-based detection first: it is the least destructive way to confirm a desync before you attempt to capture anything.
- Test cache behaviour explicitly by watching `X-Cache` / `Age` / `Cache-Control` response headers and by varying one candidate unkeyed header at a time.
- Use a unique cache-buster query parameter on every probe so you never poison a real cache key while enumerating.
- Record the exact front-end and back-end software and versions where you can — most real smuggling bugs are vendor-pair specific, and that pairing is the finding.
- Chain deliberately: prove the desync first, then prove the impact (cache poisoning, control bypass, request capture) as a separate step.

## Security Considerations

> [!warning] These attacks hit other users, not just you
> A successful smuggle or cache poison affects every subsequent visitor on the shared connection or cache entry, not only the tester. This is the one web attack class where a "harmless proof of concept" can trivially cause a production outage, serve malicious content to real customers, or capture third parties' session tokens. Never test it outside an explicit written scope, and never on a shared cache you do not own.

- Get written authorisation that explicitly names desync and cache-poisoning testing before you start; generic web-app scope is not enough.
- Use benign, clearly-identifiable poison payloads (a harmless marker path, your own callback domain) — never live XSS on a shared cache.
- Poisoned cache entries persist until they expire; agree an eviction/purge procedure with the client *before* you poison anything.
- Response-queue poisoning can capture other users' credentials and cookies; treat anything you capture as sensitive data under your engagement's handling rules and destroy it after reporting.
- Prefer low-volume, off-peak testing windows — smuggling probes routinely destabilise connection pools.
- Defensively, the fix is to remove the ambiguity (reject conflicting framing headers, normalise before forwarding, use HTTP/2 end to end), not to blocklist payloads.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Proxy silently rewrites your `Content-Length` | Automatic content-length update is on; disable it in Repeater, or hand-craft the request over a raw socket with `openssl s_client` / `netcat`. |
| Timing probe never delays | There may be no desync, or the front-end rejects the ambiguous request outright; try the reverse variant (TE.CL instead of CL.TE) and TE obfuscation forms before concluding it is safe. |
| Desync works once and then stops | The back-end connection was torn down or your poisoned request was consumed by a different victim; re-warm the connection and retry, and remember each successful smuggle is consumed exactly once. |
| Cache never shows a `hit` | The endpoint is not cached, or your request carries a cookie or header that makes it uncacheable; strip cookies and retry, and check `Cache-Control`/`Vary` on the response. |
| Poison lands but victims do not see it | Your cache-buster is still in the key, or you poisoned a per-user/geo-partitioned edge node; remove the buster for the final proof and confirm the key with `Vary` analysis. |
| CRLF payload appears literally, not as a header break | The framework encodes or rejects `%0d%0a`; try alternate encodings and other injection points (redirect `Location`, cookie values, custom logging headers) before ruling it out. |
| HTTP/2 tooling normalises your malformed header | The client library enforces RFC 9113 restrictions; use a tool that permits raw h2 frames, or target the downgrade point where h2 is translated to HTTP/1.1. |

## References

- [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [PortSwigger — Advanced request smuggling and HTTP/2-exclusive vulnerabilities](https://portswigger.net/web-security/request-smuggling/advanced)
- [PortSwigger — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [PortSwigger — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [OWASP Web Security Testing Guide — Testing for HTTP Splitting/Smuggling](https://owasp.org/www-project-web-security-testing-guide/)
- [RFC 9112 — HTTP/1.1 message syntax and framing](https://www.rfc-editor.org/rfc/rfc9112)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)
- [CWE-113 — Improper Neutralization of CRLF Sequences in HTTP Headers](https://cwe.mitre.org/data/definitions/113.html)

## Related Notes

- [[HTTP-Request-Smuggling]] — the desync hub note that anchors this module and its per-variant notes.
- [[Web-Cache-Poisoning]] — the write primitive that turns a parser or keying discrepancy into a persistent, mass-delivered attack.
- [[Web-Cache-Deception]] — the matching read primitive, driven by path confusion rather than unkeyed input.
- [[Browser-Powered-Desync]] — desync that needs no shared upstream connection, delivered from the victim's own browser.
- [[Request-Tunnelling]] — the fallback primitive when connection reuse between clients is unavailable.
- [[HTTP-Host-Header-Attacks]] — sibling parser-differential family and the source of most cache-poisoning primitives.
- [[Cross-Site-Scripting(XSS)]] — the usual payload delivered by a poisoned cache or a split response.
- [[Server-Side-Request-Forgery]] — smuggled requests can reach internal-only routes the front-end was supposed to protect.
- [[Burp-Suite]] — the primary tooling for crafting and grouping the raw requests these attacks need.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Serialization-and-Templating/Readme|12. Serialization & Templating]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Modern-Web-and-API-Attacks/Readme|14. Modern Web & API Attacks]]
