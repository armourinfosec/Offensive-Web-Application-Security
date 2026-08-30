# Cryptography & Configuration

This module covers the two flaw families that come from *how an application is wired up* rather than from a single injectable parameter: broken application-layer cryptography, and insecure server/framework configuration — including missing rate limiting and absent security response headers.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Most of this course teaches you to find a *sink* — a query, a template, a deserializer — and drive attacker data into it. This module is different. Here the bug is usually invisible in a single request: a cookie that was Base64-encoded and called "encrypted", a signature computed as `md5(secret || data)`, a login endpoint with no throttling, a TLS listener still negotiating deprecated ciphers, or a response that never sets `Content-Security-Policy`. You find these by looking at *structure and posture*, not by fuzzing values.

The cryptographic half is heavily OSWE-relevant. Applications almost never break AES — they break how AES is used: ECB mode leaking block structure, CBC without a MAC allowing bit-flipping, a padding oracle that turns a decrypt error into a full decryption primitive, Merkle–Damgård hashes used as MACs, and JWTs verified with an attacker-chosen algorithm. Every one of these lets you forge identity or escalate privilege from the application layer alone, which is why the [[Crypto-and-Configuration/Cryptographic-Flaws/Readme|Cryptographic Flaws]] sub-area carries the most depth in the module: [[Cryptographic-Vulnerabilities]] as the catalogue, then dedicated notes on [[Crypto-and-Configuration/Cryptographic-Flaws/ECB-and-CBC-Mode-Attacks|ECB and CBC Mode Attacks]], [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks|Padding Oracle Attacks]], [[Crypto-and-Configuration/Cryptographic-Flaws/Hash-Length-Extension-Attacks|Hash Length Extension Attacks]] and [[Weak-Randomness-and-Token-Prediction]], each with a runnable target and a working attack script.

The configuration half is broader but shallower per finding. Misconfiguration issues — directory listing, verbose errors, exposed backup files, default credentials, dangerous HTTP methods, information leakage in headers — are individually low severity but are the raw material for chaining, and they dominate real-world report appendices. Four of them now carry their own depth notes: [[Directory-Listing-and-Exposed-Files]] for autoindex and the artefacts it inventories, [[Debug-and-Error-Leakage]] for the three tiers of failure-path disclosure, [[Cross-Domain-Policy-Files]] for the plugin-era cross-origin grants that outlived their runtimes, and [[HTML5-Storage-Risks]] for the client-side stores that no `HttpOnly` flag can protect. Rate limiting sits here too: its absence is what makes credential stuffing, enumeration, and OTP brute force practical, so it is both a misconfiguration and the enabling condition for several attacks taught in the Authentication module.

Before starting, you should be comfortable reading raw HTTP requests and responses, decoding Base64/hex by hand, and running a scripted request loop in Python. You do **not** need cryptographic mathematics — every attack in this module is structural.

## Learning Objectives

By the end of this module you will be able to:

- Distinguish encoding from encryption on sight and tamper with tokens that were never actually protected.
- Recognise ECB block-pattern leakage, CBC bit-flipping opportunities, and padding-oracle behaviour from response differences alone.
- Forge message authentication codes built as `hash(secret || message)` using hash length extension.
- Assess token and reset-link entropy, and identify time-seeded or non-cryptographic randomness.
- Attack JWT verification through algorithm confusion, `alg: none`, and offline secret cracking.
- Enumerate a target's misconfiguration surface — TLS posture, exposed files, verbose errors, dangerous methods, information leakage.
- Reconstruct application source from an exposed `.git` directory, a published source map or a leaked backup file, and grade the finding by what the directory actually holds rather than by the directive that exposed it.
- Separate verbose error text, a framework debug page and an interactive console into three distinct severity tiers instead of one "information disclosure" line.
- Inventory what an origin keeps in `localStorage`, `sessionStorage`, IndexedDB and Cache Storage, and explain why no `HttpOnly` equivalent can exist for any of them.
- Audit HTTP security response headers and articulate the concrete attack each missing header re-enables.
- Test whether rate limiting exists, where it is keyed, and how it can be bypassed.

## Topics Covered

This module contains **10 top-level notes** plus **2 sub-areas** holding a further 14 notes.

| Note | Topic |
| --- | --- |
| [[Misconfiguration-Vulnerabilities]] | A 15-item checklist of configuration findings — known-vulnerable components, default credentials, weak SSL/TLS server configuration, exposed server-side source, verbose errors, directory listing, unsafe upload settings, dangerous HTTP methods, internal IP and email leakage, backup/temp files, and missing HSTS or clickjacking protection. |
| [[Directory-Listing-and-Exposed-Files]] | The systematic hunt behind checklist items 4, 7 and 15 — where `Options +Indexes` / `autoindex on` comes from per server (plus the nginx `alias` traversal that produces the same outcome without autoindex), the artefact taxonomy that accumulates in a web root, permuting discovered paths into backup filenames, and reconstructing source from an exposed `.git` directory, a published source map or a `.DS_Store`. |
| [[Debug-and-Error-Leakage]] | Verbose errors, framework debug pages and interactive consoles graded as three separate tiers — the debug switch per stack (PHP, Laravel, Symfony, Flask/Werkzeug, Django, Rails, ASP.NET, Spring Boot, Express), header tells and known debug/management paths, the error response used as an injection oracle, and the Spring Boot heap dump that returns live secrets. |
| [[Cross-Domain-Policy-Files]] | `crossdomain.xml` and `clientaccesspolicy.xml` — the plugin-era predecessor to CORS whose grant was always credentialed, why a wildcard policy behaves like `Access-Control-Allow-Origin: *` *combined with* `Access-Control-Allow-Credentials: true`, how to sweep and triage a host list, and how much residual value the finding carries now that Flash and Silverlight are retired. |
| [[HTML5-Storage-Risks]] | `localStorage`, `sessionStorage`, IndexedDB and Cache Storage — origin scoping, storage partitioning and the per-tab lifetime of `sessionStorage`; enumerating what an origin holds and reading it back off disk; and why one XSS on the origin turns a scoped finding into total session compromise plus a re-infection foothold. |
| [[Rate-limiting]] | Application-level rate limiting end to end — why it matters, where it is enforced (framework middleware and interceptors), keying strategies (per IP, per account, per API key, per endpoint, combination keys), the fixed-window / sliding-window / token-bucket / leaky-bucket algorithms, `429` responses and `Retry-After` / `RateLimit-*` headers, a worked Express.js limiter, distributed counter storage, plus bundled email and password wordlists for exercising a limiter. |
| [[Network-Infrastructure-Configuration-Testing]] | Reviewing the platform an application stands on — known server vulnerabilities, EOL software, administrative-interface exposure, TLS/transport posture, and change-controlled port lists (`WSTG-CONF-01`). |
| [[File-Permission-Testing]] | Over-permissive files and directories on a shared host — the Linux `namei`/`find` sweep, the Windows AccessEnum/AccessChk/`icacls` toolset, and the categories WSTG flags for review (`WSTG-CONF-09`). |
| [[Cloud-Storage-Testing]] | Public and misconfigured object-storage buckets — S3, Azure Blob, and GCS enumeration, read/write/ACL testing, and the authorized-use boundary around writing to third-party cloud infrastructure (`WSTG-CONF-11`). |
| [[Weak-Transport-Layer-Security]] | Protocol version, cipher suite, and certificate posture as three independent ways TLS can fail — testing with `sslscan`/`testssl.sh`, downgrade and cipher-strength findings, and certificate validation issues (`WSTG-CRYP-01`). |

| Sub-area | Contents |
| --- | --- |
| [[Crypto-and-Configuration/Cryptographic-Flaws/Readme\|Cryptographic Flaws]] | Application-layer crypto attacks — the overview catalogue (encoding-vs-encryption triage, ECB, CBC bit-flipping, padding oracles, hash length extension, weak randomness, JWT flaws) plus dedicated notes on ECB/CBC mode attacks, padding oracles, hash length extension, and token prediction — 5 notes. |
| [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Readme\|HTTP Security Response Headers]] | The defensive response headers and how to enumerate them against a live target: a hub, a testing workflow, and a note per header family (HSTS, `Referrer-Policy`, `Permissions-Policy`, the `Cross-Origin-*` isolation trio, `X-Content-Type-Options`, the `Sec-Fetch-*` request family, and `Cache-Control` on sensitive responses) — 9 notes, plus a cross-reference to the CSP note filed with the client-side attack material. |

## Practical Labs

> [!note] Hands-on labs
> Two guided labs in the course-wide collection cover this module: [[Lab-Padding-Oracle-Decryption]] builds a Flask token service and decrypts its cookie byte-by-byte through a padding oracle, and [[Lab-CORS-Misconfiguration]] exploits a reflected `Access-Control-Allow-Origin` against a PHP 8.2 API from a real Chromium browser. The vulnerable application catalogue supplies further targets. The crypto exercises, however, already ship inside the per-technique notes with their own targets and scripts: build a small PHP or Node endpoint that issues an AES-ECB cookie and recover the appended secret byte-at-a-time; re-issue it in CBC without a MAC and flip `role=user` to `role=root`; then add a distinguishable padding error and decrypt the token with an oracle script — the listings for all three are in [[Crypto-and-Configuration/Cryptographic-Flaws/ECB-and-CBC-Mode-Attacks|ECB and CBC Mode Attacks]] and [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks|Padding Oracle Attacks]]. For configuration, run a header scan and a TLS scan against DVWA-Lab-Setup and Owasp-Juice-Shop, and script a login brute force to observe whether — and where — throttling engages.

## Best Practices

- Triage every opaque token before attacking it: decode it, check charset and padding, check length against a block size, and check whether it changes deterministically for the same input.
- Change one byte at a time and record the exact response — crypto attacks are driven by *differences*, and a noisy diff wastes hours.
- Capture a large sample of tokens before judging randomness; a handful of values will look random even when the generator is `md5(time())`.
- Test rate limiting from more than one angle: different source IPs, different accounts, header spoofing (`X-Forwarded-For`), case and path variation, and parallel rather than sequential requests.
- Scan TLS configuration and response headers early — they are cheap, non-invasive, and often seed the misconfiguration section of the report before deeper testing starts.
- Report a missing header by naming the attack it re-enables, not by pasting a scanner grade; "no `X-Frame-Options` or frame-ancestors" only matters where a state-changing UI exists.
- When a crypto flaw is confirmed, prove impact with a forged artefact (an admin cookie, a valid signature) rather than describing the theory.

## Security Considerations

> [!warning] Forged trust is indistinguishable from real trust
> A successful attack in this module produces a token, cookie, or signature that the application accepts as genuine. That means the actions you take with it are logged as the impersonated user, and a padding-oracle or brute-force run can generate tens of thousands of requests against production infrastructure. Both consequences need explicit written authorisation before you start.

- Padding-oracle and byte-at-a-time decryption are high-volume attacks; agree request rates and testing windows with the client, and prefer a staging copy.
- Deliberately defeating rate limiting is a denial-of-service risk on shared or under-provisioned infrastructure — cap concurrency and stop at proof, not at exhaustion.
- Recovered secrets (HMAC keys, cracked JWT signing keys, encryption keys) are the most sensitive artefacts an engagement can produce; store them like credentials, report them out of band, and destroy them at engagement close.
- Never leave forged privileged accounts or sessions behind; record exactly what you created so it can be cleaned up.
- The defensive fixes are consistent and worth stating in every report: authenticated encryption instead of raw modes, HMAC instead of `hash(secret‖msg)`, a CSPRNG for every security-relevant value, server-side algorithm pinning for JWTs, throttling keyed to the account as well as the IP, and a baseline header policy applied at the edge.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Token decodes cleanly to readable text | It was encoded, not encrypted — stop looking for a crypto attack and tamper the plaintext directly. |
| Ciphertext shows no repeated blocks | Either not ECB, or the plaintext has no repeated 16-byte run — inject a long repeated string of your own and re-check. |
| Bit-flipping corrupts the response entirely | You edited the block containing the target instead of the block *before* it; in CBC the previous block (or the IV, for block 0) carries the edit. |
| Padding oracle tool reports every request as valid | The error signature is wrong — send a deliberately corrupted token, capture the exact failure string or status, and pin it explicitly. |
| Length-extension forgery is rejected | Secret length guess is wrong (iterate a plausible range), or the glue padding was not URL-encoded before sending. |
| JWT tampering always returns 401 | The server pins the algorithm and verifies properly — pivot to secret cracking or to non-crypto claim abuse instead of algorithm tricks. |
| Header scanner reports headers the browser never applies | You scanned a redirect or an error page; request the authenticated application response, since header policy often differs per route. |
| Brute force stops after N attempts from your host but not from another | Throttling is keyed to IP only — demonstrate the account-level gap, which is the finding worth reporting. |
| Rate limit appears absent but requests silently fail | A proxy, WAF, or load balancer is dropping the flood upstream of the app; reduce concurrency and confirm whether the app itself counts anything. |

## References

- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Cheat Sheet Series — Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Cheat Sheet Series — Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing for Weak Cryptography](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/)
- [OWASP Web Security Testing Guide — Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)
- [MDN — HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers)

## Related Notes

- [[Cryptographic-Vulnerabilities]] — the full application-layer crypto attack catalogue for this module.
- [[Directory-Listing-and-Exposed-Files]] — autoindex, backup files, `.git` and source maps: the substantive end of the misconfiguration checklist.
- [[Debug-and-Error-Leakage]] — the failure path as disclosure, as an injection oracle, and occasionally as code execution.
- [[Cross-Domain-Policy-Files]] — the plugin-era cross-origin grants that still sit unnoticed in live document roots.
- [[HTML5-Storage-Risks]] — client-side storage as an XSS amplifier, and the honest cookies-versus-storage comparison.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the defensive headers whose absence appears in the misconfiguration checklist.
- [[JSON-Web-Tokens(JWT)]] — token structure and the bypass labs that build on the JWT crypto flaws here.
- [[Session-Management/Session-Management|Session Management]] — where forged or predictable tokens are actually spent.
- [[Authentication-Testing]] — login flows that depend on the rate limiting covered here.
- [[Brute-Force-Protection-Rate-Limiting]] — the attacker-side view of a missing or weak limiter.
- [[Informational-Only-Issues]] — how to triage the low-severity end of the misconfiguration list.
- [[Web-Applications-Attacks-and-Bypasses]] — the attack-family reference these findings slot into.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Business-Logic-and-Race-Conditions/Readme|15. Business Logic & Race Conditions]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Secure-Code-Review/Readme|17. Secure Code Review]]
