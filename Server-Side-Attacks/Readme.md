# Server-Side Attacks

This module covers the attack classes in which the application server itself is turned into the attacker's client — Server-Side Request Forgery and the HTTP Host header attacks that abuse routing and URL-generation logic — plus two standalone notes on a related but distinct root cause: components in the request path that quietly disagree about what the same bytes mean.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Most web vulnerabilities are about what a server does with attacker-supplied *data*. The attacks in this module are about what a server does with an attacker-supplied *destination*. When an application fetches a URL a user controls, or when a proxy decides where to forward a request based on a header a user controls, the trust boundary moves: requests now originate from inside the network, carrying the server's own network position, IP allow-listing, and sometimes its credentials.

**Server-Side Request Forgery (SSRF)** is the direct form. A URL parameter feeds a fetch primitive — `fopen()`, `file_get_contents()`, `curl_exec()`, an image proxy, a webhook, a PDF renderer — and the attacker redirects it at `127.0.0.1`, a private range, a cloud metadata endpoint, or a non-HTTP protocol via an alternative wrapper. The notes here treat SSRF as a detection problem first: when the response body is not returned verbatim, the vulnerability is still there and has to be inferred from error text, response size, timing, or an out-of-band callback. From that base the folder branches into the four questions that decide severity — *can I see the response* ([[Blind-SSRF]]), *can I reach the destination the filter forbids* ([[SSRF-Filter-Bypass]]), *is there a credential at the other end* ([[SSRF-to-Cloud-Metadata]]), and *can I leave HTTP altogether* ([[Protocol-Smuggling-via-SSRF]]).

**HTTP Host header attacks** are the indirect form. The `Host` header is mandatory, client-controlled, and load-bearing in virtual hosting, reverse proxies, CDNs, and cloud routing. Applications that reuse it to build absolute URLs leak password-reset tokens to attacker domains; proxies that route on it hand out internal admin panels; front-end and back-end servers that parse it differently produce a routing discrepancy that is SSRF by another name. Two of the notes in that folder are literally SSRF exploits reached through the Host header, which is why they live alongside the host-header material rather than in the SSRF folder.

The two areas share one root cause and one testing habit. The root cause is trusting a client-controlled value to decide *where* a server-side request goes. The habit is to always test with an out-of-band collaborator: many of these vulnerabilities produce no visible change in the response and are only observable as a DNS or HTTP callback. Before starting, you should be comfortable intercepting and replaying requests in a proxy, and know how absolute URLs, private IP ranges, and cloud metadata services work.

Two further standalone notes cover a sibling root cause reached without any URL or Host header at all: two components on the same request path disagreeing about what a shared value *means*. [[Apache-HTTP-Server-Confusion-Attacks]] documents nine CVEs (fixed in httpd 2.4.60) where Apache's own modules — `mod_rewrite`, `mod_proxy`, `mod_cgi`, and dozens more — disagree with each other about whether `r->filename` is a filesystem path or an unresolved URL, reaching source disclosure, cross-vhost file read, and RCE. [[JSON-Interoperability-Vulnerabilities]] applies the identical "one document, two meanings" idea to JSON parsing: 49 parsers across 10 languages disagree on duplicate keys, malformed Unicode, and numeric overflow, and two components using different parsers on the same JSON body can be made to validate one value while acting on another.

## Learning Objectives

By the end of this module you will be able to:

- Identify server-side fetch primitives in an application and drive them at internal targets.
- Distinguish error-based, boolean-based, and time-based SSRF, and pick a detection oracle when the response body is not reflected.
- Bypass naive SSRF filters using localhost variants, encoding, alternative protocols, and redirect chains, and explain the validator/fetcher parser differential that makes them work.
- Retrieve instance identity and role credentials from the AWS, GCP, and Azure metadata services, and state which provider defence (IMDSv2, `Metadata-Flavor`, `Metadata: true`) stops which primitive.
- Escalate a plain HTTP fetch into arbitrary bytes on a TCP socket with `gopher://`, and enumerate service banners with `dict://`.
- Recognise where an application reuses the `Host` header — reset links, redirects, tenant routing — and prove impact rather than merely reporting a reflected header.
- Exploit routing-based SSRF and front-end/back-end parsing discrepancies to reach internal-only interfaces.
- Write remediation advice that names the specific control (allow-list, canonical hostname, network egress rule) rather than "validate input".
- Recognise the "one document, two meanings" root cause behind Apache module Confusion Attacks and JSON parser interoperability bugs, and explain why patching a single component does not fix a disagreement between two.

## Topics Covered

This module is organised into **2 topic folders** plus **2 standalone notes**, holding **16 notes** in total.

| Note | Topic |
| --- | --- |
| [[Apache-HTTP-Server-Confusion-Attacks]] | Nine Apache HTTP Server CVEs (fixed in httpd 2.4.60) grouped by root cause — Filename, DocumentRoot, and Handler Confusion — where modules disagree about what `r->filename` and the CGI local-redirect mechanism mean, reaching source disclosure, cross-vhost file read, SSRF, and RCE |
| [[JSON-Interoperability-Vulnerabilities]] | Duplicate-key precedence, Unicode-surrogate key collision, numeric overflow divergence, and serialize/deserialize mismatch across 49 JSON parsers in 10 languages — business-logic and privilege-escalation bypasses reached when two components parse the same JSON body differently |
| [[Server-Side-Attacks/Server-Side-Request-Forgery/Readme\|Server-Side Request Forgery]] | Sub-hub: SSRF theory, PHP lab code, blind detection, filter bypass, cloud metadata, protocol smuggling, and the payload reference |
| [[Server-Side-Request-Forgery]] | Core SSRF note — impacts, error/boolean/time-based classifications, vulnerable PHP image-proxy code, and the `allow_url_fopen` configuration behind it |
| [[Blind-SSRF]] | The no-read-channel case: why the in-band oracles vanish on asynchronous fetches, Burp Collaborator and self-hosted interactsh workflows, DNS-only versus full HTTP interaction, and what can still be inferred blind |
| [[SSRF-Filter-Bypass]] | The validator/fetcher parser differential: alternative IP encodings, `@` and `#` delimiter payloads, Unicode normalisation, DNS rebinding, and open-redirect chaining, with a testing procedure |
| [[SSRF-to-Cloud-Metadata]] | AWS IMDSv1 and IMDSv2, the GCP metadata server, and the Azure IMDS — the exact paths and required headers for each, plus which provider defence stops which SSRF primitive |
| [[Protocol-Smuggling-via-SSRF]] | Leaving HTTP behind: fingerprinting the fetching library, `gopher://` for arbitrary bytes on a TCP socket, `dict://` for service reconnaissance, and `file://` for local reads |
| [[Server-Side-Request-Forgery-(SSRF)-Payloads]] | Payload reference: localhost and IP-encoding variants, `file://`, gopher/dict/LDAP, AWS/GCP/Azure metadata paths, filter bypasses |
| [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Readme\|HTTP Host Header Attacks]] | Sub-hub: host-header injection theory, PortSwigger lab walkthroughs, tooling |
| [[HTTP-Host-Header-Attacks]] | Why the Host header exists, how virtual hosting and intermediaries consume it, and the full impact list from cache poisoning to SSRF |
| [[Basic-Password-Reset-Poisoning]] | Full walkthrough of poisoning a reset link via the Host header to capture the victim's token, with the captured lab request |
| [[Host-Header-Authentication-Bypass]] | Reaching a restricted `/admin` endpoint by presenting `localhost` or another trusted hostname |
| [[Routing-Based-SSRF]] | Making a reverse proxy forward to an internal IP by setting the Host header, including the cloud-metadata escalation |
| [[SSRF-via-Flawed-Request-Parsing]] | Duplicate Host headers and absolute request-line URLs exploiting front-end/back-end parser disagreement |
| [[Lab-Host-Validation-Bypass-via-Connection-State-Attack]] | Lab capture showing host validation applied only to the first request on a keep-alive connection |
| [[Lab-Password-Reset-Poisoning-via-Dangling-Markup]] | Lab walkthrough where the `Host` value cannot be replaced but a port can be appended, reflected unescaped inside a single-quoted HTML attribute in the reset email — a dangling-markup exfiltration primitive |
| [[hostinject]] | Single-file Python scanner that sprays an attacker-controlled domain across a long header list and reports reflections — first-pass triage of the host-header attack surface |

## Practical Labs

> [!note] Hands-on labs
> The host-header notes are built around the PortSwigger Web Security Academy host-header lab series, and each note carries the lab URL it was captured from — work them in order: authentication bypass, basic password-reset poisoning, routing-based SSRF, SSRF via flawed request parsing, then the connection-state bypass. For SSRF itself, the `ssrf.php`, `error-based-ssrf.php`, `boolean-based-ssrf.php`, and `time-based-ssrf.php` listings in [[Server-Side-Request-Forgery]] are meant to be dropped onto a local PHP host and probed against a `python3 -m http.server --bind 127.0.0.1` listener, so you can see each detection oracle behave differently against the same target. Three guided labs in the course-wide collection cover the module: [[Lab-SSRF-and-Cloud-Metadata]] (IMDSv1/v2 follow-through), [[Lab-Blind-SSRF-with-OOB]] (out-of-band confirmation across a private Docker network), and [[Lab-Host-Header-Password-Reset]] (reset poisoning against a self-hosted Flask app).

## Best Practices

- Register an out-of-band collaborator payload on every URL-ish parameter early in the engagement; blind SSRF is far more common than reflected SSRF.
- Fingerprint the fetch stack before crafting payloads — a `curl`-based backend follows redirects and speaks many protocols, a `fopen()`-based one depends on `allow_url_fopen`, and a headless browser behaves differently again.
- When a filter blocks `127.0.0.1`, work through the whole equivalence set (`127.1`, `0`, decimal, octal, IPv6-mapped, DNS names resolving to loopback) before concluding the target is safe.
- Treat a redirect you control as part of the payload: if the allow-list is applied only to the first URL, an HTTP 302 to an internal address defeats it.
- For host-header testing, always confirm impact end to end. A reflected `Host` value in a response body is not a finding until you can show a poisoned link, a bypassed control, or an internal resource reached.
- Test the `X-Forwarded-Host`, `X-Forwarded-Server`, and `X-Host` headers whenever `Host` itself is validated — proxies frequently honour them as overrides.
- Record the exact request that worked, including the connection semantics; connection-state and parsing bugs are not reproducible from a URL alone.

## Security Considerations

> [!warning] These attacks reach past the application into the network
> A successful SSRF or routing-based host-header attack gives you the server's network position — internal admin panels, unauthenticated internal APIs, and cloud credentials that can escalate a single web finding into full account compromise. Scope for these tests must be explicit about internal targets and cloud metadata, because "the web application" and "everything the web application can reach" are very different engagement boundaries. Password-reset poisoning additionally involves a real user's account and a real inbox; run it only against test accounts you control.

- Never fire metadata-endpoint payloads (`169.254.169.254` and equivalents) at a cloud tenant you are not authorised to test — retrieved IAM credentials are live credentials.
- Redact session cookies, CSRF tokens, and collaborator subdomains before pasting captured requests into notes or reports; several notes in this folder retain lab-only values that expired with the lab instance.
- Port scanning through an SSRF primitive is still port scanning of someone else's network — confirm it is in scope.
- On the defensive side, the durable fix is egress filtering and a canonical-hostname configuration at the server or proxy, not application-level string matching.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload appears accepted but nothing comes back | Blind SSRF — switch to an out-of-band collaborator, or use an error/size/timing oracle instead of the response body |
| Every internal address returns an identical response | Errors are suppressed; move to boolean-based detection (response length) or time-based detection (connect vs timeout latency) |
| `file://` works but `http://` does not | The fetch is a file-stream call with URL support disabled (`allow_url_fopen = Off`) — you have local file read, not network SSRF |
| Filter blocks `localhost` and `127.0.0.1` | Try the encoding equivalence set, an attacker-controlled DNS name resolving to loopback, or a redirect to the internal address |
| Modified `Host` header returns a generic error page | A canonical-host allow-list is enforced — test `X-Forwarded-Host` and duplicate/ambiguous `Host` headers before giving up |
| Duplicate `Host` headers get rejected by the tooling | HTTP/2 normalisation is interfering; downgrade the request to HTTP/1.1 in the proxy so the raw header layout is preserved |
| Reset email arrives with the correct domain | The link is built from configuration, not the request — check whether only the link *text* is poisoned, or move on |
| Connection-state bypass will not reproduce | The two requests must share one connection; disable connection reuse limits and send both in a single keep-alive stream |

## References

- [PortSwigger Web Security Academy — Server-side request forgery (SSRF)](https://portswigger.net/web-security/ssrf)
- [PortSwigger Web Security Academy — HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- [OWASP — Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing for Server-Side Request Forgery](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery)
- [OWASP Top Ten — A10:2021 Server-Side Request Forgery](https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/)

## Related Notes

- [[XML-eXternal-entity(XXE)-Injection]] — an XML parser that resolves external entities is an SSRF primitive in disguise.
- [[Lab-Exploiting-XXE-to-perform-SSRF-attacks]] — the lab that chains the two classes together.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — the cache-side impact of the same unkeyed, attacker-controlled headers.
- [[HTTP-Request-Smuggling]] — the other parser-disagreement attack; front-end/back-end desync underlies both, and is the direct ancestor of the Apache Confusion Attacks and JSON Interoperability root cause.
- [[File-Inclusion-Vulnerability]] — shares the `file://` stream-wrapper primitive with SSRF.
- [[Insecure-Deserialization-Chains]] — the Rails Marshal cookie-forgery step used to complete the Apache Confusion Attacks Redmine RCE chain.
- [[Misconfiguration-Vulnerabilities]] — proxy, PHP, and egress settings that decide whether these attacks land.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Client-Side-Attacks/Readme|9. Client-Side Attacks]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[File-Handling/Readme|11. File Handling]]
