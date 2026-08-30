# HTTP Host Header Attacks

This folder covers what happens when an application or its proxies trust the client-supplied `Host` header — password-reset poisoning, authentication bypass, and two distinct routes to SSRF.

> [!info] Topic hub
> Part of the **[[Server-Side-Attacks/Readme|Server-Side Attacks]]** module.

## Overview

The `Host` header is mandatory in HTTP/1.1 and it is entirely client-controlled. It exists because one IP address serves many sites: virtual hosting, reverse proxies, load balancers, and CDNs all read it to decide which application should handle a request. That makes it infrastructure-critical and, simultaneously, untrusted input — a combination that produces a whole family of bugs.

The family splits into two halves. In the first, the *application* consumes the header: it builds an absolute URL from it for a password-reset email, a redirect, or a tenant lookup. Poison the header and the link in the victim's inbox points at your domain, handing you their reset token — that is the technique walked through in [[Basic-Password-Reset-Poisoning]]. Or the application treats a particular hostname as internal and trusts it, so presenting `Host: localhost` walks past an access check, as in [[Host-Header-Authentication-Bypass]].

In the second half, the *infrastructure* consumes the header. A reverse proxy that routes on `Host` will forward wherever you point it, turning the header into an SSRF primitive that reaches internal admin panels and cloud metadata ([[Routing-Based-SSRF]]). And when the front-end and back-end disagree about which `Host` value is authoritative — duplicate headers, an absolute URL in the request line, whitespace tricks — the discrepancy itself becomes the exploit ([[SSRF-via-Flawed-Request-Parsing]]). [[Lab-Host-Validation-Bypass-via-Connection-State-Attack]] is a third infrastructure variant, where validation is applied only to the first request on a keep-alive connection.

The notes here are written against the PortSwigger Web Security Academy lab series and each carries its source lab URL, plus the raw request that solved it. Coverage is uneven by design: the four main techniques are fully written up, while [[Lab-Password-Reset-Poisoning-via-Dangling-Markup]] and [[hostinject]] are currently stubs — a title and links in the first case, a clone-and-run command list in the second — and are flagged as such below. You should already be comfortable editing raw requests in a proxy's repeater and forcing HTTP/1.1 when the browser negotiates HTTP/2.

## Learning Objectives

By the end of this module you will be able to:

- Explain why the `Host` header is both mandatory and untrustworthy, and where virtual hosting and CDN routing consume it.
- Test any password-reset flow for host-header poisoning and prove impact by capturing the token out of band.
- Bypass access controls that treat particular hostnames as internal or trusted.
- Turn a Host-routing reverse proxy into an SSRF primitive and enumerate internal address space through it.
- Craft ambiguous requests — duplicate headers, absolute request-line URLs — that front-end and back-end servers parse differently.
- Recommend the correct fix for each variant: canonical hostname configuration, strict allow-listing, and rejecting ambiguous requests outright.

## Topics Covered

This module contains **8 notes**.

| Note | Topic |
| --- | --- |
| [[HTTP-Host-Header-Attacks]] | Start here — why the header exists, virtual hosting and intermediary systems, what host-header injection is, and the full impact list |
| [[Basic-Password-Reset-Poisoning]] | Step-by-step lab: poison `Host` on `/forgot-password`, capture the victim's reset token at your own domain, take over the account |
| [[Host-Header-Authentication-Bypass]] | Reaching a 403-protected `/admin` endpoint by presenting `localhost`, `127.0.0.1`, or another hostname the app treats as internal |
| [[Routing-Based-SSRF]] | Making a Host-routing reverse proxy forward to internal IPs, with the private-range sweep and the cloud-metadata escalation |
| [[SSRF-via-Flawed-Request-Parsing]] | Duplicate `Host` headers and absolute request-line URLs exploiting front-end/back-end parser disagreement |
| [[Lab-Host-Validation-Bypass-via-Connection-State-Attack]] | Lab capture: host validation performed only on the first request of a keep-alive connection |
| [[Lab-Password-Reset-Poisoning-via-Dangling-Markup]] | Stub — the dangling-markup exfiltration variant; currently a title and cross-links only |
| [[hostinject]] | Stub — repository URL and clone/install/run commands for a host-header injection fuzzing tool |

## Practical Labs

> [!note] Hands-on labs
> Every technique note here links the PortSwigger Web Security Academy lab it was captured from; work them in the order of the table above, since each builds on the previous one's understanding of who parses the header. Practise the local half against your own virtual-host configuration: define two name-based vhosts on one Apache or Nginx instance, make one of them respond only to an internal name, and confirm you can reach it by hand-crafting the `Host` header. The connection-state and dangling-markup variants each have their own write-up in this folder — [[Lab-Host-Validation-Bypass-via-Connection-State-Attack]] and [[Lab-Password-Reset-Poisoning-via-Dangling-Markup]] — and [[Lab-Host-Header-Password-Reset]] in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection rebuilds the reset-poisoning chain against a Flask app you host yourself.

## Best Practices

- Change the `Host` header on every interesting endpoint as a first-pass probe, then look for the value reflected in links, redirects, or `Location` headers rather than only in the body.
- When `Host` itself is validated, immediately try `X-Forwarded-Host`, `X-Forwarded-Server`, and `X-Host` — proxies commonly honour them as overrides.
- Force HTTP/1.1 in the proxy before testing duplicate or malformed headers; HTTP/2 normalisation silently rewrites exactly the ambiguity you are trying to create.
- For routing-based SSRF, sweep the private ranges systematically rather than guessing; note which addresses produce a different status or response length.
- Prove password-reset poisoning with an out-of-band collaborator domain so the captured token is evidence, not inference.
- Keep the exact solving request in the note. Connection-state and parsing bugs depend on byte-level layout and connection reuse, which a URL cannot express.
- Distinguish "the header is reflected" from "the header changes behaviour" when writing findings — only the second is a vulnerability.

## Security Considerations

> [!warning] Reset poisoning targets a real person's inbox
> Password-reset poisoning only works because a genuine email is delivered to a genuine user, and routing-based SSRF only works because the proxy really does forward into the internal network. Both cross from "testing an application" into "affecting a user account" and "touching internal infrastructure". Run them exclusively against lab instances or accounts and network segments explicitly named in your engagement scope.

- Never issue reset requests for account identifiers you do not own on a production target; the victim receives the email whether or not you complete the attack.
- Cloud metadata addresses reached through Host routing return live IAM credentials — retrieving them may exceed your authorisation even when the SSRF itself is in scope.
- Several notes in this folder retain full captured requests including session cookies and collaborator subdomains. Those are expired lab values; redact equivalents before reusing the format in client reporting.
- The defensive fix is architectural, not a filter: configure a canonical hostname at the web server or proxy, reject requests whose `Host` is not on an allow-list, and never use the header in security decisions or URL generation.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Changed `Host` returns a generic error or default vhost page | A canonical-host allow-list is in place — pivot to `X-Forwarded-Host` and ambiguous-header techniques |
| Reset email arrives with the correct domain | The link is built from configuration rather than the request; check whether the link *text* differs from the href before dismissing it |
| Duplicate `Host` headers are stripped before sending | The client is normalising — downgrade to HTTP/1.1 in the proxy and edit the raw request |
| Absolute URL in the request line is ignored | The front-end takes precedence for that server; try the duplicate-header form, or whitespace and line-folding variants |
| Internal IP sweep returns the same 403 for everything | The proxy is not routing on `Host` at all — confirm with a deliberately invalid hostname and compare responses |
| `localhost` bypass works for `/admin` but the action fails | The follow-up request lost the modified header or the CSRF token; replay the second request with the same `Host` and a fresh token |
| Connection-state bypass will not reproduce | Both requests must travel on one connection — send them as a single keep-alive stream with connection reuse enabled |
| Collaborator shows a DNS lookup but no HTTP hit | The victim's mail client fetched the domain without following the link; the token is still visible in the request path once the link is clicked |

## References

- [PortSwigger Web Security Academy — HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- [PortSwigger — Password reset poisoning](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning)
- [PortSwigger — Exploiting classic server-side vulnerabilities via the Host header](https://portswigger.net/web-security/host-header/exploiting)
- [OWASP Web Security Testing Guide — Testing for Host Header Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection)
- [RFC 9110 — HTTP Semantics, Host and :authority](https://www.rfc-editor.org/rfc/rfc9110#section-7.2)

## Related Notes

- [[Server-Side-Request-Forgery]] — the core SSRF note; two techniques in this folder are SSRF reached through the Host header.
- [[Server-Side-Request-Forgery-(SSRF)-Payloads]] — internal targets and metadata paths to aim a routing-based SSRF at.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — the same unkeyed attacker-controlled input, weaponised through the cache.
- [[HTTP-Request-Smuggling]] — the sibling front-end/back-end parser-disagreement attack.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — host-header authentication bypass is an access-control failure at heart.
- [[Server-Side-Attacks/Readme|Server-Side Attacks]] — parent module hub

## Navigation

- **Home:** [[Server-Side-Attacks/Readme|Server-Side Attacks]]
