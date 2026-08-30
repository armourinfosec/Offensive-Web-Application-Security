# Server-Side Request Forgery

This folder covers SSRF end to end: how a server-side fetch primitive becomes an attacker-controlled request, how to detect it when nothing is reflected, how to defeat the filter in front of it, and what to aim it at once you can.

> [!info] Topic hub
> Part of the **[[Server-Side-Attacks/Readme|Server-Side Attacks]]** module.

## Overview

Server-Side Request Forgery happens when an application takes a URL — or something that ends up being used as one — from the user and fetches it server-side without deciding first whether that destination is acceptable. The request then leaves from inside the network, with the server's source address, past the firewall, and often past IP-based trust. Image proxies, webhook registrations, PDF and thumbnail renderers, link previewers, XML parsers, and "import from URL" features are all the same primitive wearing different clothes.

The impact ladder is short and steep: read local files through `file://`, sweep ports and map internal address space, reach non-routable back-ends such as cloud instance-metadata services and pull IAM credentials, and — when an internal endpoint is itself exploitable, or when a protocol wrapper like `gopher://` lets you write arbitrary bytes to a service — reach remote code execution. Because the server is trusted, controls that would stop an external attacker frequently do not apply.

The most practically useful idea in this folder is that **SSRF is a detection problem before it is an exploitation problem**. Applications rarely hand the fetched body back verbatim. [[Server-Side-Request-Forgery]] therefore develops three oracles with matching PHP lab scripts you can host locally: *error-based*, where the failure message distinguishes refused from unreachable; *boolean-based*, where a fixed short response versus a long one gives a one-bit answer; and *time-based*, where a fast success, a mid-latency refusal, and a full timeout separate open, closed, and firewalled ports. The same note also covers the `allow_url_fopen` / `allow_url_include` settings that decide how much the PHP fetch primitive can do, and tabulates the PHP functions that create the vector.

From that base the folder splits into the four questions that decide how bad a given SSRF is. [[Blind-SSRF]] handles the common case where no oracle exists at all because the fetch is asynchronous — a queued job, a webhook, a report renderer — and the only evidence you will ever get is an out-of-band DNS or HTTP interaction; it covers Burp Collaborator, self-hosted interactsh and custom-nameserver alternatives, the difference between a DNS-only and a full HTTP hit, and what that difference tells you about the fetching stack. [[SSRF-Filter-Bypass]] explains why almost every bypass is the same bug — the code that *validates* the URL and the code that *fetches* it are two different parsers that disagree about which substring is the hostname — and works through alternative IP encodings, `@` and `#` delimiter payloads, Unicode normalisation, DNS rebinding, and open-redirect chaining. [[SSRF-to-Cloud-Metadata]] covers the highest-value destination: the AWS EC2 IMDS (both v1 and the session-token-based v2), the GCP metadata server with its `Metadata-Flavor: Google` requirement, and the Azure IMDS with `Metadata: true`, and it maps each provider defence onto the SSRF primitive it does and does not stop. [[Protocol-Smuggling-via-SSRF]] leaves HTTP entirely: fingerprint the fetching library first, then use `gopher://` to write arbitrary bytes to a TCP socket, `dict://` to enumerate service banners, and `file://` to read local files.

[[Server-Side-Request-Forgery-(SSRF)-Payloads]] is the companion quick-reference: loopback representations for filter evasion (shortened, decimal, octal, IPv6-mapped), `file://` paths on Linux and Windows, alternative protocol wrappers, the AWS, Google Cloud, and Azure metadata endpoints with the headers each requires, and URL-parsing bypasses such as the `@` and fragment tricks. Two further SSRF techniques — the ones triggered through the `Host` header rather than a URL parameter — live in the sibling [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Readme|HTTP Host Header Attacks]] folder.

## Learning Objectives

By the end of this module you will be able to:

- Recognise the application features that hide a server-side fetch primitive, and locate the sink in PHP source when you have it.
- Choose an appropriate detection oracle — error text, response length, or timing — when the fetched content is not returned.
- Use SSRF to read local files, enumerate internal services, and query cloud instance-metadata endpoints on AWS, GCP, and Azure — including the IMDSv2 session-token flow and why a plain `GET` primitive fails against it.
- Defeat naive destination filters with encoding, alternative representations, alternative protocols, and redirects, and explain the validator/fetcher parser differential that makes each one work.
- Confirm a blind SSRF out of band, choose between a public collaborator and self-hosted infrastructure, and read a DNS-only interaction correctly.
- Escalate a fetch primitive beyond HTTP with `gopher://`, `dict://`, and `file://` once the fetching library is fingerprinted.
- Explain how `allow_url_fopen` and `allow_url_include` change the reachable impact of the same vulnerable code.
- Specify defences that actually hold — allow-listing, egress control, network segmentation, and session-authenticated metadata services — rather than deny-lists.

## Topics Covered

This folder contains **6 notes**.

| Note | Topic |
| --- | --- |
| [[Server-Side-Request-Forgery]] | The main note: impacts (file read, network scanning, internal systems, RCE), the error/boolean/time-based classification with a vulnerable PHP script for each, the SSRF-prone PHP function table, `php.ini` settings, worked probe URLs, and a fourth detection axis — forcing an otherwise-silent fetching HTTP client's own verbose error handling to disclose a blind target's full response via crafted redirect loops |
| [[Blind-SSRF]] | Detection with no read channel: why in-band oracles disappear on asynchronous fetches, Burp Collaborator workflow, self-hosted interactsh and custom-nameserver alternatives, DNS-only versus full HTTP interaction, and escalating a blind finding into something demonstrable |
| [[SSRF-Filter-Bypass]] | The validator/fetcher parser differential, alternative IP encodings (shortened, decimal, octal, hex, IPv6-mapped), `@` and `#` delimiter payloads, Unicode normalisation, DNS rebinding, open-redirect chaining, and a repeatable testing procedure |
| [[SSRF-to-Cloud-Metadata]] | AWS EC2 IMDSv1 and IMDSv2, the GCP Compute Engine metadata server, and the Azure IMDS — endpoint paths, required headers, the credential documents each returns, and which defence stops which primitive |
| [[Protocol-Smuggling-via-SSRF]] | Fingerprinting the fetching library, then `gopher://` for arbitrary bytes on a TCP socket (Redis, SMTP, internal HTTP `POST`), `dict://` for service reconnaissance, `file://` for local reads, and the other schemes worth trying |
| [[Server-Side-Request-Forgery-(SSRF)-Payloads]] | Payload reference: loopback and IP-encoding variants, `file://` targets, gopher/dict/LDAP/TFTP/SFTP wrappers, AWS/GCP/Azure metadata paths and their required headers, and URL filter bypasses |

## Practical Labs

> [!note] Hands-on labs
> Build the lab from [[Server-Side-Request-Forgery]] rather than only reading it. Drop `ssrf.php`, `error-based-ssrf.php`, `boolean-based-ssrf.php`, and `time-based-ssrf.php` onto a local PHP host, start a listener with `python3 -m http.server --bind 127.0.0.1 8080`, and probe the same set of ports through each script in turn — the point is to feel how the identical vulnerability presents as an error string, a response-length difference, and a latency difference. Then walk the payload note against your own host: confirm which loopback encodings your PHP build accepts, and which wrappers are compiled in. Then work [[SSRF-Filter-Bypass]] against your own validator: write a naive allow-list check in front of the same fetch call and confirm which encodings slip past it. Cloud-metadata exercises from [[SSRF-to-Cloud-Metadata]] should be run against a lab account you own, and the `gopher://` payloads in [[Protocol-Smuggling-via-SSRF]] only ever against a throwaway local Redis or SMTP container — they write. For [[Blind-SSRF]], point a local script at a sleep endpoint so the fetch is asynchronous, and practise proving the vulnerability with nothing but a DNS callback. Two guided labs in the course-wide collection follow the class through: [[Lab-SSRF-and-Cloud-Metadata]] (IMDSv1 then IMDSv2) and [[Lab-Blind-SSRF-with-OOB]] (out-of-band confirmation across a private Docker network, where no response body comes back at all).

## Best Practices

- Fire an out-of-band collaborator URL at every parameter that could plausibly be fetched, including ones that do not look like URLs; blind SSRF outnumbers reflected SSRF in the wild.
- Establish a timing and response-length baseline against a known-good target before interpreting any oracle, otherwise normal jitter reads as signal.
- Identify the fetch library first — redirect-following, protocol support, and timeout behaviour differ sharply between `fopen()`, cURL, and headless browsers, and dictate which payloads are worth trying.
- When a filter blocks one loopback form, work the full equivalence set before concluding the endpoint is safe.
- Use a redirect you control as an evasion: many implementations validate only the first URL and follow the 302 blindly.
- Note the wrapper set separately from the address set. Reaching `127.0.0.1` over HTTP and reaching it over `gopher://` are different findings with different severities.
- Escalate deliberately: prove reachability first, and only then decide whether pulling credentials or exercising an internal endpoint is authorised.

## Security Considerations

> [!warning] SSRF hands you the server's network position
> Everything the vulnerable host can reach becomes reachable, including hosts that were never in your scope document. Internal port scanning, metadata credential retrieval, and interaction with internal APIs each carry real consequences, and retrieved cloud credentials are live credentials against a live account. Agree explicitly, in writing, whether internal-range enumeration and metadata endpoints are in scope before you touch them.

- Do not exfiltrate or use IAM credentials obtained from a metadata endpoint; recording that they are retrievable is the finding.
- Port sweeps through a proxy still generate load and log noise on third-party infrastructure — keep them narrow and rate-limited.
- Non-HTTP wrappers such as `gopher://` can write arbitrary bytes to internal services like caches and databases, which risks data modification. Treat them as intrusive testing, not scanning.
- Vulnerability details cited in these notes, including any CVE identifiers, should be re-verified against the vendor advisory before they appear in a report.
- The durable defences are allow-listing of destination host and port, blocking link-local and private ranges at the egress layer, disabling unused protocol wrappers, and moving metadata services to a session-token model.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| URL accepted, response unchanged | Blind SSRF — switch to an out-of-band collaborator or one of the error/boolean/timing oracles |
| Every target returns the same body and status | Errors are suppressed; compare exact response lengths, then fall back to timing |
| Timing results are inconsistent run to run | Network jitter or a shared timeout — repeat each probe several times and compare medians against a known-good baseline |
| `file://` reads work but `http://` fetches fail | URL support is off for that function (`allow_url_fopen = Off`) — you have local file read, not network reach |
| Response is served as an image and renders as garbage | Expected: the script forces an image content type over non-image bytes; view the raw response in the proxy instead of the browser |
| `169.254.169.254` returns 401, 403, or an empty body | The metadata service requires a header or session token; supply the provider-specific header, and expect token-based services to resist a plain GET |
| Filter rejects the payload before any request is made | Validation is on the string, not the destination — try encoding, alternative representations, `@`, fragments, or a redirect |
| Internal host resolves but never connects | A firewall is dropping rather than refusing; the full-timeout signature is itself useful information for mapping |

## References

- [PortSwigger Web Security Academy — Server-side request forgery (SSRF)](https://portswigger.net/web-security/ssrf)
- [OWASP — Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing for Server-Side Request Forgery](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery)
- [OWASP Top Ten — A10:2021 Server-Side Request Forgery](https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/)
- [PHP Manual — Supported protocols and wrappers](https://www.php.net/manual/en/wrappers.php)
- [AWS — Instance metadata and user data](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html)

## Related Notes

- [[Blind-SSRF]] — out-of-band detection when the fetched response never comes back.
- [[SSRF-Filter-Bypass]] — defeating destination validation through parser disagreement.
- [[SSRF-to-Cloud-Metadata]] — the credential-bearing destination that sets the severity ceiling.
- [[Protocol-Smuggling-via-SSRF]] — escaping HTTP into `gopher://`, `dict://`, and `file://`.
- [[Routing-Based-SSRF]] — the same vulnerability class reached through a Host-routing reverse proxy.
- [[SSRF-via-Flawed-Request-Parsing]] — SSRF produced by front-end/back-end header parsing disagreement.
- [[XML-eXternal-entity(XXE)-Injection]] — an entity-resolving XML parser is a first-class SSRF primitive.
- [[Lab-Exploiting-XXE-to-perform-SSRF-attacks]] — worked lab chaining XXE into SSRF.
- [[File-Inclusion-Vulnerability]] — shares the stream-wrapper primitive; `file://` reads are the overlap.
- [[Misconfiguration-Vulnerabilities]] — the `php.ini` and egress settings that widen or close this attack surface.
- [[Server-Side-Attacks/Readme|Server-Side Attacks]] — parent module hub

## Navigation

- **Home:** [[Server-Side-Attacks/Readme|Server-Side Attacks]]
