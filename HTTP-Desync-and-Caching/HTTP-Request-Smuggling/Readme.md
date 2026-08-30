# HTTP Request Smuggling

This subfolder covers HTTP desynchronisation attacks — forcing a front-end proxy and a back-end server to disagree about where one request ends, so that attacker-controlled bytes are prepended onto another user's request.

> [!info] Section hub
> Part of the **[[HTTP-Desync-and-Caching/Readme|HTTP Desync & Caching Attacks]]** module.

## Overview

HTTP/1.1 offers two ways to tell a server how long a request body is: the `Content-Length` header and `Transfer-Encoding: chunked`. When both are present — or when one of them is obfuscated enough that only one of two hops recognises it — the front-end and back-end can compute different body lengths for the same bytes. The surplus bytes that the front-end considered "body" but the back-end considers "the start of the next request" become a smuggled request prefix, glued onto whichever real request arrives next on that pooled back-end connection.

That primitive is deceptively small and its consequences are not. It bypasses front-end security controls entirely (the WAF approved a different request than the one the app executed), it captures other users' requests including their cookies and auth headers, it poisons request queues and web caches, and it turns unreachable reflected sinks into mass-delivery mechanisms. HTTP/2 was supposed to end this by making framing explicit, but the h2-to-h1 downgrade performed by most CDNs and load balancers re-introduced it in new forms — H2.CL, H2.TE, header-value CRLF splitting and `h2c` upgrade smuggling.

This section is organised as a **hub note plus nine focused notes**. [[HTTP-Request-Smuggling]] is the hub: it establishes the root cause in message framing, the CL.CL baseline, the quick-reference variant table (now including CL.0 and TE.0), the shared preconditions that make a target testable at all, and worked case studies of header-name mutation, an Akamai+F5 CL.0 chain, nginx request splitting, and TE.0. Read it first; everything else assumes it.

From there the section splits by variant and by phase of work. [[CL.TE-Request-Smuggling]], [[TE.CL-Request-Smuggling]] and [[TE.TE-Request-Smuggling]] each take one framing differential and work it byte by byte, and [[HTTP-2-Desync-Attacks]] covers the family the h2-to-h1 downgrade re-created — H2.CL, H2.TE, header-value CRLF splitting, request splitting, request-line injection, `h2c` upgrade smuggling, and HTTP/2 Extended CONNECT tunnelling. [[HTTP-Parser-Inconsistencies]] moves past framing entirely into path, header-name and request-target parsing discrepancies — ACL bypass, WAF bypass, SSRF and S3 cache poisoning. [[Parser-Differentials]] names the general root cause shared by every note in this section and points at where it shows up outside HTTP. [[Detecting-Request-Smuggling]] is the methodology note for finding a desync safely; [[Exploiting-Request-Smuggling]] is what to do once you have one; [[Request-Smuggling-Tooling]] covers the clients that will actually emit the malformed bytes. The cache-abuse outcomes and the connection-free desync variants live one level up in the parent module, in [[Web-Cache-Poisoning]], [[Web-Cache-Deception]], [[Request-Tunnelling]] and [[Browser-Powered-Desync]]. You should already be comfortable reading raw HTTP on the wire and hand-editing requests without your proxy repairing them.

## Learning Objectives

By the end of this section you will be able to:

- Explain why `Content-Length` and `Transfer-Encoding` disagreement is the root cause of every classic smuggling variant.
- Distinguish CL.TE, TE.CL and TE.TE by which hop trusts which header, and craft a working request for each.
- Detect a desync safely using timing-based probing before attempting differential-response confirmation.
- Recognise the HTTP/2 desync surfaces created by downgrade proxies, including H2.CL, H2.TE and `h2c` upgrade smuggling.
- Chain a proven desync into a realistic impact: control bypass, request capture, queue poisoning or cache poisoning.
- Recommend remediation that removes the ambiguity — reject conflicting framing headers, normalise before forwarding, or run HTTP/2 end to end.

## Topics Covered

This section contains **10 notes**.

| Note | Topic |
| --- | --- |
| [[HTTP-Request-Smuggling]] | Section hub: why `Content-Length` and `Transfer-Encoding` can disagree, what RFC 9112 actually requires, the CL.CL baseline, the quick-reference variant table, the shared preconditions that make a target testable, and the map of every note below |
| [[CL.TE-Request-Smuggling]] | Front-end trusts `Content-Length`, back-end trusts chunked encoding — annotated payloads with exact byte counts, a hop-by-hop walkthrough of what each parser consumes, turning the leftover prefix into a real request, and timing plus differential confirmation |
| [[TE.CL-Request-Smuggling]] | The mirror variant: front-end trusts chunked encoding, back-end trusts `Content-Length` — smuggling a complete request inside a chunk body, the `GPOST` marker technique, and why its timing probe carries more risk |
| [[TE.TE-Request-Smuggling]] | Obfuscating `Transfer-Encoding` — leading whitespace, tab after the colon, bare `\n`, duplicate headers, bogus codings — so exactly one hop stops recognising it, plus how to send bytes your HTTP client refuses to send |
| [[HTTP-2-Desync-Attacks]] | The desync surfaces the h2-to-h1 downgrade re-created: H2.CL, H2.TE, CRLF injection in header values, HTTP/2 request splitting, request-line injection via `:method` and `:path`, `h2c` upgrade smuggling, and HTTP/2 Extended CONNECT tunnelling |
| [[HTTP-Parser-Inconsistencies]] | Parsing discrepancies beyond framing: pathname-trim ACL bypass across Node/Flask/Spring Boot/PHP-FPM, AWS WAF bypass via obsolete line folding, SSRF via invalid-pathname acceptance, and S3 cache poisoning via duplicate/control-byte-prefixed `Host` headers |
| [[Parser-Differentials]] | The general root cause behind every note in this section, named explicitly, with a cross-reference table showing where the same interpretation mismatch recurs outside HTTP (YAML, URL parsing, path normalisation, JSON/XML) |
| [[Detecting-Request-Smuggling]] | The staged probing methodology — baseline, timing probes for CL.TE and TE.CL, reading the result, differential-response confirmation and the rules that make it valid, and the Burp Repeater single-connection workflow |
| [[Exploiting-Request-Smuggling]] | Cashing in the primitive: bypassing front-end security controls, revealing front-end request rewriting, capturing other users' requests, response-queue poisoning, delivering reflected XSS to victims, and cache poisoning or deception via smuggling |
| [[Request-Smuggling-Tooling]] | The clients that will emit malformed framing — Burp Repeater configuration, the HTTP Request Smuggler BApp, `smuggler.py`, `h2csmuggler`, Turbo Intruder and the single-packet attack, and raw sockets with `openssl s_client` and `ncat` |

## Practical Labs

> [!note] Hands-on labs
> The PortSwigger Web Security Academy request-smuggling track is the reference practice ground — it covers the basic CL.TE and TE.CL labs, TE obfuscation, control bypass, request capture, cache poisoning via smuggling, and the advanced HTTP/2 desync labs. Work them with Burp Repeater's automatic `Content-Length` update disabled, and use the tab-group "send in sequence, single connection" mode so both requests share one back-end connection. For repeatable local practice, stand up a deliberately mismatched proxy pair (one HTTP parser in front of a different one behind) rather than testing anything shared. [[Lab-Request-Smuggling-Detection]] in the course-wide collection is this folder's guided lab — the CL.TE and TE.CL timing signatures measured with a raw-socket probe against a disposable proxy/origin pair.

## Best Practices

- Baseline first: one clean request, recorded status, length and latency — you cannot recognise an anomaly without it.
- Turn off every automatic header fix-up in your tooling; a "helpful" `Content-Length` recalculation silently destroys the payload.
- Probe with timing before you probe with content — a hanging back-end read is strong evidence and costs no victim.
- Test both directions. A target immune to CL.TE is frequently vulnerable to TE.CL, and vice versa.
- Work through the TE obfuscation forms systematically (leading whitespace, case variation, duplicate headers, bogus encodings) rather than trying one and giving up.
- Fingerprint and record the front-end/back-end software pair — the vendor pairing is usually the actual root cause in the report.
- Re-warm the connection between attempts; a smuggled prefix is consumed exactly once, and stale pooled connections produce confusing results.
- Separate the desync proof from the impact proof so a defender can validate each independently.

## Security Considerations

> [!warning] A smuggled request lands on somebody else's connection
> By construction, this attack corrupts requests belonging to other users of the target. A single careless probe can log real customers out, return one user's data to another, or wedge a connection pool and take the site down. Treat every smuggling test as a production-impacting action, get explicit written authorisation naming this technique, and coordinate a testing window.

- Never test smuggling against shared infrastructure (a multi-tenant CDN or a shared proxy) that is outside your engagement scope, even if your target sits behind it.
- Use inert, uniquely-identifiable smuggled payloads — a marker path you own — never a live exploit against unknown third parties.
- Anything you capture through response-queue poisoning is another person's session data; handle it under the engagement's sensitive-data rules and destroy it after reporting.
- If a desync also poisons a cache, agree the purge procedure before you trigger it, because the poisoned entry persists until it expires.
- Prefer low volume and off-peak windows; smuggling probes destabilise connection pools by design.
- On the defensive side, blocklisting payload strings does not work — the fix is to reject ambiguous framing at the first hop and normalise requests before forwarding.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Tooling rewrites `Content-Length` on send | Automatic content-length update is enabled; disable it, or hand-craft the bytes over a raw socket with `openssl s_client` or `netcat`. |
| Timing probe returns instantly every time | Either no desync, or the front-end rejects the ambiguous request outright; try the opposite variant and the TE obfuscation forms before concluding the target is safe. |
| Desync fires once then stops working | The smuggled prefix was consumed by the next request, or the pooled connection was closed; re-warm the connection and re-send, and expect one victim per successful smuggle. |
| The victim request arrives mangled but nothing exploitable happens | Your prefix length is off by a byte or the chunk terminator is wrong; recount the body carefully — `\r\n` pairs are part of the count. |
| Attack works in the lab but not against the real target | An additional hop (CDN, WAF) normalises the request before your assumed front-end; fingerprint the full chain and target the downgrade point instead. |
| HTTP/2 client refuses to send your header | The library enforces the HTTP/2 prohibition on `Transfer-Encoding` and on CR/LF in header values; use a tool that emits raw h2 frames, or attack the h2-to-h1 downgrade rather than h2 itself. |
| `h2c` upgrade probe is silently dropped | The edge does not offer cleartext h2 upgrade, or an intermediate strips the `Upgrade` header; confirm hop-by-hop header handling before assuming the technique does not apply. |

## References

- [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [PortSwigger — Advanced request smuggling and HTTP/2-exclusive vulnerabilities](https://portswigger.net/web-security/request-smuggling/advanced)
- [PortSwigger — HTTP Request Smuggler extension](https://github.com/PortSwigger/http-request-smuggler)
- [defparam — smuggler.py](https://github.com/defparam/smuggler)
- [BishopFox — h2csmuggler](https://github.com/BishopFox/h2csmuggler)
- [RFC 9112 — HTTP/1.1 message syntax and framing](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)

## Related Notes

- [[Web-Cache-Poisoning]] — the most durable outcome of a desync, and a full methodology in its own right.
- [[Web-Cache-Deception]] — the cache-abuse sibling that needs no desync at all, driven by path confusion.
- [[Request-Tunnelling]] — what to reach for when the front-end will not share a back-end connection between clients.
- [[Browser-Powered-Desync]] — CL.0, client-side and pause-based desync, where the victim's browser supplies the payload.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — the host-header-driven route to the same cache-poisoning outcome.
- [[CRLF-injection]] — the response-side counterpart of the same "injected line break splits the message" idea.
- [[HTTP-Host-Header-Attacks]] — sibling parser-differential family sharing the ambiguity root cause.
- [[Server-Side-Request-Forgery]] — smuggled requests can reach internal-only routes the front-end guards.
- [[Cross-Site-Scripting(XSS)]] — smuggling can deliver reflected XSS that is otherwise unreachable.
- [[Burp-Suite]] — Repeater tab groups, single-connection sequencing and the smuggler extension.
- [[HTTP-Desync-and-Caching/Readme|HTTP Desync & Caching Attacks]] — parent module hub

## Navigation

- **Home:** [[HTTP-Desync-and-Caching/Readme|HTTP Desync & Caching Attacks]]
