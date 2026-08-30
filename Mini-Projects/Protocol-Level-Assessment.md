# Protocol-Level Assessment

A capstone that tests the HTTP chain itself rather than the application on top of it — where the CDN, the load balancer, the reverse proxy, the cache and the origin disagree about what a request *is* — and reports the disagreements as findings.

> [!warning] Authorized use only
> Run this only against the disposable chain you build below, on an isolated host, with every
> listener bound to `127.0.0.1`. Desync and cache attacks are the most dangerous class in this
> course to test carelessly: a smuggled request poisons the connection or the cache for **other
> real users**, and a mis-aimed probe against production infrastructure can queue arbitrary
> requests into strangers' sessions. Lawful only against infrastructure you own or are contracted
> in writing to test, and even then only with a rollback plan.

**Type:** Capstone · **Targets:** a chain you assemble — nginx or HAProxy in front of a Python/Node origin, plus DVWA behind a proxy · **Difficulty:** Advanced · **Time:** ~12–16 h · **OWASP:** A05:2021, A06:2021

## Overview

Every other capstone in this folder treats "the application" as a single thing that receives requests. In production it never is. A request crosses a CDN edge, a WAF, a load balancer, one or more reverse proxies and finally an application server, and **each of those is a separate HTTP implementation with its own parser**. They were written by different people, in different languages, against different readings of the same specification, and they are deployed in combinations nobody tested together.

Protocol-level findings are the consequences of those disagreements:

- Two components disagree about **where a request ends** → request smuggling.
- Two components disagree about **what identifies a response** → cache poisoning and cache deception.
- Two components disagree about **which host a request is for** → Host header attacks and routing-based SSRF.
- Two components disagree about **what a header means** → header injection, CRLF, and trust of `X-Forwarded-*`.
- Two components disagree about **whether a connection is reused** → connection-state and first-request attacks.

None of these is an application bug. All of them are exploitable through the application, and all of them are invisible to a test that only sends well-formed requests. This capstone exists because that is the normal way to test, and it systematically misses this entire class.

### Threat model

| Attacker capability | Enabled by | Impact | Course reference |
| --- | --- | --- | --- |
| Prepend bytes to another user's request | CL/TE, TE/CL or TE/TE disagreement | Session theft, forced redirection, credential capture | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Request-Smuggling|HTTP Request Smuggling]] |
| Store an attacker-controlled response for a shared key | Unkeyed input reaching the response | Stored XSS or defacement for every user of the cache | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning|Web Cache Poisoning]] |
| Read another user's private response from the cache | Cache rule decided by URL suffix | Mass disclosure of authenticated content | [[HTTP-Desync-and-Caching/Web-Cache-Deception|Web Cache Deception]] |
| Redirect password resets to an attacker host | `Host` header trusted for absolute URL generation | Account takeover | [[Server-Side-Attacks/HTTP-Host-Header-Attacks/HTTP-Host-Header-Attacks|HTTP Host Header Attacks]] |
| Reach internal services through the proxy | Proxy routes by attacker-controlled `Host` | Internal network access | [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Routing-Based-SSRF|Routing-Based SSRF]] |
| Split a response or inject a header | CRLF surviving into a response header | Cache poisoning, session fixation | [[HTTP-Desync-and-Caching/CRLF-injection|CRLF injection]] |
| Escalate to full desync from the victim's own browser | Client-side desync | No proxy required at all | [[HTTP-Desync-and-Caching/Browser-Powered-Desync|Browser-Powered Desync]] |

The unifying question, and the sentence to put at the top of your notes: **for each hop in the chain, what does *this* component think the request is, and does the next one agree?**

## Scope & Rules of Engagement

### Target selection

You cannot do this work against a single application container, because a single component cannot disagree with itself. **Build a chain.**

```text
client → nginx (cache + reverse proxy) → origin application
client → HAProxy → nginx → origin application        (three hops, more interesting)
```

- **nginx** (`nginx:alpine`) as the front end, configured with `proxy_cache` — this is the component whose caching rules you will attack.
- **A Python or Node origin** you write, because you need to *see* what the origin received. An origin that echoes back the raw bytes and the parsed headers is worth more here than a realistic application.
- **DVWA behind the proxy** for the application-layer half — Host header handling and password reset.

> [!important] Verification boundary
> One component of this chain has been exercised on this host and is quoted as captured elsewhere in
> the course: the nginx cache-deception configuration and its results, in
> [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]],
> against `nginx:alpine` reporting `nginx/1.31.4`. **Everything else in this note is illustrative.**
> Desync behaviour in particular is exquisitely version-dependent — a chain that is vulnerable on
> one patch release is not on the next — so treat every smuggling description here as a description
> of what to test, and record the exact versions of every component you tested.

### Environment

```bash
ss -ltn | grep -E ':(8088|8089|5007)\b' || echo 'free'

# Origin that tells you exactly what it received.
cat > origin.py <<'PY'
from flask import Flask, request
app = Flask(__name__)

@app.route('/', defaults={'p': ''}, methods=['GET','POST','PUT'])
@app.route('/<path:p>', methods=['GET','POST','PUT'])
def echo(p):
    hdrs = "\n".join("%s: %s" % kv for kv in request.headers.items())
    return "PATH=/%s\nMETHOD=%s\n%s\nBODY=%r\n" % (p, request.method, hdrs, request.get_data())

app.run(host="127.0.0.1", port=5007, threaded=True)
PY
python3 origin.py &
```

Then front it with nginx using the configuration from the cache-deception lab, and add a second hop when you want three-component disagreements.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | The chain you built, on loopback, and DVWA behind it. |
| Out of scope | **Any shared infrastructure.** Any CDN. Any host you did not start yourself. |
| Permitted | `curl --http1.1` and `--http1.0`, raw sockets via `python3`, `printf` piped to `nc` or `openssl s_client`, `mitmproxy`, `ffuf`. |
| Prohibited | Smuggling probes against anything multi-tenant. Timing-based desync detection against a system with real users — a false positive there means you queued a request into a stranger's connection. |
| Blast-radius discipline | Before every smuggling probe, write down what happens if it succeeds *more* than you expect. If you cannot answer, do not send it. |
| Time box | 12–16 hours. |
| Reset point | Restart every component and clear the cache directory between passes. A poisoned cache entry silently invalidates every subsequent result. |

> [!note] Tooling
> Burp Suite is **not installed on the authoring host**, and the standard tooling for this domain —
> Repeater with `Content-Length` update disabled, Turbo Intruder, and the *HTTP Request Smuggler*
> extension — all live there. Their documentation is at
> [PortSwigger](https://portswigger.net/burp/documentation) and the course covers the workflow in
> [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Request-Smuggling-Tooling|Request Smuggling Tooling]] and
> [[Tooling/Burp-Suite/Burp-Turbo-Intruder|Burp Turbo Intruder]].
> The manual equivalent is a raw socket, and for this domain the raw socket is arguably the better
> teacher, because every byte you send is a byte you chose:
>
> ```python
> import socket
> s = socket.create_connection(("127.0.0.1", 8088))
> s.sendall(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n...")
> print(s.recv(8192).decode("utf8", "replace"))
> ```
>
> **Never use `curl` for smuggling probes.** It rewrites `Content-Length`, refuses malformed
> framing, and will silently correct the exact thing you are trying to send.

## Methodology

### Pass 1 — Fingerprint the chain (~2 h)

You cannot reason about disagreement until you know how many parsers are in the path.

```bash
# Count hops and identify components.
curl -sSI http://127.0.0.1:8088/ | grep -iE 'server|via|x-cache|x-served-by|cf-ray|age'
curl -sS -o /dev/null -w 'protocol=%{http_version} time=%{time_total}\n' http://127.0.0.1:8088/
```

Establish for each hop: the software and version where it will admit to one, whether it speaks HTTP/1.1 or HTTP/2 to the next hop, whether connections are reused, whether a cache is present, and which headers it adds, removes or rewrites. Your echo origin answers most of these directly — send a request through the whole chain and read what the origin says it received. The **difference** between what you sent and what the origin got is the map you need.

Method notes in [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Analyse-HTTP-Response-Security-Headers|Analyse HTTP Response Security Headers]] and [[Recon-and-Mapping/Readme|Recon and Mapping]].

### Pass 2 — Header trust and rewriting (~2 h)

The cheapest findings in this domain, and the ones most likely to exist.

For each of `Host`, `X-Forwarded-Host`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL` and `Forwarded`, ask three questions: does the front end pass it through, does the front end *set* it (overwriting the client's value), and does the origin trust it?

```http
GET / HTTP/1.1
Host: 127.0.0.1:8088
X-Forwarded-Host: evil.example
X-Forwarded-For: 127.0.0.1
X-Original-URL: /admin
```

Read the echo origin's output. A front end that forwards a client-supplied `X-Forwarded-For` unchanged breaks every rate limit and IP allow-list downstream of it. A front end that forwards `X-Original-URL` to an application that honours it breaks every path-based access control — that is exactly the mechanism in [[Access-Control-Testing/URL-based-access-control-can-be-circumvented|URL-based access control can be circumvented]].

Then attack the application layer through the header: absolute-URL generation in password reset ([[Server-Side-Attacks/HTTP-Host-Header-Attacks/Basic-Password-Reset-Poisoning|Basic Password Reset Poisoning]]), authentication decisions keyed on host ([[Server-Side-Attacks/HTTP-Host-Header-Attacks/Host-Header-Authentication-Bypass|Host Header Authentication Bypass]]), and proxy routing by host ([[Server-Side-Attacks/HTTP-Host-Header-Attacks/Routing-Based-SSRF|Routing-Based SSRF]]).

Finish with CRLF: try `%0d%0a` in every value that might reach a response header — a redirect `Location`, a cookie, a custom echo header. [[HTTP-Desync-and-Caching/CRLF-injection|CRLF injection]].

### Pass 3 — Framing disagreement: detection only (~3 h)

This is the pass that needs discipline more than cleverness.

Detection is a **timing** technique, and the safe form is the one that only ever delays *your own* request. Send a request whose framing is ambiguous such that if the back end waits for more body, your own connection hangs — and confirm the hang is reproducible. The three families are documented in [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/CL.TE-Request-Smuggling|CL.TE]], [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/TE.CL-Request-Smuggling|TE.CL]] and [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/TE.TE-Request-Smuggling|TE.TE]], and the full detection method in [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Detecting-Request-Smuggling|Detecting Request Smuggling]]. Run the guided version first: [[Practical-Labs/Lab-Request-Smuggling-Detection|Lab: Request Smuggling Detection]].

Vary the `Transfer-Encoding` obfuscations systematically — leading space, tab, duplicate header, `chunked` with odd casing, `chunked` plus a second value, a `\r`-only line ending — because TE/TE is a disagreement about *which* header to reject and each component rejects differently.

Then extend to HTTP/2, where the downgrade to HTTP/1.1 at the front end is the modern source of the same class: [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks|HTTP/2 Desync Attacks]]. Header-name injection and implicit-length confusion during downgrade produce desync on chains where classic CL.TE was fixed years ago.

> [!warning] Stop at detection unless the scope says otherwise
> Exploitation ([[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Exploiting-Request-Smuggling|Exploiting Request Smuggling]]) means capturing another user's request or forcing their browser somewhere. On your own chain, with your own second "victim" client, that is a legitimate and valuable exercise. On anything shared it is not, and "I only tested it once" is not a defence. Write the exploitation section of your report from your own chain and say so.

### Pass 4 — Cache behaviour (~3 h)

Two attacks, opposite directions, one root cause: the cache key does not describe the response.

**Deception — the attacker reads.** Work the full method from [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]] against your chain: identify the cache rule, test whether the origin routes trailing junk, enumerate delimiters, and confirm with a cookie-less read. The delimiter table there was captured against nginx 1.31.4 with a Flask origin and **will differ on your chain** — regenerate it.

**Poisoning — the attacker writes.** Find inputs that affect the response but are not in the cache key: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, custom headers, and query parameters the cache strips. Then check whether the poisoned response is served to somebody else. Method in [[HTTP-Desync-and-Caching/Web-Cache-Poisoning|Web Cache Poisoning]], and the parser-disagreement variant in [[HTTP-Desync-and-Caching/Web-Cache-Poisoning-via-Ambiguous-Requests|Web Cache Poisoning via Ambiguous Requests]].

For both, determine the cache **key** explicitly: vary one thing at a time and watch `X-Cache-Status` / `Age`. Knowing the key is what turns guessing into method.

Check the mundane cases too, because they are common and easy to fix: authenticated responses without `Cache-Control: no-store`, and `Vary` headers that omit `Cookie` or `Authorization`. [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Cache-Control-for-Sensitive-Responses|Cache-Control for Sensitive Responses]].

### Pass 5 — Connection state and upgrade protocols (~2 h)

Requests on a reused connection are not independent, and several classes live in that fact.

- **First-request routing.** Some front ends route the whole connection based on the first request's `Host`, so a second request on the same connection reaches a back end it should not — [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Lab-Host-Validation-Bypass-via-Connection-State-Attack|Host Validation Bypass via Connection State Attack]].
- **First-request validation.** Client-certificate or authentication state established once and assumed for the connection.
- **Request tunnelling.** A `CONNECT`-like or upgrade path that lets you address the back end directly — [[HTTP-Desync-and-Caching/Request-Tunnelling|Request Tunnelling]].
- **WebSocket upgrade.** How the proxy handles `Upgrade: websocket`, whether it validates `Origin`, and whether the socket bypasses the WAF entirely — which it usually does. Drill: [[Practical-Labs/Lab-WebSocket-Hijacking|Lab: WebSocket Hijacking]].
- **Browser-powered desync**, where the victim's own browser supplies the malformed framing and no proxy is required — [[HTTP-Desync-and-Caching/Browser-Powered-Desync|Browser-Powered Desync]].

### Pass 6 — Transport and TLS posture (~1 h)

Cheap, frequently forgotten, and a legitimate part of the protocol picture: is HSTS present and does it cover subdomains ([[Crypto-and-Configuration/HTTP-Security-Response-Headers/HSTS|HSTS]]), does plain HTTP redirect before or after setting a session cookie, do cookies carry `Secure`, and does any part of the chain accept the request over a downgraded protocol version. [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel|Testing for Credentials Transported over an Encrypted Channel]].

### Pass 7 — Report as architecture, not as bugs (~2 h)

Protocol findings are owned by infrastructure teams who did not write the application, so the report must be written for them. For each finding, state:

- **Which two components disagree**, by name and version.
- **What each believes**, in one sentence each.
- **The exact bytes** that produce the disagreement.
- **Which component should change**, and why that one rather than the other.
- **What else breaks** if it does.

That last item is what makes a protocol report actionable. "Reject requests with both `Content-Length` and `Transfer-Encoding`" is correct, and it may break a legacy client. Say so.

## Deliverables

1. **Chain diagram** — every hop, its software and version, whether it caches, whether it reuses connections, and what it adds, removes or rewrites.
2. **Header trust table** — each hop-relevant header against pass-through / overwritten / trusted-by-origin.
3. **Cache key analysis** — the observed key, the unkeyed inputs that affect the response, and the rule that decides cacheability.
4. **Framing test log** — every ambiguous-framing probe sent, with the observed behaviour, including the negative results. Given how version-dependent this class is, the negative log is genuinely valuable.
5. **Findings report** — using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], each finding naming the two disagreeing components.
6. **Hardening recommendations by component** — grouped by which team owns the change, with the compatibility cost stated.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Chain mapping** | "There is a proxy." | Every hop identified with version and role. | What each hop rewrites, measured with an echo origin. |
| **Header trust** | `Host` tested. | The full forwarded-header set tested at each hop. | Trust boundary stated per header, per hop. |
| **Framing** | One CL.TE payload copied from a write-up. | All three families plus TE obfuscation variants. | HTTP/2 downgrade tested; negatives logged with versions. |
| **Cache** | "Caching is enabled." | Cache key derived experimentally. | Both deception and poisoning tested, with the delimiter table regenerated for this chain. |
| **Safety** | Probes fired at shared infrastructure. | Own chain only. | Blast radius stated before each probe; a rollback plan exists. |
| **Reporting** | Bug list. | Findings with reproductions. | Written for the infrastructure owner: who disagrees, who should change, what it costs. |

## Extensions

- **Swap one component and re-test.** Replace nginx with HAProxy, or the origin with a different framework, and re-run Pass 3. The results will change, and watching them change is the fastest way to internalise that this class is a property of *pairs*, not of products.
- **Add a WAF.** Put a filtering layer in front and measure what it sees. Most WAFs parse the request differently from the origin, which frequently *adds* a disagreement rather than removing one.
- **Build the detections.** Ambiguous framing has a clean log signature; so does a cache key with an entry that no static manifest contains. Take it into [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]].
- **Version-matrix the finding.** Once you have a working disagreement, bisect it across releases of one component. That produces the single most useful artefact for the client: "this is fixed in version X."

## References

- [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling) and [Research: HTTP/2 desync attacks](https://portswigger.net/research/http2)
- [PortSwigger — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning) and [Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) · [RFC 9112 — HTTP/1.1 message syntax and framing](https://www.rfc-editor.org/rfc/rfc9112) · [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111) · [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) — all IETF.
- [RFC 7239 — Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239) (IETF)
- [MDN — Transfer-Encoding](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Transfer-Encoding) · [MDN — X-Forwarded-For](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For)
- [nginx ngx_http_proxy_module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) · [HAProxy documentation](https://docs.haproxy.org/)
- [CWE-444: HTTP Request Smuggling](https://cwe.mitre.org/data/definitions/444.html) · [CWE-524](https://cwe.mitre.org/data/definitions/524.html) · [CWE-113](https://cwe.mitre.org/data/definitions/113.html)

## Related

- [[HTTP-Desync-and-Caching/Readme|HTTP Desync and Caching]] — the module supplying most of this capstone's techniques.
- [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Readme|HTTP Host Header Attacks]] — the module behind Pass 2.
- [[Practical-Labs/Lab-Request-Smuggling-Detection|Lab: Request Smuggling Detection]] — the guided drill to run before Pass 3.
- [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]] — the guided drill for Pass 4, and the source of the only captured results quoted here.
- [[Practical-Labs/Lab-WebSocket-Hijacking|Lab: WebSocket Hijacking]] — the upgrade-protocol drill for Pass 5.
- [[Practical-Labs/Lab-SSRF-and-Cloud-Metadata|Lab: SSRF and Cloud Metadata]] — where routing-based SSRF leads once the proxy forwards for you.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — turning these probes into log rules.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the engagement this capstone supplies the infrastructure phase for.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used here.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
