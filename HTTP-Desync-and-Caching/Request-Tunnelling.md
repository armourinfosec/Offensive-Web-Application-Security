# Request Tunnelling

Request tunnelling is the desync variant you fall back to when the front-end refuses to share a back-end connection between clients: you cannot prepend bytes onto a victim's request, but you can still make one request elicit two responses and hide the second one from the front-end entirely.

> [!warning] Authorised use only
> Tunnelling probes are byte-for-byte indistinguishable from classic smuggling probes *until you have proven the connection is not shared* — so every probe carries the risk of desynchronising a socket other users are on. Run these only against systems you own or that are explicitly named in a signed authorisation covering HTTP desync testing. Never probe production "just to check".

---

## Overview

Classic [[HTTP-Request-Smuggling]] has a hidden prerequisite: the front-end must **pool and reuse** its back-end connections across different clients. That is what makes "prepend my bytes onto the next person's request" possible — the next request on the socket has to belong to somebody else. Plenty of deployments do not work that way. A front-end may open a **fresh back-end connection per client connection**, **partition the pool by source IP**, or **never reuse** connections at all. In each case the classic attack model collapses: there is no victim on the other end of your poisoned socket.

James Kettle's *HTTP/2: The Sequel is Always Worse* research named the technique that survives this: **request tunnelling**. The desync still happens — the back-end still parses your single message as two requests and emits two responses. What changes is who benefits. Instead of poisoning a stranger's traffic, you use the second, "tunnelled" request as a private channel that never passes through the front-end's routing, rewriting, or filtering logic. Path allowlists, WAF rules, edge authentication, header stripping: none of it is applied, because the front-end never saw a second request at all.

Tunnelling is therefore a **front-end bypass primitive**, not a user-compromise primitive.

---

## How tunnelling differs from smuggling

| | Classic request smuggling | Request tunnelling |
| --- | --- | --- |
| Requires shared back-end connection | Yes — the whole attack | No |
| Who is affected | Other users of the socket | Only the attacker |
| Attack model | Prepend a prefix onto the *next* request | Elicit a *second* response to your own request |
| Persistence | Poison persists until consumed | One request, one shot |
| Primary payoff | Session hijack, response-queue poisoning, stored XSS on shared cache | Bypass front-end validation, reach internal-only routes, leak front-end-injected headers |
| Blast radius | Potentially every user on the connection pool | Usually just your own socket |
| Detection signal | Corrupted follow-up request, timing delay | Two responses to one request |

**Establish which model you are in before you escalate.** If the connection is genuinely not shared, tunnelling findings are still real and reportable — but the risk rating and the exploitation write-up are completely different from a smuggling finding.

---

## Mechanism

Any standard desync primitive creates the tunnel; the difference is purely in what you do with it. The cleanest demonstration uses an HTTP/2 front-end that downgrades to HTTP/1.1, because HTTP/2 gives an unambiguous confirmation signal (see [[HTTP-2-Desync-Attacks]] for downgrade mechanics).

Send an HTTP/2 request that smuggles a `transfer-encoding` header through the downgrade, with a body whose terminating chunk sits before a complete second request:

```http
:method POST
:path /
:authority vulnerable-website.com
:scheme https
transfer-encoding chunked

0

GET /tunnelled HTTP/1.1
Host: vulnerable-website.com
X: x
```

After the downgrade the back-end receives this on the wire:

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Transfer-Encoding: chunked

0

GET /tunnelled HTTP/1.1
Host: vulnerable-website.com
X: x

```

The `0\r\n\r\n` terminates the chunked body, so the back-end considers the `POST /` complete, then reads `GET /tunnelled` as a brand-new request on the same connection and answers both. Two responses now sit on the front-end's socket. What happens next depends entirely on how the front-end reads that socket — that is the split between non-blind and blind tunnelling.

---

## Non-blind request tunnelling

Some front-ends read **everything currently available** on the back-end socket and relay it. Both responses come back, and over HTTP/2 the result is unmistakable:

```http
HTTP/2 200 OK
content-type: text/html
content-length: 2761

<!DOCTYPE html>
<html>
  ... normal homepage ...
</html>
HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 138

<h1>Tunnelled</h1>
<p>This is the response to the second, hidden request.</p>
```

HTTP/2 has no `keep-alive` pipelining and no textual status lines in message bodies. As PortSwigger's Web Security Academy puts it, if you receive an HTTP/2 response with what appears to be an HTTP/1 response in the body, you can be confident you have tunnelled a second request. There is no benign explanation for that byte pattern, which makes it far stronger confirmation than the timing deltas used in [[Detecting-Request-Smuggling]]. You can now read the response to a path the front-end would have blocked, rejected, or rewritten.

---

## Blind request tunnelling

Other front-ends read exactly `Content-Length` bytes of the response and stop. The first response is forwarded; the tunnelled response stays on the socket and is discarded. You have desynced the back-end but cannot see the result — a **blind** tunnelling vulnerability. Two ways forward.

### 1. Detect with an invalid smuggled request

For pure detection, smuggle deliberately malformed bytes rather than a valid request. A back-end that receives garbage typically responds `400` and **closes the connection**, and that teardown is observable from the front side even when the response body is not. The research notes this explicitly: smuggling an invalid request is better for detection purposes precisely because it kills the back-end connection.

### 2. Read the tunnelled response with a `HEAD` over-read

Responses to `HEAD` requests carry a `Content-Length` header describing the body the response *would* have had, but contain no body at all. If the front-end trusts that header and tries to read that many bytes off the socket, it **over-reads** — and the bytes it scoops up are the beginning of the tunnelled response. The Web Security Academy demonstrates the injection directly inside a header value:

```http
:method HEAD
:path /example
:authority vulnerable-website.com
foo bar\r\n\r\nGET /tunnelled HTTP/1.1\r\nHost: vulnerable-website.com\r\nX: x
```

and the resulting response:

```http
:status 200
content-type text/html
content-length 131

HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 4286
<!DOCTYPE html>
<h1>Tunnelled</h1>
<p>This is a tunnelled respo
```

Read that carefully. The `content-length 131` belongs to the response to `HEAD /example` — a page that is 131 bytes long when fetched with `GET`. Because `HEAD` returns no body, the front-end reads 131 bytes of whatever came next: the top of the tunnelled response. Exactly 131 bytes and no more, hence the truncated `respo`.

Practical consequences:

- **The read window is fixed by the `HEAD` target.** Pick a path whose `GET` response is large to see more; small if you only need the status line.
- **The window starts at the tunnelled response's status line**, so a chunk of the budget is spent on its headers.
- **Iterate.** Vary the `HEAD` path to slide the window and reassemble the tunnelled response across several requests.

---

## Leaking front-end-injected headers

The most valuable non-obvious use of tunnelling has nothing to do with reaching hidden paths. Front-ends routinely **add** headers on the way to the back-end: `X-Forwarded-For`, `X-Real-IP`, client-certificate subject headers, an internal auth token minted after edge SSO, a "this request passed the WAF" marker. Those headers are invisible from outside, and knowing the exact header name a front-end uses for trusted internal identity is often the pivot into an authentication bypass.

Tunnelling can dump them by creating a disagreement about **where the body starts**. Inject `\r\n` sequences into an HTTP/2 header value so the downgraded request terminates its own header block early — while the front-end, which appends its headers at the end of the header block it thinks exists, writes them into what the back-end now considers the body:

```http
:method POST
:path /comment
:authority vulnerable-website.com
content-type application/x-www-form-urlencoded
foo bar\r\nContent-Length: 200\r\n\r\ncomment=
x=1
```

Downgraded, the back-end sees something like:

```http
POST /comment HTTP/1.1
Host: vulnerable-website.com
Content-Type: application/x-www-form-urlencoded
Foo: bar
Content-Length: 200

comment=
X-Forwarded-For: 203.0.113.9
X-Real-IP: 203.0.113.9
X-Edge-Auth: eyJhbGciOiJIUzI1NiIs...
Cookie: session=...

x=1
```

The back-end reads 200 bytes of body and parses it as a form submission, so `comment` is assigned the front-end's own injected headers. Post the comment, view the page, and the internal headers are reflected back as ordinary page content. `Content-Length: 200` is a tuning parameter — too low truncates the header dump, too high hangs the request waiting for bytes that never arrive. This works where ordinary header injection would be blocked, because the injection happens at the HTTP/2-to-HTTP/1.1 translation boundary, not in the application.

---

## Cache poisoning via tunnelling

Tunnelling has one path back to affecting other users, which is why it should not be dismissed as a self-only bug. If the front-end returns a **mixed response** — headers from one endpoint, body from another — and that response is cacheable, the cache stores the mixture and serves it to everyone.

The classic shape: the tunnelled response is a JSON API endpoint that reflects input without HTML-encoding it. On its own it is harmless, served as `application/json`. Tunnel it into the body of a response whose headers say `Content-Type: text/html`, get that combination cached, and the reflected payload becomes stored XSS for every subsequent visitor. See [[Web-Cache-Poisoning]] for establishing cacheability and key structure first. The prerequisites are narrow — HTTP/2 downgrading, a usable `HEAD` over-read, and a cache — but where they line up the impact jumps from information disclosure to stored XSS on a shared cache.

---

## Impact

| Outcome | Requires | Typical severity |
| --- | --- | --- |
| Reach paths the front-end blocks (admin panels, internal APIs, management endpoints) | Non-blind tunnel, or blind + `HEAD` over-read | High |
| Bypass front-end WAF / input filtering entirely | Any tunnel | Medium–High, depends what sits behind |
| Bypass edge authentication or path-based access control | Tunnel plus an unauthenticated back-end route | High–Critical |
| Leak front-end-injected internal headers (auth tokens, trust markers) | Header-injection tunnel plus a reflecting endpoint | Medium–High; often the pivot to auth bypass |
| Stored XSS via poisoned mixed response | Tunnel + `HEAD` + a cache | Critical |
| Back-end connection teardown / pool churn | Invalid smuggled request | Availability risk — keep probe volume low |

---

## Detection

> [!important] Establish the connection model first
> Before you conclude "tunnelling, not smuggling", prove it. Send a normal request, then a second one, and check for front-end-injected correlation IDs or `Connection` behaviour that indicates reuse. If you cannot prove the connection is unshared, treat every probe as a live smuggling probe with third-party impact and act accordingly.

1. **Baseline.** Record status, `Content-Length`, and latency for a clean request to the target path. Everything below is a comparison against this.
2. **Confirm the downgrade.** Check whether the site speaks HTTP/2 to you but HTTP/1.1 to its back-end — `Connection`/`Keep-Alive` headers surfacing in an HTTP/2 response, or an HTTP/1.1-only reason phrase, are the giveaways. Prerequisite work for [[HTTP-2-Desync-Attacks]].
3. **Non-blind probe.** Send the `transfer-encoding`-injected request above with a valid smuggled `GET`. An HTTP/1 status line inside the HTTP/2 response body is a confirmed non-blind tunnel — stop, capture evidence, and write it up before escalating.
4. **Blind probe with an invalid request.** If nothing appears, smuggle malformed bytes and watch for the back-end connection dropping (a `502`, an abrupt reset, or the next request failing). Teardown correlated with your payload and absent from the baseline is a positive.
5. **`HEAD` over-read.** Retarget the outer request at `HEAD` on a path with a known, reasonably large `GET` body. Content in the response that does not belong to that path is the tunnelled response.
6. **Header leak.** If a store-and-reflect endpoint exists (comment field, profile bio, search echo), run the `\r\n`-injected `Content-Length` payload and read the reflected value.
7. **Tooling.** Burp Suite's **HTTP Request Smuggler** extension gained tunnelling-aware detection alongside the original research, including the `HEAD`-based and invalid-request methods. Disable automatic `Content-Length` recalculation and header normalisation in Repeater first — they destroy every payload on this page. See [[Request-Smuggling-Tooling]].

```bash
# Local tool availability, verified on this machine:
command -v curl openssl nc python3   # all four present
command -v burpsuite                 # NOT installed
# All Burp menu paths and extension behaviour above are therefore quoted from
# PortSwigger's published documentation, not from local tool output.
```

> [!note] Why `curl` is a poor tool here
> `curl` will not emit a malformed `Transfer-Encoding` header, will not let you inject raw `\r\n` into an HTTP/2 header value, and recalculates framing headers for you. `openssl s_client -connect host:443 -alpn http/1.1` gets you raw HTTP/1.1 control; HTTP/2 frame-level control realistically needs Burp or a scripted h2 client that permits invalid header values.

### Defensive detection

- Alert on requests where a header **value** contains `\r` or `\n` after protocol translation — this should never happen, and it is the header-leak signature.
- Alert on back-end responses that begin with an HTTP status line while the connection is mid-body — the tunnelled-response signature.
- Watch for `HEAD` requests with anomalous header values, and for spikes in back-end connection resets from one source.
- Instrument the front-end to count requests forwarded versus responses received per back-end connection; any divergence is a desync.

---

## Remediation

Tunnelling is a **parser-differential** bug, so blocklisting payloads does not fix it. Fix the disagreement.

1. **Speak HTTP/2 end to end.** Nearly all of these bugs live at the HTTP/2-to-HTTP/1.1 downgrade point; removing the downgrade removes the class. Highest-value change available.
2. **Validate before downgrading.** If you must downgrade, the front-end must *reject* — not sanitise — any HTTP/2 request whose header names or values contain `\r`, `\n`, or a null byte, and any request carrying `transfer-encoding`, `connection`, `keep-alive`, `upgrade`, or `proxy-connection`. RFC 9113 §8.2.1 already forbids these; enforce it rather than assuming clients comply.
3. **Recompute framing, never trust it.** Derive the downgraded `Content-Length` from the HTTP/2 DATA frames actually received, not from a client-supplied header value.
4. **Read responses by framing, not by trust.** A front-end that reads `Content-Length` bytes from a `HEAD` response *is* the over-read bug. `HEAD` responses have no body; the front-end must not read past the header block.
5. **Close the connection on any framing error.** Tear down rather than recover — half-parsed state is what turns a parse error into a tunnel.
6. **Strip before you inject.** A front-end adding `X-Forwarded-For` or an internal auth header must unconditionally strip any client-supplied header of the same name, and must add it where client-controlled `\r\n` cannot relocate it into the body.
7. **Use battle-tested proxy software and keep it patched.** These bugs are vendor-pair specific; record the exact front-end and back-end product and version in the report, because that pairing *is* the finding.

---

## References

- [PortSwigger Web Security Academy — Request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling)
- [PortSwigger Research — HTTP/2: The Sequel is Always Worse (James Kettle)](https://portswigger.net/research/http2)
- [PortSwigger Web Security Academy — Advanced request smuggling](https://portswigger.net/web-security/request-smuggling/advanced)
- [RFC 9113 — HTTP/2, §8.2.1 field validity](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.1)
- [RFC 9110 — HTTP semantics, §9.3.2 `HEAD`](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.2)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')](https://cwe.mitre.org/data/definitions/444.html)

---

## Related

- [[HTTP-Request-Smuggling]] — the parent desync class and the shared framing theory behind every technique here.
- [[HTTP-2-Desync-Attacks]] — the HTTP/2-to-HTTP/1.1 downgrade mechanics that create most tunnelling opportunities.
- [[Detecting-Request-Smuggling]] — timing and differential detection, and why tunnelling needs different signals.
- [[Exploiting-Request-Smuggling]] — what a shared connection buys you, for contrast with the tunnelling model.
- [[Browser-Powered-Desync]] — the other "no shared back-end connection needed" branch of the family.
- [[Request-Smuggling-Tooling]] — Burp Repeater configuration and the HTTP Request Smuggler extension.
- [[Web-Cache-Poisoning]] — how a mixed tunnelled response becomes a stored attack against every visitor.
- [[HTTP-Host-Header-Attacks]] — the sibling parser-differential family that shares this root cause.
- [[Routing-Based-SSRF]] — the other way a front-end can be talked into reaching somewhere it should not.
