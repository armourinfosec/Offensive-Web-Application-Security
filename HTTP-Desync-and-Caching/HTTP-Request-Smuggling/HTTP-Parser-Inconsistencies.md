# HTTP Parser Inconsistencies

Rafael da Costa Santos's research generalises the desync idea one step further than message framing: instead of two hops disagreeing about where a request ends, these techniques exploit two hops disagreeing about what a **path**, a **header name**, or a **request line** actually means, to bypass access controls, reach internal services, and poison caches.

> [!warning] Authorised use only
> Several of these techniques reach internal-only endpoints (SSRF) or bypass access-control rules. Run them only against systems you own or hold explicit written authorisation to test.

---

## Overview

Every technique here follows the same shape as classic request smuggling — a front-end parser and a back-end parser read the same bytes and reach different conclusions — but the disagreement is about **parsing rules**, not framing headers. Rafael da Costa Santos's *Exploiting HTTP Parsers Inconsistencies* (Hashnode, published in stages December 2021–April 2022) documents four families: pathname-trimming differences that bypass Nginx access-control blocks, HTTP header line-folding that defeats a WAF's inspection while the application still parses the folded value, invalid-pathname acceptance that turns a same-origin reverse-proxy pattern into SSRF, and a duplicate/obfuscated `Host` header trick that poisons a cache backed by AWS S3.

These are narrower, more surgical bugs than the [[HTTP-Request-Smuggling|CL.TE/TE.CL family]] — no chunked encoding, no `Content-Length`, sometimes not even two HTTP hops in the classic sense. What they share with the rest of this module is the root cause named in the parent hub: **an ambiguity two implementations resolve differently is the entire attack surface.**

---

## 1. Pathname-trim inconsistencies bypass Nginx access control

Application frameworks strip "whitespace-like" bytes from a URL path with a language-specific `trim()`/`strip()` implementation. Nginx, written in C, normalises a different and generally *smaller* set of bytes. Feed a byte that Nginx treats as ordinary but the backend treats as trimmable, and the two disagree about what path was requested.

Given an exact-match deny rule:

```nginx
location = /admin {
    deny all;
}
```

Nginx sees `/admin\xA0` as a distinct path (not matching `= /admin`) and proxies it through; the backend trims the trailing byte and dispatches the `/admin` handler anyway.

| Backend | Bytes it silently strips | Confirmed against Nginx |
| --- | --- | --- |
| Node.js (Express) | `\x09`, `\xA0`, `\x0C` | 1.22.0 / 1.21.6: `\xA0` only. 1.20.2 / 1.18.0 / 1.16.1: `\xA0`, `\x09`, `\x0C` |
| Flask | `\x85`, `\xA0`, `\x1F`, `\x1E`, `\x1D`, `\x1C`, `\x0C`, `\x0B`, `\x09` | 1.22.0 / 1.21.6: `\x85`, `\xA0`. Older three: add `\x1F`–`\x1C`, `\x0C`, `\x0B` |
| Spring Boot | `\x09`, `;` | 1.22.0 / 1.21.6: `;`. Older three: `\x09`, `;` |

The cross-language root cause is explicit in the write-up: Python's `strip()` removes `\x85`, JavaScript's `trim()` does not — different languages' "whitespace" definitions simply disagree, and each disagreement is a candidate bypass byte.

**A distinct PHP-FPM variant needs no trim at all.** Given

```nginx
location = /admin.php { deny all; }
location ~ \.php$      { fastcgi_pass backend; }
```

PHP-FPM resolves only the *first* `.php` path component and discards everything after the next slash. Requesting the blocked file with a second, real PHP file appended —

```http
GET /admin.php/index.php HTTP/1.1
```

— evades the exact-match deny (Nginx sees `/admin.php/index.php`, which the regex location routes to FastCGI) while PHP dispatches `/admin.php`. The author notes this variant requires the appended file (`index.php` in the example) to actually exist on the server.

**Fix**: replace exact-match locations with a regex that also denies prefixed variants, e.g. `location ~* ^/admin { deny all; }`.

---

## 2. AWS WAF bypass via header line folding

HTTP/1.1 obsolete line folding lets a header value continue on a following line that begins with a tab or space. A WAF and the application it protects can disagree about which line is the header *name* and which is its *value*.

Given a WAF rule blocking a SQLi signature (`' or '1'='1' --`) when it appears in the `X-Query` header:

```http
GET / HTTP/1.1
Host: target.com
X-Query: value
	' or '1'='1' --
Connection: close

```

The WAF treats the folded continuation line as the start of a *new header*, so no header named `X-Query` contains the SQLi string and the rule does not fire. Node.js and Flask instead fold the continuation line back into the **value** of `X-Query`, so the application receives the full payload. The technique was confirmed against AWS WAF and fixed by AWS in 2022; test for it with a harmless echo handler that dumps `req.headers` before trying it against a real filter rule.

---

## 3. SSRF via invalid-pathname acceptance

A conformant request-target begins with `/` or is an absolute URL. Several frameworks silently accept a request-target that starts with neither. Chained with server-side code that concatenates a base URL (missing its trailing slash) with the client's path, this becomes SSRF.

**Flask** accepts `GET @/ HTTP/1.1`, and near-arbitrary ASCII after the `@`. Against proxy code shaped like:

```python
SITE_NAME = 'https://google.com'   # no trailing slash
return requests.get(SITE_NAME + request.full_path)
```

sending `GET @evildomain.com/ HTTP/1.1` produces `https://google.com@evildomain.com/` — `google.com` is parsed as HTTP userinfo, and `requests` fetches `evildomain.com`. The write-up demonstrates pulling EC2 instance metadata this way.

**Spring Boot** accepts the matrix-parameter delimiter `;` before the first slash: `GET ;1337/api/v1/me HTTP/1.1`. Server code rebuilding an outbound URL from `HttpServletRequest.getRequestURI()` concatenated onto a base is exploitable the same way, and `@` can follow the semicolon (`GET ;@evil.com/url HTTP/1.1`) for the same userinfo trick. This is the same matrix-parameter parsing quirk behind known Spring authentication- and ACL-bypass issues.

**PHP's built-in development server** accepts `*` before the first slash and then almost any ASCII, but rejects a literal `.`, which blocks straightforward IP literals. The write-up works around this with dotless hex IP encoding (author's `ip-encoder.py`) to reach the cloud metadata address:

```http
GET *@0xa9fea9fe/ HTTP/1.1
```

against code shaped like `$proxy_site = "http://ifconfig.me" . $_SERVER['REQUEST_URI'];`. This variant is explicitly presented as a case study rather than a production concern, since it requires the vulnerable code to sit in `index.php` and the built-in server to be reachable directly.

**Mitigation common to all three**: always concatenate against a base URL that already ends in `/`, and put a reverse proxy in front of any framework exposed directly, so the proxy's own request-line validation runs first.

---

## 4. Desync-driven cache poisoning of an AWS S3 origin

S3 routes on the `Host` header rather than the connected domain name, so any request whose `Host` matches a bucket name is served that bucket's content regardless of which hostname the client actually connected to. Two independent S3 parsing behaviours make that exploitable through a cache:

1. **Duplicate `Host` headers** — S3 honours only the *first* occurrence.
2. **Ignored header-name bytes** — `\x1F`, `\x1D`, `\x0C`, `\x1E`, `\x1C`, `\x0B` are stripped from a header *name* before S3 matches it.

Combine them:

```http
GET / HTTP/1.1
[0x1D]Host: evilbucket.example
Host: victimbucket.example
Connection: close

```

The cache in front of S3 does not recognise `\x1DHost` as a `Host` header at all — it treats the request as carrying a single, ordinary `Host: victimbucket.example` and keys the cache entry on that. S3 strips the `\x1D` prefix, sees **two** `Host` headers, and — honouring the first — serves content from `evilbucket.example`. The attacker's bucket content is written into the cache under the victim bucket's key: full page poisoning with attacker-controlled content, demonstrated against an outdated Varnish deployment (the write-up states current Varnish releases are not affected).

---

## Impact

| Technique | Primitive | Typical severity |
| --- | --- | --- |
| Pathname-trim ACL bypass | Reach an Nginx-blocked path | High |
| PHP-FPM `.php` component confusion | Reach a blocked PHP script | High |
| Header line-folding WAF bypass | Deliver a payload the WAF was meant to catch (SQLi, XSS, …) | High → Critical (severity of the underlying payload) |
| Invalid-pathname SSRF (Flask/Spring/PHP) | Cloud metadata / internal service access | Critical |
| S3 cache poisoning via duplicate `Host` | Arbitrary content served under a victim's cache key | Critical |

---

## Detection

- Fuzz path suffixes with the byte set in the trim table above against any Nginx exact-match `location` block you can identify from response headers or error pages.
- Send a folded header carrying an otherwise-innocuous marker and check whether the application (not just the WAF) receives it in the header's value — an echo endpoint is the cleanest test.
- Probe reverse-proxy code for invalid-pathname acceptance by sending a request-target beginning with `@`, `;`, or `*` and observing whether it still routes (`200`/`404` rather than a request-line-rejecting `400`).
- Apply the [[Web-Cache-Poisoning]] cache-buster methodology to any S3-backed origin, testing duplicate and control-byte-prefixed `Host` headers specifically.

## Remediation

- Prefer regex `location` blocks (`~* ^/admin`) over exact-match `=` blocks so a trimmed or padded variant of a blocked path is still denied.
- Reject, rather than fold, obsolete line-folded headers at the first hop — RFC 9112 §5.2 already deprecates it.
- Never build an outbound request-target by concatenating a base URL and a client-controlled path; validate the request-target's leading character against the RFC 9112 grammar (`/` or an absolute URI) before proxying.
- Reject duplicate `Host` headers and headers whose name contains a control byte, at the cache/CDN layer specifically — S3's own leniency here is documented behaviour, so the compensating control has to sit in front of it.

---

## References

- [Rafael da Costa Santos — Exploiting HTTP Parsers Inconsistencies](https://rafa.hashnode.dev/exploiting-http-parsers-inconsistencies)
- [PortSwigger — Top 10 web hacking techniques of 2023](https://portswigger.net/research/top-10-web-hacking-techniques-of-2023)
- [RFC 9112 — HTTP/1.1 message syntax and framing (§5.2 obsolete line folding, §3 request line)](https://www.rfc-editor.org/rfc/rfc9112)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)

## Related

- [[HTTP-Request-Smuggling]] — the framing-level version of the same "two parsers disagree" root cause.
- [[Web-Cache-Poisoning]] — the general cache-buster and unkeyed-input methodology the S3 technique instantiates.
- [[Server-Side-Request-Forgery]] — the destination of the invalid-pathname SSRF techniques.
- [[SSRF-Filter-Bypass]] — the broader catalogue of URL-parser confusion tricks this module's SSRF findings belong to.
- [[HTTP-Host-Header-Attacks]] — sibling technique family exploiting `Host` header ambiguity directly.
- [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Readme|HTTP Request Smuggling]] — section hub.
