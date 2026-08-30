# Cache-Control for Sensitive Responses

`Cache-Control` decides whether a response containing one user's private data is written to a disk, a shared proxy or a CDN edge where a different person can later read it — which makes it the least glamorous and most under-reported header in a web assessment.

> [!warning] Authorized use only
> Confirming a caching finding means retrieving another party's cached response. Do it only with two test accounts you have been issued, inside a signed engagement scope. Never fish a shared cache for real users' data to "prove" the issue — one retrieval with your own second account is the whole proof, and anything more is a data breach you caused.

---

## Overview

Caching is not one thing, and a finding that does not say *which* cache is imprecise:

| Cache | Who reads it | The realistic threat |
| --- | --- | --- |
| **Shared cache** — CDN, reverse proxy, corporate proxy | Every user behind it | One user's statement served to another. The highest-severity case. |
| **Browser disk cache** | Anyone with the device or the profile directory | Shared/kiosk machines, a stolen laptop, forensic recovery after logout |
| **Back/forward cache and history** | The next person at the keyboard | "Log out, press Back, see the account page" |
| **Intermediate storage** — WAF logs, proxy debug captures, analytics replay | Operators and anyone who breaches them | Bulk retention of personal data nobody meant to keep |

The header semantics are IETF [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111). The security-relevant directives are few, and one of them is routinely misread.

**`no-cache` does not mean "do not cache".** MDN is explicit: *"Note that `no-cache` does not mean 'don't cache'. `no-cache` allows caches to store a response but requires them to revalidate it before reuse. If the sense of 'don't cache' that you want is actually 'don't store', then `no-store` is the directive to use."* An application that ships `Cache-Control: no-cache` on its account pages has stored them and is relying on revalidation — which does nothing for a laptop that is offline, seized, or examined after the session expired.

---

## How It Works

### The directives that carry security meaning

| Directive | RFC 9111 / MDN definition | Security reading |
| --- | --- | --- |
| `no-store` | "The `no-store` response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request." (§5.2.2.5) | The one that matters. Everything else is a weaker approximation. |
| `no-cache` | "the response can be stored in caches, but the response must be validated with the origin server before each reuse" | Stored on disk. Not a confidentiality control. |
| `private` | "The unqualified `private` response directive indicates that a shared cache MUST NOT store the response (i.e., the response is intended for a single user)." (§5.2.2.7) | Blocks the CDN, permits the browser's disk. Useful *with* `no-store`, not instead of it. |
| `max-age=N` | "the response remains fresh until *N* seconds after the response is generated" | Any positive value on an authenticated response is a finding. |
| `s-maxage=N` | Shared-cache freshness, overriding `max-age` for shared caches | A non-zero value on a personalised response is a shared-cache finding. |
| `must-revalidate` | "the response can be stored in caches and can be reused while fresh. If the response becomes stale, it must be validated with the origin server before reuse." | Freshness control, not a storage control. |
| `must-understand` | "a cache should store the response only if it understands the requirements for caching based on status code" | Paired as `must-understand, no-store` so caches that do not implement it fall back to `no-store`. |

RFC 9111 also states the honest limitation, which belongs in any remediation you write: *"This directive is not a reliable or sufficient mechanism for ensuring privacy. In particular, malicious or compromised caches might not recognize or obey this directive."* The header is a request to well-behaved intermediaries; the architectural fix is not to route private data through a cache that can ignore it.

### Legacy directives

```http
Cache-Control: no-store
Pragma: no-cache
Expires: 0
```

`Pragma` is an HTTP/1.0 request-header relic; as a response header it has no defined meaning in RFC 9111 and is honoured only by ancient intermediaries. `Expires: 0` is superseded by `max-age`. Both are harmless to include and neither is a substitute. If you find an application relying on `Pragma` alone, that is the finding — not the presence of `Pragma` alongside a correct `Cache-Control`.

### `Vary` and the cache key

A shared cache stores a response under a key. By default that key is the method and URL — **not the session cookie**. So a personalised response stored by a shared cache is, by construction, served to whoever asks for the same URL next.

`Vary: Cookie` adds the cookie to the key, which sounds like a fix and is not a reliable one: it hurts hit rates so badly that CDN configurations frequently strip or ignore it, and a request with *no* cookie still matches a stored no-cookie entry. Treat `Vary: Cookie` as a mitigation to note, never as the remediation. `Vary: Authorization` has the same shape.

RFC 9111 §3.5 gives shared caches a specific rule for credentials: *"A shared cache MUST NOT use a cached response to a request with an `Authorization` header field to satisfy any subsequent request unless the response contains a Cache-Control field with a response directive that allows it to be stored by a shared cache."* Note the scope — it protects `Authorization`-bearing requests. **Cookie-authenticated requests get no such protection**, and cookie authentication is what most web applications use. That asymmetry is the root cause of most real caching findings.

### The back/forward cache, and why browser behaviour is versioned here

Historically `Cache-Control: no-store` made a page ineligible for the browser's back/forward cache, so pressing Back after logout produced a fresh request. That is no longer a safe assumption in Chromium. Per Chrome's own documentation, Chrome "is making a change to allow back/forward cache (bfcache) usage for pages using `Cache-Control: no-store` when this is safe to do", with experiments running since **Chrome 116** and rollout completing in 2025. Chrome mitigates it by evicting such pages on cookie or authorisation changes, keeping pages using WebSocket/WebTransport/WebRTC ineligible, and shortening the bfcache timeout to three minutes rather than ten.

Two consequences for testing:

- **Do not state "`no-store` prevents the back button showing the page" as a current fact.** Test it in the engine and version that matters to the client and report what you observed.
- **The reliable control on logout is `Clear-Site-Data`**, not `no-store`. That is the recommendation to give.

---

## Finding It

### Read the header on the responses that carry data

Not `/`. The account page, the API endpoint that returns the user object, the statement PDF, the export, the password-reset page, the MFA setup page showing recovery codes.

```bash
C='session=REPLACE_WITH_YOUR_OWN'
for p in /account /account/settings /api/me /statements/2026-07.pdf /export.csv /mfa/recovery-codes; do
  printf '%-28s ' "$p"
  curl -sS -o /dev/null -D - -m 10 -b "$C" "https://target.example$p" | tr -d '\r' \
    | grep -iE '^(cache-control|pragma|expires|vary|age|x-cache|cf-cache-status|surrogate-control)' \
    | paste -sd'; ' -
done
```

Grade each line:

| Observed on an authenticated response | Verdict |
| --- | --- |
| `no-store` (optionally with `private`) | Correct |
| `no-cache, private` | Stored on disk; weak. Worth reporting on a shared-device threat model. |
| `private, max-age=0, must-revalidate` | Shared cache excluded, browser disk permitted |
| `max-age=<positive>` with no `private` | **Shared-cache finding** — go and prove it |
| `public` on anything personalised | **Shared-cache finding**, high confidence |
| No `Cache-Control` at all | Heuristic caching applies; behaviour depends on the intermediary. Test it. |

Real values from public sites, for calibration of what normal looks like:

```text
github.com/          cache-control: max-age=0, private, must-revalidate
developer.mozilla.org cache-control: public, max-age=3600
www.cloudflare.com/   cache-control: public, max-age=10, s-maxage=10
```

The first is an authenticated-capable page and is correctly marked `private`. The second and third are public content and correctly `public`. The header value should follow the sensitivity of the body — if it does not, that mismatch is the finding.

### Find the cache before you accuse it

Establish that a shared cache exists and is in the path. Indicator headers vary by vendor:

```bash
curl -sS -D - -o /dev/null https://target.example/static/app.js | tr -d '\r' \
  | grep -iE '^(age|x-cache|cf-cache-status|x-served-by|x-varnish|via|server-timing)'
```

`Age:` greater than zero, or `x-cache: HIT`, proves a shared cache is storing responses on this host. Without that evidence, a "cacheable authenticated response" finding is theoretical.

### Prove it with two accounts — the only proof that counts

```bash
# 1. Account A requests the personalised page. Note the identity in the body.
curl -sS -D hdrs-a.txt -b 'session=ACCOUNT_A' https://target.example/account > body-a.html
grep -iE '^(age|x-cache|cf-cache-status):' hdrs-a.txt

# 2. Immediately, account B requests the same URL.
curl -sS -D hdrs-b.txt -b 'session=ACCOUNT_B' https://target.example/account > body-b.html
grep -iE '^(age|x-cache|cf-cache-status):' hdrs-b.txt

# 3. And with no session at all.
curl -sS -D hdrs-n.txt https://target.example/account > body-n.html

# Does B (or an anonymous requester) see A's data?
diff body-a.html body-b.html && echo '[!] IDENTICAL RESPONSE — A data served to B'
grep -o 'ACCOUNT_A_UNIQUE_STRING' body-b.html body-n.html
```

An `x-cache: HIT` on step 2 with A's content in `body-b.html` is a complete, unambiguous finding. Stop there; do not iterate to see whose data else you can pull.

### Check the browser side

`curl` cannot see the browser's disk cache or bfcache. For those:

```text
chrome://net-internals/#httpCache      # look up a URL's cache entry
about:cache                            # Firefox equivalent
```

DevTools → Application → **Back/forward cache** reports whether the current page is bfcache-eligible and, if not, exactly which blocking reason applied — the definitive answer for the "press Back after logout" test in that browser version.

The manual test, which is what the client will actually try:

1. Log in, visit the sensitive page.
2. Log out.
3. Press Back.
4. Does the page render from cache with data intact?

If yes, the finding is real for that engine regardless of what the header says.

### Check the CDN configuration, not only the origin header

The most common shape of this bug is an origin that sends `no-store` and an edge rule that ignores it. Compare the two:

```bash
# Through the edge
curl -sS -D - -o /dev/null https://target.example/account | tr -d '\r' | grep -iE '^(cache-control|age|x-cache)'
# Direct to origin, keeping the Host header (with authorisation to do so)
curl -sS -D - -o /dev/null --resolve target.example:443:ORIGIN_IP https://target.example/account | tr -d '\r' | grep -i '^cache-control'
```

A "cache everything" or "ignore origin cache headers" rule at the edge is itself the vulnerability, and it is a configuration finding rather than a code one.

---

## Exploitation

### Path 1 — shared cache serves one user's page to another

The direct case, needing no trickery: a personalised response marked cacheable, a CDN in front, and a URL that does not vary per user. The first request populates the edge; every subsequent request for that URL is served the first user's data.

```http
GET /account HTTP/1.1
Host: target.example
Cookie: session=ACCOUNT_A
```

```http
HTTP/1.1 200 OK
Content-Type: text/html
Cache-Control: public, max-age=600
Age: 0

… <span class="email">alice@example.com</span> … <span class="balance">£4,182.19</span> …
```

```http
GET /account HTTP/1.1
Host: target.example
Cookie: session=ACCOUNT_B
```

```http
HTTP/1.1 200 OK
Content-Type: text/html
Cache-Control: public, max-age=600
Age: 37
X-Cache: HIT

… <span class="email">alice@example.com</span> … <span class="balance">£4,182.19</span> …
```

Account B, and every anonymous visitor for the next ten minutes, receives Alice's page. Note that the `Set-Cookie` on the original response may also have been stored — a cache that stores a `Set-Cookie` hands out a session.

### Path 2 — deception: making the cache store something it should not

Where the response *is* correctly marked private, an attacker can sometimes get a cache to store it anyway by requesting a URL the cache classifies as a static asset while the origin still serves the personalised page — `/account/settings.css`, `/account/settings;x.js`, `/account/settings%3Fx.css`. That is a whole technique family, developed fully in [[Web-Cache-Deception]]. The header connection is direct: **a response carrying `Cache-Control: no-store` that the cache actually honours is immune**, because there is nothing to store no matter what path confusion is achieved. Cache deception is exploitable precisely when a cache rule overrides the origin's storage directive.

Do not duplicate the delimiter matrix here; run it from that note and come back with the result.

### Path 3 — the shared device

No network attacker required. On a library, kiosk, clinic or hot-desk machine:

- Browse back through history after the previous user leaves.
- Read the disk cache directly from the profile directory.
- Press Back after a logout that only cleared the session server-side.

This is the threat model that makes `no-cache` insufficient and `no-store` necessary, and it is the one clients tend to find most concrete. It applies to any application used on shared hardware — healthcare, education, retail point-of-sale, public sector.

### Path 4 — sensitive data in cached *sub*resources

Teams mark the HTML `no-store` and forget the XHR that fills it. The account page may be uncacheable while `/api/me`, `/api/transactions?page=1` and the generated PDF are not. The JSON is the more valuable artefact, and it is the one that gets missed.

```bash
# Enumerate the XHR endpoints the page calls, then grade each one's Cache-Control.
curl -sS -b "$C" https://target.example/account \
  | grep -oE '"/api/[a-zA-Z0-9/_-]+"' | tr -d '"' | sort -u
```

### Path 5 — logout that does not clear anything

Server-side session invalidation with no client-side clearing leaves the previously rendered pages in the browser's cache and history. Combined with Chromium's evolving bfcache behaviour, the "log out and press Back" test is worth running on every engagement; it takes ten seconds and it fails more often than people expect. See [[Logout-and-Session-Timeout-Testing]].

---

## Impact

| Scenario | What is disclosed | Typical severity |
| --- | --- | --- |
| Shared cache stores an authenticated HTML page keyed only by URL | Another user's personal data to every subsequent visitor | High to critical |
| Shared cache stores a response containing `Set-Cookie` | Session handed to the next requester — direct account takeover | Critical |
| Shared cache stores an authenticated JSON API response | Same disclosure, usually a richer payload | High |
| Cache-deception path confusion against a cacheable private page | Targeted disclosure of a chosen victim's page | High |
| Browser disk cache retains statements/exports on a shared machine | Data exposure to the next person at the device | Medium |
| Back button after logout renders the account page | Session-adjacent data exposure on shared hardware | Medium |
| `no-cache` used where `no-store` is required | Same as above; the control does not do what the team believes | Medium |
| Recovery codes / API keys rendered into a cacheable page | Long-lived credential disclosure | High |
| Missing `no-store` on a public, non-personalised page | Nothing | Informational |

Severity is driven by **which cache stores it and what the body contains**. A `max-age=600` on an anonymous marketing page is correct engineering; the identical directive on `/account` is a critical finding.

---

## Detection

- **Alert on `Set-Cookie` in a cacheable response.** A response carrying both `Set-Cookie` and a positive `max-age` without `private`/`no-store` is a critical misconfiguration and it is trivially detectable at the edge. Make it a hard block, not just an alert.
- **Alert on a cache HIT for an authenticated route.** Any `x-cache: HIT` or non-zero `Age` on a path in the authenticated route list is either a misconfiguration or an attack in progress.
- **Assert cache headers in CI per route class.** Authenticated routes must emit `no-store`; static assets must emit a long `max-age` with an immutable fingerprinted URL. Fail the build on a route that is in neither state — the ambiguous middle is where the bugs live.
- **Diff origin against edge on every deploy.** The origin sending `no-store` proves nothing if an edge rule overrides it. Compare the two views of the same URL as a scheduled check.
- **Watch for `Vary` being stripped.** CDN configurations remove `Vary` to improve hit rates. A route that relied on `Vary: Cookie` becomes exploitable the moment that happens, with no application change and no deployment.
- **Log requests to sensitive URLs bearing static-looking suffixes** — `/account/settings.css`, `…;x.js`, `…%2fx.css`. Nothing legitimate generates those; they are cache-deception probes. Pair with [[Fetch-Metadata-Headers]] rejection logging.
- **Review what the page renders at all.** The most durable defence is that a cached account page contains nothing worth stealing: API keys and recovery codes behind a deliberate reveal over a `no-store` XHR rather than baked into the HTML.

---

## Remediation

1. **Send `Cache-Control: no-store` on every authenticated or personalised response**, from one place in middleware — not per handler. `private` alongside it costs nothing and covers intermediaries that implement one and not the other.

```php
<?php
// One place, applied to every authenticated response.
function send_no_store_headers(): void {
    header('Cache-Control: no-store, private');
    header('Pragma: no-cache');    // HTTP/1.0 intermediaries only; not a substitute
    header('Expires: 0');
}

if (current_user() !== null) {
    send_no_store_headers();
}
```

```nginx
location /account/ {
    add_header Cache-Control "no-store, private" always;
    add_header Vary "Cookie" always;
    # Any add_header here discards every add_header inherited from the parent
    # block, so repeat the whole security header set inside this location.
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
}
```

2. **Classify every route explicitly as public-cacheable or private-uncacheable.** There is no safe default for the middle. A route nobody has classified is the one that gets cached.
3. **Configure the CDN to honour origin storage directives.** Never enable "cache everything" or "ignore origin cache-control" on a hostname that also serves authenticated content. If marketing needs aggressive edge caching, put it on a separate hostname with no session cookies.
4. **Never allow a shared cache to store a response containing `Set-Cookie`.** Enforce it at the edge as an unconditional rule, independent of path.
5. **Use `Clear-Site-Data` on logout.** This is the control that actually clears the client, and unlike `no-store` it is not subject to changing bfcache heuristics. It is a secure-context-only header and every directive must be a quoted string:

```http
HTTP/1.1 302 Found
Location: /login
Clear-Site-Data: "cache", "cookies", "storage", "executionContexts"
Cache-Control: no-store
```

`"executionContexts"` reloads the browsing contexts for the origin, which is what removes the rendered page from view. See [[Logout-and-Session-Timeout-Testing]].

6. **Do not rely on `Vary: Cookie` as the fix.** Note it as defence in depth; the fix is `no-store` plus a correctly configured cache.
7. **Keep secrets out of cacheable bodies.** Recovery codes, API keys and full account numbers should require an explicit reveal action served over a `no-store` XHR, so even a wrongly cached page discloses little.
8. **Test the back button as an acceptance criterion.** "Log in, log out, press Back" belongs in the release checklist alongside the automated header assertion, because browser behaviour changes underneath the header.
9. **Do not route private data through a cache you do not control.** RFC 9111's own caveat — a compromised or non-conforming cache may ignore every directive — is the architectural argument for keeping authenticated traffic off a shared edge entirely where the data warrants it.

---

## References

- [IETF RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [MDN — Cache-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)
- [MDN — HTTP caching (guide)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Caching)
- [MDN — Clear-Site-Data](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data)
- [MDN — Vary](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Vary)
- [Chrome for Developers — bfcache and Cache-Control: no-store](https://developer.chrome.com/docs/web-platform/bfcache-ccns)
- [CWE-524 — Use of Cache Containing Sensitive Information](https://cwe.mitre.org/data/definitions/524.html)
- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the sub-module hub that indexes every header note.
- [[Web-Cache-Deception]] — making a cache store a private response it was told not to; the attack this header defeats when honoured.
- [[Web-Cache-Poisoning]] — the mirror-image attack, writing hostile content into a cache.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — cache-key disagreement, the same root cause as a bad `Vary`.
- [[Logout-and-Session-Timeout-Testing]] — the back-button test and `Clear-Site-Data` on logout.
- [[Session-Management-Vulnerabilities]] — what a cached `Set-Cookie` becomes.
- [[Personally-Identifiable-Information-(PII)]] — grading the data a cached page discloses.
- [[Fetch-Metadata-Headers]] — logging the probe requests that precede a deception attempt.
- [[HSTS]] — the other header whose absence is only exploitable from a specific position.
- [[Analyse-HTTP-Response-Security-Headers]] — enumerating cache headers across authenticated routes.
