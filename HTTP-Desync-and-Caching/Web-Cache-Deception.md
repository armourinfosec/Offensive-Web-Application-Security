# Web Cache Deception

Web cache deception tricks a shared cache into storing a victim's **authenticated, private** response under a URL the attacker can then request for themselves — a read primitive, not a write primitive.

> [!warning] Authorized use only
> A successful deception attack writes a real user's private data — account details, API keys, CSRF tokens, sometimes session material — into a shared cache where anyone can fetch it. That is a live data breach the moment it works, and it persists for the full `max-age` of the entry. Test only against systems you own or have explicit written authorization to assess, use **your own second account** as the "victim" rather than a real user, and arrange a cache purge before you begin. Never leave a poisoned static entry behind.

---

## Overview

### Deception is not poisoning

These two are constantly confused because they share a cause (cache and origin disagreeing about a request) and a venue (a shared cache). They are opposites in direction:

| | [[Web-Cache-Poisoning]] | **Web cache deception** |
| --- | --- | --- |
| **Direction** | **Write.** Attacker puts hostile content *into* the cache. | **Read.** Attacker pulls a victim's private content *out of* the cache. |
| **Discrepancy exploited** | Cache **key** vs. origin **behaviour** — an unkeyed input influences the response. | Cache **storage rules** vs. origin **path parsing** — the two disagree about what the URL *is*. |
| **Who sends the decisive request** | The attacker. | The **victim**, coerced into visiting a crafted URL. |
| **Who is harmed** | Every subsequent visitor. | The victim whose response was stored. |
| **Attacker's payload** | Script, redirect, hijacked resource URL. | None. The "payload" is just a path suffix. |
| **Result** | Stored XSS, defacement, redirect, outage. | Disclosure of PII, tokens, account data. |
| **Root cause** | Unkeyed inputs, cache-key flaws. | Path confusion, delimiter and normalisation discrepancies. |

A mnemonic: **poisoning changes what others see; deception lets you see what others got.**

The technique was introduced by Omer Gil at Black Hat USA 2017 and demonstrated against PayPal; it placed second in PortSwigger's Top 10 Web Hacking Techniques of 2017. Martin Doyhenard's 2024 PortSwigger research *Gotta cache 'em all* systematised the modern path-confusion variants across mainstream CDNs and frameworks.

### The mechanism

```text
1. Attacker crafts   https://target.com/my-account/wcd.css
2. Victim (logged in) is coerced into visiting it
3. Origin ignores the "/wcd.css" suffix, returns the VICTIM'S account page
4. Cache sees a ".css" URL, applies its static-file rule, STORES the response
5. Attacker requests the same URL, unauthenticated — and is served the victim's page
```

Steps 3 and 4 are the two halves of the discrepancy: step 3 is a property of the **origin's routing**, step 4 of the **cache's rules**. Neither is a bug alone. Together they are a disclosure vulnerability.

Note what is *not* required: no XSS, no injection, no unkeyed header, no malformed bytes. The attacker's entire capability is appending characters to a path.

---

## Why caches store the wrong thing

Caches decide *whether* to store using rules that are cheaper and dumber than reading `Cache-Control`:

| Rule family | What the cache matches on | Attacker's move |
| --- | --- | --- |
| **Static extension caching** | Path suffix: `.css`, `.js`, `.ico`, `.png`, `.jpg`, `.svg`, `.woff`, `.exe`, `.pdf` | Append the extension to a dynamic endpoint |
| **Static directory caching** | Path prefix: `/static/`, `/assets/`, `/scripts/`, `/images/` | Make a dynamic path *normalise into* a static directory |
| **File name caching** | Exact names: `robots.txt`, `index.html`, `favicon.ico`, `sitemap.xml` | Make the path end in one of those names |
| **Explicit path rules** | Operator-configured globs at the CDN | Find the glob and satisfy it with a suffix |

Critically, these rules are frequently applied **in preference to** the origin's `Cache-Control`, or applied where the origin never set one. A CDN told to "always cache `.css` for 24 hours" will happily store a `text/html` body containing somebody's home address.

---

## Path confusion techniques

### 1. Path mapping discrepancies

REST-style routing treats path segments as parameters and ignores trailing segments it does not need; filesystem-style mapping does not.

```http
GET /user/123/profile/wcd.css HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
X-Cache: miss

<h1>Carlos - Account</h1>
<p>Email: carlos@target.com</p>
<input name="csrf" value="9x2K...">
```

The router matched `/user/{id}/profile` and discarded `wcd.css`; the cache saw a `.css` path and stored the response **despite** `Cache-Control: no-store`. That override is the failure mode that makes this class so common.

### 2. Delimiter discrepancies

Frameworks disagree about which characters terminate a path segment. If the origin truncates at a character the cache treats as ordinary, everything after it is invisible to the origin and decisive for the cache.

| Delimiter | Server that truncates on it | Example path | Origin sees |
| --- | --- | --- | --- |
| `;` | Java Spring (matrix variables) | `/profile;foo.css` | `/profile` |
| `.` | Ruby on Rails (format suffix) | `/profile.ico` | `/profile`, unrecognised format falling back to HTML |
| `%00` | OpenLiteSpeed | `/profile%00foo.js` | `/profile` |
| `%0A` | Nginx | `/profile%0Afoo.css` | `/profile` |
| `%09` | Varies by stack | `/profile%09foo.css` | `/profile` |
| `?` / `#` | Universal (query / fragment) | see decoding section | `/profile` |

The Spring case in full:

```http
GET /profile;foo.css HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

Spring parses `;foo.css` as a matrix variable on the `/profile` segment and routes to the profile handler; a cache with no concept of matrix variables sees a path ending `.css`.

The Rails case needs no extra delimiter at all — `.` *is* the delimiter. `/profile.ico` asks Rails for the profile in `ico` format; Rails has no `ico` formatter, falls back to the HTML view, and returns the profile page under a URL every cache thinks is an icon.

### 3. Delimiter *decoding* discrepancies

Here both sides agree on which characters are delimiters but disagree about **when to percent-decode**. The cache applies rules to the still-encoded path; the origin decodes first, then truncates.

```http
GET /profile%23wcd.css HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

- **Cache** does not decode: it sees `/profile%23wcd.css`, ending in `.css`. Store it.
- **Origin** decodes `%23` to `#`, treats it as a fragment delimiter, serves `/profile`.

The `?` variant behaves identically:

```http
GET /myaccount%3fwcd.css HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

The cache rules on `/myaccount%3fwcd.css`; the origin decodes to `/myaccount?wcd.css`, truncates at `?`, and returns the account page.

> [!note] Why the encoded form matters
> A browser strips a raw `#` locally and never sends it. Percent-encoding is what lets the delimiter survive the trip from the victim's browser to the cache. The same applies to `?`: sent raw it creates a query string that most caches *do* key on, defeating the attack.

### 4. Normalisation discrepancies

The most powerful variant, and the core of *Gotta cache 'em all*: cache and origin resolve `..` dot-segments at different points, so the two can be made to disagree about the entire path. Encode the dot-segment so only one side resolves it:

```http
GET /static/..%2fprofile HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

- **Cache** does not decode `%2f` before normalising, sees a path under `/static/`, applies the static-directory rule.
- **Origin** decodes and normalises to `/profile`, returning the account page.

The reverse direction — making the *cache* normalise into a static directory while the origin does not — combines a delimiter with the dot-segment:

```http
GET /profile;%2f%2e%2e%2fstatic HTTP/1.1
Host: target.com
Cookie: session=<victim's session>
```

- **Cache** decodes and normalises `/profile;/../static` to `/static`, filing the entry there.
- **Origin** (Spring) truncates at `;` and serves `/profile`.

The file-name variant lands on an exact-name rule instead: `/profile%2f%2e%2e%2findex.html`. Doyhenard generalises all of these to one template:

```text
GET /<dynamic-resource><delimiter><encoded-dot-segment><static-directory>
```

That research reports testing CloudFlare, Akamai, CloudFront, Google Cloud, Fastly, Azure and Imperva on the cache side, and Nginx, Apache, Spring, Rails, Node, OpenLiteSpeed and IIS on the origin side. Working combinations change as vendors patch — enumerate against the target rather than assuming a pairing still works.

---

## Case study: wildcard path caching leads to ChatGPT account takeover (Harel)

Harel's *ChatGPT Account Takeover - Wildcard Web Cache Deception* (Feb 2024) is a worked instance of a **wildcard cache rule** combined with a **CDN/origin decoding discrepancy**, reported as a follow-up to an earlier web cache deception finding by Nagli against the same feature.

**Finding the wildcard rule.** ChatGPT's chat-sharing feature serves shared conversations at `https://chat.openai.com/share/<uuid>` — a path with **no file extension**, which ruled out the extension-based caching rules covered earlier in this note. Dev tools nonetheless showed `Cf-Cache-Status: HIT` on repeat visits, and requesting a deliberately non-existent path under the same prefix was cached identically — establishing that Cloudflare was applying a **path-prefix** rule matching essentially anything under `/share/`, independent of what the path actually resolved to.

**The decoding discrepancy.** Because a cached path is necessarily parsed twice — once by the CDN deciding whether and how to key it, once by the origin actually routing the request — any place the two layers disagree about *when* to percent-decode is exploitable exactly as in the delimiter-decoding techniques above. Here: Cloudflare's CDN **did not** decode or normalise a URL-encoded path traversal sitting inside the `/share/` prefix, so the `/share/*` rule matched and the response was cached; the origin web server **did** decode and normalise it, resolving straight through the traversal to an entirely different, sensitive path.

```http
GET /share/%2F..%2Fapi/auth/session?cachebuster=123 HTTP/1.1
Host: chat.openai.com
```

`%2F..%2F` decodes to `/../`; the origin serves `/api/auth/session` — described in the write-up as the endpoint holding the user's authentication token — while the CDN, having never decoded the path, still files the response under a key it associates with the `/share/` prefix.

**The chain.** A victim clicking the crafted link has their own `/api/auth/session` response — containing their auth token — written into the cache under the shared URL's key. The attacker then requests the identical URL, unauthenticated, and reads the victim's token back out of the cache: full account takeover, plus access to the victim's chat history and billing details. This is structurally identical to the "1. Path mapping discrepancies" and "3. Delimiter decoding discrepancies" techniques above — it differs only in that the *cache rule itself* is scoped by a wildcard path prefix rather than a file-extension or exact-name rule, so the attacker's job is finding a traversal sequence the CDN leaves alone rather than finding a delimiter the origin truncates on.

**Disclosure.** No specific disclosure or remediation timeline is given in the write-up beyond its February 2024 publication date; the researcher reports a $6,500 bounty, described as their fastest-turnaround and largest single payout to date.

---

## Testing it safely

This is what separates a professional test from an incident: the attack, by construction, exfiltrates private data into a public place.

**Ground rules**

1. **Be your own victim.** Account A (the "victim") visits the crafted URL; an unauthenticated session in a separate browser profile retrieves it. Never coerce a real user, and never craft a URL another user might plausibly follow.
2. **Use a unique, obviously-synthetic marker** (`wcd-testing-<initials>-<random>.css`) so the entry is trivially identifiable in a purge request and in CDN logs.
3. **Retrieve the proof, screenshot it, purge immediately.** Do not let the entry expire on its own.
4. **Redact in the report.** The proof screenshot contains account data — treat it as sensitive under the engagement's handling rules even when the victim is you.
5. **Never target another user's endpoint**, even to "check". A probe that succeeds has already published their data.

**Step 1 — map how the origin truncates.** Before touching the cache, learn the origin's parser using the authenticated session only:

```http
GET /my-account HTTP/1.1          →  200, account page   (baseline)
GET /my-accountaaa HTTP/1.1       →  404                 (no arbitrary suffix)
GET /my-account/aaa HTTP/1.1      →  ?                   (path-mapping test)
GET /my-account;aaa HTTP/1.1      →  ?                   (semicolon delimiter)
GET /my-account.aaa HTTP/1.1      →  ?                   (dot delimiter)
GET /my-account%00aaa HTTP/1.1    →  ?                   (null delimiter)
GET /my-account%0Aaaa HTTP/1.1    →  ?                   (newline delimiter)
GET /my-account%09aaa HTTP/1.1    →  ?                   (tab delimiter)
GET /my-account%23aaa HTTP/1.1    →  ?                   (encoded hash)
GET /my-account%3faaa HTTP/1.1    →  ?                   (encoded question mark)
```

Any response **identical to the baseline** means the origin truncated — you have found a delimiter. A `404` means it did not. Compare bodies, not just status codes; a delimiter producing a 200 with *different* content is a different finding.

**Step 2 — map what the cache stores**, independently, using a path you know is not sensitive:

```bash
# Does the cache store this extension at all? Two identical requests, watch the headers.
for i in 1 2; do
  curl -sS -o /dev/null -D - \
    "https://target.com/some-public-page/wcd-probe-7f2a.css" \
  | grep -Ei '^(x-cache|cf-cache-status|age|cache-control|vary|x-varnish|via):'
done
```

A second-request `hit`, or a non-zero `Age`, proves the extension triggers a rule. Repeat for `.js`, `.ico`, `.png`, `.svg`, and for the static *directories* the site actually uses.

**Step 3 — combine.** Only now put the working delimiter from step 1 together with the working rule from step 2, request it as the victim account, and re-request it unauthenticated.

**Automated help.** `wcvs` (Web Cache Vulnerability Scanner, Hackmanit) is installed here — v2.0.0, verified via `wcvs -h` — and its `deception` and `css` tests cover this class:

```bash
wcvs -u https://target.com/my-account \
     -sc 'session=<your-own-test-session>' \
     -ot 'deception,css,encoding' \
     -cb wcdtest$RANDOM \
     -rr 3 -t 5 -gr -gl -gp /tmp/wcvs/ -v 2
```

Flags quoted from that `-h` output: `-u` url, `-sc` set cookie, `-ot/--onlytest` selects from `deception,cookies,css,forwarding,smuggling,dos,headers,parameters,fatget,cloaking,splitting,pollution,encoding`, `-cb` cachebuster, `-rr` requests per second, `-t` threads, `-gr`/`-gl`/`-gp` report/log/output path. Throttle with `-rr`, and note the `dos` test you have deliberately excluded here.

Burp's *Web Cache Deception Scanner* BApp automates the extension sweep from inside Burp. It is a Burp extension, not a CLI tool, and is **not installed on this machine** — treat its behaviour as documented by its BApp Store listing rather than verified locally. See [[Burp-Suite-Extensions]].

---

## Impact

| Outcome | What leaks | Typical severity |
| --- | --- | --- |
| Credential-adjacent material | API keys, personal access tokens, recovery codes on a settings page | Critical |
| Session material | Session identifiers rendered into the page, or a stored `Set-Cookie` | Critical |
| Account takeover chain | Leaked email + CSRF token + a weak change-email flow | Critical |
| Mass exposure | A single cached `index.html`-rule entry served to every visitor | Critical |
| PII disclosure | Names, addresses, phone numbers, order history from an account page | High |
| CSRF token theft | Anti-CSRF token enabling an authenticated state change | High |
| Internal data exposure | Admin dashboards or internal reports cached under a static key | High |

Severity is driven by **what the page renders**, not by the cleverness of the path. An account page rendering an API key is critical from a trivial `.css` suffix; one rendering only a display name is low. Scope impact by reading the response body.

> [!caution] `Set-Cookie` in a cached response
> If the victim's response carried `Set-Cookie` and the cache stored it, the cache is now handing the victim's session to every later requester — escalating from disclosure to direct account takeover. See [[Types-of-Session-Hijacking]] and [[Session-Management-Vulnerabilities]].

---

## Detection

**Testing signals**

- **`X-Cache` / `CF-Cache-Status` / `X-Varnish` / `Via`** — a `hit` on a path returning personalised HTML *is* the finding.
- **`Age` greater than zero** on a response containing user-specific content. The strongest single signal: unlike vendor headers, `Age` is defined by RFC 9111 and cannot be suppressed without breaking freshness calculation.
- **`Cache-Control: public` with `max-age` > 0 on an authenticated response** — either the origin is misconfigured or the CDN rewrote it.
- **`Cache-Control: no-store` present but the response cached anyway** — proves the CDN's extension rule overrides origin directives, the core misconfiguration.
- **Response-time collapse.** A page rendering in 300 ms that then returns in 8 ms is served from storage even with every cache header stripped.
- **`Content-Type: text/html` on a `.css`/`.js`/`.ico` URL** — the mismatch Cloudflare's Cache Deception Armor exists to catch.
- **`Vary` analysis.** `Vary: Cookie` means the cache keys on the cookie, so the attacker's cookie-less request misses and the attack fails. An **absent or narrow `Vary`** on a cookie-dependent response is what makes it work — check `Vary` before concluding a target is safe *or* vulnerable.

**Defensive monitoring**

- **Alert on any `2xx` carrying `Set-Cookie` that also has a cacheable `Cache-Control`.** Highest-value single rule.
- **Alert on cache stores where `Content-Type` disagrees with the path extension.** `text/html` filed under `.css` has no legitimate cause.
- **Cache-hit-ratio anomalies on static rules.** A jump in distinct keys matching `*.css` on a site with a fixed asset set means someone is generating synthetic static paths.
- **Log and alert on encoded delimiters in paths** — `%00`, `%09`, `%0A`, `%23`, `%3f`, `%2f`, `%2e%2e%2f` — which have essentially no benign use in a path segment.
- **Compare a cached entry's body against an unauthenticated origin fetch** for a sample of static-rule keys; any difference means personalised content was stored, and a sweep for session- or PII-shaped strings (`csrf`, `token`, address-shaped values) catches the breach directly.
- **Audit CDN rules for extension- and directory-based caching that ignores origin `Cache-Control`.** This is a configuration review, and it finds the bug before an attacker does — see [[Misconfiguration-Vulnerabilities]].

---

## Remediation

**At the cache / CDN — the primary fix**

- **Make the cache respect origin `Cache-Control`.** Never configure an extension or directory rule that overrides `no-store` / `private`. A "cache everything" or "ignore origin headers" setting *is* the vulnerability.
- **Cache by content type as well as path.** Store a `.css` URL only when the response is actually `text/css`. Cloudflare ships this as *Cache Deception Armor*; other platforms expose an equivalent content-type check.
- **Never cache a response carrying `Set-Cookie`**, or a request carrying `Authorization`, unconditionally and regardless of path.
- **Normalise the path once, at the edge, and forward the normalised form.** Resolve dot-segments, percent-decode, and strip delimiters *before* both keying and forwarding, so cache and origin can no longer disagree.
- **Reject rather than normalise ambiguous paths.** Return `400` for paths containing `%00`, raw control characters, or encoded path separators (`%2f`, `%5c`) — closing the whole normalisation family rather than one member.
- **Match the origin's delimiter set.** If the origin is Spring, the cache must treat `;` as a segment terminator; if Rails, it must account for the `.format` suffix.

**At the origin**

- **Set `Cache-Control: no-store` on every authenticated or personalised response**, centrally in middleware rather than per-handler, adding `private` for defence in depth.
- **Return `404` for unrecognised trailing path segments** instead of silently ignoring them. Strict routing is the single most effective origin-side fix.
- **Disable format-suffix routing** where it is not needed (Rails explicit format constraints; Spring suffix-pattern matching and matrix-variable handling turned off).
- **Do not render secrets into HTML.** API keys and recovery codes should require a deliberate reveal over a `no-store` XHR, so a cached page contains nothing worth stealing — the same "assume the wrong person reads this response" mindset as [[Insecure-Direct-Object-References(IDOR)]].
- **Bind sensitive pages to `Vary: Cookie`** so a cookie-less request cannot match the victim's entry. A mitigation, not a fix — it does nothing if the cache ignores `Vary`.

**Verification**

- Re-test the exact delimiter/extension pairs that worked, **plus their encoded variants**. A patch blocking `;foo.css` but not `%3bfoo.css` has fixed nothing.
- Add the delimiter matrix from *Testing it safely* to the regression suite. Cache and origin are usually deployed by different teams on different schedules, so a safe rule becomes unsafe the day one side is upgraded.

---

## References

- [PortSwigger — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [PortSwigger Research — Gotta cache 'em all (Martin Doyhenard, 2024)](https://portswigger.net/research/gotta-cache-em-all)
- [Harel (nokline) — ChatGPT Account Takeover - Wildcard Web Cache Deception](https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html) (2024)
- [Omer Gil — Web Cache Deception Attack, whitepaper (Black Hat USA 2017)](https://blackhat.com/docs/us-17/wednesday/us-17-Gil-Web-Cache-Deception-Attack-wp.pdf)
- [Omer Gil — Web Cache Deception Attack, slides (Black Hat USA 2017)](https://blackhat.com/docs/us-17/wednesday/us-17-Gil-Web-Cache-Deception-Attack.pdf)
- [PortSwigger — Top 10 Web Hacking Techniques of 2017](https://portswigger.net/research/top-10-web-hacking-techniques-of-2017)
- [PortSwigger BApp Store — Web Cache Deception Scanner](https://portswigger.net/bappstore/7c1ca94a61474d9e897d307c858d52f0)
- [Web Cache Vulnerability Scanner (Hackmanit)](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)
- [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [RFC 3986 — URI Generic Syntax (dot-segment normalisation)](https://www.rfc-editor.org/rfc/rfc3986)
- [CWE-524 — Use of Cache Containing Sensitive Information](https://cwe.mitre.org/data/definitions/524.html)

---

## Related

- [[Web-Cache-Poisoning]] — the mirror-image attack: writing hostile content into a cache rather than reading private content out of it.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — worked poisoning lab in the same module, for contrast with the deception flow.
- [[HTTP-Request-Smuggling]] — another parser-disagreement class, at the message-framing layer rather than the path layer.
- [[CRLF-injection]] — response splitting, the third member of the desync family in this module.
- [[Static-Files-and-Dynamic-Files-on-the-Server]] — why static-extension caching rules exist in the first place.
- [[Session-Management-Vulnerabilities]] — what a leaked cached session actually buys the attacker.
- [[Types-of-Session-Hijacking]] — escalation path when the cached response carries `Set-Cookie`.
- [[Insecure-Direct-Object-References(IDOR)]] — the same "assume the wrong person reads this response" mindset.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — `Cache-Control`, `Vary`, and the directives governing storage.
- [[Misconfiguration-Vulnerabilities]] — CDN rule review sits in the same configuration-testing bucket.
- [[Burp-Suite-Extensions]] — Web Cache Deception Scanner and Param Miner.
