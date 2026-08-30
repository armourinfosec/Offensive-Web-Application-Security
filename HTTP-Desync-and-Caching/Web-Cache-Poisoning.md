# Web Cache Poisoning

Web cache poisoning is the art of persuading a shared cache to store a response the attacker controls, so that every subsequent visitor to a legitimate URL is served the attacker's content instead of the origin's.

> [!warning] Authorized use only
> A poisoned cache entry is served to **every user** who requests that key until it expires. A careless probe can serve malicious content to real customers, break a production site, or leak other users' data. Test only with written authorization that explicitly names cache-poisoning testing, always attach a cache-buster while enumerating, and agree a cache-purge procedure with the client *before* you land a single poison.

---

## Overview

Almost no production site talks to its users directly. A CDN, reverse proxy, load balancer, or application-level cache sits in front of the origin and answers as much traffic as it can from storage. To do that, the cache must decide when two requests are "the same request", and it makes that decision by hashing a **predefined subset of the request's components** — the **cache key**.

| Term | Meaning | Consequence for the attacker |
| --- | --- | --- |
| **Keyed input** | Included in the cache key. Conventionally the request line (method + path + query string) and the `Host` header. | Changing it produces a *different* entry — useful for cache-busting, useless for poisoning others. |
| **Unkeyed input** | Everything the cache ignores: most headers, cookies, sometimes the body, sometimes parts of the query string. | Changing it does **not** change the entry the response is filed under. If the origin reflects it, you poison the entry everyone else reads. |

That asymmetry is the whole vulnerability class: an input that is *unkeyed* by the cache but *influential* on the origin lets one request produce a hostile response filed under the innocent key.

```text
                     cache key = "GET /en" + Host
attacker  ──────────────────────────────────────────────►  ┌───────┐
GET /en                                                    │ CACHE │──► origin
Host: www.example.com          (keyed)                     └───┬───┘
X-Forwarded-Host: evil.com     (UNKEYED, but reflected)        │  stores hostile
                                                               │  response under "GET /en"
victim    ──────────────────────────────────────────────►      │
GET /en                                                        ▼
Host: www.example.com                              served the attacker's response
```

PortSwigger's Web Security Academy frames the attack as three questions, answered in order. Many "not vulnerable" conclusions are really a step-3 failure mistaken for a step-1 failure:

1. **Identify an unkeyed input** the origin reads but the cache does not key on.
2. **Elicit a harmful response** from it — script, a hijacked resource URL, a redirect, an error page.
3. **Get the response cached** under the key victims will use.

---

## The cache-buster methodology

Before sending anything hostile, guarantee your probes land in *your own* cache entry using a unique keyed value on every request:

```http
GET /en?cb=8f31c2 HTTP/1.1
Host: www.example.com
X-Forwarded-Host: probe.example.net
```

- **Change the buster on every request.** A stale buster returns a cache *hit* that masks the behaviour you are testing — you see the old response and wrongly conclude the header had no effect.
- Prefer a **query-parameter** buster. If the cache excludes the query string from the key (see below), fall back to a unique path segment or a header the site already keys on, such as `Accept-Encoding`.
- **Remove the buster only for the final proof**, once the payload is confirmed safe and the purge procedure is agreed.
- Burp's Param Miner can attach a cache-buster to every outbound Burp request. It is a Burp BApp, not a CLI tool, and is **not installed on this machine** — its option names are quoted from project documentation, not verified locally.

> [!tip] Confirming the buster actually busts
> Send the same busted request twice and watch `X-Cache` / `Age`. First should be a miss with `Age: 0`, second a hit. If the *first* is already a hit, your buster is not keyed and you are reading somebody else's entry.

---

## Finding unkeyed inputs

### Candidate headers

These are routinely honoured by frameworks as trusted routing metadata while being stripped from the cache key. James Kettle's *Practical Web Cache Poisoning* names `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Server`, `X-Original-URL` and `X-Rewrite-URL` among those found in the wild.

| Header | What the origin does with it | Poisoning primitive |
| --- | --- | --- |
| `X-Forwarded-Host` | Builds absolute URLs, `<base href>`, Open Graph tags, script `src` | Reflected XSS, resource-import hijack |
| `X-Host` | Same, in some CDN/framework stacks | Resource-import hijack |
| `X-Forwarded-Server` | Virtual-host selection / logging | Reflection, sometimes routing |
| `X-Forwarded-Scheme`, `X-Forwarded-Proto` | Decides whether to issue an HTTPS redirect | Cacheable redirect to attacker origin |
| `X-Forwarded-Port` | Port appended to generated URLs | Reflection into absolute URLs |
| `X-Original-URL`, `X-Rewrite-URL` | Overrides the routed path | Cache a 404 or a different page under the victim's key; see [[Routing-Based-SSRF]] |
| `X-HTTP-Method-Override` | Changes the effective method | Cache the response to a non-GET action |
| `Origin`, `Referer` | Echoed into CORS headers or page content | Cache key injection, CORS abuse |
| `User-Agent` | Mobile/desktop variant selection | Wrong variant for everyone; often *keyed*, check `Vary` |
| `Cookie` (individual names) | Language, theme, feature flags | Force one locale or feature set on all users |

`X-Forwarded-*` spellings are conventional rather than standardised; the standardised equivalent is `Forwarded` (RFC 7239), worth testing because deployments often sanitise only the `X-` forms.

### Manual differential testing

Test **one header at a time**, always busted, against a clean baseline:

```http
GET /en?cb=1 HTTP/1.1
Host: www.example.com
```

```http
GET /en?cb=2 HTTP/1.1
Host: www.example.com
X-Forwarded-Host: canary-9f2a.example.net
```

Diff the responses for `canary-9f2a`. Four signals matter: body reflection, header reflection, status-code change, body-length change — exactly the reason types `wcvs` scores on.

### Automated guessing

The Web Cache Vulnerability Scanner (`wcvs`, Hackmanit) is installed here — v2.0.0, verified with `wcvs -h`:

```bash
wcvs -u https://www.example.com/en \
     -cb cb$RANDOM \
     -ot 'headers,parameters,fatget,cloaking,forwarding,encoding' \
     -up -purl http://127.0.0.1:8080 \
     -gr -gl -gp /tmp/wcvs/ \
     -rr 5 -t 10 -v 2
```

Flags quoted from that `-h` output: `-u` url, `-cb` cachebuster (default `cbwcvs`), `-ot/--onlytest` selects from `deception,cookies,css,forwarding,smuggling,dos,headers,parameters,fatget,cloaking,splitting,pollution,encoding`, `-up`/`-purl` proxy, `-gr`/`-gl`/`-gp` report/log/output path, `-rr` requests per second, `-t` threads, `-v` verbosity. Always throttle with `-rr` — an unthrottled cache scanner is indistinguishable from a denial-of-service attempt, and a `dos` test exists precisely because some checks *are* destructive. Supply wordlists with `-hw` (headers) and `-pw` (parameters).

---

## Eliciting a harmful response

### Reflected XSS through an unkeyed header

The canonical shape, from the Red Hat case in *Practical Web Cache Poisoning*:

```http
GET /en?dontpoisoneveryone=1 HTTP/1.1
Host: www.redhat.com
X-Forwarded-Host: a."><script>alert(1)</script>
```

```http
HTTP/1.1 200 OK
Cache-Control: public, max-age=1800
Age: 0
X-Cache: miss

<meta property="og:image" content="https://a."><script>alert(1)</script>"/>
```

The absurd cache-buster name is not a joke — it documents blast-radius containment for anyone reading the proxy log.

### Resource-import hijack

Often more valuable than raw reflection, because it needs no HTML-context escape at all:

```http
GET / HTTP/1.1
Host: unity3d.com
X-Host: portswigger-labs.net
```

```http
HTTP/1.1 200 OK
Via: 1.1 varnish-v4
Age: 174
Cache-Control: public, max-age=1800

<script src="https://portswigger-labs.net/sites/files/foo.js"></script>
```

The same primitive applies to JSON API roots — the Mozilla SHIELD case poisoned an `action-list` URL so clients fetched instructions from an attacker-controlled host.

### Cacheable redirect

If an unkeyed scheme header drives an HTTPS redirect, the poisoned entry becomes a permanent redirect for every visitor:

```http
GET /?cb=3 HTTP/1.1
Host: www.example.com
X-Forwarded-Scheme: http
X-Forwarded-Host: evil-mirror.example.net
```

```http
HTTP/1.1 302 Found
Location: https://evil-mirror.example.net/
Cache-Control: public, max-age=600
```

This chains into [[Unvalidated-Redirects]]; see [[Open-Redirect-Payload]] for variants. Separately, an oversized or illegal header can produce a **cached error page** — poisoning a homepage with a cached `404` is a full outage, and is often the easiest thing to prove, which is exactly why it must be explicitly in scope first.

---

## Design flaws versus implementation flaws

The Academy splits the class in two: **design flaws** are the site handling unkeyed input unsafely; **implementation flaws** are the cache's own key-construction logic being wrong. The second group holds the more interesting tricks.

**Unkeyed query string.** Some caches drop the whole query string so dynamic pages look static, turning plain reflected XSS into site-wide stored XSS:

```http
GET //?"><script>alert(1)</script> HTTP/1.1
Host: redacted-newspaper.net
```

The doubled slash keeps a cache rule matching `/` from also matching the probe. With the query string unkeyed you cannot use `?cb=`; switch to a unique path or keyed header.

**Unkeyed port.** Some caches key `Host` but strip the port, so `Host: example.com:evil"payload` reaches the origin's URL builder while keying as `example.com`.

**Fat GET requests.** A `GET` with a body is legal-but-unusual, and many caches do not key on bodies. If the origin's parameter parser prefers the body over the query string, the two disagree:

```http
GET /contact/report-abuse?report=albinowax HTTP/1.1
Host: github.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 22

report=innocent-victim
```

The cache keys on `report=albinowax`; the origin acts on `report=innocent-victim`. *Web Cache Entanglement* reported this pattern against Varnish, Cloudflare, `Rack::Cache` and GitHub, all described as fixed at time of publication. Test with `wcvs -ot fatget`, or by hand — disable your proxy's automatic `Content-Length` recalculation only when you intend a mismatch.

**Cache parameter cloaking.** When a cache *excludes* specific parameters from the key (analytics parameters are the usual suspects), a parsing discrepancy smuggles a real parameter inside an excluded one. Ruby on Rails historically treated `;` as a parameter delimiter alongside `&`:

```http
GET /jsonp?callback=legit&utm_content=x;callback=alert(1)// HTTP/1.1
Host: example.com
```

The cache sees two parameters and excludes `utm_content`, keying on `callback=legit`. Rails sees three, and last-value-wins hands the backend `callback=alert(1)//`. The same idea with a second `?`:

```http
GET /?example=123?excluded_param=bad-stuff-here HTTP/1.1
Host: example.com
```

The cache splits on the second `?` and excludes the tail; the origin treats the whole string as one parameter value.

**Cache key normalisation flaws.** If the cache normalises a keyed component differently from the origin — decoding `%3c` to `<`, or not — then a payload you send raw and the encoded form a *browser* would send can collide on one key. This is what makes an "unexploitable, the browser encodes it" XSS live: poison with the raw form, the victim's encoded request hits the same entry.

**Cache key injection.** Where the key is built by naive concatenation without escaping the delimiter, two structurally different requests produce identical keys. The Akamai case in *Web Cache Entanglement*:

```http
GET /?x=2 HTTP/1.1
Origin: '-alert(1)-'__
```

```http
GET /?x=2__Origin='-alert(1)-' HTTP/1.1
```

Both hashed identically because `__` was the unescaped delimiter, so a header-only payload became reachable via a plain URL. That research described the issue as patched.

---

## Internal versus external cache poisoning

| | External | Internal |
| --- | --- | --- |
| **What is cached** | Whole HTTP responses | Response *fragments*, template partials, config blobs, API results |
| **Where** | CDN, reverse proxy, shared forward proxy | In-process memoisation, Redis/Memcached fragment cache, a caching plugin |
| **Cache key** | Request line + `Host` + declared `Vary` | Often an internal identifier only — sometimes **no key at all** |
| **Blast radius** | One URL, until expiry | Every page rendering the fragment, for every user |
| **Detection** | `X-Cache` / `Age` / `Via` headers | Usually invisible externally; inferred from persistence across unrelated URLs |

Internal caches are the more dangerous and less-tested half, precisely because there are no cache headers to watch. The tell is a payload injected at one URL appearing on a *different* URL — a poisoned header, footer, or navigation partial. *Web Cache Entanglement* names a WP Rocket cache issue on an Adobe property as an internal-poisoning case. If a site runs a page- or object-cache plugin, assume an internal cache exists and test cross-URL persistence explicitly.

---

## Chaining to stored XSS

Cache poisoning does not create XSS — it upgrades it. Reflected XSS needs the victim to click your link, so its severity is capped by your ability to phish. Cache-poisoned XSS needs the victim to visit the site normally: no link, no referer trail, no interaction, and the payload runs in the site's own origin under the site's own certificate.

1. Prove the reflection with a cache-buster and a harmless canary.
2. Prove cacheability at that key (`X-Cache: hit` on the second busted request).
3. Escalate the canary to a *proof* payload — a `fetch()` to your Collaborator domain, not `alert(1)` and never a credential stealer. See [[Blind-XSS]] for out-of-band confirmation and [[Generic-XSS-Payloads]] for context-appropriate escapes.
4. Report **before** demonstrating on the unbusted key, and let the client decide whether that final proof is needed at all.

Where a CSP would normally stop the payload, remember a poisoned response can also carry a poisoned `Content-Security-Policy` header if the CSP is built from an unkeyed input — see [[Content-Security-Policy-Bypass]]. The worked example for this module is [[Web-Cache-Poisoning-via-Ambiguous-Requests]].

---

## Case study: cache poisoning at scale (Youstin)

Youstin's *Cache Poisoning at Scale* (Dec 2021) reports over 70 cache-poisoning findings across bug-bounty programs and is this note's primary source for several of the implementation-flaw patterns above, plus two additions worth calling out on their own.

**Single-request denial of service via a cached redirect.** Rack-based applications (Rails and others) derive the request scheme from `X-Forwarded-Scheme`; sending `X-Forwarded-Scheme: http` against an HTTPS-only route produces a `301` redirect to the same URL. Where 301 responses are cached by default but HTML is not — the case found against `www.shopify.com` — this becomes a **single-request, self-perpetuating denial of service**: one unauthenticated request caches a redirect loop, and every subsequent visitor to that path is bounced in a circle. The finding paid $1,300 initially, raised to $6,300 once the same pattern was confirmed on `apps.shopify.com` and localized subdomains. The same `X-Forwarded-Scheme` primitive against a private program's static JS, combined with `X-Forwarded-Host`, produced **stored XSS across 21 subdomains** sharing one cache tier.

**Illegal header names cached as errors (Akamai).** RFC 7230's `tchar` grammar defines which bytes are legal in a header *name*; a name containing a byte outside that set — a backslash was the pattern the author found most reliable — should be rejected with `400`. Akamai forwarded such requests and, at the time of testing, cached the resulting `400` response whenever the origin's reply carried no `Cache-Control` header at all, turning a malformed-header probe into a cacheable outage on any path lacking explicit cache directives.

**Cloudflare's blanket 403 caching (fixed 3 Aug 2021).** Before that date, Cloudflare cached `403` responses by default even with no `Cache-Control` present. An invalid `Authorization` header against any Cloudflare-fronted object-storage bucket produced a cacheable `403` — demonstrated against Exodus's `downloads.exodus.com`, an Azure Blob Storage-backed wallet-installer distribution point, poisoning the download path with an access-denied error for every subsequent visitor. Cloudflare fixed the default within hours of report ($2,500 awarded); this is cited here as a reminder that a CDN's *default* caching posture for error responses is itself part of the attack surface, independent of anything the origin does.

**Discovery method worth reusing.** Beyond manual header brute-forcing, the author mined **Google BigQuery's public HTTP Archive dataset** for the values sites actually send in their own `Vary` response header — since `Vary` names the headers a cache *should* key on, its real-world values are a strong candidate list for headers worth testing as *unkeyed* elsewhere. The resulting wordlist was merged into Param Miner's header list.

---

## Case study: hop-by-hop header abuse poisons every Akamai edge node (Jacopo Tediosi and Francesco Mariani)

Jacopo Tediosi and Francesco Mariani's *Worldwide Server-side Cache Poisoning on All Akamai Edge Nodes* (2022) is the primary source for a distinct root cause from the unkeyed-input pattern above: abusing the HTTP/1.1 `Connection` header's hop-by-hop semantics to make Akamai's own edge strip a framing header it should have kept.

**The trigger.** RFC 9112 §7.6.1 requires each hop to consume, not forward, any header named inside a `Connection` header field — that mechanism exists so an intermediary can locally-scope a header like `Keep-Alive` without leaking it downstream. Sending `Connection: Content-Length` names `Content-Length` itself as hop-by-hop, and Akamai's proxy honours that instruction literally: it strips its own `Content-Length` framing before forwarding, desynchronising the connection and letting a second, embedded request in the body be read as a distinct request by the next hop.

**The discovery signal.** The first clue was an anomalous "DNS Failure" response to a smuggled request naming an unrelated hostname. Mariani's insight was that Akamai resolves smuggled Host values **internally, within Akamai's own network** rather than against the public internet — a smuggled request naming `www.akamai.com` returned Akamai's own homepage in place of the actual target's content, confirming the smuggled request had reached a different origin entirely inside Akamai's infrastructure.

**Impact.** Because Akamai edge nodes themselves cache responses, the smuggled response was stored **server-side, across an entire geographic region's edge nodes** — not merely poisoning one cache entry at one PoP. Proof-of-concept poisoning was demonstrated against `demo.paypal.com` and `www.sky.com/robots.txt`. This is a materially larger blast radius than a single-cache poisoning finding: every edge node in the affected region serves the poisoned content until each individually expires or is purged.

**Disclosure.** Reported to Akamai 24 March 2022; a silent fix (smuggled payloads began returning `403`) appeared by 2 April; Akamai published a public advisory 5 October 2022. Because Akamai runs no bug-bounty program, the researchers additionally reported the same root cause to individual Akamai customers with their own bounty programs while Akamai's fix was rolling out, collecting over $50,000 combined (PayPal $25,200; Airbnb $14,875, which also deployed a custom WAF rule blocking `Connection: Content-Length` within 24 hours — ahead of Akamai's own vendor-level fix; plus Hyatt, Valve/Steam, Zomato and Goldman Sachs). The technique ranked #7 in PortSwigger's Top 10 Web Hacking Techniques of 2022. The authors note Akamai's eventual fix blocked only the literal string `Content-Length` inside `Connection`, leaving open whether an obfuscated spelling bypasses it — treat that as an untested hypothesis, not a confirmed bypass, if you probe a still-Akamai-fronted target.

---

## Case study: Next.js's own internal cache poisoned via `isSSG` mislabeling (Rachid Allam, CVE-2024-46982)

Every technique above poisons an **external** cache — a CDN or reverse proxy sitting in front of the origin. Rachid Allam's *Next.js, cache, and chains: the stale elixir* (2025) is this note's primary source for poisoning Next.js's **own internal** cache, which requires no external caching layer at all — the framework does the caching itself.

**Background.** Next.js's `getStaticProps` (SSG — content baked in at build time, safe to cache publicly) and `getServerSideProps` (SSR — content computed per-request from cookies, headers or params, and by design never cacheable) both populate a `pageProps` object retrievable through an internal route shaped `/_next/data/{buildID}/page.json`.

**The mislabeling.** Source review of `server/base-server.ts` found the boolean deciding whether a request is treated as static (`isSSG`) can be forced true by supplying the header:

```http
x-now-route-matches: 1
```

on an ordinary SSR page request. Next.js then applies the SSG response's `Cache-Control` — `s-maxage=1, stale-while-revalidate` — to a page whose content is actually per-request. Per RFC 5861, `stale-while-revalidate` lets a cache serve the stale entry immediately while revalidating in the background; with no explicit duration bound on the directive as issued here, an attacker who keeps the entry continually revalidated can hold the poisoned content live indefinitely, well past the nominal one-second `s-maxage`.

**Chain to stored XSS.** Combined with a separate, unpatched internal-routing quirk (appending `__nextDataReq` to force the JSON-data code path), the full request is:

```http
GET /poc?__nextDataReq=1 HTTP/1.1
Host: localhost:3000
User-Agent: <img src=x onerror=alert(document.domain)>
x-now-route-matches: 1
```

Fetched with `__nextDataReq`, the response is JSON and nothing executes. The payoff is the **next**, ordinary visit to `/poc` with no special parameters: because the poisoned cache entry was written once and now serves for everyone, that plain request returns `Content-Type: text/html` with the framework's own internal cache handing back the same tainted `pageProps` — and any element the page reflects into HTML (locale cookies, session identifiers, CSRF headers, user-agent, or the injected header itself, depending on what the specific page renders) executes as script, unauthenticated and with zero victim interaction.

**Affected versions.** Next.js 13.5.1 through 14.2.9, **pages router only**, and only on non-dynamic SSR routes (e.g. `pages/dashboard.tsx`, not a `[slug].tsx` dynamic route). App-router-only deployments and anything hosted on Vercel itself are unaffected. GHSA-gp8f-8m3g-qvj9 / CVE-2024-46982.

**Impact.** Reported across money-transfer, cryptocurrency and e-commerce targets with cumulative bounties in six figures across multiple reports; the research ranked #7 in PortSwigger's Top 10 Web Hacking Techniques of 2025. Unlike the external-cache techniques earlier in this note, standard cache-buster query parameters are of limited use for safe testing here, since the poisoned entry lives inside the framework's own cache rather than a proxy you can bypass with an unkeyed parameter — restrict testing to endpoints with no real user impact, or confirm explicit written permission for this specific technique before testing a live target.

---

## Impact

| Outcome | Mechanism | Typical severity |
| --- | --- | --- |
| Stored XSS against all visitors | Unkeyed header reflected into HTML, response cached | Critical |
| Full page takeover | Unkeyed header controls script/CSS `src` | Critical |
| Session or token theft | Poisoned script exfiltrates cookies / bearer tokens | Critical |
| Malware / supply-chain delivery | Poisoned import serves attacker payload from a trusted origin | Critical |
| Mass credential phishing | Cached `302` to attacker origin | High |
| Sensitive data disclosure | Internal fragment cache leaks another user's rendered partial | High |
| Denial of service | Cached `404`/`400` on a high-traffic key | High |
| Content/feature manipulation | Unkeyed locale or feature-flag cookie forced on all users | Medium |

Impact persists **until the entry expires or is purged** — `max-age` and `Age` tell you exactly how long.

---

## Detection

**From the outside (testing)**

- **Establish cacheability first.** Send the same busted request twice and compare `X-Cache`, `CF-Cache-Status`, `X-Varnish`, `Age`, `Via`, and raw response time. A second-request latency drop with no cache header is still evidence — that is what `wcvs`'s `-hmdiff` threshold (default 30 ms) measures and `-stime` disables.
- **Read `Vary` carefully.** `Vary: User-Agent` means that header is effectively keyed, so a poison lands only for matching clients. An *absent* `Vary` on a clearly personalised response is a strong signal.
- **Read `Age` against `max-age`.** `Age: 174` with `max-age=1800` says the entry has 1626 seconds left and when the next miss window opens — the difference between a race you win reliably and one you win by luck.

**From the inside (monitoring)**

- **Alert on `Cache-Control: public` — or a missing `no-store` — on any authenticated response.** The single highest-value cache alert; it also catches [[Web-Cache-Deception]].
- **Cache-hit-ratio anomalies.** A sudden ratio *drop* on a hot key is the signature of a buster sweep; a ratio *spike* on a normally-uncached path means something newly cacheable appeared.
- **Log full requests for cache misses on high-traffic keys.** A homepage miss carrying an `X-Forwarded-Host` you did not send is the attack in one log line.
- **Track cache-key cardinality** — an explosion of distinct keys for one path is enumeration.
- **Diff cached content against origin content** on a schedule for critical pages; alert on any script `src` host outside the allowlist, and on `Set-Cookie` in a cacheable response.
- **Treat CSP `report-uri` violations naming unfamiliar script hosts as poisoning alarms.** See [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] and [[Analyse-HTTP-Response-Security-Headers]].

---

## Remediation

The durable fix removes the *disagreement*, never the payload.

**Cache configuration**

- **Default to not caching.** Cache by explicit allowlist of paths and content types, never "everything except".
- **Key on everything the origin reads.** If the application honours `X-Forwarded-Host`, that header must be in the key — or stripped.
- **Strip untrusted routing headers at the edge.** The front-most proxy should delete client-supplied `X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Scheme`, `X-HTTP-Method-Override` and friends, then set only the ones it means.
- **Never exclude parameters from the key** for analytics tidiness. If you must, canonicalise the URL *before* keying and use one parameter parser for both keying and forwarding.
- **Do not cache requests carrying a body.** Treat a `GET` with `Content-Length` or `Transfer-Encoding` as uncacheable, or key on the body.
- **Include the port in the key**, and **escape delimiters when concatenating key components** — or use a structured, length-prefixed or per-field-hashed key.
- **Normalise identically on both sides.** Percent-decoding, case folding and path normalisation must be byte-identical in cache and origin, or done once at the edge and forwarded canonically.

**Application configuration**

- **Never build absolute URLs from a request header** — use a configured canonical hostname and scheme, and prefer **relative URLs** for internal resource imports so no header can redirect them.
- **Validate `Host` against an allowlist and reject duplicates** — the root cause in [[Web-Cache-Poisoning-via-Ambiguous-Requests]] and the [[HTTP-Host-Header-Attacks]] family.
- **Set `Cache-Control: no-store, private` centrally** on every response depending on a session, cookie, or user identity.
- **Declare `Vary` accurately** for every request header that changes the response — but treat it as a correctness tool, not a security control.
- **Enforce a strict CSP** with an explicit `script-src` allowlist so a hijacked import fails closed.

**Process** — add and rehearse a cache-purge runbook, since mean-time-to-purge is the real severity multiplier here; and report the front-end/back-end product **and version pair**, because these bugs are almost always specific to one cache-plus-origin combination.

---

## References

- [PortSwigger — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [PortSwigger — Exploiting cache design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws)
- [PortSwigger — Exploiting cache implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws)
- [PortSwigger Research — Practical Web Cache Poisoning (James Kettle)](https://portswigger.net/research/practical-web-cache-poisoning)
- [PortSwigger Research — Web Cache Entanglement (James Kettle)](https://portswigger.net/research/web-cache-entanglement-novel-pathways-to-poisoning)
- [Youstin — Cache Poisoning at Scale](https://youst.in/posts/cache-poisoning-at-scale/) (2021)
- [Jacopo Tediosi — Worldwide Server-side Cache Poisoning on All Akamai Edge Nodes](https://medium.com/@jacopotediosi/worldwide-server-side-cache-poisoning-on-all-akamai-edge-nodes-50k-bounty-earned-f97d80f3922b) (2022, with Francesco Mariani)
- [Rachid Allam (zhero) — Next.js, cache, and chains: the stale elixir](https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir) (2025) — CVE-2024-46982
- [GHSA-gp8f-8m3g-qvj9](https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9) — Next.js cache-poisoning advisory
- [RFC 5861 — HTTP Cache-Control Extensions for Stale Content](https://www.rfc-editor.org/rfc/rfc5861)
- [Web Cache Vulnerability Scanner (Hackmanit)](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)
- [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [RFC 7239 — Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

## Related

- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — the worked lab for this note, poisoning via conflicting `Host` / `X-Forwarded-Host` headers.
- [[Web-Cache-Deception]] — the mirror-image attack: reading a victim's cached private response rather than writing a hostile one.
- [[HTTP-Host-Header-Attacks]] — the header family supplying most poisoning primitives.
- [[CRLF-injection]] — response splitting is a direct cause of poisoned cache entries.
- [[HTTP-Request-Smuggling]] — a desync is an alternative delivery vector for poisoning a shared cache.
- [[Cross-Site-Scripting(XSS)]] — the payload a poisoned entry usually carries.
- [[Content-Security-Policy-Bypass]] — why a poisoned script import may still execute despite a CSP.
- [[Unvalidated-Redirects]] — cached `302` responses turn an open redirect into a persistent one.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — `Cache-Control`, `Vary` and the directives governing storage.
- [[Burp-Suite-Extensions]] — where Param Miner and the cache scanners live.
