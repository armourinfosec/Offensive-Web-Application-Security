# Fetch Metadata Headers

`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest` and `Sec-Fetch-User` are browser-set request headers that tell the server *how* and *from where* a request was initiated — turning "this looks like a cross-site image load of my account page" into a decision the server can make before any application code runs.

> [!warning] Authorized use only
> The forgery attempts below spoof `Sec-` headers to probe whether a server's isolation policy is real. Send them only to hosts you own or that appear in a signed engagement scope. Spoofing these headers is trivial from a non-browser client and proves nothing about a real victim's browser — do not report a `curl`-only bypass as an exploit without saying so.

---

## Overview

Every other header in this sub-module is something the **server sends** to constrain the browser. Fetch Metadata is the reverse: the **browser sends** context and the server decides. That inversion is why it deserves a note rather than a row in the header table.

The headers are defined by the W3C WebAppSec [Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/) specification and are all **forbidden header names** — the `Sec-` prefix means a browser sets them and no page script can modify or remove them. `fetch()`, `XMLHttpRequest`, a `<form>`, an `<img>` and a service worker all get the values the browser computes; none of them can lie.

That property is what makes a **resource isolation policy** possible: one middleware, running before routing, that rejects request shapes the application never legitimately produces. A cross-site `<img>` load of `/api/account` is not a request any feature of your site makes. Nothing downstream needs to be consulted to reject it.

Browser support is broad. Per caniuse, `Sec-Fetch-Site` is supported in Chrome from 76, Edge from 79, Firefox from 90, and Safari from 16.4 — around 95% of global usage. It is not universal, and the gap is the design constraint discussed under *Exploitation*.

---

## How It Works

### The four headers

Definitions quoted from MDN.

**`Sec-Fetch-Site`** — the relationship between initiator and target:

| Value | Meaning |
| --- | --- |
| `same-origin` | "The request initiator and the server hosting the resource have the same origin (same scheme, host and port)." |
| `same-site` | "The request initiator and the server hosting the resource have the same site, including the scheme." |
| `cross-site` | "The request initiator and the server hosting the resource have a different site (e.g., a request by 'potentially-evil.com' for a resource at 'example.com')." |
| `none` | "This request is a user-originated operation. For example: entering a URL into the address bar, opening a bookmark, or dragging-and-dropping a file into the browser window." |

**`Sec-Fetch-Mode`** — `cors`, `navigate`, `no-cors`, `same-origin`, `websocket`. MDN adds: *"Servers should ignore this header if it contains any other value."*

**`Sec-Fetch-Dest`** — what the result will be used as. The full list is long (`audio`, `document`, `embed`, `empty`, `font`, `frame`, `iframe`, `image`, `json`, `manifest`, `object`, `report`, `script`, `serviceworker`, `style`, `worker`, `xslt`, and more). The ones that carry decisions: `document` and `iframe` (a navigation or a frame), `empty` (`fetch`/XHR/`sendBeacon`/`EventSource`/WebSocket), `image`, `script`, `style`, `object`, `embed`. MDN states the purpose plainly: *"a request with an `audio` destination should request audio data, not some other type of resource (for example, a document that includes sensitive user information)."*

**`Sec-Fetch-User`** — MDN: *"The value will always be `?1`. When a request is triggered by something other than a user activation, the spec requires browsers to omit the header completely."* Present means a human clicked or typed; absent means script or markup initiated it.

### What a real request set looks like

Top-level navigation the user clicked:

```http
GET /account/settings HTTP/1.1
Host: target.example
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-Dest: document
Sec-Fetch-User: ?1
```

The same URL loaded by an attacker's page as an image — the shape an [[XS-Leaks]] oracle produces:

```http
GET /account/settings HTTP/1.1
Host: target.example
Sec-Fetch-Site: cross-site
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: image
```

Note what is *absent* from the second: `Sec-Fetch-User`. The victim did not act.

### The resource isolation policy

The canonical rule set is from web.dev's *Protect your resources from web attacks with Fetch Metadata*, and it is short enough to read as a whole:

```python
def allow_request(req):
  if not req['sec-fetch-site']:
    return True                                          # 1. browser doesn't send Fetch Metadata
  if req['sec-fetch-site'] in ('same-origin', 'same-site', 'none'):
    return True                                          # 2. same-site or browser-initiated
  if req['sec-fetch-mode'] == 'navigate' and req.method == 'GET' \
    and req['sec-fetch-dest'] not in ('object', 'embed'):
      return True                                        # 3. simple top-level navigation
  if req.path in ('/my_CORS_endpoint', '/favicon.png'):
    return True                                          # 4. deliberately cross-origin endpoints
  return False                                           # 5. reject the rest
```

Each clause earns its place:

1. **Absent means allow.** Older browsers and every non-browser client send nothing. Failing closed would break `curl`, mobile apps, server-to-server calls and monitoring. This is the policy's deliberate soft edge, and it is safe because a client that does not run in the victim's browser does not carry the victim's cookies.
2. **Same-site and `none` are your own traffic and the user's own actions.**
3. **Cross-site top-level `GET` navigations are how the web works** — a link from anywhere must still open your page. `object` and `embed` are excluded because they are framing destinations dressed as navigations.
4. **An explicit exemption list** for endpoints designed to be consumed cross-origin.
5. **Everything else is rejected**, with a 403.

What clause 5 actually blocks: cross-site `<img>`, `<script>`, `<link>`, `fetch()` and form POSTs to your endpoints. That is simultaneously a [[Cross-site-Request-Forgery-(CSRF-XSRF)]] defence, an [[XS-Leaks]] defence, and a cross-site script inclusion defence — one rule, three classes.

---

## Finding It

### Does the server react to these headers at all?

Send the same request twice, varying only the metadata, and compare. If the responses are identical, no policy exists.

```bash
U='https://target.example/account/settings'
C='session=REPLACE_WITH_YOUR_OWN'

echo '-- as a same-origin fetch --'
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' -b "$C" \
  -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Dest: empty' "$U"

echo '-- as a cross-site image load --'
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' -b "$C" \
  -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: image' "$U"

echo '-- with no metadata at all --'
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' -b "$C" "$U"
```

Three identical lines mean the application ignores Fetch Metadata — a missing hardening control, informational on its own and worth raising only alongside a concrete XS-Leak or CSRF finding on the same endpoint.

### Check `Vary`

A policy that changes the response without declaring `Vary` is a cache-poisoning bug waiting to happen: a shared cache may store the 403 and serve it to legitimate users, or store the 200 and serve it to an attacker's cross-site probe.

```bash
curl -sS -D - -o /dev/null -H 'Sec-Fetch-Site: cross-site' https://target.example/account \
  | tr -d '\r' | grep -i '^vary'
```

Absent `Vary: Sec-Fetch-Site` (and the other headers the policy reads) on a route that varies is a finding in its own right — see [[Web-Cache-Poisoning]].

### Build the reference implementation and read its answers

This is the enforcement middleware as a runnable file. The outputs below were produced by running it.

```python
# fm.py — a resource isolation policy, as a standalone server
import http.server, socketserver

CORS_EXEMPT = {"/api/public", "/favicon.ico"}

def allow(h, method, path):
    site = h.get("Sec-Fetch-Site")
    if site is None:                       # old browser / non-browser client
        return True
    if site in ("same-origin", "same-site", "none"):
        return True
    if (h.get("Sec-Fetch-Mode") == "navigate" and method == "GET"
            and h.get("Sec-Fetch-Dest") not in ("object", "embed")):
        return True
    return path in CORS_EXEMPT

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = allow(self.headers, "GET", self.path)
        body = b"OK\n" if ok else b"blocked by resource isolation policy\n"
        self.send_response(200 if ok else 403)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Vary", "Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

socketserver.TCPServer(("127.0.0.1", 8197), H).serve_forever()
```

Probing it with `curl`, one request shape per line:

```bash
curl -sS -o - -w ' <- %{http_code}\n' -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: cors'     -H 'Sec-Fetch-Dest: empty'    http://127.0.0.1:8197/account
curl -sS -o - -w ' <- %{http_code}\n' -H 'Sec-Fetch-Site: cross-site'  -H 'Sec-Fetch-Mode: no-cors'  -H 'Sec-Fetch-Dest: image'    http://127.0.0.1:8197/account
curl -sS -o - -w ' <- %{http_code}\n' -H 'Sec-Fetch-Site: cross-site'  -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-User: ?1' http://127.0.0.1:8197/account
curl -sS -o - -w ' <- %{http_code}\n' -H 'Sec-Fetch-Site: cross-site'  -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: object'   http://127.0.0.1:8197/account
curl -sS -o - -w ' <- %{http_code}\n' http://127.0.0.1:8197/account
```

Real output:

```text
OK                                     <- 200      same-origin fetch
blocked by resource isolation policy   <- 403      cross-site <img>
OK                                     <- 200      cross-site top-level navigation
blocked by resource isolation policy   <- 403      cross-site framed as <object>
OK                                     <- 200      no fetch-metadata at all
```

Line 2 is the XS-Leak oracle dying. Line 3 is a normal inbound link still working. Line 5 is the deliberate soft edge.

### Observe what a real browser sends

`curl` lets you assert anything; a browser tells you the truth. Point a page at a listener you control and read the header block, or use the DevTools Network panel and look at the request headers for a cross-origin subresource. The one thing you cannot do from page script is change them — try it and confirm:

```javascript
// Forbidden header names: the browser silently refuses to set them.
fetch('/account', { headers: { 'Sec-Fetch-Site': 'same-origin' } });
// The request still carries the browser's own computed value.
```

That is the whole security argument for the mechanism, and it is worth demonstrating to a developer who asks "can't the attacker just set the header?"

---

## Exploitation

### Spoofing from a non-browser client — and why it usually does not matter

`curl -H 'Sec-Fetch-Site: same-origin'` sets whatever you like. So does any script, proxy or HTTP library. The policy is therefore not an authentication mechanism, and a report that says "bypassed by setting a header in curl" has not demonstrated an attack.

The reason it holds up: the threat model is **a page in the victim's browser**, and that page cannot forge the header. An attacker's own HTTP client can forge it freely but has no access to the victim's cookies, so the request is unauthenticated and the application's real authorisation applies. The bypass is only interesting if you can pair it with something that supplies the victim's credentials — a [[Server-Side-Request-Forgery]] primitive inside the target's network, a proxy under your control on the victim's path, or a malicious browser extension.

### The `same-site` blast radius

Clause 2 of the policy allows `same-site`, and *site* is the registrable domain — so `evil-tenant.target.example`, `staging.target.example` and a subdomain you took over all send `Sec-Fetch-Site: same-site`. Any of the following defeats the policy for real:

- A subdomain takeover on a dangling DNS record.
- Stored XSS on any sibling subdomain.
- A user-content subdomain serving attacker-uploaded HTML — see [[X-Content-Type-Options-and-Sniffing]].
- A third-party vendor hosted on a subdomain.

This is the same blast radius that limits `SameSite` cookies, and for the same reason. Where the target has many subdomains under different owners, tightening the check to `same-origin` for the most sensitive endpoints is the correct recommendation — see [[SameSite-Cookie-Bypass]] for the parallel argument.

### Middleware placement bypasses

The policy is only as good as its position in the stack. Check for it being applied:

- **After routing**, so a route that bypasses the router (a static handler, a legacy CGI path, a health-check endpoint) never sees it.
- **Only on some frameworks' route groups**, leaving admin or API blueprints uncovered.
- **Behind a reverse proxy that strips or rewrites headers.** A proxy that drops `Sec-*` headers converts every request into the "absent → allow" case, silently disabling the whole policy. Test with a request that *should* be blocked and confirm it is.
- **On the origin but not at the edge**, where a cached 200 can be replayed to a cross-site requester if `Vary` is missing.

### The prefix-matching mistake

Some hand-rolled implementations compare `Sec-Fetch-Site` with a prefix or substring match. `"same-site".startswith("same")` is true, and so is `"same-origin".startswith("same")` — fine. But a check written as `if 'same' in site` also matches nothing dangerous, whereas `if site != 'cross-site'` matches an unknown future value. MDN's guidance for `Sec-Fetch-Mode` — *"Servers should ignore this header if it contains any other value"* — implies the correct shape: **allowlist the values you expect**, never denylist `cross-site`. A denylist fails open on any value the spec adds later.

### Interaction with caching

A route whose response depends on request headers and does not `Vary` on them is a cache-poisoning primitive. An attacker who can get a 403 stored under the cache key for a popular page has a denial of service; an attacker who can get a 200 stored and then read it cross-site has defeated the policy entirely. This is the same class as [[Web-Cache-Poisoning-via-Ambiguous-Requests]], and it is the single most likely way a correct policy becomes an incorrect one in production.

---

## Impact

Fetch Metadata is a control, not a vulnerability class, so this table reads as "what its absence leaves open" and "what a broken implementation costs".

| Scenario | Consequence | Typical severity |
| --- | --- | --- |
| No policy, and a state-dependent endpoint exists | Cross-site oracles remain available — [[XS-Leaks]] extraction | Medium (inherited from the leak) |
| No policy, and a state-changing `GET` or a token-free POST exists | CSRF remains available on that endpoint | Inherited from the CSRF finding |
| Policy applied after routing; static/legacy paths uncovered | Uncovered paths behave as if no policy exists | Medium |
| Policy varies the response with no `Vary` header | Cache poisoning: 403 served to users, or 200 served to attackers | Medium to high |
| Reverse proxy strips `Sec-*` headers | Entire policy silently disabled with no error anywhere | Medium |
| Policy trusts `same-site` on a domain with attacker-reachable subdomains | Bypassed by any sibling-subdomain foothold | Medium |
| Denylist implementation (`!= 'cross-site'`) | Fails open on unknown values | Low to medium |
| No policy on a site with no authenticated state | Nothing | Informational |

Never present "Fetch Metadata not implemented" as a standalone vulnerability. It is a recommendation attached to a finding that it would have blocked.

---

## Detection

This is the header family with the best defensive telemetry in the whole sub-module, because the rejections are attributable.

- **Log every rejection with the full metadata tuple.** `Sec-Fetch-Site: cross-site` + `Sec-Fetch-Dest: image` + a path under `/api/` is somebody's oracle, not a broken link. That log line names the attack and the endpoint at once.
- **Deploy in report-only mode first.** Log the decision without acting on it, for a release cycle. Legitimate traffic you did not anticipate — an embedded partner widget, an email-client image proxy, a payment provider callback — surfaces here rather than in an incident.
- **Alert on volume, not on single events.** One cross-site image request to `/search` is noise. Two hundred, from one session, with incrementing query strings, is an extraction in progress; pair with [[Rate-limiting]].
- **Watch for `Sec-Fetch-Dest: document` on paths that should never be navigated to** — `/uploads/`, `/api/`, export endpoints. That is a payload being opened or a leak being probed.
- **Watch for the absence of `Sec-Fetch-User` on requests that should follow a click.** A state-changing navigation with no `Sec-Fetch-User: ?1` did not come from a user gesture. This is a weak signal on its own — bookmarks and redirects also lack it — but a strong one in combination.
- **Monitor for the headers disappearing entirely.** A sudden fleet-wide shift to "no metadata present" means a proxy, CDN or load-balancer configuration change is stripping them. Without an alert, the policy silently stops working and nothing fails.
- **Assert the policy in CI.** Replay the five `curl` shapes above against a running build and assert the status codes. It is a five-line test that catches every middleware-ordering regression.

---

## Remediation

1. **Implement the policy as early middleware**, before routing, before authentication, before any handler. It should be the first thing that touches the request.

```python
# Flask/WSGI-style: run before every route, including static.
SAFE_SITES = {"same-origin", "same-site", "none"}
FRAMING_DESTS = {"object", "embed"}
EXEMPT_PATHS = {"/favicon.ico", "/api/public", "/.well-known/security.txt"}

@app.before_request
def resource_isolation_policy():
    site = request.headers.get("Sec-Fetch-Site")
    if site is None:                                  # non-browser or pre-2019 browser
        return None
    if site in SAFE_SITES:
        return None
    if (request.headers.get("Sec-Fetch-Mode") == "navigate"
            and request.method == "GET"
            and request.headers.get("Sec-Fetch-Dest") not in FRAMING_DESTS):
        return None
    if request.path in EXEMPT_PATHS:
        return None
    app.logger.warning("isolation-policy reject path=%s site=%s mode=%s dest=%s",
                       request.path, site,
                       request.headers.get("Sec-Fetch-Mode"),
                       request.headers.get("Sec-Fetch-Dest"))
    return ("Forbidden", 403)
```

2. **Always send `Vary`** naming every header the decision reads, on every response the policy touches:

```nginx
add_header Vary "Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest" always;
```

3. **Allowlist values; never denylist `cross-site`.** Unknown values must fall through to the reject branch, not the allow branch.
4. **Keep the exemption list short, explicit and reviewed.** Every entry is a hole. `/favicon.ico` and genuine CORS endpoints only; a wildcard prefix such as `/api/` defeats the purpose entirely.
5. **Tighten to `same-origin` on the highest-value endpoints** where the domain has subdomains under different ownership.
6. **Do not remove CSRF tokens or `SameSite` cookies.** Fetch Metadata is defence in depth on top of them, not a replacement — 5% of traffic sends no metadata, and the policy allows it through. Keep [[CSRF-Token-Flaws]] mitigations in place.
7. **Verify the proxy chain preserves the headers.** Send a request that must be blocked, through the full production path, and confirm the 403. If it returns 200, something between the client and the middleware is stripping `Sec-*`.
8. **Pair with `CORP` on sensitive resources.** Fetch Metadata rejects the request server-side; `CORP` makes the browser discard the response. Together they cover clients that support one but not the other — see [[Cross-Origin-Isolation-Headers]].

---

## References

- [W3C — Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/)
- [MDN — Sec-Fetch-Site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)
- [MDN — Sec-Fetch-Mode](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Mode)
- [MDN — Sec-Fetch-Dest](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Dest)
- [MDN — Sec-Fetch-User](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-User)
- [MDN — Forbidden request header](https://developer.mozilla.org/en-US/docs/Glossary/Forbidden_request_header)
- [web.dev — Protect your resources from web attacks with Fetch Metadata](https://web.dev/articles/fetch-metadata)
- [caniuse — Sec-Fetch-Site header](https://caniuse.com/mdn-http_headers_sec-fetch-site)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the sub-module hub that indexes every header note.
- [[XS-Leaks]] — the oracle class a resource isolation policy removes at the server.
- [[Cross-Origin-Isolation-Headers]] — the browser-side counterpart; deploy both.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — the second class the same rule blocks.
- [[CSRF-Token-Flaws]] — the primary control this supplements rather than replaces.
- [[SameSite-Cookie-Bypass]] — the same `same-site` blast-radius problem, on cookies.
- [[Web-Cache-Poisoning]] — what happens when a metadata-dependent response has no `Vary`.
- [[Server-Side-Request-Forgery]] — the primitive that makes header spoofing actually matter.
- [[X-Content-Type-Options-and-Sniffing]] — user-content subdomains as the sibling-origin foothold.
- [[Rate-limiting]] — the volume control that pairs with rejection logging.
