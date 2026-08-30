# Cross-Origin Isolation Headers

`Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy` and `Cross-Origin-Resource-Policy` are three W3C/WHATWG headers that, between them, decide who may hold a window reference to your document, which cross-origin subresources your document may pull in, and who may embed your resources — the three channels that carry most [[XS-Leaks]].

> [!warning] Authorized use only
> The oracles below interrogate a victim's authenticated state on a third-party origin from a page you control. Build and run them against applications you own or that appear in a signed engagement scope, using test accounts issued to you. A working frame-counting or window-reference oracle is a live data-extraction tool; never point one at a real user's session.

---

## Overview

These three headers were introduced for a reason that sounds unrelated to web application testing: after Spectre, browsers disabled `SharedArrayBuffer` and coarsened high-resolution timers, because a page sharing a process with cross-origin data plus a precise clock is a speculative-execution read primitive. The headers are the opt-in by which a document proves it is isolated enough to have those capabilities back.

The security-testing value is the side effect. To become isolated, a document must sever its window relationships with cross-origin documents and refuse subresources that have not opted in — which is exactly the set of channels an [[XS-Leaks]] oracle uses. A tester should read them the other way round from how the specs present them:

| Header | Set on | Question it answers | Leak channel it closes |
| --- | --- | --- | --- |
| `Cross-Origin-Opener-Policy` (COOP) | A **document** | Who may keep a `window` handle to me? | `window.length` frame counting, `window.opener` scripting, navigation probing, tab-nabbing |
| `Cross-Origin-Embedder-Policy` (COEP) | A **document** | What may I pull in? | Inbound: stops *this* page loading resources that never consented |
| `Cross-Origin-Resource-Policy` (CORP) | A **resource** | Who may embed me? | Cross-site resource inclusion, error-event and size-based oracles, XSSI |

Two structural facts drive every finding here:

1. **CORP is the one that protects your data; COEP protects your page.** CORP is the header a tester should look for on a sensitive endpoint. COEP is a deployment prerequisite for isolation, not a data-protection control in itself.
2. **The permissive values are the common ones.** `COOP: unsafe-none` and `CORP: cross-origin` are real production values and mean *no restriction*. A presence-only scanner scores them as configured. Cloudflare's own front page is a good live example:

```bash
curl -sS -L -D - -o /dev/null https://www.cloudflare.com/ \
  | tr -d '\r' | grep -iE '^cross-origin-'
```

```text
cross-origin-opener-policy: unsafe-none
cross-origin-resource-policy: cross-origin
```

Both headers present. Neither restricts anything. That is the finding pattern to recognise.

---

## How It Works

### Cross-Origin-Opener-Policy

COOP controls **browsing context group** membership. Two documents in the same group can hold `window` references to each other; documents in different groups cannot. Values, per [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy):

| Value | Effect |
| --- | --- |
| `unsafe-none` **(default)** | "The document permits sharing its browsing context group (BCG) with any other document." No restriction. |
| `same-origin` | "The document permits loading into BCGs that use COOP and contain only same-origin documents." The value required for cross-origin isolation. |
| `same-origin-allow-popups` | As `same-origin`, but the document may open `unsafe-none` documents into the same BCG via `window.open()` — the escape hatch for OAuth and payment popups it must talk to. |
| `noopener-allow-popups` | Documents are always opened into a new BCG except when navigated from another `noopener-allow-popups` document; "Severs connections between new document and opener, isolating the browsing context regardless of origin." |

The pragmatic reading: `same-origin` for anything sensitive, `same-origin-allow-popups` where an SSO or payment popup must be scripted, `unsafe-none` means the page is not protected.

### Cross-Origin-Embedder-Policy

COEP governs what the document may load in `no-cors` mode. Values, per [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy):

| Value | Effect |
| --- | --- |
| `unsafe-none` **(default)** | The document may load cross-origin `no-cors` resources without any explicit permission. |
| `require-corp` | Cross-origin `no-cors` resources must carry a `Cross-Origin-Resource-Policy` header permitting the embed, or be fetched in `cors` mode. |
| `credentialless` | Cross-origin `no-cors` resources may be loaded without CORP, but "Requests are sent **without credentials** (cookies omitted in request, ignored in response)." |

`require-corp` is the value that breaks deployments: every third-party image, font, script and frame must send CORP or support CORS. MDN gives the workaround — request the resource in `cors` mode instead:

```html
<img src="https://thirdparty.example/img.png" crossorigin />
```

### Cross-Origin-Resource-Policy

CORP is set **on the resource being protected**, and is the header that actually stops someone else's page reading or measuring yours.

| Value | Effect |
| --- | --- |
| `same-origin` | "Resources can only be loaded from the same origin" |
| `same-site` | "Resources can only be loaded from the same site" |
| `cross-origin` | "Resources can be loaded by any other origin/website" — no restriction |

Two limits matter, both from MDN's [CORP guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cross-Origin_Resource_Policy):

- **`no-cors` only.** *"The policy is only effective for `no-cors` requests, which are issued by default for CORS-safelisted methods/headers."* A `fetch()` in `cors` mode is governed by CORS, not CORP; CORP does not replace a CORS review.
- **Its purpose is exactly the leak class.** *"Cross-Origin Resource Policy was developed as a direct way for sites to block unwanted `no-cors` cross-origin requests. This is an effective defense against Spectre-like attacks, as the browser strips the body from given responses before an attacker can access them."*

### Achieving cross-origin isolation

MDN's requirement is precise, and all three parts must hold:

1. `Cross-Origin-Opener-Policy: same-origin`
2. `Cross-Origin-Embedder-Policy: require-corp` (or `credentialless`)
3. Not blocked by `Permissions-Policy: cross-origin-isolated` — see [[Permissions-Policy]]

When it holds, `self.crossOriginIsolated` becomes `true` and the document regains `SharedArrayBuffer`, unthrottled `performance.now()`, and `performance.measureUserAgentSpecificMemory()`.

Verified on a lab origin sending both headers, in Chrome 151:

```python
# coi.py — isolate only when the path starts with /isolated
if isolated:
    self.send_header("Cross-Origin-Opener-Policy", "same-origin")
    self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
```

```javascript
'crossOriginIsolated=' + self.crossOriginIsolated + '  SharedArrayBuffer=' + (typeof SharedArrayBuffer)
```

```text
// http://127.0.0.1:8194/          -> crossOriginIsolated=false  SharedArrayBuffer=undefined
// http://127.0.0.1:8194/isolated  -> crossOriginIsolated=true   SharedArrayBuffer=function
```

Note the direction of that result: turning these headers on *grants a capability*. Isolation is not a lockdown a tester should assume is defensive-only — an isolated document has a better clock, which is why it is only granted to documents that have given up their cross-origin window relationships.

---

## Finding It

### Enumerate all three, and read the values

```bash
curl -sS -L -D - -o /dev/null https://target.example/ | tr -d '\r' \
  | grep -iE '^cross-origin-(opener|embedder|resource)-policy'
```

Grade against this table rather than presence:

| Observed | Verdict |
| --- | --- |
| absent | Default applies: `unsafe-none` / `unsafe-none` / no restriction |
| `cross-origin-opener-policy: unsafe-none` | Explicitly no restriction — same as absent |
| `cross-origin-resource-policy: cross-origin` | Explicitly no restriction — same as absent |
| `cross-origin-opener-policy: same-origin` | Window-reference channels closed |
| `cross-origin-resource-policy: same-origin` / `same-site` | Cross-site embedding blocked |

### Check the resources that matter, not the homepage

CORP belongs on the endpoints whose *existence, size or error behaviour* is sensitive: profile images, invoice PDFs, per-user JSON, avatar endpoints keyed by user ID, "does this document exist" routes. Those are almost never the URL a scanner samples.

```bash
for p in / /api/me /api/documents/1 /avatar/1.png /invoice/1.pdf; do
  printf '%-24s ' "$p"
  curl -sS -o /dev/null -D - -m 10 "https://target.example$p" \
    | tr -d '\r' | grep -i '^cross-origin-resource-policy' || echo 'CORP: (absent)'
done
```

### Ask the browser whether isolation is in force

```javascript
// DevTools console on the page under test
self.crossOriginIsolated          // true only if COOP:same-origin AND COEP:require-corp|credentialless
typeof SharedArrayBuffer          // "function" when isolated, "undefined" otherwise
```

### Prove the COOP effect with a window-reference probe

The frame-counting oracle from [[XS-Leaks]] is the cleanest demonstration, because `window.length` is one of the very few properties readable on a cross-origin `WindowProxy`. Target page renders one `<iframe>` per search hit; opener page counts them.

```javascript
// Opener page on origin A. Returns the child-frame count of a cross-origin popup.
window.probe = function (url) {
  return new Promise(res => {
    const w = window.open(url, '_blank');
    setTimeout(() => {
      let r;
      try { r = 'closed=' + w.closed + ' frames=' + w.length; }
      catch (e) { r = 'threw: ' + e.name; }
      try { w.close(); } catch (e) {}
      res(r);
    }, 1200);
  });
};
```

Run against a target serving three frames, in Chrome 151:

```text
await probe('http://localhost:8189/search?q=secret')           -> "closed=false frames=3"
await probe('http://localhost:8189/search?q=secret&coop=1')    -> "closed=true frames=0"
```

The second request differs only in that the response carried `Cross-Origin-Opener-Policy: same-origin`. The opener's handle now reports a closed window with zero frames — **the oracle returns a constant, so it carries no information.** That two-line diff is the entire argument for COOP in a report, and it is far more convincing than quoting the spec.

Do the same probe as a *retest* artefact: run it before and after the fix and paste both lines.

### Prove the CORP effect with a load/error probe

```javascript
window.probe = (url) => new Promise(res => {
  const i = new Image();
  i.onload  = () => res('loaded  ' + i.naturalWidth + 'x' + i.naturalHeight);
  i.onerror = () => res('BLOCKED (error event)');
  i.src = url;
});
```

Against a lab image endpoint whose CORP value comes from the query string, embedded from a different origin, Chrome 151 returned:

```text
no CORP header      -> loaded  1x1
corp=cross-origin   -> loaded  1x1
corp=same-site      -> BLOCKED (error event)
corp=same-origin    -> BLOCKED (error event)
```

with these console errors, which are the strings to search for when triaging a broken third-party embed:

```text
Failed to load resource: net::ERR_BLOCKED_BY_RESPONSE.NotSameSite   @ …?corp=same-site
Failed to load resource: net::ERR_BLOCKED_BY_RESPONSE.NotSameOrigin @ …?corp=same-origin
```

> [!note] `localhost` and `127.0.0.1` are different sites
> In that lab the page was on `127.0.0.1` and the image on `localhost`, and `same-site` blocked it. An IP literal is its own site, so the two are neither same-origin nor same-site. Useful to know before you conclude a real target's `same-site` value is broken.

### Distinguish "protected" from "unreachable"

An `error` event alone does not prove CORP. A 404, a 403, a CORS rejection and a CORP block all fire `onerror`. Read the browser console for the `ERR_BLOCKED_BY_RESPONSE.NotSame*` string, or check the Network panel — the request is made and the response is discarded, so it appears in the log with a blocked status rather than not appearing at all.

---

## Exploitation

### What COOP removes: window-reference oracles

With `COOP: unsafe-none` (the default), an attacker page that opens or frames your document keeps a `WindowProxy` handle. The readable surface on that handle is small — `closed`, `length`, `frames`, `top`, `parent`, `opener`, `self`, `postMessage`, `blur`, `focus`, `close` — and every one of those is enough for a one-bit oracle:

- **`window.length`** — frame counting. One `<iframe>` per search hit turns a private search endpoint into a character-by-character extraction, as developed in [[XS-Leaks]].
- **`window.closed`** — navigation probing. A document that redirects a logged-out user elsewhere behaves differently from one that renders, and the difference shows in the handle's lifecycle.
- **`window.opener`** — the reverse direction. A page you open can navigate *you*, which is tab-nabbing: the user returns to a tab that now shows a credential-harvesting clone. `rel="noopener"` fixes it per-link; `COOP` fixes it for the whole document. See [[Open-Redirect-Exploitation]] for the delivery half.
- **`postMessage` broadcast** — a handle is a delivery address for messages, and a listener that does not check `event.origin` is a direct injection point; see [[postMessage-Vulnerabilities]].

### What CORP removes: cross-site inclusion oracles

Without CORP, any origin may `no-cors` load your resources. The response body is opaque, but three things are not:

- **Whether it loaded at all.** `onload` versus `onerror` on an `<img>`, `<script>` or `<link>` distinguishes 200 from 403/404 — "does invoice 4711 belong to this user" is a one-bit answer.
- **Intrinsic dimensions.** `naturalWidth`/`naturalHeight` on an image are readable cross-origin, so an avatar endpoint that returns different image sizes for different account states leaks that state.
- **Timing.** Load duration and cache-hit timing distinguish a cached resource from an uncached one, which is a "has this user visited X" oracle.

CORP is also the answer to classic **cross-site script inclusion (XSSI)**: a JSON or JSONP endpoint loaded via `<script src>` that assigns to a global, or a legacy endpoint that returns an array literal. `CORP: same-origin` stops the load before the parse.

### Why COEP does not protect your users

Common misreading in reports. `COEP: require-corp` restricts what *your* document may load; it does not stop anyone else loading your resources. It exists so a document can prove no unconsented cross-origin data has been pulled into its process, which is what earns it isolation. Recommending COEP as a data-protection control on an application that has no `SharedArrayBuffer` need is over-engineering, and it will break every third-party embed on the page. Recommend **CORP on sensitive resources** and **COOP on sensitive documents**; recommend COEP only where isolation is actually the goal.

### The `same-origin-allow-popups` gap

An application that must script an OAuth or payment popup will use `same-origin-allow-popups`. That value keeps the opener-side relationship with `unsafe-none` popups, so a document reachable through that path is not window-isolated. Where an SSO flow uses a popup and reads its result via `postMessage`, check that listener carefully — the popup's own COOP value determines whether the relationship exists at all, and the listener's origin check determines whether it is safe. Combine with [[OAuth-Token-Leakage]].

### What none of this fixes

These headers close *channels*. They do not fix the state-dependent behaviour that makes the channel informative. A search endpoint that renders one frame per hit still leaks to any same-origin XSS, to the network observer of an unpadded response, and to any future channel. The primary remediation for an XS-Leak is to make the observable behaviour state-independent; isolation headers are defence in depth over that. Say both in the report.

---

## Impact

| Scenario | What the attacker gains | Typical severity |
| --- | --- | --- |
| `COOP: unsafe-none` on a state-dependent search/document endpoint | Frame-counting oracle → extraction of private search terms or document titles | Medium to high |
| No CORP on a per-user resource whose existence is sensitive | Existence oracle — account enumeration, "is this user in this group" | Medium |
| No CORP on a legacy JSON/array endpoint loadable via `<script>` | Cross-site script inclusion — direct data read | High |
| No COOP + `window.opener` reachable from a user-supplied outbound link | Tab-nabbing → credential phishing on a page the user already trusted | Medium |
| `COOP: same-origin-allow-popups` with a `postMessage` listener that skips the origin check | Message injection into the authenticated document | High |
| Headers present with permissive values (`unsafe-none`, `cross-origin`) | Nothing beyond the above, but a false pass in every scanner report | Informational (as a header finding) |
| No isolation headers on a static site with no per-user state | Nothing | Informational |

Severity comes from **the state-dependent endpoint**, never from the header. A missing CORP on a public logo is nothing; a missing CORP on `/avatar/<user-id>.png` where a 404 means "no such account" is user enumeration.

---

## Detection

- **`Cross-Origin-Opener-Policy-Report-Only` and `Cross-Origin-Embedder-Policy-Report-Only`.** Both headers have report-only variants that emit Reporting API reports without enforcing. This is the correct way to deploy: turn on report-only, watch which popups and subresources *would* break, fix them, then enforce. A target sending only the report-only variant is enforcing nothing — read the header name as carefully as the value.
- **Watch for the isolation-breaking regression.** Once a site is cross-origin isolated, a single new third-party subresource without CORP breaks the page. Alert on COEP violation reports; they arrive before users complain.
- **Instrument the state-dependent endpoints.** Frame-counting and error-event oracles look like ordinary traffic in an access log — a burst of requests to the same endpoint with varying query strings from one session, with no follow-on asset requests. That signature is worth a rate-limit rule; see [[Rate-limiting]].
- **Cross-site `Sec-Fetch-Site` on a resource that has no cross-site consumers.** A resource that should never be embedded elsewhere, receiving `Sec-Fetch-Site: cross-site` requests, is being probed. That is the strongest single signal available for this class, and it is a reason to deploy [[Fetch-Metadata-Headers]] alongside CORP.
- **CI assertion on the sensitive-resource list.** Maintain an explicit list of endpoints that must carry `CORP: same-origin` and fail the build if one loses it. Header coverage on API routes is where drift happens.
- **Diff edge versus origin.** A CDN that normalises or drops `Cross-Origin-*` headers on cached responses silently removes the control for exactly the resources most likely to be embedded.

---

## Remediation

Order matters — the cheap, high-value changes come first, and the expensive one comes last.

1. **Put `CORP: same-origin` on every resource with no legitimate cross-site consumer.** Per-user JSON, avatars, invoices, exports, internal APIs. This is the highest value-per-unit-risk change of the three headers.

```nginx
location /api/ {
    add_header Cross-Origin-Resource-Policy "same-origin" always;
    add_header Cache-Control "no-store" always;   # repeat: nested add_header discards inherited ones
}

location /static/ {
    # Deliberately public assets — say so explicitly rather than leaving it to a default.
    add_header Cross-Origin-Resource-Policy "cross-origin" always;
}
```

2. **Put `COOP: same-origin` on authenticated documents.** Start with `Cross-Origin-Opener-Policy-Report-Only: same-origin`, find the flows that break (SSO popups, payment windows, print helpers), then enforce.

```apache
Header always set Cross-Origin-Opener-Policy "same-origin"
<LocationMatch "^/(sso|checkout)/">
    # These routes script a cross-origin popup and cannot use same-origin.
    Header always set Cross-Origin-Opener-Policy "same-origin-allow-popups"
</LocationMatch>
```

3. **Add `rel="noopener noreferrer"` to every user-supplied outbound link** regardless of COOP, because COOP is document-wide and links may render on pages that cannot adopt it. Modern browsers imply `noopener` for `target="_blank"`, but being explicit survives a `window.open()` call written by hand.

4. **Only deploy COEP when isolation is the goal.** If the application needs `SharedArrayBuffer` or precise timing (WASM-heavy tooling, media processing), roll out `Cross-Origin-Embedder-Policy-Report-Only: require-corp`, fix every reported subresource, then enforce alongside `COOP: same-origin`. If it does not need those, skip COEP; the breakage cost is real and the security return is indirect.

```php
<?php
// Sensitive authenticated document: close the window channels and the cache.
header('Cross-Origin-Opener-Policy: same-origin');
header('Cross-Origin-Resource-Policy: same-origin');
header('Cache-Control: no-store');
```

5. **Fix the oracle, not only the channel.** Make state-dependent endpoints behave uniformly: constant frame counts, constant status codes for "exists" and "does not exist", padded response sizes where practical. See [[XS-Leaks]] for the full defensive catalogue.
6. **Deploy [[Fetch-Metadata-Headers]] alongside.** A server-side rule rejecting cross-site non-navigational requests to sensitive endpoints protects clients whose engine does not honour CORP, and it produces log evidence when someone probes.
7. **Verify in a browser.** `self.crossOriginIsolated` and a repeat of the two probes above. A header that is present is not the same as a header that applies.

---

## References

- [MDN — Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)
- [MDN — Cross-Origin-Embedder-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)
- [MDN — Cross-Origin-Resource-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy)
- [MDN — Cross-Origin Resource Policy (guide)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cross-Origin_Resource_Policy)
- [WHATWG HTML Standard — cross-origin opener policies](https://html.spec.whatwg.org/multipage/browsers.html)
- [WHATWG Fetch Standard](https://fetch.spec.whatwg.org/)
- [XS-Leaks Wiki](https://xsleaks.dev/)
- [resourcepolicy.fyi — Consider deploying Cross-Origin Resource Policy](https://resourcepolicy.fyi/)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the sub-module hub that indexes every header note.
- [[XS-Leaks]] — the attack class these three headers exist to close; read it first.
- [[Fetch-Metadata-Headers]] — the server-side counterpart that works on clients ignoring CORP.
- [[Permissions-Policy]] — the `cross-origin-isolated` directive that can block isolation from taking effect.
- [[Same-Origin-Policy]] — the boundary these headers tighten.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — the other cross-origin header family, governing reads rather than embeds.
- [[postMessage-Vulnerabilities]] — what a surviving window reference is used for.
- [[Open-Redirect-Exploitation]] — the delivery half of `window.opener` tab-nabbing.
- [[Clickjacking]] — framing abuse, controlled by `frame-ancestors` rather than by these headers.
- [[Analyse-HTTP-Response-Security-Headers]] — enumerating these headers across routes and resources.
