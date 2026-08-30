# Permissions-Policy

`Permissions-Policy` is the response header by which a document declares which browser features and device APIs it — and anything it embeds — is allowed to use, replacing the older `Feature-Policy` header with an incompatible syntax that fails silently when you get it wrong.

> [!warning] Authorized use only
> The demonstrations below request camera, microphone and geolocation access from a page. Run them against your own lab origins only. Prompting a real user's browser for device access during an engagement is out of scope unless the rules of engagement say otherwise in writing, and capturing media or location from a live user is never acceptable on the strength of a header finding.

---

## Overview

`Permissions-Policy` is a **W3C WebAppSec** specification, [Permissions Policy](https://www.w3.org/TR/permissions-policy/). It answers a question the [[Same-Origin-Policy]] does not: *this page is allowed to run — but is it allowed to open the camera, read the user's location, use the payment request API, or let an embedded third-party frame do so?*

Two things make it worth a note of its own rather than a checklist line.

**First, its real target is embedded content.** On a page that neither embeds frames nor requests a device API, the header changes nothing and its absence is noise. On a page that renders a third-party checkout iframe, an advert slot, an embedded map or a vendor chat widget, it is the only mechanism that stops that frame asking the user for their microphone under your origin's branding. Report it in that context or do not report it.

**Second, it is the one header on this page where the syntax changed under the same feature.** MDN's guide is explicit: *"Permissions Policy used to be called Feature Policy. The name has changed, and so has the HTTP header syntax, so bear this in mind if you have used Feature Policy in the past… The `<iframe allow=" ... ">` syntax has stayed the same."* A team migrating by find-and-replace on the header name produces a header the browser discards, with nothing in the response to indicate it — verified below.

**Browser support is genuinely partial and you must say so.** MDN labels the header **Limited availability**: *"This feature is not Baseline because it does not work in some of the most widely-used browsers."* Per caniuse, the `Permissions-Policy` HTTP header has partial support in Chrome and Edge from version 88, and is **not supported in Firefox or Safari**. Recommending it is still correct — it is a defence-in-depth control that works where it works — but presenting it as a control that protects all users is inaccurate.

---

## How It Works

### Syntax

From [MDN — Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy):

```http
Permissions-Policy: <directive>=<allowlist>
Permissions-Policy: <directive>=<allowlist>;report-to=<endpoint>
Permissions-Policy: <directive>=<allowlist>, <directive>=<allowlist>;report-to=<endpoint>
```

Directives are separated by commas; each is `feature=(allowlist)`. Note the structured-header shape: `=` between name and allowlist, parentheses around the list, quoted origins.

| Allowlist token | MDN definition | Note |
| --- | --- | --- |
| `*` | "The feature will be allowed in this document, and all nested browsing contexts (`<iframe>`s) regardless of their origin." | Must appear alone. This is "no restriction". |
| `()` | "The feature is disabled in top-level and nested browsing contexts. The equivalent for `<iframe>` `allow` attributes is `'none'`." | Must appear alone. The strictest value. |
| `self` | "The feature will be allowed in this document, and in all nested browsing contexts (`<iframe>`s) in the same origin only." | Shorthand for the document's own origin. May be combined with origins. |
| `src` | "…as long as the document loaded into it comes from the same origin as the URL in its `src` attribute. **This value is only used in the `<iframe>` `allow` attribute**, and is the *default* `allowlist` value in `<iframe>`s." | Invalid in the HTTP header. |
| `"<origin>"` | "The feature is allowed for specific origins (for example, `"https://a.example.com"`). Origins should be separated by spaces." | Quoted in the header, **unquoted** in an `<iframe allow>` attribute. |

MDN adds the combination rule: *"The values `*` and `()` may only be used on their own, while `self` and `src` may be used in combination with one or more origins."*

### The default allowlist trap

An unlisted feature is not disabled. MDN: *"Directives have a default allowlist, which is always one of `*`, `self`, or `none` for the `Permissions-Policy` HTTP header, and governs the default behavior if they are not explicitly listed in a policy."*

So `Permissions-Policy: geolocation=()` restricts geolocation and **leaves every other feature at its own per-directive default** — some of which are `*`. A policy is only as complete as the list of directives it names. There is no `default-src` equivalent here; you cannot deny-by-default in one token, and any report that treats the presence of a two-directive policy as "features restricted" is wrong.

### Inheritance and the one-way toggle

The MDN guide states three rules that decide what an embedded frame can do:

> "Scripts inherit the policy of their browsing context, regardless of their origin."
>
> "All `<iframe>`s inherit the policy of their parent page. If the `<iframe>` has an `allow` attribute *and* the parent page has a `Permissions-Policy`, the policies of the parent page and the `allow` attribute are combined, using the most restrictive subset. For an `<iframe>` to have a feature enabled, the origin must be in the allowlist for both the parent page and the `allow` attribute."
>
> "Disabling a feature in a policy is a one-way toggle. If a feature has been disabled for a child frame by its parent frame, the child cannot re-enable it, and neither can any of the child's descendants."

The practical consequence for a tester: **the header alone does not tell you what a frame can do.** You must read the parent header *and* the `allow` attribute on the specific `<iframe>` tag. The intersection is the answer.

```html
<!-- Parent sends: Permissions-Policy: camera=(self "https://checkout.partner.example") -->

<!-- Gets camera: origin is in the parent allowlist AND requested via allow -->
<iframe src="https://checkout.partner.example/pay" allow="camera"></iframe>

<!-- Does NOT get camera: not in the parent allowlist, allow attribute cannot re-enable -->
<iframe src="https://ads.vendor.example/slot" allow="camera"></iframe>

<!-- Does NOT get camera: in the parent allowlist but never requested -->
<iframe src="https://checkout.partner.example/pay"></iframe>
```

Note the quoting asymmetry: origins are quoted in the header (`"https://checkout.partner.example"`) and unquoted in the attribute (`camera "https://…"` is wrong in an `allow` attribute).

### Reporting

`;report-to=<endpoint>` routes violations to a Reporting API endpoint, giving a `permissions-policy-violation` report when a frame tries to use a blocked feature. Presence of `report-to` on a policy usually means the policy is being tuned rather than relied upon — worth noting, not worth reporting.

---

## Finding It

### Read the header

```bash
curl -sS -L -D - -o /dev/null https://www.cloudflare.com/ \
  | tr -d '\r' | grep -i '^permissions-policy'
```

Real output:

```text
permissions-policy: geolocation=(), camera=(), microphone=()
```

Three directives named, everything else at its per-directive default. That is a reasonable, honest deployment — and reading it as "features are locked down" would overstate it.

### Read the frames, not just the header

The header is half the picture. Enumerate every `<iframe>` and its `allow` attribute:

```bash
curl -sS https://target.example/checkout \
  | grep -oiE '<iframe[^>]*>' \
  | grep -oiE '(src|allow|sandbox|allowfullscreen)="[^"]*"'
```

Any frame from a third-party origin carrying `allow="camera; microphone; geolocation; payment"` is where the finding lives — especially if the parent policy names none of those directives, because then the per-directive default applies and the frame gets whatever that default permits.

### Query the live policy from the page

Chrome exposes the computed policy to script. On **Chrome 151** the object is still named `document.featurePolicy`; `document.permissionsPolicy` is `undefined`, so use the legacy name when testing today:

```javascript
// DevTools console on the page under test
typeof document.permissionsPolicy   // "undefined" in Chrome 151
typeof document.featurePolicy       // "object"

document.featurePolicy.allowsFeature('geolocation')                        // this document
document.featurePolicy.allowsFeature('microphone', 'https://evil.test')    // that origin, in a frame here
document.featurePolicy.allowedFeatures()                                   // everything currently permitted
document.featurePolicy.features()                                          // everything the engine knows about
```

Against a lab origin sending `Permissions-Policy: geolocation=(), camera=(), microphone=(self)`, Chrome 151 returned:

```text
geolocation                          -> false
camera                               -> false
microphone                           -> true
microphone for https://evil.test     -> false
```

That is the intersection computed by the engine itself. `allowedFeatures()` is the fastest way to find what the policy did *not* name.

### Prove the effect

A minimal lab origin that takes the policy from the query string, so you can flip values without editing config:

```python
# pp.py — lab origin: Permissions-Policy comes from ?pp=
import http.server, socketserver, urllib.parse

PAGE = b"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>permissions lab</title></head><body>
<pre id="out">running...</pre><script>
const out = document.getElementById('out');
navigator.geolocation.getCurrentPosition(
  p => out.textContent = 'geolocation allowed: got a position',
  e => out.textContent = 'geolocation error code=' + e.code + ' message=' + e.message
);
</script></body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        pol = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("pp", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if pol:
            self.send_header("Permissions-Policy", pol)
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)
    def log_message(self, *a):
        pass

socketserver.TCPServer(("127.0.0.1", 8191), H).serve_forever()
```

With `?pp=geolocation=()`, Chrome 151 wrote into `#out`:

```text
geolocation error code=1 message=Geolocation has been disabled in this document by permissions policy.
```

`code=1` is `PERMISSION_DENIED`, and the message names the mechanism — that is the string to screenshot for a retest.

### The silent-failure test

Now the same page with the **deprecated `Feature-Policy` syntax** in the `Permissions-Policy` header — exactly what a rename-only migration produces:

```http
Permissions-Policy: geolocation 'none'
```

Chrome 151 result: `#out` stayed at `running...` — the call went to the ordinary permission flow rather than being denied — and `document.featurePolicy.allowsFeature('geolocation')` returned `true`. The only trace was one console error:

```text
Error with Permissions-Policy header: Parse of permissions policy failed because of errors reported by structured header parser.
```

That message exists only in the browser's console. **Nothing in the HTTP response distinguishes a valid policy from a discarded one**, so no header scanner, no `curl` check and no CI assertion on presence will ever see it.

This is the single highest-value check in this note. A scanner sees `Permissions-Policy` present and scores a pass. The feature is not restricted. Always validate the value's *shape*: `feature=(…)` with parentheses, not `feature 'value'` with quotes — and confirm in a real browser console.

```bash
# Flag Feature-Policy syntax smuggled into a Permissions-Policy header
curl -sS -D - -o /dev/null https://target.example/ | tr -d '\r' \
  | grep -i '^permissions-policy:' \
  | grep -qE "=\(" || echo "[!] Permissions-Policy present but not in feature=(allowlist) form"
```

### Check for the deprecated header

```bash
curl -sS -D - -o /dev/null https://target.example/ | tr -d '\r' | grep -iE '^(feature-policy|permissions-policy)'
```

A live `Feature-Policy` header is not a vulnerability — it is dead configuration that some engines still honour and others ignore. Report it as maintenance debt and as evidence that the header set has not been reviewed recently, not as a control.

---

## Exploitation

There is no direct "exploit the missing `Permissions-Policy`". Its absence is a precondition that raises the ceiling on other bugs, and that is how to write it up.

### Escalating an embedded third party

A vendor frame you do not control — advertising, chat, analytics, an embedded map, a white-labelled checkout — inherits whatever the per-directive default allows when the parent names no directive. If that vendor is compromised, or simply sells a slot to someone who is, the frame can request device access. The prompt the user sees is scoped to the frame's origin in modern Chrome, but it appears *inside your page*, at the moment the user is interacting with your brand. That is the social-engineering value, and it is the argument that lands with a client.

```html
<!-- A page with no Permissions-Policy embedding an ad slot. -->
<iframe src="https://ads.vendor.example/slot" allow="camera; microphone; geolocation"></iframe>
```

Setting `camera=(), microphone=(), geolocation=()` on the parent makes that attribute inert, permanently, because disabling is a one-way toggle no descendant can reverse.

### Escalating an XSS

Injected script inherits the document's policy — MDN: *"Scripts inherit the policy of their browsing context, regardless of their origin."* So a payload landed via [[Cross-Site-Scripting(XSS)]] on a page with no restrictions can call `navigator.geolocation`, `getUserMedia()`, or the Payment Request API. It still faces the browser's own permission prompt, and on a site the victim has already granted camera access to (a video-call app, a KYC document-capture flow) that prompt may not reappear. The policy is what removes the capability from the payload entirely rather than relying on the prompt.

This is the correct framing for the finding: `Permissions-Policy` does not stop XSS, it limits what XSS can reach — the same relationship [[Content-Security-Policy]] has to script execution.

### Frames, clickjacking and consent

`Permissions-Policy` does not control framing; `frame-ancestors` and `X-Frame-Options` do. But a framable page with permissive feature defaults widens what a [[Clickjacking]] attack can extract: an overlay that gets one click on a "Allow" prompt is a materially different attack from one that gets a click on a settings toggle.

### Features worth naming in a report

Not all directives matter equally. These are the ones whose absence has a concrete story attached:

| Directive | Why it matters |
| --- | --- |
| `camera`, `microphone` | Media capture through an embedded frame or an XSS payload. |
| `geolocation` | Location disclosure — often a privacy/regulatory finding, not just a technical one. |
| `payment` | Payment Request API invoked from a frame the site did not intend to trust. |
| `fullscreen` | Full-screen abuse for a convincing spoofed UI. |
| `display-capture` | Screen sharing — the highest-impact of the media directives. |
| `usb`, `serial`, `hid`, `bluetooth` | Direct device access from a page; only relevant where the engine supports them. |
| `interest-cohort` / topics-style directives | Privacy posture; vendor-specific and versioned — verify against MDN before naming one in a report. |
| `cross-origin-isolated` | Interacts with COOP/COEP — see [[Cross-Origin-Isolation-Headers]]; a policy blocking it prevents isolation from taking effect. |

Do not enumerate directives from memory in a client deliverable. Check each one against its MDN reference page, because the directive list is versioned and some entries have been renamed or removed.

---

## Impact

| Scenario | What the attacker gains | Typical severity |
| --- | --- | --- |
| No policy; compromised third-party frame requests camera / microphone / screen share | Media capture inside a trusted-looking page | Medium to high |
| No policy; XSS on an origin the victim has already granted device permission to | Silent capture with no fresh prompt | Medium to high |
| No policy; embedded frame invokes Payment Request API | Convincing payment-flow spoof | Medium |
| Header present but written in `Feature-Policy` syntax | No restriction at all, plus a false pass in every scan report | Medium |
| Header restricts three features, silent per-directive defaults leave others open | Partial protection reported as complete | Low to medium |
| No policy on a page with no frames and no device-API usage | Nothing | Informational |
| `Feature-Policy` header still deployed alongside a correct `Permissions-Policy` | Nothing; maintenance debt | Informational |

Two of these rows are informational, and that is the honest distribution. A `Permissions-Policy` finding on a brochure site inflates a report; the same finding on an application that embeds a third-party payment frame is a real recommendation.

---

## Detection

- **Reporting API endpoint.** Point `report-to` at a collector and watch for `permissions-policy-violation` reports. A violation naming a feature your own code never uses, arriving from an embedded frame's origin, is the signal worth alerting on — it means a vendor's code changed behaviour without telling you.
- **Validate the value's shape in CI, not its presence.** Assert the header matches `^([a-z-]+=(\*|\(\)|\([^)]*\))(;report-to=[^,]+)?)(,\s*…)*$` in spirit: every directive must use `name=(…)`. This is the check that catches the silent Feature-Policy migration failure, and no off-the-shelf scanner performs it.
- **Inventory embedded origins as a controlled asset.** Every `<iframe src>` host on a sensitive page is an entity that can request device access under your policy. Diff that list on every release; a tag manager or ad exchange can change it without an engineering commit.
- **Grep templates for `allow` attributes.** `grep -rn 'allow="' templates/ src/` finds frames requesting capabilities. Cross-reference against the header: an `allow` for a feature the header does not name is relying on a per-directive default nobody chose.
- **Alert on a resurrected `Feature-Policy` header.** Its reappearance in a response set means a config was restored from an old backup or a rename was reverted.
- **Browser-support reality check in monitoring.** Because Firefox and Safari do not honour the header, do not treat it as a compensating control in a risk register that assumes all users. Server-side and design-level controls carry the load for those users.

---

## Remediation

1. **Decide whether the header is relevant at all.** If the application embeds no third-party frames and calls no device APIs, a minimal deny policy is cheap hardening and nothing more. Say that plainly rather than manufacturing severity.
2. **Deny the sensitive features explicitly.** There is no deny-by-default token, so name them:

```apache
Header always set Permissions-Policy "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=()"
```

```nginx
add_header Permissions-Policy "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=()" always;
```

```php
<?php
// Deny the sensitive set; grant narrowly on the specific routes that need it.
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), '
     . 'display-capture=(), payment=(), usb=(), fullscreen=(self)');
```

3. **Grant narrowly, per route and per origin.** The checkout page that genuinely needs a partner's camera access gets `camera=(self "https://checkout.partner.example")` on that route only — not a site-wide `camera=*`.
4. **Set the matching `allow` attribute on each frame.** The header opens the door; the attribute is still required for the frame to walk through it, and the browser applies the most restrictive subset of the two.
5. **Verify the syntax in a browser, not in a scanner.** Load the page in Chrome and check `document.featurePolicy.allowsFeature('camera')`. A header that parses is not the same as a header that applies.
6. **Remove any remaining `Feature-Policy` header** once `Permissions-Policy` is deployed and verified. Keeping both invites a future editor to update the wrong one.
7. **State the browser-support caveat in the recommendation.** "Not honoured by Firefox or Safari as of writing; verify against current MDN compatibility data before treating it as a control for all users." Clients remember advisers who volunteer that.
8. **Do not rely on it in place of server-side controls.** It restricts a browser API surface. It is not authorisation, and it does nothing for non-browser clients.

---

## References

- [W3C — Permissions Policy](https://www.w3.org/TR/permissions-policy/)
- [MDN — Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy)
- [MDN — Permissions Policy (guide)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Permissions_Policy)
- [MDN — Feature-Policy (deprecated)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Feature-Policy)
- [caniuse — Permissions Policy](https://caniuse.com/permissions-policy)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the sub-module hub that indexes every header note.
- [[Cross-Origin-Isolation-Headers]] — COOP/COEP/CORP, and the `cross-origin-isolated` directive that gates them.
- [[Content-Security-Policy]] — the same defence-in-depth relationship, applied to script execution rather than device APIs.
- [[Cross-Site-Scripting(XSS)]] — the payload whose reach this header narrows.
- [[Clickjacking]] — framing abuse, which this header does not address but interacts with.
- [[Same-Origin-Policy]] — the boundary this header operates alongside.
- [[Analyse-HTTP-Response-Security-Headers]] — enumerating this header across routes and hosts.
- [[Misconfiguration-Vulnerabilities]] — where a dead `Feature-Policy` header sits in the wider configuration review.
- [[Informational-Only-Issues]] — grading this finding honestly when the application embeds nothing.
