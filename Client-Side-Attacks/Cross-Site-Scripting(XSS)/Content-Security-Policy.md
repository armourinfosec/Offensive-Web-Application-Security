# Content Security Policy

Content Security Policy (CSP) is a response header that tells the browser which sources a document is permitted to load and execute code from, and it is the only mechanism on the page that can stop an injected script that has *already* reached the DOM.

> [!warning] Authorized use only
> Reading a policy is passive, but everything you do with what you learn is not. Send probe requests, load crafted pages, and test candidate bypasses only against systems you own or have written authorisation to test. A payload that "only" fires `alert()` still executed attacker-controlled code in a real browser session.

---

## Overview

CSP is a deny-by-default allowlist expressed as a list of **directives**, each carrying a **source list**. The browser consults the policy at the moment it is about to fetch a subresource, execute an inline script, evaluate a string as code, navigate, or be framed. If nothing in the relevant source list matches, the operation is blocked and a violation is generated.

Two things make CSP unusual among security headers:

1. **It is a mitigation, not a fix.** A policy does not stop the injection; it stops the injection from becoming script execution. The underlying output-encoding bug still exists and still needs fixing — see [[XSS-Vulnerable-Code-Analysis]].
2. **It is almost always deployed badly.** In *CSP Is Dead, Long Live CSP!* (Weichselbaum, Spagnuolo, Lekies and Janc, ACM CCS 2016), Google analysed 1,680,867 hosts serving 26,011 unique policies and reported that **94.68 %** of policies with script restrictions contained a bypass, and that **14 of the 15** most commonly allowlisted script hosts served an unsafe endpoint. That paper is the reason `'strict-dynamic'` exists, and it is the reason a policy's mere *presence* proves nothing.

This note covers how a policy is built and how to build a good one. [[Content-Security-Policy-Bypass]] covers what to do when the policy in front of you is one of the 94.68 %. [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] places CSP alongside the other response headers you read during a header review.

---

## Delivering a policy

A policy is delivered either as an HTTP response header or as a `<meta>` element in the document head.

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: script-src 'nonce-r4nd0mBase64=='; object-src 'none'; base-uri 'none'
```

```html
<meta http-equiv="Content-Security-Policy" content="script-src 'self'; object-src 'none'">
```

The `<meta>` form has hard limits stated in the CSP Level 3 specification: `Content-Security-Policy-Report-Only` is **not** supported inside a `<meta>` element, and neither are the `report-uri`, `frame-ancestors`, and `sandbox` directives. A `<meta>` policy also does not apply to anything that precedes it in the document, including resources fetched from a `Link` response header.

### Parsing rules that decide exploitability

The spec's *parse a serialized CSP* algorithm splits the header on `;`, lowercases each directive name, and then:

> If policy's directive set contains a directive whose name is directive name, continue.

**The first occurrence of a directive wins; every later duplicate is silently discarded** (browsers emit a console warning). This is the single most important parsing fact for a tester: if you control a value that lands *before* the real `script-src`, injecting `;script-src 'unsafe-inline'` overrides it entirely. That is exactly the flaw walked through in [[Content-Security-Policy-Bypass]].

Multiple `Content-Security-Policy` headers behave the *opposite* way. Each header becomes its own policy, and **all** of them are enforced independently, so the effective permission set is the intersection. You cannot loosen a policy by appending a second header — only by injecting into an existing one.

---

## The directive set that matters

There are more than twenty directives. For anti-XSS purposes, five carry almost all the weight.

| Directive | Controls | Why it decides whether XSS fires |
| --- | --- | --- |
| `script-src` | Where JavaScript and WebAssembly may come from, plus whether inline script and `eval()` run | The directive an injected payload has to satisfy. Everything else is secondary. |
| `object-src` | `<object>` and `<embed>` | Legacy plugin content is a script-execution primitive. `'none'` is the only correct value in a modern app. |
| `base-uri` | The `<base href>` element | Without it, an injected `<base>` retargets every *relative* script URL — including nonce-carrying ones — to an attacker host. The spec calls this **nonce retargeting**. |
| `frame-ancestors` | Who may frame this document | The modern replacement for `X-Frame-Options`; the anti-[[Clickjacking]] control. |
| `default-src` | Fallback for the fetch directives | Sets the floor. If it is `*` or absent, the rest of the policy is decorative for anything you did not enumerate. |

Two more matter for exfiltration rather than execution:

- **`connect-src`** — governs `fetch()`, `XMLHttpRequest`, WebSocket, `sendBeacon()`. Once a payload runs, this is its outbound channel.
- **`form-action`** — governs where forms may submit. Gareth Heyes' *Using form hijacking to bypass CSP* (PortSwigger Research, 5 March 2024) makes the crucial point that **`default-src` does not cover `form-action`**, so an injected `<form action="https://attacker/">` or a `formaction` attribute will happily exfiltrate password-manager-filled credentials from a page whose `script-src` is airtight.

### The fallback chain — what `default-src` really covers

CSP3 §6.8.3 defines the fallback list for each fetch directive. Reading it tells you exactly which directives you must set explicitly:

| Effective directive | Falls back to |
| --- | --- |
| `script-src-elem` | `script-src` → `default-src` |
| `script-src-attr` | `script-src` → `default-src` |
| `style-src-elem` / `style-src-attr` | `style-src` → `default-src` |
| `worker-src` | `child-src` → `script-src` → `default-src` |
| `frame-src` | `child-src` → `default-src` |
| `object-src`, `img-src`, `media-src`, `font-src`, `connect-src`, `manifest-src` | `default-src` |
| `base-uri`, `form-action`, `frame-ancestors`, `sandbox`, `report-to`, `report-uri`, `require-trusted-types-for`, `trusted-types` | **nothing — no fallback at all** |

The bottom row is the trap. A policy of `default-src 'none'` still permits an injected `<base>` tag and still permits an injected form to post anywhere on the internet.

---

## Source expressions

```text
script-src 'self' https://cdn.example.com/lib/ 'nonce-AbC123==' 'strict-dynamic'
            ^      ^                            ^                ^
            |      host-source with a path      nonce-source     keyword-source
            keyword-source
```

| Expression | Effect |
| --- | --- |
| `'none'` | Nothing loads. Must be the only entry to take effect. |
| `'self'` | Same scheme, host, and port. Note that `'self'` includes any file an attacker can upload to your own origin. |
| `https:` | Any host over HTTPS. Effectively no restriction. |
| `*` | Any host. Also matches `data:`, `blob:`, and `filesystem:` only in some engines — never rely on it either way. |
| `https://cdn.example.com` | That host, any path, either port-default. |
| `https://cdn.example.com/lib/` | Trailing `/` means prefix match: `/lib/a.js` matches, `/other.js` does not. Without the trailing slash the path is matched exactly. |
| `*.example.com` | Any subdomain — including one an attacker takes over. |
| `data:` | Allows `data:` URLs. In `script-src` this is equivalent to `'unsafe-inline'` with extra steps. |
| `'unsafe-inline'` | Inline `<script>` blocks and inline event handlers execute. Defeats the purpose of the directive. |
| `'unsafe-eval'` | `eval()`, `new Function()`, and string-valued `setTimeout`/`setInterval` are permitted. |
| `'wasm-unsafe-eval'` | Permits WebAssembly compilation without permitting JavaScript `eval()`. |
| `'unsafe-hashes'` | Extends hash matching to inline event handlers, `style` attributes, and `javascript:` navigations. |
| `'nonce-<base64>'` | Only elements carrying that exact `nonce` attribute execute. |
| `'sha256-<base64>'` | Only inline scripts whose exact body hashes to this digest execute. `sha384-` and `sha512-` are also defined. |
| `'strict-dynamic'` | Trust propagates from a nonce/hash-approved script to scripts it injects; host and scheme sources in the same directive are ignored. |
| `'report-sample'` | Include a 40-character sample of the offending code in violation reports. |

> [!note] Path matching is asymmetric and is dropped across redirects
> CSP3 §6.7.2.12 defines path matching so that `/subdirectory/` matches `/subdirectory/file`, but not the reverse. More importantly, §6.7.2.8 only checks the path **"if expression contains a non-empty path-part, and redirect count is 0"**. An open redirect on an allowlisted host therefore erases the path restriction entirely. This is exploited in [[Content-Security-Policy-Bypass]] and is why path-scoped allowlists are weaker than they look.

---

## Nonces

A nonce is a per-response random token placed both in the policy and on every script tag the server intends to run.

```php
<?php
// Generate once per response, before any output.
$nonce = base64_encode(random_bytes(16));   // 128 bits, CSPRNG

header("Content-Security-Policy: "
     . "script-src 'nonce-{$nonce}' 'strict-dynamic'; "
     . "object-src 'none'; "
     . "base-uri 'none'");
?>
<!doctype html>
<html>
  <head>
    <script nonce="<?= htmlspecialchars($nonce, ENT_QUOTES, 'UTF-8') ?>" src="/static/app.js"></script>
    <script nonce="<?= htmlspecialchars($nonce, ENT_QUOTES, 'UTF-8') ?>">
      window.__BOOT__ = { user: <?= json_encode($user, JSON_HEX_TAG | JSON_HEX_AMP) ?> };
    </script>
  </head>
  <body>
    <p>Hello, <?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8') ?></p>
  </body>
</html>
```

```bash
openssl rand -base64 16
# s7TueEnrRMIkvMtx0VzySA==
```

The specification is explicit about the requirements (CSP3 §7.1, *Nonce Reuse*):

> If a server delivers a `nonce-source` expression as part of a policy, the server **MUST** generate a unique value each time it transmits a policy. The generated value **SHOULD** be at least 128 bits long (before encoding), and **SHOULD** be generated via a cryptographically secure random number generator.

Every violation of that sentence is a bypass — a **static** nonce hardcoded in a template, a **cached** nonce where a CDN stores the HTML and its header together, or a **predictable** nonce derived from `time()`, a counter, or the session identifier. All three reduce the policy to an allowlist entry the attacker can simply quote.

Nonces also carry two structural risks the spec names: **nonce hijacking via dangling markup** (§7.2.1) and **nonce retargeting via an injected `<base>`** (§7.3). Both are worked through in [[Content-Security-Policy-Bypass]]; the mitigation for the second is simply `base-uri 'none'`.

---

## Hashes

A hash source pins the exact bytes of an inline script. There is no per-response state, which makes hashes the right choice for a fully static site or a CDN-cached page where a nonce cannot be regenerated.

```bash
printf "%s" "alert('hi')" | openssl dgst -sha256 -binary | openssl base64
# XTqNqFSUlZHAW7f/OGNYSOEzxKhjdAAGMXoid2VEbJk=
```

```html
<!-- Content-Security-Policy: script-src 'sha256-XTqNqFSUlZHAW7f/OGNYSOEzxKhjdAAGMXoid2VEbJk=' -->
<script>alert('hi')</script>
```

The digest covers the script body **byte for byte** — a single added space invalidates it. Hashes normally apply only to inline `<script>` and `<style>` contents; `'unsafe-hashes'` extends them to event handlers and `javascript:` navigations, which is a real relaxation and should be a temporary migration aid only.

---

## `'strict-dynamic'`

`'strict-dynamic'` is the answer to the allowlist problem the Google paper identified. CSP3 §8.2 states its two effects precisely:

> `host-source` and `scheme-source` expressions, as well as the `'unsafe-inline'` and `'self'` keyword-sources will be ignored when loading script. `hash-source` and `nonce-source` expressions will be honored. […] Script requests which are triggered by non-"parser-inserted" script elements are allowed.

So with `script-src 'nonce-abc' 'strict-dynamic'`, a script that ran because it carried the nonce can then do this:

```javascript
// Allowed: createElement() produces a non-"parser-inserted" script element.
const s = document.createElement('script');
s.src = 'https://othercdn.not-example.net/dependency.js';
document.head.appendChild(s);

// Blocked: document.write() produces a "parser-inserted" script element.
document.write('<scr' + 'ipt src="/sadness.js"></scr' + 'ipt>');
```

That is a genuine trust *propagation* mechanism, and it is also its own risk. The spec's own warning:

> With `'strict-dynamic'`, scripts created at runtime will be allowed to execute. If the location of such a script can be controlled by an attacker, the policy will then allow the loading of arbitrary scripts.

Any `document.createElement('script')` whose `src` is derived from a URL parameter, `postMessage` data, or a JSON response becomes a full bypass. See [[DOM-Based-Cross-Site-Scripting]] for how to find those flows.

For backwards compatibility, `'unsafe-inline' https: 'nonce-…' 'strict-dynamic'` degrades cleanly: CSP1 browsers see `'unsafe-inline' https:`, CSP2 browsers see `https: 'nonce-…'`, CSP3 browsers see `'nonce-…' 'strict-dynamic'`.

---

## Report-only mode and reporting endpoints

`Content-Security-Policy-Report-Only` parses and evaluates identically but **never blocks anything**. It only reports. A target sending *only* the report-only header has no enforced policy at all — read the header name carefully before concluding a page is protected.

```http
Reporting-Endpoints: csp-endpoint="https://reports.example.com/csp"
Content-Security-Policy-Report-Only: script-src 'nonce-r4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'; report-to csp-endpoint
```

`report-to` names a group declared by the `Reporting-Endpoints` (or legacy `Report-To`) header. MDN records `report-to` support from Chrome 70, Safari 16.4, and Firefox 149; the older `report-uri` has been supported since Chrome 25, Firefox 23, and Safari 7 and is now deprecated. Because coverage of `report-to` is recent, MDN's guidance is to emit **both** during a rollout — browsers that understand `report-to` ignore `report-uri`.

You can also observe violations in-page without a collector:

```javascript
document.addEventListener('securitypolicyviolation', (e) => {
  console.log({
    directive: e.effectiveDirective,   // e.g. "script-src-elem"
    blocked:   e.blockedURI,           // e.g. "inline" or an absolute URL
    policy:    e.originalPolicy,
    sample:    e.sample,               // present when 'report-sample' is set
    line:      e.lineNumber
  });
});
```

---

## Designing a policy that is actually restrictive

The CSP3 specification defines **Strict CSP** (§8.5) as a `script-src` built only from nonces and/or hashes plus `'strict-dynamic'`, together with `base-uri` set to `'self'` or `'none'`. Google's web.dev guidance adds `object-src 'none'`:

```http
Content-Security-Policy: script-src 'nonce-{RANDOM}' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'
```

```http
Content-Security-Policy: script-src 'sha256-{HASHED_INLINE_SCRIPT}' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'
```

A fuller policy for an application that also wants exfiltration and framing control:

```http
Content-Security-Policy:
  default-src 'none';
  script-src 'nonce-r4nd0mBase64==' 'strict-dynamic' https:;
  style-src 'self';
  img-src 'self' data:;
  font-src 'self';
  connect-src 'self' https://api.example.com;
  frame-src 'none';
  object-src 'none';
  base-uri 'none';
  form-action 'self';
  frame-ancestors 'none';
  require-trusted-types-for 'script';
  trusted-types app-sanitizer;
  report-to csp-endpoint
```

Design rules, in the order they matter:

1. **Never allowlist hosts for `script-src`.** Use nonces or hashes. Every allowlisted origin is an origin whose entire content — JSONP endpoints, old framework builds, user uploads — becomes part of your trust boundary.
2. **Set `default-src 'none'` and enumerate upward.** CSP3 §8.6 notes that a policy lacking `default-src` cannot mitigate exfiltration at all, because some request types (prefetch, for example) are not addressable by any more-specific directive. It also warns that "a policy's exfiltration mitigation ability depends upon the least-restrictive directive allowlist" — `default-src 'none'; img-src *` exfiltrates fine.
3. **Always set `base-uri` and `form-action` explicitly.** Neither inherits from `default-src`.
4. **Set `object-src 'none'`** unless you genuinely still ship plugin content.
5. **Set `frame-ancestors`** rather than relying on `X-Frame-Options`.
6. **Add `require-trusted-types-for 'script'`** to close the DOM-sink half of the problem that CSP alone cannot reach — see [[Trusted-Types]].
7. **Roll out in report-only first**, fix the violations, then flip the header name.

---

## Impact

CSP weaknesses do not have impact on their own; they convert an otherwise-mitigated injection into a live one. Rate them by what they re-enable.

| Policy weakness | What it re-enables | Severity in a report |
| --- | --- | --- |
| `script-src` contains `'unsafe-inline'` | Any reflected or stored HTML injection becomes full XSS | Critical — the policy provides no XSS protection |
| No CSP, or report-only header only | Same as above; frequently mis-triaged as "CSP present" | Critical |
| `script-src` contains `*`, `https:`, or `data:` | Attacker hosts the payload anywhere and loads it | Critical |
| Allowlisted CDN or JSONP-capable origin | Script gadget or callback parameter yields execution | High |
| `script-src` reflects a request parameter | Policy injection; attacker writes their own `script-src` | High |
| Missing `base-uri` | `<base>` injection retargets relative script URLs, including nonced ones | High |
| Static, cached, or predictable nonce | Nonce is quotable by the attacker; equivalent to `'unsafe-inline'` | High |
| `'strict-dynamic'` with an attacker-influenced dynamic `script.src` | Arbitrary script load from a fully "strict" policy | High |
| `'unsafe-eval'` present | Template-injection and gadget chains that need `eval()` become viable | Medium — enabler, not execution |
| Missing `form-action` | Injected form or `formaction` exfiltrates credentials without any script | Medium to High |
| Missing `object-src` (and no `default-src`) | Plugin-based execution primitive | Medium |
| Missing `connect-src` | Unrestricted exfiltration channel once a payload runs | Medium |
| Missing `frame-ancestors` and `X-Frame-Options` | Clickjacking | Medium |

---

## Detection

**1. Read both header variants, on the route that matters** — policies differ per route, and a report-only header enforces nothing. Count the headers too: two `Content-Security-Policy` headers means two policies, both enforced.

```bash
curl -sD - -o /dev/null https://target.example.com/profile \
  | grep -iE '^content-security-policy(-report-only)?:'

# A route may set its policy in HTML rather than a header:
curl -s https://target.example.com/ | grep -io '<meta[^>]*content-security-policy[^>]*>'
```

**2. Split it into directives so you can actually read it:**

```bash
curl -sI https://target.example.com/ \
  | grep -i '^content-security-policy:' \
  | cut -d' ' -f2- | tr ';' '\n' | sed 's/^ *//'
```

**3. Triage the directives.** Ask, in order: is `script-src` present at all; does it contain `'unsafe-inline'`, `*`, `https:`, or `data:`; are nonces present and do they change between fetches; is `base-uri` set; is `object-src` set or covered by `default-src`; is `form-action` set.

Nonce freshness is a two-request check:

```bash
for i in 1 2; do
  curl -sI https://target.example.com/ | grep -io "nonce-[A-Za-z0-9+/=_-]*"
done
# Identical values across requests = static nonce = policy is bypassable.
```

**4. Automate the first pass.** `httpx` extracts CSP hosts, and `nuclei` ships templates for the common defects (verified locally with `nuclei -tl`):

```bash
httpx -u https://target.example.com -irh -json | jq '.header["content_security_policy"]'
httpx -l hosts.txt -csp-probe -silent

nuclei -u https://target.example.com -id weak-csp-detect,csp-script-src-wildcard
nuclei -u https://target.example.com -tags csp,misconfig
```

`weak-csp-detect` matches missing `script-src`/`object-src` and unsafe keywords (`unsafe-inline`, `unsafe-eval`, `unsafe-hashes`, `*`, `data:`, `blob:`) in `script-src` or `default-src`; `csp-script-src-wildcard` matches a `*` inside `script-src`.

**5. Score it properly.** Google's [CSP Evaluator](https://csp-evaluator.withgoogle.com/) parses a policy and flags each weakness with the reasoning, and it is the fastest way to turn a header into a finding you can justify.

**6. Watch the browser.** Load the page with DevTools open. Violations name the `effectiveDirective` and the `blockedURI`, which tells you which directive you actually have to defeat.

> [!tip] A blocked payload is not an encoded payload
> If `alert(1)` does not fire, check the console before writing the endpoint off. A CSP violation means the injection **worked** and only execution was stopped — that is still a finding, and the policy may well be bypassable.

---

## Remediation

- **Deploy a Strict CSP.** `script-src 'nonce-{RANDOM}' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'`. Add `require-trusted-types-for 'script'` once [[Trusted-Types]] adoption is under way.
- **Delete every host allowlist from `script-src`.** If a third-party script must load, give the `<script>` tag the nonce and let `'strict-dynamic'` propagate trust to its dependencies.
- **Generate the nonce per response** from a CSPRNG, at least 128 bits, and never store it in a template, a cookie, a cache key, or a full-page cache.
- **Never emit `'unsafe-inline'` in `script-src`.** If legacy inline handlers block the rollout, migrate them to `addEventListener` — `'unsafe-hashes'` is a temporary bridge, not a destination.
- **Remove `'unsafe-eval'`.** If WebAssembly is the only reason it is present, use `'wasm-unsafe-eval'` instead.
- **Set the directives that do not inherit:** `base-uri`, `form-action`, `frame-ancestors`. `default-src 'none'` does not cover any of them.
- **Set `default-src 'none'`** and enumerate the directives the application genuinely needs, keeping in mind that the weakest directive determines the exfiltration ceiling.
- **Never build a policy by string concatenation with user data.** Treat the policy the same as any other output context; if a value must appear in it, allowlist it against a fixed set of known-good strings rather than filtering.
- **Roll out with `Content-Security-Policy-Report-Only` plus `Reporting-Endpoints`**, triage real violations for a full release cycle, then switch to the enforcing header without changing the policy text.
- **Keep fixing the injection.** CSP is defence in depth. The durable remediation is contextual output encoding and framework auto-escaping — see [[Cross-Site-Scripting(XSS)]].

---

## References

- [W3C — Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) — the normative source for parsing, matching, `'strict-dynamic'`, nonce requirements (§7.1), nonce hijacking (§7.2), nonce retargeting (§7.3), Strict CSP (§8.5), and exfiltration (§8.6).
- [MDN — Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy) — directive reference and per-directive browser compatibility.
- [MDN — Content-Security-Policy-Report-Only](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy-Report-Only)
- [Weichselbaum, Spagnuolo, Lekies, Janc — *CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy*, ACM CCS 2016](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/)
- [web.dev — Mitigate cross-site scripting with a strict Content Security Policy](https://web.dev/articles/strict-csp)
- [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/)
- [Gareth Heyes — Using form hijacking to bypass CSP, PortSwigger Research](https://portswigger.net/research/using-form-hijacking-to-bypass-csp)
- [OWASP Cheat Sheet — Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [content-security-policy.com — directive quick reference](https://content-security-policy.com/)

---

## Related

- [[Content-Security-Policy-Bypass]] — the offensive counterpart: what to do with each of the weaknesses catalogued above.
- [[Trusted-Types]] — the companion directive pair that closes the DOM-sink half of the XSS problem CSP alone cannot reach.
- [[Cross-Site-Scripting(XSS)]] — the vulnerability class CSP exists to mitigate, and the encoding fixes that actually close it.
- [[DOM-Based-Cross-Site-Scripting]] — sinks and sources; the flows that make `'strict-dynamic'` and `'unsafe-eval'` dangerous.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — where CSP sits in a full response-header review.
- [[Analyse-HTTP-Response-Security-Headers]] — practical header-review workflow against a live target.
- [[Clickjacking]] — the attack `frame-ancestors` is the control for.
- [[Same-Origin-Policy]] — the boundary CSP tightens; CSP restricts what an origin may load, SOP restricts what it may read.
- [[Cookie-Attributes]] — `HttpOnly` decides how much a successful CSP bypass is actually worth.
