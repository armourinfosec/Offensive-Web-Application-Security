# HTTP Security Response Headers

HTTP security response headers are directives a server attaches to its responses to tell the browser how to constrain the page it just received — which origins may supply scripts, whether the page may be framed, whether HTTPS is mandatory for future visits, and how much of the current URL leaks onward.

> [!warning] Authorised testing only
> Reading response headers is passive, but it is still traffic against someone else's infrastructure. Only enumerate hosts inside a written authorisation and its agreed window. The framing, sniffing, stripping and policy-bypass demonstrations described in the per-header notes must be run against your own lab targets.

---

## Overview

None of these headers fix a vulnerability. They shrink the blast radius of one that already exists. A strict `Content-Security-Policy` turns an injected `<script>` into a console error; a framing policy removes clickjacking as a delivery route; `Strict-Transport-Security` closes the plaintext window a network attacker needs to strip TLS. Report them as *mitigation gaps*, always paired with the concrete attack their absence re-enables.

This note is the **hub** for the sub-module. It covers what applies across the whole header set — how to read one, how coverage fails, how to grade severity, and how to configure them centrally. Each header family has its own note with the mechanism, the tests, the exploitation chain, detection and remediation in full.

> [!note] Where to go next
> [[Analyse-HTTP-Response-Security-Headers]] is the practical enumeration workflow — `curl`, `nuclei`, `httpx` and a proxy, across routes and hosts. Start there once you know what you are looking at.

---

## The header set

| Header family | Note | What it constrains | Common failure |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | [[HSTS]] | Plaintext HTTP to this host | Present only on the redirect; `max-age` far below a year |
| `Content-Security-Policy` | [[Content-Security-Policy]] | Which sources may load and execute | `'unsafe-inline'` in `script-src`; the `-Report-Only` variant mistaken for enforcement |
| `X-Frame-Options` / CSP `frame-ancestors` | [[Clickjacking]] | Who may frame this document | Set on the login page, absent on the pages worth framing |
| `X-Content-Type-Options` | [[X-Content-Type-Options-and-Sniffing]] | MIME-type guessing; wrong-typed script and style | Set globally while uploads are still served as `text/html` |
| `Referrer-Policy` | [[Referrer-Policy]] | How much of the URL leaks in `Referer` | An explicit `unsafe-url`; tokens in the URL to begin with |
| `Permissions-Policy` | [[Permissions-Policy]] | Device APIs and browser features, including in frames | Deprecated `Feature-Policy` syntax, silently discarded |
| `Cross-Origin-Opener/Embedder/Resource-Policy` | [[Cross-Origin-Isolation-Headers]] | Window references, embedding, and cross-site inclusion | `unsafe-none` / `cross-origin` — present, permissive, scored as a pass |
| `Cache-Control` on sensitive responses | [[Cache-Control-for-Sensitive-Responses]] | Whether private data is stored where someone else can read it | `no-cache` used where `no-store` is required |
| `Sec-Fetch-Site` / `-Mode` / `-Dest` / `-User` | [[Fetch-Metadata-Headers]] | *(request side)* Server-enforced resource isolation | Not implemented; or middleware placed after routing |

`Cross-Origin-Resource-Sharing-(CORS)` is the other response-header policy family and lives with the client-side attacks; see [[Cross-Origin-Resource-Sharing-(CORS)]].

---

## Two facts that drive nearly every finding

### 1. Headers are per-response, not per-application

A perfect header set on `/` proves nothing about `/admin`, `/api/v1/user`, a 404 page, or a file download. Coverage is almost always inconsistent, because policy is applied in application code rather than centrally. The **inconsistency itself is the finding**, and it is more valuable to a client than the header list, because it names the specific route where the control is absent.

Routes that must be sampled separately, every time:

| Route class | Why it differs |
| --- | --- |
| Authenticated pages | Frequently rendered by a different controller stack from the marketing pages |
| API endpoints | Often bypass the HTML middleware entirely |
| Error responses (4xx/5xx) | Skipped unless Apache `always` / nginx `always` is used |
| Static assets and uploads | Served by the web server, not the application — where `nosniff` matters most |
| File downloads | A separate handler, usually with hand-written headers |
| Redirects | HSTS on a plaintext 301 is ignored; a header here is not a header on the app |

> [!warning] The nginx inheritance trap
> `add_header` directives are inherited into a nested block **only if that block declares no `add_header` of its own**. A single `add_header` inside one `location {}` silently discards every header set at the `server {}` level for that route. This is the leading cause of "the header is there on the home page but not on `/api`" — check each route, not just the root. On Apache the equivalent is omitting `always`, which skips error responses.

### 2. Presence is not strength

`Content-Security-Policy: default-src *; script-src 'unsafe-inline' 'unsafe-eval'` is present and worthless. `Strict-Transport-Security: max-age=10` is present and worthless. `Cross-Origin-Opener-Policy: unsafe-none` is the explicit *no restriction* value. Scanners that grade on presence score all three as passing.

The permissive values worth memorising, because they read as configuration and mean nothing:

```text
content-security-policy-report-only: …          # never blocks anything
content-security-policy: … 'unsafe-inline' …    # the policy that lets XSS run
strict-transport-security: max-age=300          # lapses between sessions
cross-origin-opener-policy: unsafe-none         # the default, spelled out
cross-origin-resource-policy: cross-origin      # the default, spelled out
referrer-policy: unsafe-url                     # worse than sending nothing
permissions-policy: geolocation 'none'          # Feature-Policy syntax; discarded
cache-control: no-cache                         # stored on disk, revalidated
```

---

## How to read a header set

```bash
curl -sS -L -D - -o /dev/null https://target.example/
```

A live example against a well-configured host, showing what an effective set looks like in practice:

```text
HTTP/2 200
cache-control: max-age=0, private, must-revalidate
strict-transport-security: max-age=31536000; includeSubdomains; preload
x-frame-options: deny
x-content-type-options: nosniff
referrer-policy: origin-when-cross-origin, strict-origin-when-cross-origin
content-security-policy: default-src 'none'; base-uri 'self'; child-src ...
```

Work down the response asking three questions of every header, in order: **is it present**, **on which hop**, and **what is the value**. The third question is the only one that decides whether a control exists. The full enumeration workflow — redirect chains, authenticated routes, `nuclei`, `httpx`, bulk scripting — is in [[Analyse-HTTP-Response-Security-Headers]].

---

## Grading and reporting

A header finding written as "missing security headers, severity Medium" is worth nothing to a client and damages the report's credibility. Write it as a pair.

| Write this | Not this |
| --- | --- |
| "`/account/settings` is framable (no `frame-ancestors`, no `X-Frame-Options`); one framed click changes the recovery email, enabling account takeover." | "X-Frame-Options missing." |
| "Uploads are served from the application origin with no `Content-Type`; a `.txt` upload containing HTML executes script with the victim's session — PoC attached." | "X-Content-Type-Options not set." |
| "`/account` is served `public, max-age=600` behind a CDN; account B received account A's page (`x-cache: HIT`, evidence attached)." | "Cache-Control misconfigured." |
| "The site is not preloaded and `max-age` is 300s; a first visit on a new device is strippable." | "HSTS weak." |

And the honest negatives, which are what make the positives believable:

- A missing header on a static, unauthenticated page is informational. Say so — see [[Informational-Only-Issues]].
- A **present but permissive** value should be reported as *ineffective*, not as *compliant*.
- `Permissions-Policy` on a site that embeds nothing and requests no device API is noise.
- Never report a scanner grade as the finding. The grade is the input; the finding is the enabled attack.

---

## Legacy and superseded headers

| Header | Status | What to say in a report |
| --- | --- | --- |
| `X-XSS-Protection` | Deprecated. The Chrome XSS Auditor was removed in Chrome 78 and other engines followed. The filter itself introduced information-disclosure issues. | Recommend `X-XSS-Protection: 0` if anything, and point at CSP. Never report its absence as a vulnerability. |
| `Feature-Policy` | Superseded by `Permissions-Policy` (different syntax). | Historical context only — see [[Permissions-Policy]] for the migration trap. |
| `X-Content-Security-Policy`, `X-WebKit-CSP` | Pre-standard CSP prefixes for browsers long out of support. | Do not recommend; harmless if present. |
| `X-Frame-Options: ALLOW-FROM` | Never broadly implemented; never supported by Chromium. | Use `frame-ancestors` instead. |
| `Public-Key-Pins` | Removed from Chrome; not a current control. | Do not recommend. Certificate Transparency and CAA records replace it. |
| `X-Permitted-Cross-Domain-Policies` | Governs Adobe cross-domain policy files; relevant mainly to legacy Flash/PDF handling. | `none` is a cheap hardening value; low priority. See [[Cross-Domain-Policy-Files]]. |
| `Pragma: no-cache`, `Expires: 0` | HTTP/1.0 relics. | Harmless alongside a correct `Cache-Control`; a finding if relied on alone. |
| `Server`, `X-Powered-By`, `X-AspNet-Version` | Not security headers — they *leak* version information. | Recommend removal; see [[Misconfiguration-Vulnerabilities]]. |

---

## Setting the headers

### PHP

The original teaching script from this note, preserved and annotated. Note that `Feature-Policy` is retained only to match what older material emits — the `Permissions-Policy` line in the hardened version below is the current control.

```php
<?php

	// Set Strict-Transport-Security header

	$maxAge = 31536000; // 1 year in seconds
	$includeSubDomains = true;
	$preload = false;
	$headerValue = 'max-age=' . $maxAge;

	if ($includeSubDomains) {
		$headerValue .= '; includeSubDomains';
	}

	if ($preload) {
		$headerValue .= '; preload';
	}

	header('Strict-Transport-Security: ' . $headerValue);

	// Set X-Content-Type-Options header
	header('X-Content-Type-Options: nosniff');

	// Set X-Frame-Options header
	header('X-Frame-Options: SAMEORIGIN');

	// Set Content-Security-Policy header
	// NOTE: 'unsafe-inline' and 'unsafe-eval' defeat the anti-XSS purpose of
	// this policy. They are shown here because they are what most real
	// applications actually ship - treat their presence as a finding.
	$cspValue = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval';";
	header("Content-Security-Policy: $cspValue");

	// Set X-XSS-Protection header
	// DEPRECATED: the browser XSS filters this refers to have been removed.
	header('X-XSS-Protection: 1; mode=block');

	// Set Referrer-Policy header
	header('Referrer-Policy: strict-origin-when-cross-origin');

	// Set Feature-Policy header
	// SUPERSEDED by Permissions-Policy - kept for comparison only.
	header("Feature-Policy: geolocation 'self'; microphone 'none'; camera 'none'");

?>
```

A hardened version of the same script, with the deprecated entries dropped and the policy tightened:

```php
<?php

	header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
	header('X-Content-Type-Options: nosniff');
	header('X-Frame-Options: DENY');
	header('Referrer-Policy: strict-origin-when-cross-origin');
	header('Permissions-Policy: geolocation=(), camera=(), microphone=()');
	header('X-XSS-Protection: 0');           // explicitly disable the removed filter
	header('Cache-Control: no-store');       // for authenticated responses only

	// Per-response nonce: regenerate on every request, never reuse.
	$nonce = base64_encode(random_bytes(16));
	header(
		"Content-Security-Policy: default-src 'self'; " .
		"script-src 'self' 'nonce-{$nonce}'; " .
		"object-src 'none'; base-uri 'self'; " .
		"form-action 'self'; frame-ancestors 'none'"
	);

?>
<script nonce="<?= htmlspecialchars($nonce, ENT_QUOTES, 'UTF-8') ?>">
	// only scripts carrying this nonce will execute
</script>
```

### Apache (mod_headers)

```apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
Header always set Cross-Origin-Opener-Policy "same-origin"
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
```

The `always` keyword matters — without it the header is not applied to error responses, which is exactly the inconsistency testers find.

### Nginx

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;
```

Per-header variations — the routes that need a *different* value rather than the global one — are in each header's own note.

---

## Detection

What a defender sees, and how to verify coverage from the inside. Header-specific telemetry lives in each note; these are the cross-cutting checks.

- **CSP violation reports.** A `report-to` / `report-uri` endpoint receiving a burst of `script-src` violations naming an unfamiliar external host is a strong XSS-attempt signal. A steady trickle of violations from your own inline scripts means the policy was never finished.
- **Header-coverage monitoring.** Automate a check that samples authenticated routes, error pages, API endpoints, upload paths and static-file responses, not just `/`. Presence-only checks miss every weak-value case; assert on the *value*.
- **Edge versus origin drift.** Compare headers as emitted by the application with headers as observed at the public edge. A CDN or WAF adding, rewriting, or stripping headers is common, changes what users actually receive, and happens without any application deployment.
- **Report-only variants as a deployment signal.** `Content-Security-Policy-Report-Only`, `Cross-Origin-Opener-Policy-Report-Only` and `Cross-Origin-Embedder-Policy-Report-Only` all report without enforcing. Watching their violation streams is how a policy gets finished — and a target sending *only* the report-only variant is enforcing nothing.
- **CI as the real control.** Assert headers with an automated request against a running build, per route class, so a regression fails the pipeline rather than being discovered at the next assessment.
- **Header enumeration in your own logs.** A burst of `HEAD` or `GET /` requests from one source across many hostnames, with no follow-on asset requests, is someone running this check against you. It is usually benign; the useful response is to fix the gap it will find.

---

## Remediation

1. **Set headers centrally**, at the reverse proxy, edge, or a single application middleware — never per-controller. Route-by-route configuration is why coverage is always patchy.
2. **Use `always` on Apache and on every nginx `add_header`**, and audit nested `location {}` blocks for the inheritance trap.
3. **Deploy CSP in stages**: ship `Content-Security-Policy-Report-Only` first, collect violations, remove inline scripts and `eval` usage, then switch to the enforcing header. Do not stop at report-only and call it done. See [[Content-Security-Policy]].
4. **Use per-response nonces or hashes** instead of `'unsafe-inline'`, and add `'strict-dynamic'` once the nonce approach works so host allowlists stop being the weak point.
5. **Always include `object-src 'none'`, `base-uri 'self'`, `form-action 'self'` and `frame-ancestors`** — the directives most often omitted and most often used in bypasses.
6. **Set HSTS with at least a one-year `max-age`**, add `includeSubDomains` only after auditing every subdomain for plaintext dependencies, and treat preloading as a one-way door requiring client sign-off — see [[HSTS]].
7. **Send `Cache-Control: no-store` on every authenticated response**, and `Clear-Site-Data` on logout — see [[Cache-Control-for-Sensitive-Responses]].
8. **Put `CORP: same-origin` on resources with no cross-site consumers** and `COOP: same-origin` on authenticated documents, before considering COEP — see [[Cross-Origin-Isolation-Headers]].
9. **Add a server-side resource isolation policy** on `Sec-Fetch-*`, as early middleware — see [[Fetch-Metadata-Headers]].
10. **Strip version-disclosing headers** (`Server` detail, `X-Powered-By`) in the same configuration pass.
11. **Assert headers in CI** with an automated request against a running build, per route class, so a regression fails the pipeline.

---

## References

- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN — HTTP headers reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)
- [MDN — Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
- [OWASP Web Security Testing Guide — Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [IETF RFC 6797 — HTTP Strict Transport Security](https://datatracker.ietf.org/doc/html/rfc6797)
- [IETF RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [W3C — Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [W3C — Permissions Policy](https://www.w3.org/TR/permissions-policy/)
- [W3C — Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/)
- [WHATWG — MIME Sniffing Standard](https://mimesniff.spec.whatwg.org/)

---

## Related

- [[Analyse-HTTP-Response-Security-Headers]] — the practical enumeration workflow for every header on this page.
- [[HSTS]] — forcing HTTPS, `max-age`, `includeSubDomains`, preloading and the trust-on-first-use gap.
- [[Referrer-Policy]] — what each policy value leaks, and how a URL becomes a token disclosure.
- [[Permissions-Policy]] — device APIs and embedded frames, and the silent Feature-Policy migration failure.
- [[Cross-Origin-Isolation-Headers]] — COOP, COEP and CORP, and their relationship to [[XS-Leaks]].
- [[X-Content-Type-Options-and-Sniffing]] — MIME sniffing, `nosniff`, and uploads that become stored XSS.
- [[Fetch-Metadata-Headers]] — `Sec-Fetch-*` as a server-side resource isolation policy.
- [[Cache-Control-for-Sensitive-Responses]] — keeping authenticated responses out of every cache.
- [[Content-Security-Policy]] — the one header here that can stop an already-injected payload.
- [[Content-Security-Policy-Bypass]] — what to do when a policy is present but permissive.
- [[Clickjacking]] — framing, `X-Frame-Options` and `frame-ancestors` in full.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — the other response-header policy family, governing reads rather than execution.
- [[Same-Origin-Policy]] — the browser boundary every header here tightens or relaxes.
- [[Cookie-Attributes]] — the cookie-flag counterpart to these response headers.
- [[Misconfiguration-Vulnerabilities]] — where missing headers sit in the wider configuration checklist.
- [[Web-Application-Fundamentals/HTTP-(HyperText-Transfer-Protocol)|HTTP (HyperText Transfer Protocol)]] — protocol fundamentals underlying every header here.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Readme|Security Response Header Testing]] — sub-module hub.
- [[Secure-PHP-Development/Headers/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers (Secure PHP)]] — the defensive twin: emitting each of these headers from PHP and pinning them at the web-server layer.
