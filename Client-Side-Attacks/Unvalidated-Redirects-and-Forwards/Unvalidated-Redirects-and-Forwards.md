# Unvalidated Redirects and Forwards

Unvalidated redirects and forwards occur when an application decides *where to send the user next* — or *which internal resource to serve* — from a value the user controls, without checking that the destination is one the application intended to allow.

> [!warning] Authorised use only
> A working proof of concept for this class is a live phishing link on somebody else's domain. Only test applications you own or have explicit written authorisation to test, point every demonstration at a benign destination you control, and never send the resulting URL to a real user.

---

## Overview

Every non-trivial web application moves the user around. You log in and land back on the page you were reading; you click a tracked link in a newsletter and arrive at the article; you finish a payment and return to the merchant; you authorise an OAuth client and come back to its callback. In each case the application had to be told where "back" is, and the cheapest way to tell it is to put the destination in the request:

```http
GET /login?returnTo=/account/settings HTTP/1.1
Host: app.example.com
```

That parameter is the vulnerability. If the handler takes `returnTo` and emits it in a `Location` header — or assigns it to `location.href` in the browser — without checking it, an attacker supplies their own destination and the application faithfully sends the victim there. The URL the victim clicked was on the real domain, served over the real certificate, with the real branding on the interstitial. The application has lent the attacker its reputation.

The class is catalogued as **CWE-601, "URL Redirection to Untrusted Site (Open Redirect)"**, and it was **A10 in the OWASP Top 10 2013** under this note's name. It was dropped from the 2017 list on prevalence-and-impact grounds, which is a large part of why it is still routinely triaged as "informational" — a judgement that is defensible for the flaw in isolation and wrong for almost every flaw in context. [[Open-Redirect-Exploitation]] is the note that makes that argument properly.

---

## Redirect versus forward — they are not the same bug

The two halves of the name describe genuinely different mechanisms, and conflating them produces bad test cases.

A **redirect** is a round trip. The server answers with a `3xx` status and a `Location` header, the *browser* sees it, and the browser issues a fresh request to the new URL. The address bar changes. The destination can be any origin. This is the half that produces phishing, OAuth token theft, and SSRF filter bypass.

```php
<?php
// Redirect: the browser is told to go somewhere else. The destination is
// attacker-reachable because a Location header may name any origin.
$next = $_GET['next'] ?? '/';
header('Location: ' . $next, true, 302);
exit;
```

A **forward** is internal dispatch. Control passes to another server-side resource inside the same request. No `3xx` is emitted, the browser never learns anything happened, and the URL in the address bar does not change. The destination is a path on the server, not a URL.

```php
<?php
// Forward: the "destination" is a server-side resource. Nothing reaches the
// browser except the rendered output of whatever page was chosen.
$page = $_GET['page'] ?? 'home';
include __DIR__ . '/pages/' . $page . '.php';   // unvalidated forward
```

The equivalent in Java Servlets is `RequestDispatcher.forward()`; in ASP.NET it is `Server.Transfer()`.

| | Redirect | Forward |
| --- | --- | --- |
| Mechanism | `3xx` + `Location`, or client-side `location` assignment | Server-side dispatch within one request |
| Browser involved | Yes — it issues a second request | No |
| Address bar changes | Yes | No |
| Destination namespace | Any URL, any origin | A server-side path or handler |
| Primary consequence | Phishing, credential and token theft, SSRF bypass | Access-control bypass, reaching admin-only handlers |
| Escalates to | OAuth code theft, XSS via `javascript:` | Local file inclusion, remote code execution |
| Relevant note | This folder, plus [[Open-Redirect-Exploitation]] | [[File-Inclusion-Vulnerability]], [[Access-Control-Vulnerabilities-in-Web-Applications]] |

The practical consequence: an unvalidated **forward** is an access-control and file-inclusion problem — the attacker is trying to reach `admin/dashboard` or `../../../../etc/passwd`, not `evil.com`. An unvalidated **redirect** is a trust-abuse problem. Test them with different payloads and report them under different findings. Everything else in this folder concerns redirects.

---

## Where the destination parameter lives

Redirect parameters cluster in predictable places. Hunt by name first, then by behaviour.

| Parameter names | Where it appears | Why it matters |
| --- | --- | --- |
| `returnTo`, `return_url`, `next`, `continue`, `redirect`, `redirect_to`, `RelayState` | Login, logout, registration, step-up authentication | Fires *after* the victim authenticates, so the browser is in a trusted state when the redirect happens |
| `redirect_uri`, `callback`, `callbackUrl`, `response_uri` | OAuth 2.0 / OIDC authorisation endpoints, SSO callbacks | The redirect carries an authorisation code or token in the URL — the highest-impact instance of the class |
| `url`, `u`, `link`, `out`, `go`, `goto`, `target`, `dest`, `destination` | Click-trackers, outbound-link interstitials, newsletter and marketing links | Designed to accept arbitrary URLs, so validation is often deliberately loose |
| `image_url`, `source`, `feed`, `webhook`, `import` | Server-side fetchers, importers, previewers | Not a browser redirect at all — a fetch. This is [[Server-Side-Request-Forgery]] territory |
| `path`, `page`, `view`, `template`, `module` | Router and dispatcher endpoints | Usually a *forward*, not a redirect — pivot to file inclusion and access control |
| Fragment (`#next=`, `#url=`) | Single-page applications | Never reaches the server; the redirect is performed by JavaScript, so it is invisible in proxy history — see [[DOM-Based-Cross-Site-Scripting]] for the source/sink model |

Three places the parameter hides rather than appearing plainly:

- **Encoded or wrapped.** Base64, double URL-encoding, or a JSON blob in a cookie. The graded PHP series in [[Unvalidated-Redirects]] works through decoding variants deliberately.
- **Signed.** The destination is accompanied by an HMAC or MD5 hash. This protects the URL from *tampering* while never validating the *destination* — an important distinction the series demonstrates by forging valid hashes.
- **Stored.** The destination was written to the session on an earlier request and replayed later. The redirect and its injection point are in different requests, so a per-request scanner will never connect them.

---

## Three ways the redirect is performed

The same logical flaw has three implementations, and they behave differently under test — a fact that matters far more than it appears, because only one of them can bypass `SameSite=Strict`.

```php
<?php
// 1. Server-side: a real 3xx. Visible in proxy history as a status line and a
//    Location header. This is the form that follows into SSRF fetchers.
header('Location: ' . $_GET['url'], true, 302);
exit;
```

```html
<!-- 2. Meta refresh: no 3xx, a 200 whose body performs the navigation.
     A response-body grep for "Location:" will miss this entirely. -->
<meta http-equiv="refresh" content="0;url=https://evil.example.net/">
```

```html
<!-- 3. Client-side: the destination is read from the URL by script and
     assigned to a navigation sink. Nothing about it reaches the server, so
     the parameter may live in the fragment and never appear in any log. -->
<script>
  const next = new URLSearchParams(location.search).get('next');
  location.href = next;          // sink
</script>
```

Confirm which one you are looking at before you write the finding. A server-side redirect is trivially provable with `curl -i`. A client-side redirect returns `200 OK` with no `Location` at all and must be found by reading the JavaScript.

---

## The notes in this folder

| Note | What it gives you |
| --- | --- |
| [[Unvalidated-Redirects]] | The core lab: a graded PHP series `redirect.php` … `redirect-9.php`, each adding one more defensive idea — no validation, URL-decoding, plain MD5, salted MD5, double MD5, substring regex, prefix regex, prefix regex plus `@` blocking — and each shown to be insufficient. Read it in order; the progression is the lesson. |
| [[Open-Redirect-Payload]] | A large bypass reference (~32 KB) of URL variants: userinfo `@` forms, appended and look-alike subdomains, scheme confusion, `javascript:`, single and double encoding, encoded whitespace and newlines, fragments, backslashes, multiple slashes, protocol-relative forms, and nested redirect chains. A checklist to work through against a filter you have already read — not a spray list. |
| [[Open-Redirect-Exploitation]] | Why the severity argument is wrong, and the chains that prove it: OAuth `redirect_uri` code theft, SSRF allow-list bypass, `SameSite` cookie bypass, credential phishing on the trusted domain, and token leakage via `Referer`. Contains the verified cross-parser table showing which bypasses defeat which validator. |
| [[Client-Side-Attacks/Unvalidated-Redirects-and-Forwards/Readme\|Sub-area Readme]] | The sub-area map of content: learning objectives, lab sequence, best practices, and a troubleshooting table. |

---

## Impact

| Scenario | Consequence | Realistic severity |
| --- | --- | --- |
| Open redirect on a public marketing page | Phishing link on the organisation's domain; email filters and users see a trusted host | Low on its own |
| Redirect fires after authentication (`returnTo`) | The victim is already logged in when the navigation happens; a cloned "session expired" page is highly convincing | Low–Medium |
| Redirect leaks a secret in the query string via `Referer` | Password-reset token, invite token, or authorisation code disclosed to the attacker's host | Medium–High |
| Open redirect on an OAuth client's registered `redirect_uri` | Authorisation code or access token delivered to the attacker; full account takeover where PKCE is absent | High–Critical |
| Open redirect on a host inside an SSRF allow-list | Every URL-validation control in the fetcher is bypassed in one hop | High–Critical, depending on what the fetcher can reach |
| Client-side redirect used as a `SameSite=Strict` bypass | The final request is same-site, so restricted cookies are attached and CSRF becomes exploitable again | Medium–High |
| `javascript:` or `data:` accepted as a destination | Script execution in the application's origin — this is no longer a redirect finding | High |
| Unvalidated **forward** | Reaching handlers the router was supposed to gate, or including arbitrary server-side files | Medium–Critical |

---

## Detection

**Enumerate candidate parameters from historical data.** Archived URLs surface redirect parameters that are not linked from the live application. All tools below were confirmed present on the authoring machine with `command -v`.

```bash
# gau 2.2.4 — pull archived URLs, keep the ones with redirect-shaped parameters
gau --subs app.example.com \
  | grep -Ei '[?&](returnTo|return_url|next|continue|redirect|redirect_to|redirect_uri|callback|url|u|go|goto|dest|destination|target|out|link)=' \
  | sort -u > candidates.txt
```

```bash
# katana — crawl the live application for the same parameter names
katana -u https://app.example.com -jc -d 3 -silent \
  | grep -Ei '[?&](next|url|redirect|returnTo|dest|continue)=' | sort -u >> candidates.txt
```

```bash
# arjun — when no parameter is visible, guess one against a redirect-looking endpoint
arjun -u https://app.example.com/login -m GET
```

> [!note] `gf` patterns are not bundled
> `gf` is installed on this machine but `gf -list` returns nothing — the pattern files ship separately and must be placed in `~/.gf` before `gf redirect` will work. The `grep -E` above does the same job with no setup.

**Confirm from the raw response, never from the browser.** The finding is the status line and the `Location` header. Whether a browser chooses to follow it depends on the scheme, mixed-content rules, and interstitials, none of which change whether the application is vulnerable.

```bash
# curl 8.20.0 — -i shows headers, and deliberately NOT -L so the hop is visible
curl -isk 'https://app.example.com/login?returnTo=//redirect-target.test/' \
  | head -20
```

```text
HTTP/1.1 302 Found
Date: Thu, 20 Aug 2026 09:14:22 GMT
Location: //redirect-target.test/
Content-Length: 0
```

A `Location` you control — absolute, protocol-relative, or otherwise — is the vulnerability.

**Batch the candidate list.** Substituting a single marker host into every parameter and grading the `Location` header scales to thousands of URLs.

```bash
# qsreplace rewrites every query-string value; httpx reports status + redirect target
cat candidates.txt \
  | qsreplace 'https://redirect-target.test/' \
  | httpx -silent -status-code -location -mc 301,302,303,307,308 \
  | grep -i 'redirect-target.test'
```

Use a host you own as the marker. A well-known third-party domain generates real traffic to an uninvolved party and muddies the report.

**Find the client-side variants by reading, not by proxying.** A DOM-based redirect returns `200 OK` with no `Location`. Grep the JavaScript for navigation sinks fed from URL-derived sources.

```bash
# Pull scripts and look for navigation sinks
curl -s https://app.example.com/app.js \
  | grep -nE 'location(\.href|\.assign|\.replace)?\s*=|location\.(assign|replace)\(|window\.open\(|http-equiv=.refresh'
```

Then trace each hit backwards to its source — `location.search`, `location.hash`, `document.referrer`, `postMessage` data. [[DOM-Based-Cross-Site-Scripting]] covers that source-to-sink discipline in depth and its sink list applies unchanged here.

**Detect unvalidated forwards separately.** They produce `200`, not `3xx`, and the tell is a change in *page content* with no change in URL. Probe with path payloads rather than URLs: `?page=admin/dashboard`, `?page=../../config`, `?view=%2e%2e%2fetc%2fpasswd`.

---

## Remediation

**Do not accept a URL.** The only design with no bypass is one where the user never supplies a destination. Accept an opaque key and resolve it server-side.

```php
<?php
// Indirect mapping: the user supplies a key, never a URL. There is no parser
// to disagree with, no encoding to normalise, and no allow-list to get wrong.
$destinations = [
    'settings' => '/account/settings',
    'billing'  => '/account/billing',
    'home'     => '/',
];

$key  = $_GET['next'] ?? 'home';
$dest = $destinations[$key] ?? '/';        // safe default, never the user value

header('Location: ' . $dest, true, 302);
exit;
```

**If a destination must be accepted, prefer a relative path and reject everything else.** A path with no scheme and no authority cannot leave the origin — but it must be checked against the *parsed* result, because `//evil.com` and `/\evil.com` are paths to a naive check and origins to a browser.

```php
<?php
function safe_relative_path(string $candidate): string {
    // Reject anything a browser could read as an authority. Backslashes are
    // equivalent to forward slashes for http(s) URLs under the WHATWG URL
    // Standard, so /\host and //host are both off-origin navigations.
    $normalised = str_replace('\\', '/', $candidate);

    if ($normalised === '' || $normalised[0] !== '/') return '/';   // not relative
    if (str_starts_with($normalised, '//'))           return '/';   // protocol-relative
    if (preg_match('#[\x00-\x20]#', $candidate))      return '/';   // tab/CR/LF are stripped by the URL parser
    if (parse_url($normalised, PHP_URL_HOST) !== null) return '/';  // an authority survived

    return $normalised;
}

header('Location: ' . safe_relative_path($_GET['next'] ?? '/'), true, 302);
exit;
```

**If an absolute URL must be accepted, compare the parsed host to an exact allow-list.**

```php
<?php
$allowed_hosts = ['app.example.com', 'docs.example.com'];   // exact, no wildcards

$candidate = $_GET['url'] ?? '';
$parts     = parse_url($candidate);

$ok = $parts !== false
   && isset($parts['scheme'], $parts['host'])
   && in_array(strtolower($parts['scheme']), ['http', 'https'], true)
   && in_array(strtolower($parts['host']), $allowed_hosts, true);

header('Location: ' . ($ok ? $candidate : '/'), true, 302);
exit;
```

Non-negotiables in that snippet, each corresponding to a defeat shown in [[Unvalidated-Redirects]] or [[Open-Redirect-Exploitation]]:

- **Compare the parsed host, never the string.** `str_starts_with($url, 'https://app.example.com')` accepts `https://app.example.com@evil.com/` and `https://app.example.com.evil.com/` — both verified in [[Open-Redirect-Exploitation]].
- **Exact host equality, not `str_contains`, not a prefix, not a regex without anchors and escaped dots.** A suffix check invites `evil-app.example.com`; an unescaped `.` in a regex matches any character.
- **Allow-list the scheme explicitly.** A host check that forgets the scheme accepts `javascript:` and `data:`, which turn a redirect finding into [[Cross-Site-Scripting(XSS)]].
- **Fall back to a fixed safe default**, never to the user's value, and never to `document.referrer`.
- **Do not rely on a signature.** An HMAC over the destination proves the destination was not modified; it says nothing about whether the destination was ever acceptable. Sign *after* validating, not instead of.
- **Validate with the same parser that will fetch or navigate.** Where a Node validator guards a PHP or Python consumer — or the reverse — the two disagree on characters the attacker controls. [[SSRF-Filter-Bypass]] has the general theory; [[Open-Redirect-Exploitation]] has the redirect-specific table.

**Defence in depth.**

- Show an interstitial for any off-site destination: "You are leaving app.example.com — continue to `evil.example.net`?" It does not fix the flaw, but it removes most of the phishing value.
- Set `Referrer-Policy: strict-origin-when-cross-origin` explicitly (it is the modern default, per MDN, but old configurations may still send `no-referrer-when-downgrade`) so that a redirect off-origin cannot carry a query-string token in the `Referer` header.
- Never place secrets — reset tokens, invite codes, authorisation codes — in a URL that a redirect handler can be pointed away from.
- For OAuth specifically, **RFC 9700** requires exact string matching of `redirect_uri` and states that clients and authorisation servers *"MUST NOT expose URLs that forward the user's browser to arbitrary URIs obtained from a query parameter (open redirectors)"*. Register full callback URLs, not prefixes or wildcards.
- For unvalidated forwards, resolve the requested resource against a fixed map and re-run the authorisation check on the target handler — a forward bypasses any filter bound only to the original URL.

---

## References

- [OWASP Cheat Sheet Series — Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [MITRE CWE-601 — URL Redirection to Untrusted Site ('Open Redirect')](https://cwe.mitre.org/data/definitions/601.html)
- [OWASP Web Security Testing Guide — Testing for Client-side URL Redirect](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect)
- [PortSwigger Web Security Academy — DOM-based open redirection](https://portswigger.net/web-security/dom-based/open-redirection)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security (January 2025)](https://www.rfc-editor.org/rfc/rfc9700.html)
- [WHATWG URL Standard — URL parsing](https://url.spec.whatwg.org/#url-parsing)
- [MDN — HTTP redirections](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Redirections)
- [MDN — `Referrer-Policy`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)

---

## Related

- [[Unvalidated-Redirects]] — the graded PHP lab series; nine validation attempts, each defeated in turn.
- [[Open-Redirect-Payload]] — the bypass payload reference to work through once you have read the filter.
- [[Open-Redirect-Exploitation]] — the chains that turn this from "informational" into account takeover, with the verified parser-differential table.
- [[SSRF-Filter-Bypass]] — the parser-differential theory behind every host-confusion payload here; same root cause, server-side target.
- [[Server-Side-Request-Forgery]] — where a redirect parameter is fetched by the server instead of returned to the browser.
- [[OAuth-SAML-and-SSO-Attacks]] — `redirect_uri` and `RelayState` abuse, the highest-impact home of this flaw.
- [[DOM-Based-Cross-Site-Scripting]] — the source-and-sink model for finding client-side redirects that never touch the server.
- [[Cross-Site-Scripting(XSS)]] — where a `javascript:` destination lands the finding instead.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — the `SameSite` context that a client-side redirect can defeat.
- [[File-Inclusion-Vulnerability]] — the escalation path for the *forward* half of this note's name.
- [[Web-Application-Penetration-Test]] — the parent methodology hub.
