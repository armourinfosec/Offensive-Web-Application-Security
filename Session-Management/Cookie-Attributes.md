# Cookie Attributes

Cookie attributes are directives on the `Set-Cookie` response header that control how, when, and to whom the browser sends a cookie back. They are defined in [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html) (`Secure`, `HttpOnly`, `Domain`, `Path`, `Expires`, `Max-Age`) plus the browser-vendor `SameSite` attribute and the `__Secure-`/`__Host-` name prefixes, both documented by [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie). A session-cookie finding almost always reduces to "which of these attributes is missing or misconfigured" — this note works through each one and how to verify it.

## Secure

- Tells the browser to send the cookie **only over HTTPS**; over plain HTTP the cookie is withheld.
- Without it, a cookie set on an HTTPS page will still leak in cleartext the moment the same browser makes any HTTP request to the same host — a downgrade, a mixed-content resource, or a captive-portal redirect all count.

```http
Set-Cookie: session=abc123; Secure
```

## HttpOnly

- Blocks JavaScript from reading the cookie via `document.cookie`; the browser still sends it in HTTP requests.
- The primary mitigation for cookie theft via reflected/stored XSS — without it, `document.cookie` in an injected `<script>` is enough to exfiltrate the session token.

```http
Set-Cookie: session=abc123; HttpOnly
```

```js
// Run in a browser console against a page that set the cookie above
document.cookie          // "" or omits `session` if HttpOnly is set correctly
```

## SameSite

- Restricts whether the cookie is attached to **cross-site** requests, and is the primary browser-side CSRF control.
- `Strict` — never sent on a cross-site request, including top-level navigation from an external link. Breaks "click a link from email, land logged in" flows.
- `Lax` — sent on top-level cross-site navigations using a safe method (`GET`), withheld on cross-site `POST`/XHR/fetch/subresource requests. This is the default assumed by Chromium and Firefox when `SameSite` is absent.
- `None` — sent on every cross-site request regardless of method; **must** be paired with `Secure`, or modern browsers reject the cookie outright.

```http
Set-Cookie: session=abc123; SameSite=Strict; Secure
Set-Cookie: session=abc123; SameSite=Lax; Secure
Set-Cookie: session=abc123; SameSite=None; Secure
```

`Lax` still allows a cross-site top-level `GET` to carry the cookie, which is why `SameSite` alone does not replace a CSRF token on state-changing `GET` endpoints — see [[Session-Management-Vulnerabilities]] for that gap in more depth.

## Domain

- Specifies which host(s) the cookie is valid for. Set explicitly, it is shared with subdomains; omitted, the cookie defaults to the exact host that set it (host-only, no subdomain sharing).

```text
Set-Cookie: session=abc123; Domain=armourinfosec.com
```

- With `Domain=armourinfosec.com` set, the browser attaches the cookie to `armourinfosec.com`, `www.armourinfosec.com`, and `api.armourinfosec.com`. An overly broad `Domain` value hands the cookie to every subdomain — including any with a weaker security posture, an old app, or a subdomain-takeover candidate.

## Path

- Restricts the cookie to requests whose URL path matches (or is a descendant of) the given path.

```text
Set-Cookie: session=abc123; Path=/account
```

- With `Path=/account`, the cookie is sent for `/account` and `/account/settings`, but not for `/` or `/public`. `Path=/` (the default when omitted) sends the cookie on every request to the host, which is the common case for session cookies.

## Expires and Max-Age

- `Expires=<date>` sets an absolute expiry; `Max-Age=<seconds>` sets a relative one and takes precedence when both are present.
- Omitting both makes it a **session cookie**: it lives only until the browser process closes, not until the server-side session actually expires — a session cookie surviving in a shared/kiosk browser is a real exposure independent of server-side timeout logic.

```http
Set-Cookie: session=abc123; Max-Age=1800
Set-Cookie: session=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT
```

## `__Secure-` and `__Host-` name prefixes

Browsers enforce these as part of the cookie *name*, not a separate attribute, per the [Set-Cookie spec](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie):

- `__Secure-` — the browser refuses to set the cookie unless `Secure` is also present.
- `__Host-` — refuses to set unless `Secure` is present, `Path=/` is set, and `Domain` is **absent** (host-only). This is the strongest binding available: it prevents a sibling subdomain from ever overwriting or reading the cookie via a broader `Domain` scope.

```http
Set-Cookie: __Host-session=abc123; Secure; Path=/; SameSite=Strict
```

## Detection

Attribute presence is directly observable — this is a header-inspection task, not a blind test:

```bash
curl -sI https://target.example/login | grep -i '^set-cookie'
```

Check each `Set-Cookie` line against the checklist above: `Secure` present, `HttpOnly` present on any cookie the app doesn't need to read from JavaScript, `SameSite` set to `Strict` or `Lax` unless a documented cross-site use case requires `None`, no `Domain` broader than necessary, and `Path` scoped as tightly as the application allows. Browser DevTools → Application/Storage → Cookies renders the same data with a column per attribute, useful for a quick manual pass across many cookies at once. Burp Suite's passive scanner and proxy history flag missing `Secure`/`HttpOnly`/`SameSite` on session-looking cookies automatically.

## Remediation

- Set `Secure`, `HttpOnly`, and an explicit `SameSite` value on every cookie carrying session or authentication state.
- Prefer `__Host-` for the session cookie itself when the application's routing allows a single, unscoped `Path=/` cookie — it removes an entire class of subdomain-based cookie-tossing attacks.
- Avoid setting `Domain` at all unless subdomain sharing is a genuine requirement; when it is required, scope it to the narrowest domain that satisfies the need, not the registrable root.
- Keep session-cookie lifetime short (`Max-Age`) and regenerate the session identifier after authentication and privilege changes — see [[Session-Fixation]] for why regeneration, not just a short lifetime, is the actual fix for that class of bug.

## References

- [RFC 6265 — HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265.html)
- [MDN — `Set-Cookie` header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## Related
- [[Cookies]] — what cookies are and how they work
- [[Session-Management/Session-Management|Session Management]] — how cookies carry session state
- [[Session-Management-Vulnerabilities]] — flaws from missing Secure/HttpOnly/SameSite
- [[Cookies-vs-Sessions]] — cookie vs server-side session storage
- [[Session-Fixation]] — the regeneration-after-login pattern the `Expires`/`Max-Age` guidance points at
