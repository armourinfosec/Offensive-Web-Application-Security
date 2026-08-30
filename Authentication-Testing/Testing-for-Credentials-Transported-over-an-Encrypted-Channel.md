# Testing for Credentials Transported over an Encrypted Channel

The login page being HTTPS is not the test. The test is whether the credential can *ever* travel in the clear — and the answers usually differ.

> [!warning] Authorised use only
> Assessing this is largely passive, but TLS scanning is active traffic against the target and may be logged or rate-limited. Confirm the host is in scope, and never attempt an actual downgrade or interception against traffic that is not yours.

---

## Overview

**OWASP WSTG-ATHN-01**, *Testing for Credentials Transported over an Encrypted Channel*, closely related to `WSTG-CRYP-03`, *Testing for Sensitive Information Sent via Unencrypted Channels*. *Objective: confirm credentials are submitted over TLS, that the endpoint cannot be reached over plain HTTP, and that credentials never leak into URLs, logs or the `Referer` header.*

The common misconception is that a padlock on the login page settles the question. It does not, because the credential's exposure depends on several things the page's own scheme does not determine:

| The padlock does not tell you | Where it fails |
| --- | --- |
| Where the form *posts* | An HTTPS page with an `http://` form action |
| Whether HTTP is reachable | Plain HTTP accepting the same `POST` |
| Whether the redirect is late | HTTP→HTTPS redirect issued *after* the browser already sent the body |
| Whether HSTS is set | First visit downgradeable, SSL-stripping viable |
| Whether the credential is in the URL | `GET /login?password=…` in history, logs and `Referer` |
| Whether the TLS itself is sound | Obsolete protocols, weak ciphers, invalid certificate |

Classification: [CWE-319](https://cwe.mitre.org/data/definitions/319.html) *Cleartext Transmission of Sensitive Information*, [CWE-598](https://cwe.mitre.org/data/definitions/598.html) *Use of GET Request Method With Sensitive Query Strings*. **A02:2021 — Cryptographic Failures**.

---

## How It Works

### The credential in the URL is the underrated one

A password in a query string is not intercepted — it is *recorded*, repeatedly and durably:

- Browser history, on a shared or corporate machine.
- Server access logs, where it is retained and shipped to log aggregation.
- Proxy and load-balancer logs, often outside the application team's control.
- The `Referer` header sent to every third-party resource the next page loads.
- Analytics platforms and error-reporting services capturing the full URL.

TLS protects the value in transit and does nothing about any of that. This is why the test is "never in the URL" rather than "encrypted in transit".

### Why the redirect can be too late

A `301` from HTTP to HTTPS protects future requests. It does not protect the request that triggered it: if the browser sent a `POST` body over HTTP, the credential was already on the wire before the redirect was received. HSTS is what fixes this properly, by making the browser refuse to use HTTP at all after the first visit — and preloading is what covers the first visit too.

---

## Finding It

**1. Intercept the login submission and check the scheme and method.** The request URL must be `https://` and the method must be `POST`.

```http
POST https://target.example.com/login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=user&password=REDACTED
```

**2. Read the form's `action` attribute in the page source**, not just the page's own URL. An HTTPS page posting to `http://` is the classic form of this finding.

**3. Try the endpoint over plain HTTP.** It must refuse or redirect *before* accepting a body.

```bash
curl -sI  http://target.example.com/login          # expect 301/308 to https, not 200
curl -sS -o /dev/null -w '%{http_code}\n' \
  -X POST -d 'username=t&password=t' http://target.example.com/login
```

**4. Confirm the credential is never in a query string** — on login, reset, token submission and any API equivalent.

**5. Check HSTS.**

```bash
curl -sI https://target.example.com/login | grep -i strict-transport-security
# Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

A short `max-age`, a missing `includeSubDomains`, or no header at all are each worth noting.

**6. Assess the TLS configuration.**

```bash
testssl.sh https://target.example.com/login
nmap --script ssl-enum-ciphers -p 443 target.example.com
```

**7. Check cookie attributes and mixed content.** Session cookies need `Secure` and `HttpOnly`; a login page loading any script over HTTP undoes the rest.

**8. Check the non-browser channels.** The mobile API and any thick client may not validate certificates at all, which is the same finding with none of the browser's protections.

---

## Impact

- **Credential interception** on any shared or hostile network, which is every café, airport and conference.
- **Durable credential exposure in logs and history** where the URL carries the value — often to systems with much broader access than the application.
- **SSL stripping** without HSTS, downgrading a user to HTTP transparently.
- **Session token theft**, since anything protecting the password protects the cookie, and the reverse.
- **Regulatory exposure**, as cleartext credential transmission is explicitly named in most compliance frameworks.

---

## Detection

This is a configuration state rather than an attack, so the useful detection is continuous verification of your own posture — plus a small number of genuine runtime signals.

- **Continuous external verification — the primary control.** Scan your own endpoints on a schedule: scheme, redirect behaviour, HSTS header, protocol and cipher set, certificate validity and expiry. Treat any regression as a build failure. This catches the reintroduction that a one-time fix does not.
- **Plaintext HTTP requests to authentication paths.** Log requests arriving on port 80 for `/login`, `/reset` and API auth routes. In a correctly configured deployment these should be redirects only; a `POST` body arriving over HTTP means a credential was exposed and the account should be treated as compromised.
- **Credentials in your own logs.** Grep access logs for `password=`, `token=`, `secret=` and `api_key=` in query strings. Any hit is both a finding and an active exposure requiring log remediation — the values are now in every downstream system your logs reach.
- **Mixed-content and CSP reports.** A `report-uri`/`report-to` endpoint surfaces insecure sub-resources on the login page, reported by real browsers rather than by a scanner.
- **Certificate expiry and change monitoring.** Certificate Transparency logs also reveal certificates issued for your domains that you did not request.
- **Clients negotiating obsolete protocols.** Log the negotiated TLS version. A tail of TLS 1.0/1.1 tells you what disabling them will break, which is the information that actually unblocks the fix.

> [!note]
> **What normal traffic looks like.** Port 80 will always receive traffic — users typing bare hostnames, link-checkers, ACME challenges. The signal is not the presence of HTTP requests but HTTP requests to *authentication paths carrying a body*. Scope the rule that way or it is pure noise.

---

## Remediation

### 1. TLS everywhere, with HTTP only as a redirect

The entire application, not only the login. Redirect all HTTP to HTTPS with a permanent redirect, and accept no request body over HTTP.

### 2. Enable HSTS, and preload

```text
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

Preloading is what protects the very first visit, which is the one a redirect cannot.

### 3. Credentials in the body, never the URL

`POST` only. Audit existing logs for historical leakage and treat any credential found there as compromised.

### 4. Modern TLS only

TLS 1.2 and 1.3, strong cipher suites, a valid certificate with automated renewal. Disable SSLv2/v3 and TLS 1.0/1.1.

### 5. `Secure`, `HttpOnly`, `SameSite` on session cookies

And no mixed content anywhere on the authentication flow.

### 6. Set `Referrer-Policy`

`no-referrer` or `strict-origin-when-cross-origin` on authentication pages, so URLs — and anything in them — do not travel to third parties.

### 7. Cover non-browser clients

Mobile and thick clients must validate certificates properly. Certificate pinning where the threat model justifies it.

---

## References

- [OWASP WSTG — 4.4.1 Testing for Credentials Transported over an Encrypted Channel (WSTG-ATHN-01)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/01-Testing_for_Credentials_Transported_over_an_Encrypted_Channel)
- [OWASP WSTG — 4.9.3 Testing for Sensitive Information Sent via Unencrypted Channels (WSTG-CRYP-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels)
- [OWASP Cheat Sheet — Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [OWASP Cheat Sheet — HTTP Strict Transport Security](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
- [RFC 6797 — HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797.html)
- [CWE-319 — Cleartext Transmission of Sensitive Information](https://cwe.mitre.org/data/definitions/319.html)
- [CWE-598 — Use of GET Request Method With Sensitive Query Strings](https://cwe.mitre.org/data/definitions/598.html)

---

## Related

- [[Testing-for-Vulnerable-Remember-Password]] — persistent tokens with the same transport requirements.
- [[Testing-for-Default-Credentials]] — sibling credential-handling test.
- [[Testing-for-Weak-Password-Policy]] — sibling authentication test.
- [[Session-Management/Session-Management|Session Management]] — cleartext transport exposes session tokens as readily as passwords.
- [[Cookies]] — `Secure`, `HttpOnly` and `SameSite` in detail.
- [[Authentication-Testing]] — the module model.
