# Testing for Bypassing Authentication Schema

Every other test in this module asks whether the credential check is strong. This one asks whether it can be skipped entirely.

> [!warning] Authorised use only
> These techniques produce authenticated access without credentials, and several — SQL injection on a login form, session forging — can corrupt data or invalidate other users' sessions as a side effect. Confirm each technique is in scope individually; "test the login" is not authorisation to inject into it.

---

## Overview

**OWASP WSTG-ATHN-04.** *Objective: verify that authentication is enforced consistently on every resource and cannot be side-stepped by forced browsing, parameter tampering, injection, session prediction, or request manipulation.*

This is the module's umbrella test, and the useful way to hold it is as a question about **coverage** rather than about strength. A login can be flawless and the application still broken, because authentication is enforced per-resource and resources are added continuously.

The bypass classes, each with its own note where the module treats it in depth:

| Class | The gap | Depth |
| --- | --- | --- |
| **Forced browsing** | A protected resource with no check | [[Unprotected-Admin-Functionality]] |
| **Parameter tampering** | Auth state taken from the client | [[User-role-controlled-by-request-parameter]] |
| **Session prediction / fixation** | The token is guessable or attacker-set | [[Session-Management/Session-Management\|Session Management]] |
| **SQL injection on login** | The auth query is attacker-controlled | [[Authentication-Bypass-SQL-Injection]] |
| **Response manipulation** | The client decides the outcome | This note |
| **Header / verb manipulation** | The check keys on a forgeable value | [[URL-based-access-control-can-be-circumvented]], [[Method-based-access-control-can-be-circumvented]] |
| **Step skipping** | A stage is enforced only by navigation | [[2FA-simple-bypass]] |

Classification: [CWE-287](https://cwe.mitre.org/data/definitions/287.html) *Improper Authentication*, [CWE-306](https://cwe.mitre.org/data/definitions/306.html) *Missing Authentication for Critical Function*, [CWE-425](https://cwe.mitre.org/data/definitions/425.html) *Direct Request*. **A07:2021**.

---

## How It Works

### Authentication is per-resource, and resources multiply

A central middleware makes enforcement automatic; a per-handler check makes it a matter of memory. Applications drift toward the second because the first requires a deny-by-default routing decision nobody revisits. The result is that coverage decays as the codebase grows, silently — nothing fails when a new endpoint ships without its check.

### Response manipulation deserves its own mention

The client is told the outcome and then acts on it:

```json
{"success": false, "user": {"id": 1002, "role": "admin", "email": "..."}}
```

The front end reads `success` and shows an error. The rest of the object is already in the browser. Flip the boolean in the proxy and the application logs you in, because the *decision* was delegated to the client. This is the shape most specific to single-page applications and the one least visible from a browser.

### Where the gaps concentrate

- Endpoints added after the original security review.
- API routes behind an authenticated UI, where the UI's check was mistaken for the API's.
- Mobile and legacy versions of the same functionality.
- Static files serving user documents outside the middleware.
- Admin, debug, health, metrics and export endpoints.

---

## Finding It

**1. Build the authenticated inventory.** Browse the whole application logged in, with the proxy recording. That list is what you will replay.

**2. Replay every request with no session at all**, and separately with a low-privileged one. Anything other than a denial is a finding.

```bash
while read -r url; do
  printf '%-48s ' "$url"
  curl -sS -o /dev/null -w 'anon=%{http_code} len=%{size_download}\n' "$url"
done < authenticated-urls.txt
```

**3. Read the responses, not the status codes.** A `302` to `/login` whose body still contains the data is a finding — the same late-check pattern as [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]].

**4. Tamper with auth-bearing values.** Cookies and parameters like `authenticated`, `role`, `isAdmin`, `user_id`, and unverified JWT claims.

**5. Test injection on the login**, where scope permits:

```text
admin' --
' OR '1'='1
' OR 1=1 LIMIT 1;--
```

**6. Assess session token quality.** Collect many tokens and analyse structure and entropy. Test fixation: set your own value and see whether it survives login.

**7. Try the override headers and verbs** — `X-Original-URL`, `X-Rewrite-URL`, and method changes.

**8. Manipulate responses.** Intercept a failed login and flip `success` to `true`, or strip the redirect, and see whether the client proceeds.

**9. Force-browse the post-authentication flow out of order** — jump past an OTP or step-up page directly to the landing page.

**10. Discover unlinked endpoints** with content discovery, then repeat steps 2 and 3 against them. The gaps are usually where nobody linked.

---

## Impact

- **Unauthenticated access to protected functionality**, up to and including administrative interfaces.
- **Complete authentication bypass** where injection or response manipulation succeeds — no credential required at all.
- **A systemic finding rather than a single flaw.** One unprotected endpoint means enforcement is per-handler, so others almost certainly exist. Report it as a coverage problem, because fixing the one route leaves the pattern intact.
- **Every downstream control voided**, since MFA, password policy and rate limiting all assume the login is the only way in.

---

## Detection

The signals differ per class, but three cut across all of them and are worth building once.

- **Successful access to a protected resource by an unauthenticated principal — the decisive rule.** Log the authenticated principal on every request and alert on any `2xx` to a route in your protected set where the principal is anonymous. This is deterministic, requires no threshold, and catches forced browsing, step skipping and response manipulation alike. It also depends on having an explicit list of protected routes — which is the same artefact the fix requires.
- **Authenticated activity with no preceding authentication event.** Join sessions against login records. A session acting on behalf of an account that never logged in is a bypass, whichever technique produced it. This is the retrospective sweep to run over privileged accounts.
- **Session identifiers not issued by you.** Where tokens are random and server-stored, an unrecognised value is forged or stale; a stream of them is prediction or fixation.
- **Content-discovery patterns.** Bursts of `404`s across wordlist-shaped paths from one source, preceding the access attempts.
- **Override headers from untrusted hops** — `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-*`. No benign first-party traffic produces these from the internet.
- **Injection signatures on credential fields.** Quotes, `OR 1=1`, comment sequences in a username. Noisy and easily evaded, but free — and unlike the others it fires on the attempt rather than the success.

> [!note]
> **The coverage problem is the detection problem too.** Every rule above needs a definitive list of which routes require authentication. Most organisations do not have one, which is precisely why endpoints ship without checks. Producing that list is the highest-value action here — it enables the fix, the test and the detection simultaneously.

---

## Remediation

### 1. Deny by default, centrally, before dispatch

One enforcement point every route passes through, with authentication required unless a route is explicitly marked public. The absence of a decision must mean deny.

### 2. Maintain an explicit route inventory, and assert it in CI

Enumerate the route table and fail the build if any route lacks an explicit public-or-protected marking. This is what stops coverage decaying as the codebase grows.

### 3. Never take authentication state from the client

Not a cookie flag, not a parameter, not an unverified token claim. Server-side session state, resolved per request.

### 4. Never let the client decide the outcome

The server does not return protected data alongside a failure. A denial response contains no payload — assert `Content-Length: 0` on deny paths in tests.

### 5. Use the framework's session management

Strong random tokens, rotation on login to prevent fixation, bounded lifetime, invalidation on logout.

### 6. Parameterise every query

Which removes injection-based bypass structurally.

### 7. Enforce every step of multi-stage flows server-side

The second factor, the step-up confirmation, the reset-token check. Navigation is not enforcement.

### 8. Apply it to every channel

API, mobile, legacy and static file paths. Files served directly by the web server bypass application middleware entirely.

---

## References

- [OWASP WSTG — 4.4.4 Testing for Bypassing Authentication Schema (WSTG-ATHN-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Top 10 2021 — A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-306 — Missing Authentication for Critical Function](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-425 — Direct Request ('Forced Browsing')](https://cwe.mitre.org/data/definitions/425.html)

---

## Related

- [[2FA-simple-bypass]] — step skipping, the most common concrete instance.
- [[2FA-broken-logic]] — a factor satisfied as the wrong identity.
- [[Testing-for-Default-Credentials]] — authenticating without *guessing*, rather than without credentials.
- [[Unprotected-Admin-Functionality]] — forced browsing to an unprotected resource.
- [[User-role-controlled-by-request-parameter]] — auth state taken from the client.
- [[URL-based-access-control-can-be-circumvented]] — override headers defeating a path-based check.
- [[Method-based-access-control-can-be-circumvented]] — a check bound to one verb.
- [[Authentication-Bypass-SQL-Injection]] — injection against the authentication query.
- [[Session-Management/Session-Management|Session Management]] — token quality, fixation and rotation.
- [[Authentication-Testing]] — the module model.
