# User role controlled by request parameter

The application stores the user's role in a cookie and reads it back to decide whether they may reach the admin panel. The cookie is on the attacker's machine, so the role is too.

> [!warning] Authorised use only
> Flipping this value grants real administrative access, and the lab's objective — deleting a user — is a destructive administrative action. Against anything other than a lab, reaching the admin panel is sufficient evidence; do not exercise the functionality you find there without explicit written agreement on what may be touched.

---

## Overview

Where the IDOR family gets the **resource** from the request, this lab gets the **principal's attributes** from it. That is the more serious of the two errors: an IDOR exposes one record per request, while a forged role exposes every privileged function the application has.

```http
Cookie: session=...; Admin=false
```

Two values, two very different trust levels, sitting in the same header. `session` is a reference the server can validate against its own store. `Admin` is a claim the server chose to believe. The design mistake is treating client storage as server state — the cookie jar is a place to keep a *pointer to* the session, never the session's contents.

Classification: vertical privilege escalation, OWASP **A01:2021**, [CWE-807](https://cwe.mitre.org/data/definitions/807.html) *Reliance on Untrusted Inputs in a Security Decision* — with [CWE-565](https://cwe.mitre.org/data/definitions/565.html) *Reliance on Cookies without Validation and Integrity Checking* naming the mechanism precisely.

---

## How It Works

### The role is not where the server thinks it is

```php
// VULNERABLE — the client supplies the fact the decision rests on.
if ($_COOKIE['Admin'] === 'true') { render_admin_panel(); }

// CORRECT — the session id is the only client-supplied value, and it is
// a lookup key into server-side state, not the state itself.
$user = $sessionStore->get($_COOKIE['session']);
if ($user->hasRole('admin')) { render_admin_panel(); }
```

The correct version still reads a cookie. The difference is what the cookie *is*: an opaque reference the server resolves against data the client cannot reach, versus an assertion the server takes at face value.

### The same flaw wearing other clothes

`Admin=true` is the teaching version. In production the shape is usually subtler, but the test is identical — *can I edit the thing the decision reads?*

| Carrier | Example |
| --- | --- |
| Cookie | `Admin=false`, `role=user`, `isStaff=0` |
| Hidden form field | `<input type="hidden" name="role" value="user">` |
| JSON body attribute | `{"user":{"role":"member"}}` |
| Custom header | `X-User-Role: user` |
| URL parameter | `?admin=0`, `?view=user` |
| Unverified JWT claim | `{"role":"user"}` with `alg: none` or an unchecked signature |
| Client-side storage | `localStorage.setItem('role','user')` read back by the SPA |

The JWT case is worth calling out because it looks like the fix. A signed token is server-issued state and is fine — *provided the signature is actually verified*. A token whose claims are decoded and trusted without verification is exactly this vulnerability with extra steps.

### Client-side enforcement is the sibling failure

Frequently the same application also hides the admin link in the UI when `Admin=false`. That is not a second control; it is the same untrusted value being consulted twice.

---

## Finding It

**1. Inventory everything the client sends that describes *you* rather than *what you want*.** Roles, tiers, group membership, entitlement flags, `isAdmin`, `plan`, `staff`. Any such value is a candidate.

**2. Establish the denial baseline.** Request the privileged route and confirm it is refused:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H "Cookie: session=$SESSION; Admin=false" \
  https://target.example.com/admin
```

**3. Flip the value and repeat, changing nothing else.**

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H "Cookie: session=$SESSION; Admin=true" \
  https://target.example.com/admin
```

**4. Try the plausible truthy spellings.** Parsers differ, and a strict `=== 'true'` comparison will reject some of these while a loose one accepts all: `true`, `True`, `TRUE`, `1`, `yes`, `on`, `admin`. If the value is numeric, try the role identifiers directly — `0`, `1`, `2`.

**5. Test the value's absence.** Deleting the cookie entirely sometimes fails open, where the code treats "not `false`" as permitted or an undefined index as truthy.

**6. Check the decoded JWT if one is present.** Decode it, look for role or entitlement claims, and test whether the signature is verified — see the algorithm-confusion material in the JWT module.

> [!tip]
> Burp's **Proxy → Match and replace** can rewrite the cookie on every request automatically, which is far less tedious than editing each one in Repeater when you want to browse the whole admin surface as the forged role.

---

## Exploitation

### Lab walkthrough — PortSwigger `user-role-controlled-by-request-parameter`

**Credentials:** `wiener:peter` — **Goal:** access the admin panel and delete `carlos`.

1. Log in as `wiener` and attempt to reach `/admin`. Access is denied.
2. Inspect the cookies for the session. Alongside the session cookie there is:

   ```text
   Admin=false
   ```

3. Change it to `true` — in Burp's Proxy, in Repeater, or via the browser's developer tools:

   ```http
   GET /admin HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED; Admin=true
   ```

4. The admin panel renders.
5. Delete the user `carlos` from the panel to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter>

---

## Impact

- **Full vertical escalation to administrator**, and with it every function the admin surface exposes — user management, configuration, data export.
- **Trivial exploitability.** No tooling, no chain, no timing. One editable value, reachable from browser developer tools, which puts it within reach of any authenticated user who is curious.
- **Unbounded blast radius**, unlike an IDOR that yields one record per request.
- **Likely systemic.** An application storing role in a cookie is making a design-level assumption, so the same untrusted value is usually consulted at many decision points.

---

## Detection

The forged request is well-formed and authenticated, but this variant leaves a signature the IDOR family does not: **the client is asserting something the server can independently verify.**

- **Cookie-versus-session contradiction — the decisive rule.** Compare the asserted role in the request against the role held in server-side session state. A request carrying `Admin=true` from a session whose stored role is `user` is unambiguous: there is no benign path that produces it. Log both values on privileged routes and alert on any mismatch.
- **Privileged-route access by a principal with no privileged role.** Even without inspecting the cookie, a `200` on `/admin` for a session the server knows is unprivileged is a successful escalation. This works retroactively against logs you already have, provided the principal's role is recorded.
- **Role-claiming values appearing where the application never sets them.** The application knows which cookies it issues and with what values. A cookie it never sets to `true` arriving set to `true` is attacker-modified by definition. Same reasoning for `X-User-Role` and friends on a first-party application.
- **Admin-action audit against role history.** Any privileged mutation whose actor did not hold the role at the time is confirmation the bypass succeeded. Late, but authoritative — log the actor, role, action and target on every administrative operation.

> [!note]
> **What normal traffic looks like.** Legitimate administrators will also hit `/admin` with a session whose stored role is `admin` — the rule keys on the *mismatch*, not the access, so genuine admin usage is silent. Beware feature-flag and A/B cookies with similar names; baseline the cookies your application actually issues before enabling a broad rule.

---

## Remediation

### 1. Keep authorisation state on the server

The client gets an opaque session identifier and nothing else. Roles, entitlements and group membership are looked up server-side on every request. This removes the class entirely rather than defending against one instance of it.

### 2. If state must travel with the client, make it tamper-evident

A signed, verified token — a properly validated JWT, or a signed session cookie — is acceptable *if* the signature is verified on every request with a pinned algorithm and a server-held key. Reject `alg: none`, reject algorithm substitution, and treat verification failure as authentication failure. An unverified claim is not state; it is input.

### 3. Re-read the role from the store at the decision point

Even with server-side sessions, cache the role for as short a time as correctness allows. A role revoked mid-session should take effect promptly rather than lasting until the session expires.

### 4. Authorise centrally

One policy check before dispatch, so `/admin` and every route beneath it inherit enforcement. Scattering `if (isAdmin)` through controllers guarantees one will be missed.

### 5. Treat client-side gating as UX only

Hiding the admin link is fine. Assume the attacker sees every route the bundle mentions and calls it directly.

### 6. Test with a forged value in CI

For each privileged route, replay as a low-privileged user with the role cookie, header and body attribute set to every privileged value, asserting denial in all cases.

---

## References

- [PortSwigger Web Security Academy — User role controlled by request parameter](https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter)
- [OWASP WSTG — 4.5.3 Testing for Privilege Escalation (WSTG-ATHZ-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/03-Testing_for_Privilege_Escalation)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [CWE-807 — Reliance on Untrusted Inputs in a Security Decision](https://cwe.mitre.org/data/definitions/807.html)
- [CWE-565 — Reliance on Cookies without Validation and Integrity Checking](https://cwe.mitre.org/data/definitions/565.html)
- [CWE-602 — Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)

---

## Related

- [[User-role-can-be-modified-in-user-profile]] — the sibling: the role is server-side, but the user can write to it.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model and the vertical-escalation family.
- [[Unprotected-Admin-Functionality]] — the admin panel with no check at all.
- [[Method-based-access-control-can-be-circumvented]] — another decision derived from attacker-controlled request data.
- [[Multi-step-process-with-no-access-control-on-one-step]] — related authorisation-logic flaw.
- [[Cookies]] — cookie attributes, integrity and what client storage can and cannot be trusted with.
