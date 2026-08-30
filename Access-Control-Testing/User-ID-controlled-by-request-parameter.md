# User ID controlled by request parameter

The canonical IDOR: the account page takes the identity of the account it should display from a query parameter, so whoever controls the parameter controls whose account is displayed.

> [!warning] Authorised use only
> This request returns another person's account page. On a live system that is a real disclosure of real personal data, and the same parameter is usually reachable for every user in the table. Test with accounts you created, and take the smallest piece of evidence that proves the boundary was crossed.

---

## Overview

This is the base case of [[Insecure-Direct-Object-References(IDOR)]] and the lab the other variants in this module build on. The application is not confused about who you are — authentication worked, the session is valid. It simply never connects that identity to the record it is about to return.

```http
GET /my-account?id=wiener
```

The parameter looks like navigation. It is actually the authorisation decision, exposed to the client and unvalidated. Everything else in this family — [[User-ID-controlled-by-request-parameter-with-password-disclosure|password disclosure]], [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect|leakage in a redirect]], [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs|unguessable identifiers]] — is this same flaw with one extra complication layered on.

Classification: horizontal privilege escalation, [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP **A01:2021 Broken Access Control**, tested under **WSTG-ATHZ-04**.

---

## How It Works

### The parameter replaces the session

Two identities exist in the request, and the application reads the wrong one:

```text
Cookie: session=...   → the identity the server AUTHENTICATED   (trustworthy)
?id=wiener            → the identity the server ACTS ON         (attacker-controlled)
```

Correct code never reads the second. The account page for "me" needs no identifier at all, because the server already knows who "me" is:

```php
// VULNERABLE — the client chooses the record.
$user = User::find($_GET['id']);

// CORRECT — the session chooses the record; there is no parameter to tamper with.
$user = User::find($_SESSION['user_id']);

// ALSO CORRECT, where an id genuinely must be accepted — ownership is in the query.
$user = User::where('id', $_GET['id'])
            ->where('id', $_SESSION['user_id'])
            ->firstOrFail();
```

### Why the parameter is there at all

It is rarely malice or ignorance — it is usually a shared template. One `/my-account` view serves both the user's own page and an administrator's "view any user" screen, so the identifier was made a parameter and the role check was written only on the admin route. The user-facing route inherited the parameter and not the check.

### Why the value is often a username

This lab uses `id=carlos`, not `id=1002`. That matters for testing: when the identifier is a username, the enumeration problem disappears entirely. Usernames are published in author bylines, comment threads, `@mentions` and login error messages, so there is nothing to guess.

---

## Finding It

**1. Watch what `/my-account` sends.** If loading your own page requires an identifier, that identifier is a candidate. A page that needs to be told who you are was built to be told who anyone is.

**2. Get a second account at the same level.** Note its identifier from its own account page.

**3. Replay account A's request with account B's session**, changing only the cookie:

```bash
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H "Cookie: session=$SESSION_B" \
  'https://target.example.com/my-account?id=userA'
```

**4. Diff the bodies rather than trusting the status.** A `200` that renders a login page is a denial; a `302` whose body still holds the record is a finding. Save both responses and compare.

**5. Probe the identifier's shape.** Usernames and low integers mean the space is walkable and impact is table-wide. Note it — impact is a property of the identifier scheme, not of the one record you retrieved.

**6. Then test the write path.** `POST /my-account/change-email?id=carlos` is the same missing check on a state-changing route, and it is tested far less often than the read.

---

## Exploitation

### Lab walkthrough — PortSwigger `user-id-controlled-by-request-parameter`

**Credentials:** `wiener:peter`

1. Log in as `wiener` and open **My account**. Observe the request:

   ```http
   GET /my-account?id=wiener HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

2. Send it to Repeater and change the parameter to the target user:

   ```http
   GET /my-account?id=carlos HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

3. The response is Carlos's account page, served to Wiener's session. His API key is in it.
4. Submit the API key to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter>

> [!tip]
> Change the parameter in Repeater rather than the address bar. The browser will follow redirects and re-render, hiding exactly the responses that matter in the sibling [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect|redirect-leakage]] variant.

---

## Impact

- **Disclosure of every user record reachable through the parameter** — with a username or sequential identifier, that is the whole user table, and the report should say so rather than describing a single record.
- **Escalation where the record carries a secret** — API keys, reset tokens or, in the sibling lab, a plaintext password.
- **Cross-tenant exposure** in multi-tenant products, the most damaging form.
- **Regulatory exposure**, since account pages are personal data by definition. See [[Personally-Identifiable-Information-(PII)]].

---

## Detection

Every request here is authenticated, well-formed and returns `200`. There is no error to alert on, so detection must look at *outcomes*.

- **Ownership mismatch.** Log the resolved owner of the record beside the authenticated principal on every account-page render. `principal != resource.owner`, with no role granting cross-user access, is the direct signal — and it is the only one that catches a single targeted read.
- **Access breadth per role.** Baseline how many distinct accounts each role opens per hour. A retail customer opens one. Alert on departure from the role's norm, not a global threshold.
- **Identifier walking.** Sequential or alphabetical progression through the `id` parameter from one session at machine cadence. Cheap and near-zero false positive on customer roles; blind to targeted access.
- **Self-parameter mismatch.** On a route where users normally pass their *own* identifier, any request where `id != session.user` is anomalous by construction. This route makes an unusually clean rule because the legitimate value is knowable in advance.

> [!note]
> **What will not detect it.** Scanners cannot know which account is yours. WAFs see a valid request with a valid username. Rate limiting slows a sweep and does nothing to a targeted read. See [[Source-Code-Review-Methodology]] for finding the pattern in source instead — a lookup keyed on request input with no ownership predicate is greppable.

---

## Remediation

### 1. Delete the parameter

For "my account", the fix is not to validate the identifier — it is to stop accepting one. Derive the record from the session. A parameter that does not exist cannot be tampered with, and this removes the entire class from the route.

### 2. Where an identifier is genuinely required, scope the query

```sql
SELECT * FROM users
 WHERE id = :id
   AND id = :session_user_id;   -- or: AND tenant_id = :session_tenant
```

Zero rows is the denial. There is no separate check to omit.

### 3. Split the routes

If administrators need "view any user", give that its own route with its own policy. Sharing one template between privileged and unprivileged callers is what created the flaw.

### 4. Return `404`, not `403`

Distinguishing "exists but not yours" from "does not exist" maps the user table for free.

### 5. Test it in CI

Request account A's page with account B's session; assert denial. One test per object-returning route.

---

## References

- [PortSwigger Web Security Academy — User ID controlled by request parameter](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter)
- [OWASP WSTG — 4.5.4 Testing for Insecure Direct Object References (WSTG-ATHZ-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP Top 10 2021 — A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)

---

## Related

- [[Insecure-Direct-Object-References(IDOR)]] — the class this lab is the base case of.
- [[User-ID-controlled-by-request-parameter-with-password-disclosure]] — the same flaw where the record holds a password.
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — the same flaw where the check runs too late.
- [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] — the same flaw with GUIDs, and why they do not help.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model.
- [[Autorize-Burp-Suite-extension]] — automating the two-identity replay.
- [[Personally-Identifiable-Information-(PII)]] — why account records carry regulatory weight.
