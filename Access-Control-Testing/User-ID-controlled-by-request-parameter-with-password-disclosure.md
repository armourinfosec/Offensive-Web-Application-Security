# User ID controlled by request parameter with password disclosure

The same missing ownership check as the base lab, with a second defect stacked on it: the account page renders the account's password. One horizontal read becomes a full account takeover.

> [!warning] Authorised use only
> The evidence here is another person's password. Recovering it on a live system is a credential compromise whether or not you use it, and logging in as them is unauthorised access in its own right. Test only against accounts you created, and in a real engagement report the disclosure rather than proving it by authenticating.

---

## Overview

This variant is where the module's **horizontal → vertical** chain becomes concrete. [[User-ID-controlled-by-request-parameter]] gets you someone else's page; here that page contains the credential that gets you their session, and if the account is privileged, their privileges.

Two independent failures are required, and both are worth reporting separately because they have different owners and different fixes:

| Failure | CWE | Owner |
| --- | --- | --- |
| No ownership check on `?id=` | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | The authorisation layer |
| A password is retrievable and rendered at all | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) *Insufficiently Protected Credentials* / [CWE-256](https://cwe.mitre.org/data/definitions/256.html) *Plaintext Storage of a Password* | Credential storage |

The second is the more serious finding even though the first is the one you exploited. An application that can *display* a password is one that stored it reversibly — and that is a breach of every user's credential at once, not just the one you read.

---

## How It Works

### Why a password can be displayed at all

Correctly stored passwords cannot be rendered. A bcrypt or Argon2id hash is one-way: the server can verify a submitted password against it, but cannot recover the original to put in an HTML field. So a page that shows a password proves one of:

- The password is stored in plaintext.
- It is stored reversibly encrypted, with the key available to the application.
- It is being echoed from somewhere it should never have been retained — a signup record, an audit log, a support transcript.

The lab renders it into a form field, which is the shape this most often takes in the wild: a "change password" form that helpfully pre-populates the current value.

```html
<!-- The password arrives in the HTML whether or not the browser displays it. -->
<input type="password" name="password" value="REDACTED">
```

`type="password"` masks the characters on screen. It does nothing to the response body — the value is in plain sight in the proxy, in `view-source`, in the browser cache and in any intermediary that logs bodies.

### The chain

```text
1. authenticate as a low-privileged user       (legitimate)
2. GET /my-account?id=<target>                 (missing ownership check → horizontal)
3. read password from the response body        (credential disclosure)
4. authenticate as the target                  (vertical, if the target is privileged)
```

Step 4 is what makes this materially worse than the base lab: the attacker no longer needs the bypass. They hold a legitimate credential, so their subsequent activity is indistinguishable from the real user's — including to the detection rules that would have caught step 2.

---

## Finding It

**1. Establish the base flaw first** using the method in [[User-ID-controlled-by-request-parameter]] — swap the session, change the identifier, diff the body.

**2. Search the response body, not the rendered page.** This is the step that gets skipped. The browser masks the field; the proxy does not.

```bash
curl -sS -H "Cookie: session=$SESSION_B" \
  'https://target.example.com/my-account?id=target' \
| grep -iE 'type="password"|password|passwd|secret|api[-_]?key|token'
```

**3. Check every response that carries account data**, not just the account page — profile APIs, admin user-detail endpoints, CSV exports, `/api/users/:id` JSON. JSON APIs are the worst offenders, because a serialiser that dumps the whole model exposes columns no UI ever showed.

**4. Look for the reversibility evidence.** If the value is a plaintext password, note it as a distinct finding with its own severity. Ask whether the same field appears in support tooling, logs or password-reset emails — the storage defect is systemic, and the account page is just where you happened to see it.

**5. Confirm impact without spending the credential.** In a real engagement, a screenshot of the disclosed value against a known test account demonstrates the flaw. Authenticating as another user is usually outside scope unless explicitly agreed.

---

## Exploitation

### Lab walkthrough — PortSwigger `user-id-controlled-by-request-parameter-with-password-disclosure`

**Credentials:** `wiener:peter` — **Goal:** obtain the administrator's password and delete `carlos`.

1. Log in as `wiener` and open **My account**:

   ```http
   GET /my-account?id=wiener HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

   Note that your *own* password is already present in the page source, masked in the form field. That is the tell — the flaw is visible before you tamper with anything.

2. Send to Repeater and change the identifier to the administrator:

   ```http
   GET /my-account?id=administrator HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

3. The response is the administrator's account page. Read the `value` attribute of the masked password input:

   ```html
   <input required type="password" name="password" value="REDACTED">
   ```

4. Log out, then log in as `administrator` with the recovered password.
5. Open `/admin`, delete `carlos`, and the lab is solved.

Lab: <https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure>

> [!tip]
> Step 1 is the transferable lesson. Before tampering with any identifier, read your *own* account page in the proxy. Applications that leak other people's secrets almost always leak yours first, and spotting it there costs nothing and touches no one else's data.

---

## Impact

- **Full account takeover** of any account reachable through the parameter, including administrators.
- **Systemic credential compromise** — the rendering proves reversible storage, so every password in the database is exposed to anyone with database access, not merely the accounts an attacker browsed.
- **Credential-stuffing blast radius beyond this application**, because users reuse passwords. A plaintext password store is a liability to every other service the user holds an account on.
- **Loss of attribution.** After step 4 the attacker is authenticated legitimately, so audit logs record the victim as the actor.
- **Regulatory and disclosure obligations**, which for plaintext credential storage are typically triggered by the storage defect alone.

---

## Detection

The access half is detectable by the same means as the base lab; the credential half is largely not, which is why the storage fix matters more than the monitoring.

### The access

- **Ownership mismatch** on account-page renders — `principal != resource.owner` with no role granting it.
- **`administrator` as a parameter value** from a non-administrative session. Privileged usernames are a small, known set, so this is an exact-match rule with essentially no false positives. Worth alerting on wherever a username is accepted as an identifier.
- **Access breadth** per principal against the role baseline.

### The takeover that follows

- **Successful authentication as a user whose credential was recently rendered to a different principal.** This correlation requires the access log to record which account's data was returned, which is the same instrumentation the rule above needs.
- **Impossible-travel and device-change signals** on the compromised account — generic account-takeover detection, and the only thing still watching after step 4.

> [!note]
> **Why detection is the weak control here.** Once the attacker authenticates with a valid password, every request is genuinely legitimate. The only durable fix is that the password was never retrievable in the first place — see Remediation (1), which is the finding that outranks the IDOR.

---

## Remediation

### 1. Make the password unretrievable — this is the primary fix

Store passwords with a memory-hard, one-way KDF: **Argon2id** (preferred), **scrypt**, or **bcrypt** where the platform requires it. Verify by hashing the submitted value and comparing; never by retrieving. If your application is capable of showing a user their current password, no change to the authorisation layer makes that safe.

Migrate existing plaintext or reversibly-encrypted stores by re-hashing on next successful login, and force a reset for accounts that do not return.

### 2. Never emit credentials in a response

A "change password" form does not need the current value. Neither does any profile API. Enforce this at the serialisation layer — an explicit output allowlist per model — so a new field cannot leak by default.

```text
# Serialiser allowlist, not blocklist:
UserProfile → { id, display_name, email, created_at }
              password, password_hash, reset_token, mfa_secret are NOT emitted, ever
```

### 3. Fix the ownership check

Derive the account from the session, or scope the query — see [[User-ID-controlled-by-request-parameter]] for the pattern. This closes the access half.

### 4. Rotate after any confirmed disclosure

Treat a rendered password as compromised. Force a reset for affected accounts, invalidate existing sessions, and review authentication logs for use of the credential before the fix landed.

### 5. Test for credential emission in CI

Assert that no response body from any authenticated route matches a password or secret field name. This is a cheap, high-value regression test that catches the serialiser change that reintroduces the leak.

---

## References

- [PortSwigger Web Security Academy — User ID controlled by request parameter, with password disclosure](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure)
- [OWASP Cheat Sheet — Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP WSTG — 4.5.4 Testing for Insecure Direct Object References (WSTG-ATHZ-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-522 — Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)
- [CWE-256 — Plaintext Storage of a Password](https://cwe.mitre.org/data/definitions/256.html)
- [NIST SP 800-63B — Digital Identity Guidelines, memorized secret verifiers](https://pages.nist.gov/800-63-3/sp800-63b.html)

---

## Related

- [[User-ID-controlled-by-request-parameter]] — the base flaw this variant stacks on.
- [[Insecure-Direct-Object-References(IDOR)]] — the class, and the horizontal-to-vertical chain.
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — sibling variant leaking an API key instead of a password.
- [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] — sibling variant where the identifier must be harvested first.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model.
- [[Offline-Password-Cracking]] — what reversible or weakly-hashed credential stores enable once exfiltrated.
- [[Personally-Identifiable-Information-(PII)]] — the regulatory weight of credential disclosure.
