# 2FA simple bypass

The application issues a full session after the password and *then* asks for the code. Because the session is already valid, the code is optional — you can simply navigate past the challenge page.

> [!warning] Authorised use only
> This grants complete access to an account whose second factor you never satisfied. Testing it requires valid credentials for the target account, so use accounts you created. Finding this on a real engagement means MFA is not protecting anything, which is a high-severity finding to report rather than to explore further.

---

## Overview

Multi-factor authentication is not a *page* — it is a **property of the session**. This lab exists because those two ideas are easy to confuse, and the resulting code looks entirely reasonable:

```text
POST /login          → password correct → issue full session cookie
                                          → redirect to /login2
GET  /login2         → render the code entry form
POST /login2         → verify code
GET  /my-account     → session cookie present → serve the page   ← never checks the code
```

The second factor is enforced by *navigation*. The user is sent to the challenge page and is expected to complete it, and the whole design rests on the assumption that they will follow the redirect. An attacker types the destination URL instead.

This is structurally identical to [[Multi-step-process-with-no-access-control-on-one-step]] in the access-control module: each step is individually implemented, the *sequence* is not enforced, and the final step is reachable directly. Recognising it as the same bug in a different workflow is the transferable lesson.

Classification: [CWE-287](https://cwe.mitre.org/data/definitions/287.html) *Improper Authentication*, [CWE-306](https://cwe.mitre.org/data/definitions/306.html) *Missing Authentication for Critical Function*. `WSTG-ATHN-11` (v5.0-dev) and `WSTG-ATHN-04`; **A07:2021**.

---

## How It Works

### One session state where there should be two

The defect is that the application has a single notion of "logged in", set by the password alone:

```php
// VULNERABLE — the session is fully authenticated before the second factor.
if (password_verify($password, $user->hash)) {
    $_SESSION['user_id'] = $user->id;        // ← full authority, right here
    redirect('/login2');                     // ← a suggestion, not a gate
}
```

Correct designs have two states, and protected resources require the second:

```php
// CORRECT — a pre-auth session that grants nothing but the ability to submit a code.
$_SESSION['pending_user_id'] = $user->id;
$_SESSION['mfa_verified']    = false;
// ...only after the code verifies:
$_SESSION['user_id']     = $_SESSION['pending_user_id'];
$_SESSION['mfa_verified'] = true;
session_regenerate_id(true);
```

### Why it survives review

The login flow *works*. A developer testing it clicks through the form, enters the code, and reaches the account page — the happy path is indistinguishable from a correct implementation. The flaw is only visible if someone asks what happens when a step is skipped, and skipping steps is not something a UI invites you to do.

### The variants to test alongside it

- **The redirect carries the authority.** Sometimes the session is fine and the *redirect target* is the vulnerability — a `Location` header the client can change.
- **The API skips the challenge.** The HTML flow enforces the code; `/api/v1/me` accepts the same cookie without it.
- **Partial enforcement.** `/my-account` checks the flag; `/api/orders`, the mobile endpoint, or a report export does not.
- **The flag is client-side.** `mfa_verified` in a cookie or JWT claim the server does not verify — the [[User-role-controlled-by-request-parameter|client-supplied state]] flaw wearing an MFA costume.

---

## Finding It

**1. Log in with valid credentials and stop at the challenge page.** Do not submit a code.

**2. Request a protected resource directly**, using the cookie you already hold:

```bash
# Session cookie captured immediately after the password step, before any code.
curl -sS -o /dev/null -w '%{http_code} len=%{size_download}\n' \
  -b "session=$PRE_MFA_SESSION" https://target.example.com/my-account
```

A `200` with real account content is the finding, in one request.

**3. Enumerate the protected surface and test each endpoint**, not just the account page. Partial enforcement is more common than none at all, and an unenforced report-export or API route is just as much a takeover.

**4. Check whether the session identifier changes** after the code is accepted. If it does not, the session was already fully privileged and MFA is decorative — and the application is additionally exposed to session fixation.

**5. Inspect where the MFA state lives.** If a cookie or JWT claim says `mfa_verified`, try flipping it. If the server believes it, the second factor is client-controlled.

**6. Test the API and mobile paths explicitly.** They frequently share the session store and skip the challenge.

> [!tip] The one-request test
> Capture the cookie set by `POST /login`, then `curl` a protected endpoint with it before touching the challenge page. That single request answers the question, costs nothing, and is worth doing on every MFA-protected application you assess.

---

## Exploitation

### Lab walkthrough — PortSwigger `2fa-simple-bypass`

**Credentials:** `wiener:peter` and `carlos:montoya` — **Goal:** access Carlos's account page.

1. Log in as `wiener` and complete the full flow, including the code from the email client, so you can see what the account page looks like and confirm the URL.
2. Log out.
3. Log in as `carlos` with the known password. The application accepts the password and redirects to `/login2`, asking for a verification code you do not have.
4. **Do not submit a code.** Change the URL directly to the account page:

   ```http
   GET /my-account?id=carlos HTTP/2
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

5. The page loads. The session issued at step 3 was already fully authenticated, and nothing on `/my-account` checks whether the second factor was ever satisfied. The lab is solved.

Lab: <https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass>

---

## Impact

- **MFA is entirely ineffective.** Not weakened — bypassed, by typing a URL. Any compromised password is a full account takeover.
- **Every assumption built on MFA is void**, including compliance attestations, insurance positions, and any risk acceptance that cited MFA as the compensating control for a weak password policy.
- **No tooling, no skill, no chain.** A user who bookmarks their account page and later has their password phished is compromised without anyone intending an attack.
- **Silent.** The victim receives an MFA code by email or SMS that nobody uses, which is the only trace — and users routinely ignore those.
- **Frequently systemic.** Where one protected resource omits the check, others usually do too.

---

## Detection

The bypass leaves an unusually clean signature, because the application knows exactly which sessions completed the second factor and which did not — it simply never asks.

- **Protected-resource access from a session with `mfa_verified` unset — the decisive rule.** This is deterministic, has no false positives, and needs no threshold. Log the MFA state of the session on every authenticated request; any successful access where the flag is false is the vulnerability being exercised. The same check is also the fix, so instrument it first and keep the counter afterwards.
- **Password step without a corresponding code submission.** Emit an event for each stage. A login that reaches step one and never reaches step two, yet is followed by authenticated activity, is the attack. Real users who abandon a login produce no subsequent activity.
- **Code issued and never redeemed, followed by account activity.** Join your SMS or email gateway log against session activity: a code delivered to the account owner, never submitted, and the account is nonetheless in use. This works even when the application logs nothing useful, and it is the retrospective sweep to run over privileged accounts.
- **Session identifier not rotating at the MFA boundary.** If the session ID is the same before and after the code, there was only ever one session state. Detectable from your own session store without any traffic analysis, and it is a design defect rather than an alert.
- **Direct navigation to protected paths immediately after the password step.** No `Referer` from the challenge page, sub-second timing, and a path that a browser following the redirect would not have reached.

> [!note]
> **What normal traffic looks like.** Users abandon logins constantly — closing the tab at the code prompt is ordinary. What is not ordinary is abandonment *followed by authenticated requests on the same session*. Key the rule on that pairing, not on abandonment alone. Remembered-device and trusted-device features legitimately skip the challenge; those sessions should still carry an MFA-satisfied flag set by the earlier verification, so they do not weaken the primary rule — if yours do not, fix the flag rather than exempting the rule.

---

## Remediation

### 1. Two session states, and the second is the only one that counts

A successful password check creates a **pre-authentication** session whose sole capability is submitting a code. Only a verified code creates a full session. This removes the class rather than patching one route.

### 2. Rotate the session identifier at the boundary

Issue a new session ID when MFA completes and invalidate the pre-auth one. This closes session fixation at the same time and makes the two states genuinely distinct rather than one record with a flag.

### 3. Enforce centrally, before dispatch

One middleware that requires `mfa_verified` for every protected route, so a new endpoint inherits the check instead of needing a developer to remember it. Scattering the check across handlers guarantees one will be missed.

### 4. Keep the MFA state server-side

Never in a cookie, never in a client-readable token, never in a JWT claim that is not verified. A client-supplied `mfa_verified` is not a second factor.

### 5. Cover every channel

The HTML flow, the JSON API, the mobile backend, legacy endpoints and any SSO fallback. An attacker uses whichever one forgot.

### 6. Time-bound the pre-auth state

A pre-authentication session expires in minutes and permits exactly one operation: code submission. It must not survive, and it must not accumulate authority.

### 7. Alert on the flag

Implement the deterministic rule above as a monitored counter. After remediation it should read zero permanently; any non-zero value is either a regression or someone probing.

---

## References

- [PortSwigger Web Security Academy — 2FA simple bypass](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass)
- [PortSwigger Web Security Academy — Vulnerabilities in multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor)
- [OWASP WSTG — 4.4.11 Testing Multi-Factor Authentication (WSTG-ATHN-11, v5.0-dev)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/)
- [OWASP Cheat Sheet — Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [NIST SP 800-63B — Multi-factor authenticators](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-306 — Missing Authentication for Critical Function](https://cwe.mitre.org/data/definitions/306.html)

---

## Related

- [[2FA-broken-logic]] — the second factor completed, but bound to the wrong user.
- [[2FA-bypass-using-a-brute-force-attack]] — the second factor enforced, but guessable.
- [[Testing-for-Bypassing-Authentication-Schema]] — the general methodology this is an instance of.
- [[Multi-step-process-with-no-access-control-on-one-step]] — the identical bug in an authorisation workflow.
- [[User-role-controlled-by-request-parameter]] — what happens when the MFA flag is client-supplied.
- [[Session-Management/Session-Management|Session Management]] — session states, rotation, and why the boundary matters.
- [[Authentication-Testing]] — the module model.
