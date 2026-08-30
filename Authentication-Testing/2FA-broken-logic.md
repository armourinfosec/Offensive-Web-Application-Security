# 2FA Broken Logic

The second factor is enforced and the code you submit is genuinely valid — it is simply *your* code. The application never checks that the account it verified is the account it then logs you into.

> [!warning] Authorised use only
> This produces authenticated access to an arbitrary account, typically an administrator, using a code legitimately issued to you. There is no guessing and no failure mode — it works on the first try. Use accounts you created, and treat this as a critical finding to report rather than to explore.

---

## Overview

Of the three 2FA failures in this module, this is the most instructive, because nothing about it looks wrong in isolation:

| Note | The second factor is… |
| --- | --- |
| [[2FA-simple-bypass]] | Never checked |
| [[2FA-bypass-using-a-brute-force-attack]] | Checked, but guessable |
| **This note** | **Checked, valid, and bound to the wrong identity** |

The application asks two questions and forgets that they are about the same person:

```text
Step 1:  who are you?               → password verified for user A
Step 2:  is this your code?         → code verified for user B
Grant:   session for user B
```

Both verifications pass. Each is individually correct. Nothing errors, nothing is malformed, and the response is an ordinary `200`. The bug is a *missing join* between two facts the application already knows.

In the lab, the account is carried in a cookie — `verify=carlos` — set during step one and trusted during step two. Change the cookie, request a code for your own account, submit it, and the application logs you in as whoever the cookie names.

Classification: [CWE-287](https://cwe.mitre.org/data/definitions/287.html) *Improper Authentication*, [CWE-290](https://cwe.mitre.org/data/definitions/290.html) *Authentication Bypass by Spoofing*. `WSTG-ATHN-11` (v5.0-dev); **A07:2021**.

---

## How It Works

### The identity is carried in the request

```php
// VULNERABLE — the account comes from the client between the two steps.
$username = $_COOKIE['verify'];                  // ← attacker-controlled
if (verify_mfa_code($_POST['mfa-code'])) {       // ← valid code, but whose?
    login_as($username);
}
```

Two distinct errors compound. The identity travels in a cookie rather than in server-side session state, and the code verification is not scoped to an account at all — it asks *is this a valid code* rather than *is this this user's current code*.

### Why the identity ends up client-side

Genuinely: because the two steps are separate HTTP requests and the application needs to remember who is mid-login. A pre-authentication session record is the correct home for that, but a cookie is faster to write and appears to work. Once the value is in a cookie, "trust it on the way back" follows naturally.

### The generalised shape

Any workflow that pauses between establishing an identity and acting on it has this exposure. Look for it wherever the account is named in a request the client controls: step-up confirmation, device enrolment, "confirm it's you" dialogs, and — the same bug in another workflow — [[Password-Reset-Broken-Logic]], where a valid reset token is applied to an account the attacker names.

---

## Finding It

**1. Complete a full, normal login and record every request.** You cannot spot a broken join without knowing where the identity is supposed to live.

**2. Find where the account is named between the two steps.** A cookie, a hidden field, a query parameter, a JSON key, an unverified JWT claim. If the account appears anywhere the client can edit, you have a candidate.

**3. Change it to another account and complete the flow with your own code.**

```bash
# Request a code for our own account, then submit it with the cookie renamed.
curl -sS -o /dev/null -b "verify=$ME"     https://target.example.com/login2
curl -sS -o /dev/null -w '%{http_code}\n' \
  -b "verify=administrator; session=$SESSION" \
  -d "mfa-code=$MY_VALID_CODE" https://target.example.com/login2
```

A `302` to the account page is the finding.

**4. Try the inverse too.** Complete 2FA legitimately as yourself, then change the account context on a subsequent request. Some implementations bind the code correctly but let the session be re-pointed afterwards.

**5. Test code reuse across accounts.** Does a code issued for account A verify when the context says account B? That is the deeper defect — verification not scoped to an account at all.

**6. Check whether the session identifier rotates** at the MFA boundary. If not, the pre-auth and full sessions are the same record, which is what makes re-pointing possible.

> [!important] The order that makes this work
> Request the code for *your own* account first, so it is genuinely deliverable to you, then change the identity only on the verification request. Testers who change the cookie before requesting the code get a code sent to the victim's channel — which they cannot read, and which alerts the victim.

---

## Exploitation

### Lab walkthrough — PortSwigger `2fa-broken-logic`

**Credentials:** `wiener:peter`; **Target:** `carlos` — **Goal:** access Carlos's account.

1. Log in as `wiener` and note that after the password step a cookie is set naming the account being verified:

   ```http
   Cookie: verify=wiener
   ```

2. Complete your own login normally once so you can see the whole flow and read a real code from the email client.
3. Log out. Log in again as `wiener`, and at the code prompt change the cookie:

   ```http
   GET /login2 HTTP/2
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED; verify=carlos
   ```

   This causes a code to be generated for `carlos` — but you do not need to read it.

4. Send the code-submission request to Intruder with `verify=carlos` and brute-force the four-digit `mfa-code`, exactly as in [[2FA-bypass-using-a-brute-force-attack]]:

   ```http
   POST /login2 HTTP/2
   Cookie: session=REDACTED; verify=carlos

   mfa-code=§0000§
   ```

5. The successful code returns a `302` to `/my-account?id=carlos`. Load that session in the browser to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-broken-logic>

> [!note]
> The lab combines two defects — the unbound identity *and* an unlimited code verifier — so the final step is a brute force. The identity flaw is the more serious of the two: with the account context attacker-controlled, an application that correctly rate-limited its codes would still be broken the moment code verification is not scoped per account.

---

## Impact

- **Account takeover of any named account**, administrators included, with no password for the target required.
- **MFA inverted.** The control does not merely fail to help — completing it correctly, as yourself, is the mechanism of compromise.
- **No guessing where verification is unscoped.** If a code issued to you verifies in another account's context, the attack is a single deterministic request.
- **Silent to the victim.** The code goes to your channel, not theirs. Nothing is delivered to the account owner and nothing looks unusual to them.
- **Compliance and assurance impact**, since MFA is typically the compensating control cited for privileged access.

---

## Detection

> [!note]
> Nothing errors during this attack. Every request is well-formed, the OTP that was submitted really was valid, and the response is a normal `200`. There is no payload and no anomaly in any single request — the flaw is only visible if you log **two identities and compare them**.

- **Log the two identities separately.** The account that completed step 1 (credential check) and the account named in the step-2 request are different variables. Most implementations log only one of them, which is exactly why this goes unseen. Record `authenticated_user_id` (server-side, from the session) alongside the account identifier submitted to the OTP-verification endpoint. A mismatch is deterministic, zero-false-positive evidence of this attack — and it is the same comparison that fixes the bug, so instrument it whether or not you alert on it.

- **Identity change within one session.** Emit an event whenever the `user_id` bound to a session identifier changes without an intervening logout and session-ID rotation. One session that has been associated with two accounts over its lifetime is the generic form of this flaw and catches variants you did not anticipate.

- **Correlate OTP delivery against session establishment.** Your SMS/email gateway records who a one-time code was *sent* to; your session store records who was *logged in* with it. Join the two by timestamp. A code delivered to user A's channel followed within seconds by an authenticated session for user B is the attack, observable even when the application itself logs nothing useful.

- **Sessions marked MFA-satisfied with no OTP issuance record.** The strongest retrospective signal is an *absence*: a session flagged `mfa_verified` for an account for which no code was ever generated or delivered in that login window. Sweep for this on privileged accounts on a schedule — it finds successful bypasses after the fact when live detection missed them.

- **Account-context probing.** An attacker locating the injection point submits the second-step request repeatedly from one session with a varying account parameter, usually high-value names first. Repeated `POST` to the OTP-verification endpoint from a single session with a changing username value — especially with `200` responses — is the clearest live signal available.

**What this looks like in normal traffic.** Legitimate session-identity changes are common: helpdesk impersonation, "switch profile" or family/child accounts, and SSO account choosers all rebind a session to a different user by design. Baseline and allow-list those specific endpoints or every support ticket becomes a page. A second, self-inflicted false-positive source is session-ID reuse — if you do not rotate the session identifier on login, one browser tab where a user abandons one login and starts another will legitimately show two usernames against one session container. Fix the rotation and that noise disappears.

---

## Remediation

### 1. Keep the pending identity server-side — the fix that removes the class

The account being verified lives in a pre-authentication session record the client cannot reach. The client gets an opaque session identifier and nothing else:

```text
pre_auth_session = { pending_user_id: 123, code_id: 456, expires_at: ... }
cookie           = opaque session id only — never a username
```

### 2. Scope code verification to an account

`verify_mfa_code(code)` is the wrong signature. It must be `verify_mfa_code(user_id, code)`, resolving the code to the account it was issued for and rejecting any mismatch. Even with a client-supplied identity, this alone stops the attack.

### 3. Derive the login target from the token, not the request

The account logged in at the end of the flow is the one recorded in the pre-auth session — never a value read back from a cookie or parameter. Ignore client-supplied identifiers entirely at this step.

### 4. Rotate the session identifier at the boundary

Issue a new session ID when MFA completes and invalidate the pre-auth record. This makes the two states genuinely distinct and closes session fixation at the same time.

### 5. Bind the code to the session as well as the account

A code issued in one pre-auth session should not verify in another, which closes the cross-session replay variant.

### 6. Rate-limit and expire codes per account

Not the fix for this flaw, but it is what stops the lab's final step and it belongs in place regardless — see [[2FA-bypass-using-a-brute-force-attack]].

### 7. Instrument the mismatch counter

Implement the two-identity comparison from Detection as a monitored metric. After remediation it should be permanently zero; a non-zero value is a regression or an attacker probing.

---

## References

- [PortSwigger Web Security Academy — 2FA broken logic](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-broken-logic)
- [PortSwigger Web Security Academy — Vulnerabilities in multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor)
- [OWASP Cheat Sheet — Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [NIST SP 800-63B — Authenticator binding and verifier requirements](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-290 — Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)

---

## Related

- [[2FA-simple-bypass]] — the second factor never checked at all.
- [[2FA-bypass-using-a-brute-force-attack]] — the second factor checked but guessable; the lab's final step.
- [[Password-Reset-Broken-Logic]] — the identical missing-join bug in the reset workflow.
- [[User-role-controlled-by-request-parameter]] — identity asserted by the client rather than looked up.
- [[Testing-for-Bypassing-Authentication-Schema]] — the general methodology.
- [[Session-Management/Session-Management|Session Management]] — session states and rotation at the authentication boundary.
- [[Authentication-Testing]] — the module model.
