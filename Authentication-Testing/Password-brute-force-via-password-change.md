# Password brute-force via password change

The login form has rate limiting, lockout and CAPTCHA. The password-change form verifies the current password too — and has none of them, because nobody thought of it as an authentication endpoint.

> [!warning] Authorised use only
> This attack guesses another user's password against a live endpoint and, depending on how the form behaves, may actually change it. A successful guess with matching new-password fields will lock the real owner out of their account. Use accounts you created, always send *mismatched* new-password values so the change cannot commit, and confirm scope before running any list.

---

## Overview

The useful generalisation here is one sentence: **any endpoint that verifies a credential is an authentication endpoint, and inherits every requirement of one.** Teams protect `/login` because it is obviously the front door. They leave unprotected:

| Endpoint | Verifies a credential | Typically protected |
| --- | --- | --- |
| `/login` | Yes | Yes |
| `/my-account/change-password` | Yes — the *current* password | Rarely |
| `/my-account/change-email` | Often | Rarely |
| Account deletion / data export | Often | Rarely |
| Payment or payout detail changes | Often | Rarely |
| Step-up confirmation dialogs | Yes | Rarely |
| API `/verify-password` | Yes | Rarely |

The reasoning that produces the gap is explicit and understandable: *this endpoint sits behind authentication, so the caller is already a known user.* That is true. It is also irrelevant — being a known user does not stop you guessing somebody else's password, and here the endpoint accepts the username as a parameter.

Classification: [CWE-307](https://cwe.mitre.org/data/definitions/307.html) *Improper Restriction of Excessive Authentication Attempts*, with the response differential at [CWE-204](https://cwe.mitre.org/data/definitions/204.html). `WSTG-ATHN-03` and `WSTG-ATHN-09`.

---

## How It Works

### The oracle comes from validation ordering

The endpoint has to do two things: check that the current password is right, and check that the two new-password fields match. The order in which it reports failures creates the oracle:

```php
// VULNERABLE — the two failure modes are distinguishable.
if (!password_verify($current, $user->hash)) {
    return error('Current password is incorrect');   // ← branch A
}
if ($new !== $confirm) {
    return error('New passwords do not match');      // ← branch B
}
$user->setPassword($new);
```

Submit deliberately **mismatched** new passwords and vary the current-password field:

- *"Current password is incorrect"* → the guess was wrong.
- *"New passwords do not match"* → **the guess was right**, and the password was not changed, because the second check stopped it.

The mismatch is what makes this repeatable and non-destructive for the attacker: they can confirm the correct password without consuming it. That is also why it is quiet — the victim's password never changes, so nothing alerts them.

### Why the username is attacker-controlled

In the lab, the change-password request carries `username` as a parameter rather than deriving it from the session. That is a second flaw — an access-control one, structurally identical to [[User-ID-controlled-by-request-parameter]] — and it is what lets the attack target somebody else. Both belong in the report: the missing rate limit makes guessing cheap, the parameter makes it aimable.

---

## Finding It

**1. Inventory every endpoint that asks for a password you already gave.** Change-password, change-email, delete-account, export-data, payment changes, and any "confirm it's you" dialog.

**2. Establish the response differential on your own account.** Wrong current password with mismatched new fields, then correct current password with mismatched new fields. If the two responses differ, you have the oracle:

```bash
for cur in wrong-on-purpose "$MY_REAL_PASSWORD"; do
  printf '%-24s ' "$cur"
  curl -sS -o /dev/null -w 'code=%{http_code} len=%{size_download}\n' \
    -b "session=$MY_SESSION" \
    -d "username=$ME&current-password=$cur&new-password-1=aaa&new-password-2=bbb" \
    https://target.example.com/my-account/change-password
done
```

**3. Always mismatch the new-password fields.** This is a safety control as much as a technique — it guarantees no password is actually changed, on your account or anyone else's.

**4. Test whether the username is taken from the request or the session.** Change it to another account and see whether the endpoint responds about *that* account. If it does, the attack is aimable.

**5. Count attempts before anything throttles.** Compare with the login endpoint's threshold. A large gap between them is the finding.

**6. Check the API equivalent.** `/api/v1/users/me/password` frequently has neither the limits nor the uniform messaging of the HTML form.

> [!tip] Where else this pattern hides
> The same "verify a secret, report two failure modes" shape appears in coupon validation, gift-card balance checks, and MFA-disable confirmations. Once you recognise it at the password-change endpoint, look for it wherever the application confirms a secret before doing something else.

---

## Exploitation

### Lab walkthrough — PortSwigger `password-brute-force-via-password-change`

**Credentials:** `wiener:peter` — **Goal:** recover Carlos's password and log in as him.

1. Log in as `wiener` and submit a password change with the proxy recording, to capture the request shape:

   ```http
   POST /my-account/change-password HTTP/2
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   Content-Type: application/x-www-form-urlencoded

   username=wiener&current-password=peter&new-password-1=aaa&new-password-2=aaa
   ```

2. Experiment with the failure modes on your own account and note the three distinct outcomes:

   | Current password | New fields | Response |
   | --- | --- | --- |
   | Wrong | Mismatched | *"Current password is incorrect"* |
   | Correct | Mismatched | *"New passwords do not match"* |
   | Wrong ×N | Anything | Account locked |

3. Send the request to Intruder. Set `username=carlos`, make the two new-password fields **different**, and place the payload position on `current-password`:

   ```http
   username=carlos&current-password=§candidate§&new-password-1=aaa&new-password-2=bbb
   ```

4. Load the candidate password list and add a **Grep — Match** rule for `New passwords do not match`.
5. Run the attack. Exactly one payload matches — that is Carlos's password, and because the new fields differ, it was never changed.
6. Log out and log in as `carlos` with the recovered password to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-brute-force-via-password-change>

---

## Impact

- **Account takeover**, bypassing every control on the login form.
- **Silent to the victim.** The mismatched-new-password trick means no password is changed, no reset email is sent, and no session is invalidated. The user learns nothing.
- **Invisible to login-focused monitoring.** Dashboards counting failed logins read zero throughout.
- **A whole class of unprotected endpoints.** Where change-password lacks limits, so usually do change-email, delete-account and every other step-up confirmation — one finding implies an audit.
- **Denial of service as a variant.** An attacker willing to be noisy can submit *matching* new passwords and change the victim's password outright.

---

## Detection

The controls are missing rather than bypassed, so the traffic is not evasive — it is simply arriving somewhere nobody instruments.

- **Instrument credential verification, not the login route — the decisive change.** Emit one authentication-attempt event from the *function* that verifies a password, wherever it is called from, tagged with the calling endpoint. Every rule in [[Authentication-Testing]] then applies automatically to change-password, change-email and every future endpoint that verifies a credential. Rules bound to `POST /login` will never see this attack.
- **Failed current-password verifications per source per window.** Once the events above exist, this is the primary rule and it is the same fan-out logic used on the login.
- **Username parameter not matching the session's user.** On a self-service endpoint the two should be identical. A request where `username=carlos` arrives on `wiener`'s session is unambiguous, needs no threshold, and catches the attack from its very first request. This is the highest-value single rule here.
- **Mismatched new-password fields at volume.** A real user mistypes a confirmation occasionally. Hundreds of deliberately mismatched submissions from one session is the signature of an attacker keeping the change from committing.
- **Endpoint-relative failure ratios.** Compare failed-verification rates across endpoints. Attackers migrate to whichever is unprotected, so a change-password endpoint with a higher failure rate than the login is diagnostic.
- **Password-change attempts without a preceding successful login for that account.** The account being targeted has no session; only the attacker's does.

> [!note]
> **What normal traffic looks like.** Genuine users get their current password wrong on the change form fairly often, and mistype the confirmation field too — so raw counts need a threshold well above one or two. What has no benign analogue is the *combination*: repeated failures, mismatched confirmations, and a username that is not the session's own.

---

## Remediation

### 1. Treat every credential check as authentication

Route all password verification through one function that applies rate limiting, lockout, logging and uniform error handling — then no endpoint can accidentally omit them, including ones written next year.

### 2. Derive the account from the session

The change-password endpoint has no business accepting a `username` parameter. Taking the user from the session removes the ability to aim the attack at anyone else and closes the access-control half.

### 3. Validate everything, then report once

Check the current password and the new-password match together, and return a single generic failure. Reporting them separately is what creates the oracle:

```text
"We couldn't update your password. Check your current password and try again."
```

### 4. Rate-limit and lock consistently across endpoints

The same thresholds on change-password as on login, keyed per account and per real source address. An attacker will always use the weakest endpoint, so the limits must be uniform rather than merely present.

### 5. Require step-up for sensitive changes

Re-authentication or MFA before a password change. This also protects against session hijacking, and it means a stolen session alone cannot pivot to account takeover.

### 6. Notify and invalidate on success

Email the account owner on any password change, invalidate all other sessions, and include the source and time. This does not prevent the attack but it removes its silence.

---

## References

- [PortSwigger Web Security Academy — Password brute-force via password change](https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-brute-force-via-password-change)
- [OWASP WSTG — 4.4.9 Testing for Weak Password Change or Reset Functionalities (WSTG-ATHN-09)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Session Management: re-authentication](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-204 — Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)

---

## Related

- [[Brute-Force-Protection-Rate-Limiting]] — the control this endpoint is missing, and where to apply it.
- [[Broken-brute-force-protection-(multiple-credentials-per-request)]] — the sibling: protection present but counting the wrong unit.
- [[Broken-Brute-Force-Protection-IP-Block]] — protection present but resettable.
- [[Password-Reset-Broken-Logic]] — the other password-management workflow with the same class of flaw.
- [[User-ID-controlled-by-request-parameter]] — the access-control half: a username taken from the request.
- [[Username-User-Email-Enumeration]] — the response-differential technique this reuses.
- [[Intruder]] — Grep-Match on the distinguishing message.
- [[Authentication-Testing]] — the module model and the shared authentication log.
