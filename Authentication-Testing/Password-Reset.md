# Password Reset

Password reset is a mechanism for authenticating a user who cannot authenticate. That contradiction is the whole problem: it is a parallel login path, built by people thinking about usability, and it is almost always weaker than the login it bypasses.

> [!warning] Authorised use only
> Testing reset flows sends real emails and SMS to real people, changes real passwords, and can lock account owners out of their accounts. Every technique here targets somebody's ability to access their own account. Use accounts you created, agree message-sending limits before you start, and never test token guessing against a production account you do not own.

---

## Overview

An attacker looking at a login form protected by rate limiting, lockout and MFA does not attack the login form. They attack the reset flow, because it usually has none of those and it ends in the same place.

The flow itself is standard:

```text
1. user submits an identifier            (email or username)
2. server generates a token              ← entropy, binding, lifetime all matter here
3. token is delivered out of band        ← the only place trust is established
4. user presents the token
5. server validates it and accepts a new password
6. server invalidates the token and existing sessions
```

Every step is a place to fail, and the failures cluster into five families that this module treats separately:

| Family | The question | Notes |
| --- | --- | --- |
| **Token quality** | Is it unguessable, single-use, short-lived? | This note |
| **Token binding** | Does it name *which* account it resets? | [[Password-Reset-Broken-Logic]] |
| **Delivery integrity** | Does the link point at *your* domain? | [[Password-Reset-Poisoning]], [[Password-Reset-Poisoning-via-middleware]] |
| **Identity proof** | Is "knows the email address" enough? | [[Testing-for-Weak-Security-Question-Answer]] |
| **Attempt limiting** | Can the token or OTP be guessed? | [[Brute-Force-Protection-Rate-Limiting]] |

Classification: [CWE-640](https://cwe.mitre.org/data/definitions/640.html) *Weak Password Recovery Mechanism for Forgotten Password*. `WSTG-ATHN-09`; **A07:2021**.

> [!note] Reset is authentication
> Every control on the login belongs here too: rate limiting, uniform responses, monitoring, and MFA. A reset flow that ends in a session is a login, whatever the route is called.

---

## How It Works

### The failure catalogue

Assessments turn up the same defects repeatedly. Grouped by the step they break:

**Token generation**

- Predictable or low-entropy tokens — timestamps, sequential IDs, `md5(email)`, `rand()` without a CSPRNG.
- Short numeric OTPs with no attempt limit, which is a brute-force problem, not a crypto one.
- Tokens that never expire, so an old email is a permanent credential.

**Token binding**

- The token is valid but the reset target comes from a request parameter — [[Password-Reset-Broken-Logic]].
- One user's token accepted for another account.
- Tokens reusable after a successful reset.

**Delivery**

- The link's hostname is built from the `Host` or `X-Forwarded-Host` header — [[Password-Reset-Poisoning]].
- The token leaks through the `Referer` header when the reset page loads third-party assets.
- An array of recipients accepted where one was expected, so the mail goes to the attacker too.

**Identity proof**

- Security questions with publicly discoverable answers.
- Reset permitted on username alone, with the new email supplied by the requester.
- No verification that the requester controls the delivery channel.

**Rate and response**

- No limit on reset requests — email bombing, and a harassment vector with real cost per message.
- No limit on token or OTP submission.
- Different responses for registered and unregistered addresses — [[Username-User-Email-Enumeration]].
- Response manipulation, where a client-side success path can be forced.

### Why reset is weaker than login

The reasoning is consistent across organisations: the login is *the* security boundary and gets the attention; reset is a support feature that reduces helpdesk calls, and every control added to it generates complaints from locked-out users. Security pressure and usability pressure point in opposite directions, and usability usually wins because its costs are visible immediately.

---

## Finding It

**1. Map the whole flow across both accounts you control.** Request, email, link, token, submission, confirmation. Capture every request and every message.

**2. Examine the token closely.** Length, alphabet, and whether two requests for the same account produce related values. Request several in quick succession and compare — sequential or time-derived tokens are visible by eye:

```bash
for i in 1 2 3; do
  curl -sS -d "email=$MY_EMAIL" https://target.example.com/forgot-password >/dev/null
  sleep 1
done
# then compare the three tokens received; look for shared prefixes or ordering
```

**3. Test binding.** Complete the flow with your own token but change the account named in the final request.

**4. Test the delivery path.** Add `X-Forwarded-Host` and see whether the emailed link changes. This is the highest-yield single test in the whole flow.

**5. Test lifetime and reuse.** Does a token work after an hour? A day? After it has already been used? After a *newer* token was issued?

**6. Test limits.** On reset requests (bombing) and on token submission (guessing). Both, separately.

**7. Check enumeration.** Compare responses for a registered and an unregistered address.

**8. Check what a reset invalidates.** Do existing sessions survive? Does MFA enrolment survive? A reset that leaves the attacker's stolen session alive has not recovered the account.

---

## Impact

- **Account takeover through the front door**, bypassing password strength, rate limiting and often MFA entirely.
- **A route around MFA**, where the reset flow does not require the second factor — the most common way MFA is defeated in practice.
- **Mass compromise** where tokens are predictable, since the flaw is not per-account.
- **Denial of service and harassment** through unlimited reset emails.
- **Persistent access**, where the reset does not invalidate existing sessions and an attacker's session survives the victim's recovery attempt.

---

## Detection

Reset abuse is more detectable than most authentication attacks, because every stage produces a durable record — a token issued, a message delivered, a password changed. The problem is that these records usually live in three systems nobody joins.

- **Join delivery against outcome — the highest-value rule.** Your mail or SMS gateway knows who a reset link was sent to. Your account log knows whose password changed. A link delivered to one address followed by a credential change on a different account is compromise, and the join finds it even when the application logs nothing useful. Reconcile against all verified addresses for the account, not just the primary.
- **Reset requests per account and per source.** Many requests for one account is bombing or token grinding; many accounts from one source is enumeration or an automated sweep.
- **Token submission failures.** More than a couple of invalid tokens for one account means guessing. Log a hash of each presented token — never the token — so replay is visible too.
- **Token presented more than once**, or presented with a different account parameter than at first presentation. Both are the binding attack in raw form.
- **Privileged-account resets with no matching initiation.** Alert unconditionally on any administrative credential change lacking a same-account reset request, or originating from a device or address with no history for that account.
- **Outbound link hostnames.** Log the hostname used to build each reset link and alert on anything outside your allow-list. This catches [[Password-Reset-Poisoning|poisoning]] at the moment of sending, before the victim ever clicks.
- **Session survival after reset.** A session established before a password change and still active afterwards indicates incomplete invalidation — a defect to fix rather than an alert to tune.

> [!note]
> **What normal traffic looks like.** Helpdesk-driven resets legitimately change an account other than the requester's; route them through a separate administrative endpoint so they never enter the delivery-versus-outcome comparison. Shared and role mailboxes trip the same join. Genuine users request several resets when the first email lands in spam — expect small clusters and set thresholds above them.

---

## Remediation

### 1. Generate tokens properly

At least 128 bits from a CSPRNG, stored **hashed** server-side, single-use, and expiring in 15–60 minutes. Compare in constant time. Issuing a new token invalidates the previous one.

### 2. Derive the reset target from the token alone

The token resolves to exactly one account. Ignore every client-supplied identifier at the final step — this closes [[Password-Reset-Broken-Logic]] structurally.

### 3. Build links from configuration, never from request headers

A hardcoded, server-side base URL. Never `Host`, never `X-Forwarded-Host`, never any client-supplied value.

### 4. Set `Referrer-Policy: no-referrer` on the reset page

And avoid third-party assets there, so the token cannot leak through referrer headers to analytics or CDNs.

### 5. Return identical responses regardless of account existence

*"If an account exists for that address, you will receive an email."* The message is sent only if it does.

### 6. Rate-limit both directions

Reset requests per account and per source; token submissions per token and per account. Separate limits, both required.

### 7. Invalidate everything on success

All sessions, all other reset tokens, all remember-me tokens. Notify the owner by email with time and source, and provide a "this wasn't me" path.

### 8. Require MFA in the reset flow

If the account has a second factor, the reset must satisfy it too — otherwise reset *is* the MFA bypass.

---

## References

- [OWASP WSTG — 4.4.9 Testing for Weak Password Change or Reset Functionalities (WSTG-ATHN-09)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities)
- [OWASP Cheat Sheet — Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Other authentication mechanisms](https://portswigger.net/web-security/authentication/other-mechanisms)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-640 — Weak Password Recovery Mechanism for Forgotten Password](https://cwe.mitre.org/data/definitions/640.html)
- [CWE-620 — Unverified Password Change](https://cwe.mitre.org/data/definitions/620.html)

---

## Related

- [[Password-Reset-Broken-Logic]] — the token-binding failure, worked end to end.
- [[Password-Reset-Poisoning]] — the delivery-integrity failure via the `Host` header.
- [[Password-Reset-Poisoning-via-middleware]] — the same, through a forwarding header a proxy trusts.
- [[Testing-for-Weak-Security-Question-Answer]] — the identity-proof failure.
- [[Password-brute-force-via-password-change]] — the authenticated sibling of this workflow.
- [[Brute-Force-Protection-Rate-Limiting]] — the limits this flow usually lacks.
- [[Username-User-Email-Enumeration]] — the enumeration channel reset endpoints commonly open.
- [[Authentication-Testing]] — the module model and the shared authentication log.
- [[Secure-PHP-Development/Authentication/Password-Reset|Password Reset (Secure PHP)]] — the defensive twin: single-use hashed tokens, short expiry, constant-time lookup and session invalidation after reset.
- Lab: Password Reset Flow — build the reset flow whose failure modes this note tests.
