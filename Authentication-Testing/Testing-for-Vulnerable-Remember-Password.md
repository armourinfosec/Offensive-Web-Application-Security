# Testing for Vulnerable Remember Password

"Remember me" trades a session for a long-lived credential on the user's device. The test is what that credential *is* — a reference the server resolves, or the password itself in a costume.

> [!warning] Authorised use only
> Persistent tokens are working credentials with lifetimes measured in weeks. Any you capture during testing must be treated as live and handled accordingly. Use accounts you created, and invalidate every token you generate when you finish.

---

## Overview

**OWASP WSTG-ATHN-05.** *Objective: determine how the remember-me function stores and validates the persistent credential, and whether it exposes credentials or is vulnerable to theft, prediction or replay.*

There are two correct designs and a spectrum of wrong ones. The correct designs share one property: **the token means nothing without server-side state.**

| Design | Verdict |
| --- | --- |
| Random token; hash stored server-side; resolved per request | Correct |
| Selector + hashed validator pair | Correct, and gives you theft detection |
| Signed self-contained token, verified with a server-held key | Acceptable; replayable if stolen |
| Derived from username and password hash | **Forgeable** — see [[Brute-forcing-a-Stay-Logged-In-Cookie]] |
| Encoded password | **Credential disclosure** |

A remember-me feature is vulnerable when the plaintext or reversibly-encoded password is stored client-side, the token is predictable or forgeable, cookie attributes are missing, there is no expiry or invalidation on logout and password change, or the token grants full authority with no re-verification for sensitive actions.

Classification: [CWE-522](https://cwe.mitre.org/data/definitions/522.html) *Insufficiently Protected Credentials*, [CWE-539](https://cwe.mitre.org/data/definitions/539.html) *Use of Persistent Cookies Containing Sensitive Information*, [CWE-565](https://cwe.mitre.org/data/definitions/565.html). **A07:2021**.

---

## How It Works

### Forgeable versus stealable

The distinction that determines severity. A **stealable** token requires the attacker to obtain a specific user's cookie — via XSS, a shared machine, a proxy log. A **forgeable** token requires nothing: the attacker constructs candidate values for any username and asks the server which is right. Derived tokens are forgeable, which is why they are a different class of finding from a merely long-lived one.

### The selector/validator pattern, and why it is worth naming

```text
cookie   = selector : validator          (both random)
stored   = selector, SHA-256(validator), user_id, expires_at
lookup   = find by selector (indexed), then constant-time compare the validator hash
```

Two properties fall out. The selector allows an indexed lookup without exposing the validator to a timing attack. And because the pair rotates on every use, a validator presented twice proves the cookie was copied — turning theft into a *detectable* event rather than a silent one.

### Adjacent surfaces worth checking

The same feature area produces related findings: `autocomplete` on credential fields caching the password in the browser, credentials or tokens written to `localStorage` where any XSS can read them, and browser cache directives that leave authenticated pages on disk — the substance of `WSTG-ATHN-06`.

---

## Finding It

**1. Enable "remember me" and inspect everything the client stores.** Cookies, `localStorage`, `sessionStorage`, IndexedDB, and the DOM itself.

**2. Decode the token.** If it is Base64, decode it. Look for the username, the password, a hash, or a delimiter.

```bash
echo "$REMEMBER_COOKIE" | base64 -d 2>/dev/null || echo "(not base64)"
```

Finding a recognisable username or a 32-character hex string ends the test — see [[Brute-forcing-a-Stay-Logged-In-Cookie]].

**3. Check the cookie attributes.**

```http
Set-Cookie: remember_me=...; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=1209600
```

Flag any missing `Secure`, `HttpOnly` or `SameSite`, and any absent or excessive `Max-Age`.

**4. Replay it in a clean browser profile.** It should authenticate — that is the feature — but note what authority it confers.

**5. Test invalidation, three ways.** Log out and replay. Change the password and replay. Log in from elsewhere and replay. All three should reject it; the password-change case is the one most often missed.

**6. Test predictability.** Collect tokens across several accounts and logins and look for structure. Burp Sequencer gives an entropy estimate; visual inspection usually settles it faster.

**7. Test rotation.** Does the token change on each use? If not, there is no theft detection.

**8. Test the authority boundary.** With only the remember-me cookie, attempt to change the password, change the email, view payment details or disable MFA. Any of those succeeding is a finding in its own right.

---

## Impact

- **Account takeover from a stolen cookie**, with a lifetime measured in weeks — far longer than a session token.
- **Account takeover with no theft at all**, where the token is derived and therefore forgeable.
- **Credential disclosure**, where the password itself is recoverable from the client — which also compromises the user's other accounts.
- **Persistence through remediation.** A token that survives a password change means the victim's own recovery does not evict the attacker, which is the detail that turns an incident into a prolonged one.
- **XSS amplified.** Without `HttpOnly`, any script on the origin harvests a weeks-long credential rather than a session.

---

## Detection

Persistent tokens are one of the few authentication artefacts where a well-designed implementation makes theft *detectable* — and a poorly designed one makes it invisible.

- **Validator reuse after rotation — the decisive signal.** With the selector/validator pattern and rotation on use, a validator presented twice can only mean the cookie was copied. Treat it as confirmed theft: invalidate the entire token family for that user and notify them. No other authentication control gives you a signal this clean, which is the strongest argument for the pattern.
- **Unrecognised token values.** Where tokens are random and server-stored, a presented token that does not exist in your store is a forgery attempt or a stale token. A stream of them from one source is brute forcing. Where tokens are *derived*, you forfeit this signal entirely — the server cannot distinguish a forgery from a value it never issued.
- **Failed persistent-token authentications per source.** Instrument the middleware, not just the login handler. Real users produce at most one, from an expired cookie.
- **Token used from a new device or network.** Persistent tokens are, by nature, tied to one device — that is the whole point. A token authenticating from a different fingerprint, ASN or country is either theft or a user restoring a backup.
- **Token authenticating with no prior issuance for that account.** Retrospective sweep: a session established by a persistent token for which no issuance record exists.
- **Token surviving a password change.** A defect to fix, detectable from your own store — count tokens whose `issued_at` predates the account's last password change and which are still valid.

> [!note]
> **What normal traffic looks like.** Cookie synchronisation across a user's devices, browser profile restores and shared family devices all produce legitimate "same token, new context" events. Validator *reuse after rotation* is the one signal without a benign explanation — prefer it over device-novelty alone, which will page on ordinary behaviour.

---

## Remediation

### 1. Never store a credential client-side

Not the password, not a hash of it, not anything derived from it. A random token from a CSPRNG, with its hash stored server-side.

### 2. Use selector + validator, and rotate on every use

```text
cookie   = selector : validator                (both random, ≥128 bits)
stored   = selector, SHA-256(validator), user_id, expires_at, device_label
on use   = verify, then issue a fresh pair and invalidate the old
```

Rotation is what converts silent theft into a detectable event.

### 3. Set the cookie attributes properly

`Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, and a bounded `Max-Age`.

### 4. Invalidate on everything that should invalidate it

Logout, password change, email change, MFA change, and on any confirmed reuse. Give the user a visible device list with individual revocation.

### 5. Bound the authority it grants

A remembered session restores browsing. Password change, email change, payment details and MFA settings require full re-authentication.

### 6. Cover the adjacent surfaces

`autocomplete="off"` on sensitive credential fields where appropriate, no credentials in `localStorage`, and cache directives that keep authenticated pages off disk.

### 7. Rate-limit the token path

The same limits as the login. It is the second front door.

---

## References

- [OWASP WSTG — 4.4.5 Testing for Vulnerable Remember Password (WSTG-ATHN-05)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/05-Testing_for_Vulnerable_Remember_Password)
- [OWASP WSTG — 4.4.6 Testing for Browser Cache Weaknesses (WSTG-ATHN-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [CWE-522 — Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)
- [CWE-539 — Use of Persistent Cookies Containing Sensitive Information](https://cwe.mitre.org/data/definitions/539.html)
- [CWE-565 — Reliance on Cookies without Validation and Integrity Checking](https://cwe.mitre.org/data/definitions/565.html)

---

## Related

- [[Brute-forcing-a-Stay-Logged-In-Cookie]] — the forgeable-token case, worked end to end.
- [[Offline-Password-Cracking]] — what a hash recovered from such a cookie is worth.
- [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]] — the transport requirements these tokens share.
- [[Session-Management/Session-Management|Session Management]] — how a persistent token should relate to a session.
- [[Cookies]] — `Secure`, `HttpOnly` and `SameSite` in detail.
- [[Authentication-Testing]] — the module model.
