# 2FA bypass using a brute-force attack

The second factor is enforced correctly — it is simply a four-digit number with no limit on guesses. Ten thousand possibilities is not a security control, it is an afternoon.

> [!warning] Authorised use only
> This sends ten thousand authentication attempts against a real account. It is high-volume credential attack traffic, it will succeed, and the result is access to an account whose second factor you do not hold. Use accounts you created, and note that the same technique against a production system is both noisy and disruptive.

---

## Overview

Where [[2FA-simple-bypass]] skips the second factor and [[2FA-broken-logic]] satisfies it as the wrong user, this lab attacks it head-on and wins on arithmetic:

| Code | Search space | At 10 req/s |
| --- | --- | --- |
| 4 digits | 10,000 | ~17 minutes |
| 6 digits | 1,000,000 | ~28 hours |
| 6 digits, 30 s window | 1,000,000 per window | infeasible *if* limited |

The right column is what matters, and it is entirely a property of rate limiting. A four-digit code with a hard limit of five attempts is fine. A six-digit code with no limit falls to a patient attacker. **The code length is almost irrelevant; the attempt limit is the control.**

This is the point where MFA and [[Brute-Force-Protection-Rate-Limiting]] stop being separate topics. An unlimited OTP endpoint is frequently *worse* than an unlimited login, because the attacker has already passed the password step and the code is the only thing left.

Classification: [CWE-307](https://cwe.mitre.org/data/definitions/307.html) *Improper Restriction of Excessive Authentication Attempts*, [CWE-308](https://cwe.mitre.org/data/definitions/308.html) *Use of Single-factor Authentication* in effect. `WSTG-ATHN-11` (v5.0-dev), `WSTG-ATHN-03`.

---

## How It Works

### The defence that exists, and why it does not help

This lab does something more interesting than omitting protection: it *logs you out* after a few wrong codes. That is a real control, and it fails for a subtle reason — logging out costs the attacker only a login, and logging in is free.

```text
attempt 1-2   wrong code       → rejected
attempt 3     wrong code       → session invalidated, redirected to /login
              re-authenticate  → new session, new code prompt, counter reset
attempt 4-6   wrong code       → ...
```

The counter is bound to the session, and the attacker can mint sessions at will. This is the same defect as [[Broken-Brute-Force-Protection-IP-Block]] — a counter reset by an event the attacker controls — reached from a different direction.

### Why automation needs session handling

Each cycle requires a fresh session cookie and, usually, a fresh CSRF token. A naive Intruder run sends ten thousand requests with one stale cookie and gets ten thousand redirects. The attack only works with a macro that re-authenticates before each attempt, which is why this lab is really a lesson in Burp session handling.

That requirement is also the attack's loudest signature — see Detection.

### What a correct implementation does instead

- Binds the attempt counter to the **account and the code**, not the session.
- Invalidates the code after a small number of failures, forcing a *new* code to be issued.
- Rate-limits code issuance too, so the attacker cannot simply request fresh codes indefinitely.

---

## Finding It

**1. Determine the code length and alphabet.** Four numeric digits is 10,000; six is a million; alphanumeric changes the arithmetic entirely.

**2. Establish what happens on repeated failure.** Nothing? A lockout? A logout? A new code issued? Each has different consequences and only one of them actually stops the attack.

**3. Check whether the code changes on failure.** If a wrong guess invalidates the code, the search resets and brute force is impractical. If the same code stays valid, the space is genuinely enumerable.

**4. Check the code's lifetime.** A code valid for fifteen minutes gives far more room than one valid for thirty seconds.

**5. Test whether code *issuance* is limited.** If you can request a new code endlessly, an attacker can keep the window open indefinitely — and email or SMS bombing is a finding on its own.

**6. Measure the real attempt limit** by counting failures until behaviour changes, then determine what resets it — a new session, a new code, or time.

```bash
# How many wrong codes does one session tolerate?
for i in $(seq 1 10); do
  printf '%02d: ' "$i"
  curl -sS -o /dev/null -w '%{http_code}\n' \
    -b "session=$SESSION" -d "mfa-code=0000" \
    https://target.example.com/login2
done
```

---

## Exploitation

### Lab walkthrough — PortSwigger `2fa-bypass-using-a-brute-force-attack`

**Credentials:** `carlos:montoya` — **Goal:** reach Carlos's account page without his code.

1. Log in as `carlos`. The password is accepted and the code prompt appears. Note that a few wrong codes log you out entirely.
2. Capture two requests: the two-stage login (`POST /login` then `GET /login2`) and the code submission (`POST /login2` with `mfa-code`).
3. **Build a macro** covering the full re-login sequence, so a fresh session and CSRF token exist before every guess. Settings → Sessions → Macros → **Add**, recording:
   - `GET /login`
   - `POST /login` with Carlos's credentials
   - `GET /login2`
4. **Add a session-handling rule** that runs the macro before each request, scoped to the login URL and to Intruder. Ensure the rule updates the session cookie and re-extracts the CSRF token from the macro's final response.
5. **Configure Intruder**: payload position on `mfa-code`, payload type **Numbers**, range `0` to `9999`, **4-digit zero-padded** format.
6. **Set the resource pool to one concurrent request.** This is essential — concurrency breaks the macro sequencing, and every result becomes noise.
7. Run the attack. It is slow by design. The correct code returns a `302` to `/my-account` rather than the usual `200`; sort by status code.
8. Load that session in the browser and open the account page to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack>

> [!tip]
> Step 6 is the one people get wrong. With multiple threads the macro's login and the guess interleave unpredictably, so responses no longer correspond to the payload that produced them. One request at a time is not a politeness setting here — it is a correctness requirement.

---

## Impact

- **Account takeover despite MFA being enabled and enforced**, which is the worst case for an organisation relying on it: the control is present, visible in the architecture, and useless.
- **The password is reduced to the only real factor**, so every credential-stuffing and phishing risk MFA was meant to mitigate returns in full.
- **Unlimited OTP endpoints affect more than login.** The same code-verification pattern guards password reset, transaction confirmation, and step-up for sensitive actions — an unlimited verifier compromises all of them.
- **Email and SMS bombing**, where code issuance is also unlimited: a denial-of-service and harassment vector, with real cost per message.
- **MFA fatigue**, where an attacker can trigger unlimited push prompts until someone approves one out of irritation.

---

## Detection

Unlike the other two 2FA notes, this attack is genuinely loud. It has to be — ten thousand attempts cannot be quiet — and the automation required leaves a second signature on top of the volume.

- **Failed OTP verifications per account per window — the primary rule.** A legitimate user mistypes a code once or twice. Hundreds of failures against one account has no benign explanation, and this rule needs no sophistication. Instrument the verification endpoint separately from the login endpoint; rules bound to `POST /login` will not see it.
- **Successful logins per account per hour — the signature of the workaround.** This is the distinctive one. The macro re-authenticates before *every* guess, so the victim's account records thousands of *successful* password authentications, each minting a session that is immediately discarded. An account logging in hundreds of times a minute is impossible for a human, and it is visible even if OTP failures are not logged at all.
- **Sessions created and abandoned without reaching MFA completion.** Count sessions issued versus sessions that ever became MFA-verified. A huge ratio is this attack in progress.
- **Code issuance rate.** Requests for a new code far exceeding the number of logins a user could plausibly attempt — also the detection for email and SMS bombing.
- **Machine-regular inter-request timing.** The macro-plus-guess cycle produces a metronomic pattern; human login traffic is bursty and irregular.
- **Sequential payload space.** Codes submitted in ascending order — `0000`, `0001`, `0002` — is a shape no user produces. Log the submitted code value, or at least its ordering relative to the previous attempt.

> [!warning]
> **The metric that lies.** If your dashboard counts *failed logins*, this attack registers as an unusually **successful** account: the password step succeeds every time. Pair failed-login metrics with failed-OTP and successful-login-rate metrics, or a brute-force campaign will look like an unusually diligent user.

---

## Remediation

### 1. Bind the attempt counter to the account and the code, not the session

The single fix that matters. A counter the attacker can reset by re-authenticating is not a counter. Track failures against the issued code and the account, so discarding a session changes nothing.

### 2. Invalidate the code after a small number of failures

Three to five wrong guesses destroys the code and requires a new one to be issued. This resets the attacker's search space to zero on every attempt rather than letting it accumulate — and it is what makes even a short code safe.

### 3. Rate-limit code issuance as well as verification

Otherwise (2) is defeated by requesting new codes endlessly, and unlimited issuance is independently a bombing and MFA-fatigue vector.

### 4. Use six digits and a short lifetime

Sixty to ninety seconds is enough for a legitimate user. Length and lifetime are secondary to the attempt limit, but they raise the cost meaningfully once the limit exists.

### 5. Prefer phishing-resistant factors

TOTP is stronger than SMS; WebAuthn and passkeys remove the guessable-shared-secret problem entirely and are not brute-forceable in this sense at all.

### 6. Notify the account owner

An email on repeated failed second-factor attempts turns a silent attack into a reported one, and costs nothing.

### 7. Alert on the successful-login rate

Implement the counter from Detection. It is the signal that fires when everything else is instrumented only on the login endpoint.

---

## References

- [PortSwigger Web Security Academy — 2FA bypass using a brute-force attack](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack)
- [PortSwigger Web Security Academy — Vulnerabilities in multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor)
- [PortSwigger — Burp Suite session handling rules and macros](https://portswigger.net/burp/documentation/desktop/settings/sessions)
- [OWASP Cheat Sheet — Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [NIST SP 800-63B §5.2.2 — Rate limiting, and §5.1.4 on out-of-band authenticators](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [RFC 6238 — TOTP: Time-Based One-Time Password Algorithm](https://www.rfc-editor.org/rfc/rfc6238.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-308 — Use of Single-factor Authentication](https://cwe.mitre.org/data/definitions/308.html)

---

## Related

- [[2FA-simple-bypass]] — the second factor skipped rather than guessed.
- [[2FA-broken-logic]] — the second factor satisfied as the wrong user.
- [[Brute-Force-Protection-Rate-Limiting]] — the control this lab is really about, and its four failure modes.
- [[Broken-Brute-Force-Protection-IP-Block]] — the same resettable-counter defect on the login endpoint.
- [[Password-Reset-Broken-Logic]] — the other place an unlimited code verifier causes takeover.
- [[Intruder]] — number payloads, session-handling rules and the single-thread resource pool.
- [[Authentication-Testing]] — the module model and the shared authentication log.
