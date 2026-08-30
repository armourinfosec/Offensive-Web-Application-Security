# Brute-Force Protection / Rate Limiting

Rate limiting is the control that decides whether a weak password matters. Without it, password strength is the only thing between an attacker and every account — and password strength is a property of users, not of your application.

> [!warning] Authorised use only
> Testing a rate limiter means deliberately exceeding it, which generates authentication failures against real accounts, may lock real users out, and in the header-spoofing cases constitutes forging a security control's input. Agree thresholds, target accounts and blast radius before you start.

---

## Overview

Every note in this module's brute-force family is a different way this control fails. It is worth separating the four failure modes, because they need different tests and different fixes:

| Failure mode | What is wrong | Note |
| --- | --- | --- |
| **Absent** | No limit on this endpoint at all | [[Password-brute-force-via-password-change]] |
| **Wrong unit** | The limiter counts requests; the attacker sends many guesses per request | [[Broken-brute-force-protection-(multiple-credentials-per-request)]] |
| **Resettable** | The counter clears on an event the attacker controls | [[Broken-Brute-Force-Protection-IP-Block]] |
| **Wrong key** | The limiter keys on a value the attacker supplies | [[Username-Enumeration-via-Response-Timing]] |

A fifth outcome is worth naming because it is the *successful* case that still causes harm: a limiter that works exactly as designed but locks accounts, turning a defence into the denial-of-service and enumeration oracle described in [[Username-Enumeration-via-Account-Lock]].

Classification: [CWE-307](https://cwe.mitre.org/data/definitions/307.html) *Improper Restriction of Excessive Authentication Attempts*, [CWE-799](https://cwe.mitre.org/data/definitions/799.html) *Improper Control of Interaction Frequency*. `WSTG-ATHN-03`.

---

## How It Works

### Three dimensions, and why one is never enough

A limiter has to choose what to count against. Each choice defends one axis and leaves another open:

| Keyed on | Stops | Leaves open | Breaks |
| --- | --- | --- | --- |
| **Account** | Many passwords against one user | One password against many users (spraying) | Attacker can lock any account at will |
| **Source address** | Depth from one origin | Distributed attacks; shared-egress users suffer | Corporate NAT, CGNAT, VPN users |
| **Session / device** | Casual automation | Anyone who discards cookies — i.e. all real attackers | Nothing, but it is weak alone |
| **Global failure budget** | Mass campaigns | Targeted, low-volume attacks | Can be tripped deliberately as DoS |

The workable answer is all of them at once, with different thresholds and different responses, plus a global budget as a backstop. Any single dimension has a documented bypass.

### Progressive throttling beats hard lockout

A hard lockout creates two problems it was never meant to: an [[Username-Enumeration-via-Account-Lock|enumeration oracle]] and a self-service denial-of-service primitive. Progressive delay achieves the same defensive goal with neither — each failure increases the response delay for that account, applied identically whether or not the account exists.

```text
attempt 1-3   no delay
attempt 4-6   1s, 2s, 4s          ← exponential, per account
attempt 7+    CAPTCHA or step-up required
              (no distinct "locked" response body, ever)
```

The attacker's cost grows without bound while a legitimate user who mistyped their password waits two seconds and gets on with their day.

---

## Bypass Techniques to Test

### 1. Header-based source spoofing

Where the limiter asks the request who the client is, the answer is attacker-controlled:

```text
X-Forwarded-For
X-Real-IP
X-Client-IP
X-Originating-IP
X-Remote-IP
X-Remote-Addr
True-Client-IP
CF-Connecting-IP
Fastly-Client-IP
X-Cluster-Client-IP
Forwarded: for=...
```

Two distinct outcomes are worth separating. **Rotation** — supplying a new value per request so the counter never accumulates. **Exemption** — supplying `127.0.0.1`, `::1`, `localhost` or an RFC1918 address, where a limiter that treats "internal" traffic as trusted skips limiting entirely. Exemption is the more severe finding. Worked in detail in [[Username-Enumeration-via-Response-Timing]].

Also test **duplicate headers**, since parsers disagree about which instance wins:

```text
X-Forwarded-For: 127.0.0.1
X-Forwarded-For: 198.51.100.9
```

### 2. Counting the wrong unit

Send multiple credentials in one request — a JSON array, repeated parameters, a batched GraphQL query. If the limiter counts requests rather than credential verifications, one request tests a hundred passwords. See [[Broken-brute-force-protection-(multiple-credentials-per-request)]].

### 3. Resetting the counter

Find the event that clears the count and trigger it deliberately. A successful login from any account is the classic — see [[Broken-Brute-Force-Protection-IP-Block]]. Others: a new session, a password-reset request, a language or currency change that recreates the session.

### 4. Moving to an unprotected endpoint

The limiter is on `/login`. The same credential check lives on change-password, the mobile API, `/api/v1/login` beside `/api/v2/login`, and the SSO fallback. See [[Password-brute-force-via-password-change]].

### 5. CAPTCHA weaknesses

Reusing a token that is not invalidated on use, a challenge not bound to the session, a backend that accepts the request when the CAPTCHA field is absent entirely, or a solve step reachable via a solving service at negligible cost.

### 6. Input normalisation gaps

If the limiter keys on the submitted username string but authentication normalises it, `Carlos`, `carlos ` and `carlos` may be one account and three counters. Unicode-equivalent forms do the same.

---

## Finding It

**1. Establish the threshold and the window.** Fail repeatedly on an account you own until something changes, and count. Then wait, and measure how long until attempts are permitted again.

**2. Determine the key.** After tripping the limit, change one variable at a time — source address (via header), session cookie, username, user-agent — and see which one restores service. Whatever restores it is the key, and that is what the attacker will rotate.

```bash
# Trip the limit, then test whether a forged source restores service.
for i in $(seq 1 20); do
  curl -sS -o /dev/null -w '%{http_code} ' \
    -d "username=$MYACCT&password=wrong-$i" https://target.example.com/login
done; echo " <- baseline"
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'X-Forwarded-For: 198.51.100.7' \
  -d "username=$MYACCT&password=wrong-again" https://target.example.com/login
```

**3. Test each dimension separately.** A limiter may be per-account and not per-source, or the reverse. Fail on account A until limited, then try account B from the same source; then the same account from a different source.

**4. Check whether the response reveals the limited state.** *"Too many attempts"* is an oracle; a generic failure is not.

**5. Enumerate every credential-verifying endpoint** and repeat the threshold test on each. Differences between them are the finding.

**6. Confirm what the limit protects.** Login only, or also reset, OTP verification, and token submission? An unlimited OTP endpoint is a six-digit search.

---

## Impact

- **Password brute force and credential stuffing become viable**, converting weak or reused passwords into account takeover at scale.
- **OTP and reset-token guessing.** A six-digit code is a million possibilities and falls quickly without limits — this is frequently more severe than password guessing because the code is the only factor standing.
- **Enumeration at scale**, since every note in the enumeration family depends on being able to send volume.
- **Resource exhaustion**, where each attempt triggers a deliberately expensive KDF — the defence against offline cracking becomes a denial-of-service amplifier online.
- **Denial of service against users**, where the control is present but account-keyed and lockout-based.

---

## Detection

This is the control whose *own state* is the best telemetry available, and the most commonly unlogged.

- **Log the limiter's decisions, not only the requests.** Emit an event for each counter increment, each threshold trip, and — most importantly — each **counter reset**. The reset event is what exposes the [[Broken-Brute-Force-Protection-IP-Block|interleaving bypass]], and almost nobody records it.
- **Track a cumulative per-account failure counter you never reset.** The enforcement counter is cleared by design; a monotonic shadow counter that no other user's activity can clear is the clearest indicator that one account is under sustained guessing.
- **Alert on the absence of blocks.** A limiter that never fires against sustained failure volume is being bypassed. Dashboards built on "blocks triggered" read zero during a successful bypass and look healthy — pair every block metric with a failure-volume metric and alert on the ratio.
- **Forwarding headers from untrusted hops.** Log them as received alongside the real socket address, and alert when they arrive from outside the proxy allow-list, or carry loopback, RFC1918 or sequential values.
- **Credential-verification count per request.** Instrument how many password comparisons a single request performs. Anything above one is the array-injection bypass, and the count is a direct measurement of it.
- **Newly locked accounts per hour**, where lockout is in use — the cheapest detection in this module.

> [!note]
> **What normal traffic looks like.** Shared egress produces genuine multi-user failure volume from one address, and password-expiry mornings produce genuine lockout bursts. Neither produces the *shapes* above — a reset event every few attempts, more than one credential check per request, or forwarding headers from an untrusted hop. Key rules on shape, not volume.

---

## Remediation

### 1. Limit on multiple keys simultaneously

Per account, per real socket address, per session or device, plus a global authentication-failure budget. Different thresholds, different responses. No single dimension is sufficient.

### 2. Derive the source address from the socket

Honour forwarding headers only from an explicit trusted-proxy allow-list, taking the rightmost untrusted value. Strip client-supplied instances at the perimeter.

### 3. Count credential verifications, not requests

The unit is *one password compared*. Reject arrays, repeated parameters and batched operations in credential fields at the schema level, so a request cannot carry more than one attempt.

### 4. Never reset a counter on an event the attacker controls

A successful login clears the counter for *that account only*. It must not clear a source-scoped counter, because the attacker owns an account too.

### 5. Prefer progressive throttling and step-up over hard lockout

Exponential delay plus CAPTCHA or step-up verification, applied identically for existent and non-existent accounts, with no distinguishable "locked" response.

### 6. Apply the same limits everywhere a credential is checked

Login, change-password, reset, OTP verification, token submission, the mobile API and every legacy endpoint. Route them through one verification function so the controls cannot be omitted by oversight.

### 7. Bound the work per request

Cap password length before hashing. An unbounded input turns your KDF into a denial-of-service amplifier.

---

## References

- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Denial of Service: resource limits](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [NIST SP 800-63B §5.2.2 — Rate limiting (throttling)](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [RFC 7239 — Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html)
- [RFC 6585 §4 — 429 Too Many Requests](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-799 — Improper Control of Interaction Frequency](https://cwe.mitre.org/data/definitions/799.html)

---

## Related

- [[Broken-Brute-Force-Protection-IP-Block]] — the resettable-counter failure, worked end to end.
- [[Broken-brute-force-protection-(multiple-credentials-per-request)]] — the wrong-unit failure.
- [[Password-brute-force-via-password-change]] — the absent-limiter failure on a non-login endpoint.
- [[Username-Enumeration-via-Response-Timing]] — the wrong-key failure, and header spoofing in depth.
- [[Testing-for-Weak-Lock-Out-Mechanism]] — lockout as a WSTG control in its own right.
- [[Username-Enumeration-via-Account-Lock]] — how a working limiter becomes an oracle.
- [[2FA-bypass-using-a-brute-force-attack]] — what an unlimited OTP endpoint costs.
- [[Testing-for-Weak-Password-Policy]] — the other half of the equation this control compensates for.
- [[Authentication-Testing]] — the module model and the shared authentication log.
