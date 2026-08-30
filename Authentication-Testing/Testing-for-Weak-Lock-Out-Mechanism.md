# Testing for Weak Lock Out Mechanism

Lockout is the control that decides whether guessing is bounded. It is also the control most likely to become an attack surface of its own — an enumeration oracle and a denial-of-service primitive handed to anyone who knows a username.

> [!warning] Authorised use only
> Testing lockout means locking accounts. That denies service to real people and generates support load. Use accounts you created, agree the blast radius in advance, and be aware that establishing the threshold on a shared account affects whoever else uses it.

---

## Overview

**OWASP WSTG-ATHN-03.** *Objective: evaluate the lockout threshold, whether it can be bypassed, and whether it is resilient against unauthorised account lockout.*

That last clause is the one testers skip and the one that makes this test interesting. Lockout has to satisfy two opposing requirements simultaneously:

| Requirement | Failure |
| --- | --- |
| Stop an attacker guessing | Threshold too high, or no lockout at all |
| Not let an attacker lock users out | Threshold too low, and attacker-triggerable |

And a third, which the module treats separately: it must not *tell* the attacker anything — a distinguishable lockout response is [[Username-Enumeration-via-Account-Lock|an enumeration oracle]].

A lockout is weak when it is absent, keyed only on source address, enforced client-side, resettable by an attacker-controlled event, auto-unlocks in seconds, is trivially triggerable against arbitrary accounts, or announces itself in the response.

Classification: [CWE-307](https://cwe.mitre.org/data/definitions/307.html) *Improper Restriction of Excessive Authentication Attempts*, [CWE-645](https://cwe.mitre.org/data/definitions/645.html) *Overly Restrictive Account Lockout Mechanism*. **A07:2021**.

---

## How It Works

### The four keys, and what each gives up

| Keyed on | Stops | Gives up |
| --- | --- | --- |
| Account | Depth against one user | Anyone can lock any account |
| Source address | Depth from one origin | Shared-egress users; defeated by rotation |
| Session / device | Casual automation | Trivially reset by discarding cookies |
| Global budget | Mass campaigns | Trippable deliberately as a denial of service |

No single key is sufficient, which is why the finding is usually "keyed on only one thing" rather than "absent".

### Lockout versus throttling

The distinction matters more than the threshold. A **lockout** is a state: the account is disabled, the response says so, and an attacker can induce it. **Throttling** is a delay: each failure slows the next response, applied identically whether or not the account exists, with no distinguishable state and nothing to induce. Throttling satisfies both opposing requirements above; lockout satisfies one at the expense of the other.

### The bypasses to test

Covered in depth by the sibling notes, and each is a distinct test here:

- **Header-spoofed source** — rotation or exemption, see [[Username-Enumeration-via-Response-Timing]].
- **Counter reset on success** — see [[Broken-Brute-Force-Protection-IP-Block]].
- **Multiple credentials per request** — see [[Broken-brute-force-protection-(multiple-credentials-per-request)]].
- **Loose key normalisation** — `Tester`, `tester `, `tester` counting as three accounts.
- **An unprotected sibling endpoint** — see [[Password-brute-force-via-password-change]].

---

## Finding It

**1. Establish the threshold** on an account you control, counting failures until behaviour changes. Record the exact response that indicates lockout.

**2. Confirm it is server-side.** After lockout, submit the **correct** password. It must still be rejected. If it succeeds, the lockout was cosmetic — the single most important check in this test.

```bash
# After tripping the lockout, does the real password still get in?
curl -sS -o /dev/null -w '%{http_code}\n' \
  -d "username=$MYACCT&password=$MY_REAL_PASSWORD" \
  https://target.example.com/login
```

**3. Determine the key.** After tripping it, change one variable at a time — source header, session cookie, username case — and see which restores service.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'X-Forwarded-For: 198.51.100.7' \
  -d "username=$MYACCT&password=wrong" https://target.example.com/login
```

**4. Test key normalisation.** `Tester`, ` tester`, `tester@example.com` versus `tester` — if the counter treats them as different, the threshold is effectively multiplied.

**5. Measure the unlock window.** Seconds means effectively unlimited attempts over time; permanent means a denial-of-service primitive.

**6. Test attacker-triggered lockout.** Can you lock an account you do not own, unauthenticated? That is the DoS finding, and it is often more actionable to the business than the guessing risk.

**7. Check the response for an oracle.** Does the lockout message differ from a normal failure? See [[Username-Enumeration-via-Account-Lock]].

**8. Check every credential-verifying endpoint**, not only the login.

---

## Impact

Two impacts in opposite directions, and a complete report names both:

- **Where lockout is too weak or bypassable:** unbounded guessing, credential stuffing and spraying, leading to account takeover.
- **Where lockout is too aggressive and attacker-triggerable:** denial of service against named accounts — including administrators — with support cost per unlock, and mass lockout where usernames are email addresses.
- **Where the lockout response is distinguishable:** a username-enumeration oracle, undermining every other control.
- **Where the lockout is cosmetic:** a false assurance that appears in architecture documents and compliance evidence while providing nothing.

---

## Detection

Lockout is unusual in that the control's own state machine is the richest telemetry available, and it is almost never logged.

- **Log the state machine, not just the logins.** Emit an event on each counter increment, each threshold trip, and each **counter reset**. The reset event is what exposes the [[Broken-Brute-Force-Protection-IP-Block|interleaving bypass]], and nobody records it by default.
- **Newly locked accounts per hour — the cheapest high-value metric.** A burst of lockouts across unrelated accounts is guessing or spraying in progress. Legitimate bursts correlate with a change window; attack bursts are followed by silence on those accounts.
- **The threshold fingerprint.** Histogram failed attempts per username for one source. A hard spike at exactly your threshold — every candidate receiving precisely five — is enumeration, and it is a shape organic traffic never makes.
- **Blocks-triggered against failure volume.** Alert on the *ratio*. A control that never fires under sustained failure volume is being bypassed, and a dashboard showing zero blocks looks healthy during exactly that scenario.
- **Lockouts on accounts with no recent legitimate activity.** An account nobody is using being locked repeatedly is being targeted, not fumbled.
- **Unlock and support-ticket volume** as a business-side signal — a spike in "I'm locked out" contacts is often the first indication of a campaign.

> [!note]
> **What normal traffic looks like.** Password-expiry mornings, directory migrations and outages produce genuine lockout bursts; those follow a change window and resolve into successful logins. Shared egress produces many usernames from one address legitimately, but with varying passwords and eventual successes — key rules on the attempts-per-username *shape* rather than raw volume.

---

## Remediation

### 1. Prefer progressive throttling to a lockout state

Exponential delay per account, applied identically for existent and non-existent accounts, with no distinguishable response. This satisfies both opposing requirements at once and removes the DoS primitive entirely.

### 2. If you lock, lock temporarily and key on multiple dimensions

Account **and** real source address **and** session, with a time-based unlock and exponential back-off. Never permanent, never single-keyed.

### 3. Derive the source from the socket

Honour forwarding headers only from a trusted-proxy allow-list. See [[Username-Enumeration-via-Response-Timing]].

### 4. Never reset a counter on an attacker-controllable event

A successful login clears the counter for that account only.

### 5. Normalise the key

Lower-case, trim, and canonicalise the username before counting, so case and whitespace variants cannot multiply the threshold.

### 6. Interpose CAPTCHA or step-up before locking

Raises attacker cost sharply while leaving legitimate users a path forward and producing no per-account state to probe.

### 7. Keep the response uniform

The same message after the threshold as before it. Notify the real user by email — a channel only they can read.

### 8. Apply it to every credential-verifying endpoint

Login, change-password, reset, OTP verification, the mobile API. An attacker uses whichever forgot.

---

## References

- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [NIST SP 800-63B §5.2.2 — Rate limiting (throttling)](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-645 — Overly Restrictive Account Lockout Mechanism](https://cwe.mitre.org/data/definitions/645.html)

---

## Related

- [[Brute-Force-Protection-Rate-Limiting]] — the four failure modes of the wider control.
- [[Username-Enumeration-via-Account-Lock]] — how a working lockout becomes an enumeration oracle.
- [[Broken-Brute-Force-Protection-IP-Block]] — a counter reset by an attacker-controlled event.
- [[Broken-brute-force-protection-(multiple-credentials-per-request)]] — a counter measuring the wrong unit.
- [[Username-Enumeration-via-Response-Timing]] — a counter keyed on a forgeable value.
- [[Password-brute-force-via-password-change]] — the endpoint the limits were never applied to.
- [[Testing-for-Weak-Password-Policy]] — the other half of guessing resistance.
- [[Authentication-Testing]] — the module model and the shared authentication log.
