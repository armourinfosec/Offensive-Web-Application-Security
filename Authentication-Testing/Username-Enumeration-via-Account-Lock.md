# Username Enumeration via Account Lock

The lockout mechanism is a genuine brute-force defence, and it only has something to lock when the account is real. That asymmetry turns a protective control into the oracle it was meant to help defend against.

> [!warning] Authorised use only
> This technique deliberately locks accounts. On a live system that denies service to real people, generates support load, and is disruptive in a way the other enumeration variants are not. Lock only accounts you created, and get the lockout threshold and blast radius explicitly agreed before you begin — this is the one variant that can cause an outage.

---

## Overview

The uncomfortable part of this variant is that the vulnerable code is *correct* by most standards. The application returns a generic error, computes hashes uniformly, and rate-limits per account. It does everything the other three enumeration notes recommend. It still leaks, because lockout state is an account property and non-existent accounts have no state:

```text
IF username exists:
    increment failed_attempts(user)
    IF failed_attempts > threshold:
        lock account
        return "Too many login attempts"    ← branch only reachable for real accounts
ELSE:
    return "Invalid username or password"   ← forever, no matter how many attempts
```

The first four attempts are indistinguishable. The fifth is decisive. So the oracle is not in any single response — it is in **how the responses change over a sequence**, which is why fixing message text does nothing here.

Classification: [CWE-204](https://cwe.mitre.org/data/definitions/204.html), with the lockout design itself at [CWE-645](https://cwe.mitre.org/data/definitions/645.html) *Overly Restrictive Account Lockout Mechanism*. `WSTG-IDNT-04` for the enumeration, `WSTG-ATHN-03` for the lockout — see [[Testing-for-Weak-Lock-Out-Mechanism]].

---

## How It Works

### The oracle is the state change

| Attempt | Invalid username | Valid username |
| --- | --- | --- |
| 1–4 | *"Invalid username or password"* | *"Invalid username or password"* |
| 5 | *"Invalid username or password"* | ***"Too many login attempts"*** |

The moment the message changes, the account is confirmed real. The cost is exactly `threshold` requests per candidate, which is why an attacker sends precisely that many and then moves on — a signature that turns out to be the best detection available.

### Why it survives the standard fixes

- **Generic messages** — already in place; the lockout message is a *different* message for a legitimate operational reason.
- **Constant-time hashing** — irrelevant; the signal is stateful, not temporal.
- **Uniform response length** — the lockout response is genuinely a different response, so it genuinely has a different length.

The only fix that works is making the lockout state itself account-independent, which is a design change rather than a string change.

### The denial-of-service corollary

If an attacker can lock an account by name, and usernames are email addresses, they can lock **every** account they can enumerate. That is a self-service outage, and it is often more damaging than the enumeration it accompanies. Report both.

---

## Finding It

**1. Establish the threshold on an account you control.** Send failed logins until the message changes, and count. That number is your probe cost per candidate.

**2. Confirm the message is genuinely different**, not merely delayed — some applications throttle silently, which is the secure behaviour and produces no oracle.

**3. Probe candidates with exactly `threshold` attempts each.**

```bash
# Threshold established as 5. Authorised targets only — this locks accounts.
for u in alice bob definitely_not_a_user_zzz; do
  for i in $(seq 5); do
    r=$(curl -sS -d "username=$u&password=wrong-$i" https://target.example.com/login)
  done
  printf '%-28s final: %s\n' "$u" "$(echo "$r" | grep -oiE 'too many|invalid username or password' | head -1)"
done
```

A candidate whose final response mentions the lockout is a real account.

**4. Watch for the counter resetting.** If it decays after a few minutes, the attack still works but needs pacing. If it resets on any successful request from the same source, the lockout may be bypassable entirely — see [[Broken-Brute-Force-Protection-IP-Block]].

**5. Check whether lockout is per-account or per-source.** Per-source lockout has no enumeration oracle at all, though it brings its own problems behind shared egress.

**6. Test the reset endpoint as a lower-impact alternative.** If `/forgot-password` enumerates, you get the same list without locking anyone out — always prefer it where it works.

> [!important] Choose the cheapest oracle available
> This variant should be your *last* resort, not your first. Message, length and timing channels all produce the same username list without denying service. Confirm the lockout oracle exists on one account you own, report it, and enumerate through a non-destructive channel if one is open.

---

## Exploitation

### Lab walkthrough — PortSwigger `username-enumeration-via-account-lock`

**Goal:** enumerate the valid username, then brute-force its password.

1. Submit an invalid login and send `POST /login` to Intruder.
2. Configure a **Cluster bomb** attack with two payload positions — the username, and a second position injected into the request that does nothing but repeat the request:

   ```http
   username=§candidate§&password=example§§
   ```

   The first payload set is the candidate list; the second is a null payload list of five entries, which sends each username five times.

3. Run the attack and sort by response length. Most candidates return the generic error every time. One candidate's later attempts return a longer response containing the lockout message.
4. That username is valid. Note that it is now locked, so wait for the lockout to expire before stage two.
5. Run a second attack with the confirmed username fixed and the password list as the payload. Because the account locks, use a paced attack — the lab's lockout expires on a timer.
6. Log in with the recovered pair to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-account-lock>

---

## Impact

- **A verified username list**, as with every enumeration variant — enabling stuffing, spraying and targeted phishing.
- **Denial of service against named accounts**, the distinguishing harm here. Any enumerable account can be locked at will, including administrative ones.
- **Mass lockout as an attack in its own right**, where usernames are email addresses and the list is public — a self-inflicted outage requiring manual support intervention per account.
- **Support-desk load as a secondary channel**, since the attacker can generate an unlimited stream of "I'm locked out" calls, which is itself a social-engineering opportunity.
- **A control that inverts.** The organisation deployed lockout to reduce risk; reporting should be explicit that the control is now a liability in two directions at once.

---

## Detection

> [!warning]
> A single probe in this attack is a failed login with a wrong password — which is also what a user who forgot their password looks like. There is no per-request signature to write. **Detection lives entirely in aggregate behaviour:** volume, the distribution of attempts across usernames, and the ratio of distinct usernames to sources.

- **Telemetry you need.** An authentication log with, per attempt: timestamp, submitted username, source (IP, session ID, device or TLS fingerprint), the outcome code — distinguishing *invalid credentials* from *account locked* — and a flag for whether the submitted username resolved to a real account. Many stacks discard attempts against non-existent usernames before they reach the log; closing that gap is the single highest-value change here, because the miss ratio is the signal.

- **Distinct usernames per source.** This is the primary rule. A real user produces many failures against **one** username; an enumerator produces a fixed few failures against **many**. Alert when one source touches more than N distinct usernames in a window, regardless of outcome.

- **The lockout-threshold fingerprint.** Because the lockout message *is* the oracle, the attacker must send exactly the threshold number of attempts per username and then move on. Histogram failed-attempts-per-username for a single source: a hard spike at precisely your lockout threshold — every candidate receiving exactly five attempts, say — is a shape organic traffic never makes. Real users give up around two or three, or keep hammering their own account well past the limit.

- **Lockout rate as a first-class metric.** Track newly locked accounts per hour. Enumeration produces a burst of locked accounts with nothing in common — no shared department, no shared login history — and often in wordlist or alphabetical order. Sort one source's attempted usernames by time and look for that ordering; humans do not log in alphabetically.

- **Miss ratio.** An enumeration run shows hundreds of non-existent usernames interleaved with a handful of hits. Credential stuffing produces a similar miss ratio, so use the attempts-per-username shape above to tell them apart: stuffing is one attempt per pair, enumeration is threshold-many attempts per username.

**What this looks like in normal traffic.** A raw "distinct usernames per IP" rule pages constantly, because corporate NAT egress and mobile carrier CGNAT concentrate hundreds of legitimate users behind one address. Pin the rule to session or device fingerprint where you have one, and run separate thresholds for known corporate egress ranges. Genuine lockout bursts also occur after password-expiry mornings, directory migrations and outages — those correlate with a change window and are followed by successful resets and logins, whereas enumeration lockouts are followed by silence on those accounts.

---

## Remediation

### 1. Replace hard lockout with progressive throttling — the structural fix

A lockout *state* is what creates both the oracle and the denial-of-service primitive. Progressive delays achieve the same defensive goal with neither: each failed attempt increases the response delay for that account, applied identically whether or not the account exists. Nothing changes in the response body, and there is no locked state for an attacker to induce or observe.

### 2. If you must lock, track state for unknown usernames too

Maintain a counter keyed on the submitted string regardless of whether it resolves to an account, and emit the identical lockout response once it trips. Non-existent usernames then lock exactly like real ones and the oracle closes.

### 3. Never disclose lockout state in the response

*"Invalid username or password"* remains the answer after the threshold. Tell the genuine user by email — a channel only the account owner can read — rather than in the HTTP response, which is a channel the attacker reads.

### 4. Add CAPTCHA or step-up before locking

Interposing a challenge after a few failures raises attacker cost sharply while leaving legitimate users a path forward, and it produces no per-account state to probe.

### 5. Rate-limit the source as well as the account

Per-account limits alone permit unlimited breadth. Combine with per-source limits keyed on the real socket address — never a client-supplied forwarding header, see [[Username-Enumeration-via-Response-Timing]].

### 6. Alert on the lockout rate

Instrument newly-locked-accounts-per-hour as a monitored metric with a threshold. It is the cheapest detection in this whole module and it catches both the enumeration and the denial-of-service use.

---

## References

- [PortSwigger Web Security Academy — Username enumeration via account lock](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-account-lock)
- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Cheat Sheet — Authentication: account lockout](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [NIST SP 800-63B §5.2.2 — Rate limiting and throttling](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-204 — Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)
- [CWE-645 — Overly Restrictive Account Lockout Mechanism](https://cwe.mitre.org/data/definitions/645.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)

---

## Related

- [[Username-User-Email-Enumeration]] — the class and its five channels.
- [[Testing-for-Weak-Lock-Out-Mechanism]] — the control that produces this oracle, tested on its own terms.
- [[Username-Enumeration-via-Different-Responses]] — the non-destructive channel to prefer where it is open.
- [[Username-Enumeration-via-Subtly-Different-Responses]] — the byte-length channel.
- [[Username-Enumeration-via-Response-Timing]] — the timing channel, and per-source limits done wrong.
- [[Broken-Brute-Force-Protection-IP-Block]] — what happens when the counter resets on a successful login.
- [[Brute-Force-Protection-Rate-Limiting]] — throttling designs that avoid a lockout state entirely.
- [[Authentication-Testing]] — the module model and the shared authentication log.
