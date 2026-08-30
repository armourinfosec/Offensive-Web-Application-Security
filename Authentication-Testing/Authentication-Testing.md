# Authentication Testing

Authentication answers one question — *are you who you claim to be?* — and almost every real finding in this module comes not from the answer being wrong, but from the application answering a slightly different question somewhere else in the workflow.

> [!warning] Authorised use only
> Authentication testing means submitting credentials against accounts that are not yours, locking real people out of real accounts, and in the reset and 2FA flows triggering emails and SMS to third parties. Use accounts you created, agree lockout and message-sending limits before you start, and never run a wordlist against a production login without written scope covering exactly that.

---

## Overview

Applications rarely have *one* authentication mechanism. They have a login form, and then a password-reset flow, a "remember me" cookie, a second factor, an OAuth button, a mobile API, a legacy endpoint nobody retired, and an admin panel with its own history. Each is a way to become a user, each was often written at a different time by different people, and **the security of the whole is the security of the weakest one.**

That is why this module is organised around workflows rather than around a single login request:

| Workflow | What can go wrong | Notes |
| --- | --- | --- |
| Login | Enumeration, brute force, schema bypass | [[Username-User-Email-Enumeration]], [[Brute-Force-Protection-Rate-Limiting]], [[Testing-for-Bypassing-Authentication-Schema]] |
| Credential policy | Weak or default credentials accepted | [[Testing-for-Weak-Password-Policy]], [[Testing-for-Default-Credentials]] |
| Attempt limiting | Lockout absent, bypassable, or itself an oracle | [[Testing-for-Weak-Lock-Out-Mechanism]], [[Broken-Brute-Force-Protection-IP-Block]] |
| Persistence | "Remember me" tokens that are guessable or forgeable | [[Testing-for-Vulnerable-Remember-Password]], [[Brute-forcing-a-Stay-Logged-In-Cookie]] |
| Recovery | Reset tokens, security questions, poisoned reset links | [[Password-Reset]], [[Password-Reset-Broken-Logic]], [[Password-Reset-Poisoning]] |
| Second factor | Skippable, brute-forceable, or bound to the wrong thing | [[2FA-simple-bypass]], [[2FA-broken-logic]], [[2FA-bypass-using-a-brute-force-attack]] |
| Transport | Credentials sent or cached where they can be read | [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]] |

OWASP ranks this as **A07:2021 — Identification and Authentication Failures**, and the WSTG devotes an entire section to it.

> [!note] Authentication is not authorisation
> This module asks *are you who you say you are*. [[Access-Control-Vulnerabilities-in-Web-Applications|Access Control Testing]] asks *may you do this*, and [[Session-Management/Session-Management|Session Management]] asks *are you still who you said*. The three fail independently, and a perfect login protects nothing if the session token that follows it is predictable.

---

## The WSTG Checklist

The OWASP Web Security Testing Guide's authentication section is the closest thing to a definitive checklist, and this module maps onto it directly:

| WSTG | Test | Note |
| --- | --- | --- |
| **4.4.1** (`WSTG-ATHN-01`) | Credentials transported over an encrypted channel | [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]] |
| **4.4.2** (`WSTG-ATHN-02`) | Default credentials | [[Testing-for-Default-Credentials]] |
| **4.4.3** (`WSTG-ATHN-03`) | Weak lock-out mechanism | [[Testing-for-Weak-Lock-Out-Mechanism]] |
| **4.4.4** (`WSTG-ATHN-04`) | Bypassing the authentication schema | [[Testing-for-Bypassing-Authentication-Schema]] |
| **4.4.5** (`WSTG-ATHN-05`) | Vulnerable "remember password" | [[Testing-for-Vulnerable-Remember-Password]] |
| **4.4.6** (`WSTG-ATHN-06`) | Browser cache weaknesses | Covered within 4.4.1 and 4.4.5 above |
| **4.4.7** (`WSTG-ATHN-07`) | Weak password policy | [[Testing-for-Weak-Password-Policy]] |
| **4.4.8** (`WSTG-ATHN-08`) | Weak security question / answer | [[Testing-for-Weak-Security-Question-Answer]] |
| **4.4.9** (`WSTG-ATHN-09`) | Weak password change or reset functionality | [[Password-Reset]] and the reset family |
| **4.4.10** (`WSTG-ATHN-10`) | Weaker authentication in an alternative channel | See *Alternative channels* below |
| **4.4.11** (`WSTG-ATHN-11`, v5.0-dev) | Multi-factor authentication | The 2FA family |

Username enumeration is not a numbered WSTG authentication test — it sits under Identity Management (`WSTG-IDNT-04`) — but it is where most engagements start, because it converts a password-guessing problem into a much smaller one.

---

## How It Works

### The four failure shapes

Nearly everything in this module reduces to one of four patterns, and recognising which one you are looking at tells you what to test next:

1. **The application answers a question it should not.** *Does this account exist?* — leaked through error text, status code, response length, timing or lockout behaviour. This is [[Username-User-Email-Enumeration|enumeration]], and it is an oracle rather than a bypass.
2. **The application allows unlimited attempts.** Missing, bypassable or per-IP-only rate limiting turns a weak password into a certainty. See [[Brute-Force-Protection-Rate-Limiting]].
3. **A step can be skipped.** The second factor, the reset-token check, the current-password confirmation — present in the UI, unenforced on the endpoint. Structurally identical to [[Multi-step-process-with-no-access-control-on-one-step]].
4. **A secret is guessable, predictable or reachable.** Reset tokens with low entropy, "remember me" cookies derived from the username, security answers discoverable on a public profile.

### Alternative channels — the highest-yield question

WSTG 4.4.10 is the test people skip, and it finds the most severe issues. The same account is usually reachable through more than one front door:

- The **mobile API**, often a thinner service with different — or absent — lockout and 2FA enforcement.
- **Legacy endpoints** (`/api/v1/login` beside `/api/v2/login`) left routable after a rewrite.
- **SSO versus local login**, where an account provisioned through SSO retains a password nobody rotated.
- **Support and impersonation tooling** reachable from the public internet.

Ask early: *how many ways are there to authenticate as this user?* Then test the weakest, not the most visible.

---

## Finding It

**1. Enumerate the authentication surface before testing any of it.** Login, register, reset, resend-verification, change-email, change-password, 2FA setup and verify, "remember me", every API prefix, every mobile endpoint. That list is the scope.

**2. Create your own accounts.** Two at minimum, with known passwords and known reset behaviour, so every observation has a control.

**3. Establish the baselines.** For each endpoint, capture the response for a valid username with a wrong password, an invalid username, and a valid login. Record status, body, length and timing. Everything afterwards is a comparison against these three.

```bash
# Baseline triplet. Capture size and timing, not just the status code.
for u in valid_user invalid_user_zzz; do
  printf '%-18s ' "$u"
  curl -sS -o /dev/null -w 'code=%{http_code} len=%{size_download} t=%{time_total}\n' \
    -d "username=$u&password=deliberately-wrong" \
    https://target.example.com/login
done
```

**4. Test enumeration first.** It is cheap, it is usually present, and a valid username list makes everything downstream tractable.

**5. Then test the limits.** How many attempts before lockout? Is the counter per account, per IP, or per session? Does it reset? Can it be bypassed with a forwarding header? See [[Broken-Brute-Force-Protection-IP-Block]].

**6. Then walk each workflow looking for the skippable step.** Send the final request of the reset flow without the earlier ones. Send the post-2FA request without completing 2FA.

**7. Compare channels last, and deliberately.** Run the tests that failed on the web login against the mobile API.

> [!tip] Report the chain, not the link
> Enumeration alone is usually a medium finding and gets deprioritised. Enumeration *plus* absent lockout *plus* a weak password policy is account takeover, and should be written up as one finding with a demonstrated path. The individual weaknesses are how you got there; the takeover is the finding.

---

## Impact

- **Account takeover**, the outcome nearly every note in this module leads to.
- **Administrative compromise**, where the takeover target is privileged.
- **Credential exposure beyond this application**, since users reuse passwords — a weak authentication stack is a liability to every other service your users hold accounts on.
- **Mass account compromise** where enumeration and absent rate limiting combine, converting a single flaw into a population-scale one.
- **Regulatory consequence**, as authentication failures are the archetypal reportable breach.

---

## Detection

Authentication is the one area of web security where **detection is a genuine control rather than a consolation prize** — the attack requires volume, and volume is visible. The individual notes carry detailed rules; the module-level principles are these:

- **Log the attempt, not just the outcome.** Per attempt: timestamp, submitted username, whether it resolved to a real account, source (IP *and* session or device fingerprint), outcome code distinguishing *bad password* from *no such user* from *locked*, server processing time, and response byte length. Many stacks discard attempts against non-existent usernames before logging — closing that gap is the highest-value change available, because the miss ratio is the signal.
- **Distinguish the three fan-out shapes.** They need different responses, and they are separable from the log above:

| Shape | Pattern | Attack |
| --- | --- | --- |
| One username, many passwords | High attempts per account | Brute force |
| Many usernames, one password | One attempt per account | Enumeration or password spray |
| Many pairs, one attempt each | No repetition | Credential stuffing |

- **Alert on outcome ratios, not raw volume.** A source with a near-100% failure rate and zero eventual successes is not a user having a bad morning.
- **Track newly locked accounts as a first-class metric.** A burst of lockouts across unrelated accounts is enumeration or spray in progress.
- **Audit your own responses on a schedule.** Submit a known-valid and a known-invalid username with the same wrong password and compare the length and timing distributions. A stable delta is a live leak, and it is a defect to fix rather than an alert to tune.

> [!note]
> **What normal traffic looks like.** Corporate NAT and carrier CGNAT put hundreds of legitimate users behind one address, so any purely IP-keyed rule will page constantly — anchor to session or device fingerprint where you have one. Password-expiry mornings, directory migrations and outages produce genuine lockout bursts; those correlate with a change window and are followed by successful resets, whereas an attack's lockouts are followed by silence.

---

## Remediation

### 1. Make every response identical

Same status code, same body, same headers, same timing, for valid-user-wrong-password and for no-such-user — across login, reset, registration and resend-verification. Always perform the password hash comparison, even when the account does not exist, so the expensive path is taken either way.

### 2. Rate-limit on something the attacker does not control

Per account and per real socket address, never on a client-supplied forwarding header. Honour `X-Forwarded-For` only from a trusted-proxy allow-list.

### 3. Prefer throttling and step-up over hard lockout

Hard lockout is both a denial-of-service primitive and an enumeration oracle. Progressive delays, CAPTCHA after a threshold, and step-up verification achieve the goal without either side effect.

### 4. Enforce every step server-side

The second factor, the reset-token check, the current-password confirmation. A step that exists only in the UI does not exist.

### 5. Generate secrets properly

Reset tokens and "remember me" values from a CSPRNG, single-use, short-lived, bound to the account and invalidated on use. Never derived from the username, the email or a timestamp.

### 6. Store credentials with a memory-hard KDF

Argon2id, scrypt, or bcrypt. Never reversible, never rendered — see [[User-ID-controlled-by-request-parameter-with-password-disclosure]] for what happens when they are.

### 7. Apply the same controls to every channel

Mobile API, legacy endpoints and SSO paths inherit the same lockout, the same 2FA requirement and the same password policy — or they become the way in.

---

## References

- [OWASP WSTG — 4.4 Authentication Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/)
- [OWASP Top 10 2021 — A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [PortSwigger Web Security Academy — Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)

---

## Related

- [[Username-User-Email-Enumeration]] — where most engagements start, and what makes the rest tractable.
- [[Brute-Force-Protection-Rate-Limiting]] — the control that decides whether a weak password matters.
- [[Password-Reset]] — the parallel authentication path that is often weaker than the login.
- [[Testing-for-Bypassing-Authentication-Schema]] — reaching authenticated functionality without authenticating.
- [[Session-Management/Session-Management|Session Management]] — what happens after a successful login, and how it fails separately.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the authorisation question, distinct from this one.
- [[JSON-Web-Tokens(JWT)]] — token-based authentication and its own bypass family.
- [[Offline-Password-Cracking]] — what a recovered credential store yields.
- [[Web-Application-Penetration-Test]] — parent topic hub.
