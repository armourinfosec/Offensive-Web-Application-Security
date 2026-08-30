# Testing for Weak Password Policy

The policy shown in the UI is a suggestion. The policy enforced on the endpoint is the one that matters, and they are frequently not the same policy.

> [!warning] Authorised use only
> Testing this means setting deliberately weak passwords on accounts. Do it on accounts you created, and remember that a weak password you set during testing is a live weakness until you change it back — clean up before you finish.

---

## Overview

**OWASP WSTG-ATHN-07.** *Objective: determine the application's resistance to guessing by evaluating the length, complexity, reuse and enforcement of its password policy.*

Password policy only matters in combination with [[Brute-Force-Protection-Rate-Limiting|rate limiting]]. A weak policy behind a strict limiter is survivable; a strong policy with no limiter is undermined by every user who chose `Summer2026!` to satisfy it. Report the pair, not the halves.

A policy is weak when it:

- Permits **short** passwords, or has no minimum length.
- Accepts **common or breached** passwords — no denylist, no breach check.
- Allows the password to equal the **username or email**.
- Is enforced **client-side only**, so posting directly to the endpoint bypasses it.
- **Caps length too low** (12 characters) or **silently truncates**, which is worse than a cap.
- Is **inconsistent across flows** — strong at registration, weak at reset or in admin provisioning.
- Permits **reuse** of the current or a recent password.

Classification: [CWE-521](https://cwe.mitre.org/data/definitions/521.html) *Weak Password Requirements*, [CWE-620](https://cwe.mitre.org/data/definitions/620.html) *Unverified Password Change*. **A07:2021**.

---

## How It Works

### Modern guidance inverts the old rules

NIST SP 800-63B changed what "strong" means, and reports written against the old model now recommend the wrong thing:

| Old practice | Current guidance | Why |
| --- | --- | --- |
| Forced complexity classes | Drop them | They produce `Password1!`, predictably |
| Periodic forced rotation | Drop it, rotate on evidence of compromise | Rotation drives incrementing suffixes |
| Short maximum length | Support at least 64 characters | Length is the real strength; caps break password managers |
| Composition rules | **Check against breach corpora** | The single highest-value rule |

The most valuable control is not a rule about characters at all — it is rejecting passwords already known to be breached.

### Silent truncation is the subtle failure

An application that accepts a 40-character password and stores only the first 8 has a policy that reads as strong and behaves as very weak. It is invisible to a user and to a UI review, and it is why the truncation test below matters more than the length test.

### Where the policy diverges

Registration usually gets the attention. Password reset, the change-password form, admin provisioning and the mobile API were often written separately, and any one of them accepting a weak value undoes the others.

---

## Finding It

**1. Enumerate every place a password is set.** Registration, change, reset, admin user creation, and any API equivalent. Each is a separate test.

**2. Bypass the client and post directly.** This is the core of the test — the UI's validation is irrelevant.

```http
POST /register HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

username=tester&email=t@example.com&password=1&confirm=1
```

A one-character password accepted here means the policy is decoration.

**3. Probe each rule independently** rather than in combination, so you know which one is missing:

```bash
for p in a 12345 password Password1 tester "$(printf 'a%.0s' {1..200})"; do
  printf '%-24s ' "${p:0:20}"
  curl -sS -o /dev/null -w '%{http_code}\n' \
    -b "session=$SESSION" -d "password=$p&confirm=$p" \
    https://target.example.com/account/change-password
done
```

**4. Test for silent truncation.** Set a long password, then attempt to log in with only its first 8, 10 and 16 characters. If a prefix authenticates, the application is truncating.

**5. Test breach rejection.** Try passwords from the top of a public list — `password`, `123456`, `qwerty`. Acceptance means no denylist.

**6. Test reuse.** Set the new password equal to the current one.

**7. Compare flows.** Run the same battery against registration, reset and admin creation, and note any divergence — that is the finding worth writing up.

**8. Check the maximum.** A low cap, or a silent trim, both belong in the report.

---

## Impact

- **Guessing and credential stuffing become viable**, particularly in combination with weak rate limiting.
- **Password spraying succeeds**, since a weak policy concentrates users onto a small set of predictable values.
- **Silent truncation reduces effective entropy invisibly**, so users believe they are protected and are not.
- **Offline cracking is cheap** where the credential store is later exfiltrated — see [[Offline-Password-Cracking]].
- **Compliance exposure**, since password policy is a control most frameworks name explicitly.

---

## Detection

Policy weakness is a *state*, not an event — the detection question is not "is someone attacking" but "how exposed are we right now".

- **Audit the stored corpus — the decisive control.** You cannot read the passwords, but you can test them. Run your own credential store against breach corpora and cracking rules on a schedule, in an isolated environment, and count how many crack. That number is your real exposure, and it is the only measurement that reflects what users actually chose rather than what policy permitted.
- **Reject-rate telemetry at the point of setting.** Log how often each policy rule rejects a submission. A rule that never fires is either not enforced or not reached; a rule that fires constantly is one users are working around.
- **Divergence between flows.** Instrument which validator ran for each password-set operation. Different flows invoking different validators is the inconsistency finding, visible from your own logs without any testing.
- **Successful authentication with a known-breached password.** Check submitted credentials against a breach corpus at login — a `k`-anonymity range query keeps the password itself private — and flag accounts authenticating with a compromised value. This is detection *and* remediation, since it lets you prompt a rotation.
- **Cracking success on the guessing side.** A source achieving successful logins across many accounts with a small password list is spraying against a weak policy. Pair it with the fan-out rules in [[Authentication-Testing]].

> [!note]
> **What this is not.** There is no traffic signature for a weak policy — the requests that create weak passwords are ordinary and legitimate. Anything framed as "detecting weak passwords in traffic" is really detecting the *attack* that exploits them. The controls above measure the exposure itself, which is the more useful number.

---

## Remediation

### 1. Check against breached passwords — the highest-value rule

Reject any password appearing in a breach corpus, using a `k`-anonymity range API so the candidate never leaves your infrastructure. This does more for real-world strength than every composition rule combined.

### 2. Length over complexity

Minimum 8, ideally 12. **Accept at least 64 characters** and never truncate. Drop forced character-class rules and forced periodic rotation, per NIST SP 800-63B.

### 3. Reject context-specific values

The username, the email address, the site name, the company name and their trivial variants.

### 4. Enforce server-side, in one place

A single validation function used by registration, change, reset, admin provisioning and every API. Client-side checks are UX only.

### 5. Never truncate silently

If a maximum exists, reject over-length input with a clear message rather than trimming it.

### 6. Prevent reuse of the current and recent passwords

And rotate on evidence of compromise rather than on a calendar.

### 7. Pair with rate limiting and MFA

A policy is one half of the equation; the limiter is the other, and MFA makes the password not the only factor. See [[Brute-Force-Protection-Rate-Limiting]].

### 8. Give real-time feedback with a strength estimator

Something like zxcvbn, which scores actual guessability rather than counting character classes — and never let the client-side estimate replace server enforcement.

---

## References

- [OWASP WSTG — 4.4.7 Testing for Weak Password Policy (WSTG-ATHN-07)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/07-Testing_for_Weak_Password_Policy)
- [OWASP Cheat Sheet — Authentication: password strength](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST SP 800-63B §5.1.1 — Memorized secrets](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Have I Been Pwned — Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- [CWE-521 — Weak Password Requirements](https://cwe.mitre.org/data/definitions/521.html)

---

## Related

- [[Testing-for-Default-Credentials]] — the extreme case of a permissive policy.
- [[Brute-Force-Protection-Rate-Limiting]] — the other half of the equation; neither works alone.
- [[Offline-Password-Cracking]] — what a weak policy costs once the store is exfiltrated.
- [[Password-brute-force-via-password-change]] — the endpoint where policy and rate limiting are both often absent.
- [[Testing-for-Weak-Security-Question-Answer]] — the same guessability problem in the recovery flow.
- Password-Cracking — the wider cracking topic.
- [[Authentication-Testing]] — the module model.
