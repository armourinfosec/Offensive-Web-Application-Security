# Username / User Email Enumeration

Enumeration is the application answering a question nobody asked it: *does this account exist?* It is not a bypass and it grants no access on its own — it converts password guessing from a search over two unknowns into a search over one.

> [!warning] Authorised use only
> A confirmed enumeration run produces a list of real people's account identifiers, which is personal data and is directly usable for phishing. On a live system it also generates failed-login volume that may lock real users out. Use a small candidate list against accounts you created to demonstrate the oracle, and never sweep a production login to measure the size of the user base.

---

## Overview

An attacker facing a login form has two unknowns. Enumeration removes one of them, and that changes the arithmetic of everything downstream: brute force, credential stuffing, password spraying and targeted phishing all become tractable once the username list is real.

The oracle is rarely deliberate. It emerges from an entirely reasonable implementation:

```text
IF username exists:
    verify password hash        ← expensive, ~200 ms
    increment failed counter
    return "Invalid credentials"
ELSE:
    return "Invalid credentials"  ← cheap, ~10 ms, no counter touched
```

The message is identical. The application is still leaking, through three separate channels: **time**, **the counter's later behaviour**, and — if the two branches build the response differently at all — **byte length**.

This is [CWE-204](https://cwe.mitre.org/data/definitions/204.html) *Observable Response Discrepancy*, with the timing variant at [CWE-208](https://cwe.mitre.org/data/definitions/208.html). In OWASP's structure it is `WSTG-IDNT-04`, *Testing for Account Enumeration and Guessable User Account*, and it feeds **A07:2021**.

> [!note] Why it gets dismissed, and why that is wrong
> Enumeration is routinely triaged as low severity because it grants no access. That is true in isolation and misleading in practice: the finding worth reporting is the chain. Enumeration plus absent lockout plus a permissive password policy is account takeover, and it should be written up as one demonstrated path rather than three medium-severity observations that each get deferred.

---

## How It Works

### The five oracle channels

Test all five. Applications commonly close the first and leave the rest open, then believe the issue is fixed:

| # | Channel | What differs | Note |
| --- | --- | --- | --- |
| 1 | **Message content** | *"Invalid password"* vs *"User not found"* | [[Username-Enumeration-via-Different-Responses]] |
| 2 | **Response length** | Same message, different byte count — a stray whitespace, a hidden field, a trailing full stop | [[Username-Enumeration-via-Subtly-Different-Responses]] |
| 3 | **Timing** | The hash is computed only for real accounts | [[Username-Enumeration-via-Response-Timing]] |
| 4 | **Lockout behaviour** | Only real accounts have a counter to trip | [[Username-Enumeration-via-Account-Lock]] |
| 5 | **Status code / redirect** | `200` vs `302`, or a different `Location` | Covered in variant 1 |

### Where the oracle lives

The login form is the obvious place and frequently the *best-defended* one. The leak is usually somewhere the team never considered part of authentication:

| Endpoint class | Typical leak |
| --- | --- |
| `/login`, `/api/login` | Differing error text or timing |
| `/forgot-password` | *"Reset link sent"* vs *"Email not registered"* |
| `/register`, `/signup` | *"Email already in use"* — enumeration by design |
| `/validate/username`, `/check-availability` | An explicit, deliberate oracle built for the UI |
| `/user/{name}`, `/profile/{name}` | `200` vs `404` on public profiles |
| `/members`, `/user-list`, `/search` | Bulk disclosure, no guessing required |
| Resend-verification, change-email | Same message-differential problem, rarely tested |
| SSO / social login | *"No account linked to this address"* |

Registration and availability-checking are the awkward cases: the oracle is a product requirement. A signup form has to tell the user their chosen name is taken. The mitigation there is rate limiting and CAPTCHA rather than uniform responses — an honest report acknowledges that trade-off rather than demanding an impossible fix.

---

## Finding It

**1. Establish the control triplet.** A valid username with a wrong password, a definitely-invalid username, and — where you can — a valid login. Capture status, headers, body, byte length and timing for each.

**2. Compare the two failure responses byte for byte**, not by eye. The differences that survive are the subtle ones:

```bash
for u in known_valid definitely_not_a_user_zzz; do
  curl -sS -o "/tmp/$u.html" -w "$u code=%{http_code} len=%{size_download} t=%{time_total}\n" \
    -d "username=$u&password=wrong-on-purpose" https://target.example.com/login
done
diff /tmp/known_valid.html /tmp/definitely_not_a_user_zzz.html
```

**3. Sample timing repeatedly, not once.** Network jitter routinely produces 100 ms outliers, so a single measurement proves nothing. Take 20+ samples per username and compare the *distributions* — a consistent separation in the medians is the signal.

**4. Sweep every endpoint in the table above**, not just the login. Enumeration closed on `/login` and wide open on `/forgot-password` is the most common configuration in the wild.

**5. Use Burp Intruder with a fixed password and a username payload list**, then sort by response length and by response time. Grep-Match on a distinguishing phrase gives the cleanest column when the difference is textual.

**6. Confirm your finding against a known-good control.** A username you created must show the "valid" signal and a random string must show the "invalid" one, every time. Without that control you are reading noise.

> [!tip] Registration as a fast oracle
> Where signup rejects existing addresses, the registration endpoint enumerates faster than the login and is almost never rate-limited to the same standard. Check it early — and note that it usually costs no failed-login attempts, so it will not lock anyone out.

---

## Impact

- **Account discovery at scale**, converting an unbounded guessing problem into a bounded one.
- **Credential stuffing becomes efficient** — a breach corpus can be filtered to addresses this application actually knows, before a single login is attempted.
- **Password spraying becomes viable**, since one common password across a verified user list stays under per-account lockout thresholds.
- **Targeted phishing**, with confirmed-valid addresses and confirmed service membership — the single most valuable output for a social-engineering campaign.
- **Privacy disclosure in its own right.** For an application whose membership is sensitive — health, financial, dating, political — confirming that an address holds an account *is* the breach, independent of any takeover.

---

## Detection

The requests are ordinary failed logins. There is no per-request signature, and no malformed input to match. Detection is aggregate, and it rests entirely on the log described in [[Authentication-Testing]].

- **Fan-out shape — the primary rule.** Enumeration is the transpose of brute force: many distinct usernames, each attempted once or a fixed few times, with the same password. Alert on distinct usernames per source per window, and specifically on the pattern where each username appears an identical number of times.
- **Password constancy.** Store a keyed HMAC of each submitted password — never the plaintext — and flag one password value pairing with many distinct usernames from one source. This catches enumeration and password spraying with a single rule, which is appropriate since both warrant the same response.
- **Miss ratio.** A run produces mostly non-existent usernames interleaved with a few hits. This requires logging attempts against usernames that do not resolve — the telemetry gap most stacks have, and the one worth closing first.
- **Ordering.** Sort one source's attempted usernames by time. Wordlist or alphabetical order is a shape organic traffic never produces.
- **Endpoint breadth.** A source hitting `/login`, `/forgot-password` and `/register` with the same candidate list in one window is enumerating channels, not using the product.
- **Self-audit, on a schedule.** Submit a known-valid and a known-invalid username with the same wrong password, many times, and compare byte-length and processing-time distributions. A stable delta means you are leaking now. Treat that as an open defect, not a monitoring threshold.

> [!note]
> **What normal traffic looks like.** Corporate NAT and carrier CGNAT concentrate many real users behind one address, so IP-keyed fan-out rules page constantly — anchor to session or device fingerprint. Synthetic monitors hit the login on a fixed interval with a fixed username and always fail, which is indistinguishable from a timing-measurement run; inventory and allow-list them. Support desks and shared kiosks legitimately produce many usernames from one source, but with varying passwords and eventual successes.

---

## Remediation

### 1. Make the two branches indistinguishable

Same status code, same body, same headers, same redirect. One message for every failure:

```text
If those details are correct, you will be signed in.
If an account exists for that address, you will receive an email.
```

### 2. Always do the expensive work

Compute a password hash even when the account does not exist — hash the submitted password against a fixed dummy value. This closes the timing channel at its source and costs one hash per invalid attempt.

### 3. Make the counter account-independent

Track failed attempts for non-existent usernames too, so lockout behaviour cannot distinguish them. Better still, prefer progressive throttling to a lockout state that is visible in the response at all.

### 4. Check the byte length after every template change

The subtle variant is a regression risk: a conditional in a template, an extra hidden field, a differing full stop. Assert equal `Content-Length` between the two failure responses in CI — a cheap test that catches the whole class.

### 5. Accept the registration trade-off honestly

Where availability checking is a product requirement, defend it with rate limiting, CAPTCHA and monitoring rather than pretending the oracle can be removed. Say so in the report.

### 6. Rate-limit every channel equally

Login, reset, registration, resend-verification and the availability endpoint. A uniform login response is worth nothing if `/check-username` answers ten thousand times an hour.

---

## References

- [OWASP WSTG — 4.3.4 Testing for Account Enumeration and Guessable User Account (WSTG-IDNT-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account)
- [OWASP Cheat Sheet — Authentication: preventing user enumeration](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages)
- [OWASP Cheat Sheet — Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Username enumeration](https://portswigger.net/web-security/authentication/password-based)
- [NIST SP 800-63B §5.2.2 — Rate limiting and throttling](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-204 — Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)
- [CWE-208 — Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)

---

## Related

- [[Username-Enumeration-via-Different-Responses]] — the overt channel: different error text.
- [[Username-Enumeration-via-Subtly-Different-Responses]] — the byte-length channel, and the hardest to spot.
- [[Username-Enumeration-via-Response-Timing]] — the timing channel, plus the rate-limit bypass that makes it scale.
- [[Username-Enumeration-via-Account-Lock]] — the lockout channel, where a protective control becomes the oracle.
- [[Authentication-Testing]] — the module model and the shared authentication log this detection depends on.
- [[Brute-Force-Protection-Rate-Limiting]] — what a verified username list is spent on next.
- [[Testing-for-Weak-Lock-Out-Mechanism]] — the control that produces channel 4.
- [[Intruder]] — the tool for sweeping a username list and sorting by length or time.
