# Username Enumeration via Subtly Different Responses

The message is genuinely uniform — someone fixed that. The two branches still build the response differently, so the byte count gives the answer that the wording no longer does.

> [!warning] Authorised use only
> Confirming this variant requires sweeping a candidate list against a live login, producing failed-login volume against real accounts and potentially locking people out. Use accounts you created, keep lists small, and confirm lockout behaviour is in scope first.

---

## Overview

This is the variant that survives the obvious fix. A team reads a pentest report, replaces two error strings with one, redeploys, and closes the finding. The oracle is still there, because uniform *wording* is not uniform *response*:

```text
"Invalid username or password"        ← branch A, 3281 bytes
"Invalid username or password."       ← branch B, 3282 bytes   (a full stop)
```

A single character. Invisible to a human reading the page, decisive to anyone sorting an Intruder column by length.

It matters more than the overt variant for two reasons. It is **harder to find** — nobody spots it by reading, so it requires deliberate byte-level comparison. And it is **more likely to be live right now**, precisely because the team believes the issue was already addressed.

Classification: [CWE-204](https://cwe.mitre.org/data/definitions/204.html) *Observable Response Discrepancy*, `WSTG-IDNT-04`, **A07:2021**.

---

## How It Works

### Where the extra bytes come from

The differences are almost never deliberate. They are artefacts of two code paths converging on what looks like one output:

| Source | The difference |
| --- | --- |
| Punctuation or whitespace | A trailing full stop, a newline, an extra space in one template branch |
| Conditional markup | A "Forgot your password?" link rendered only when the account exists |
| Template inheritance | Two partials with the same text and different surrounding whitespace |
| Reflected input | The submitted username echoed back in one branch, so length varies with input length |
| JSON key order or field presence | `{"error":"..."}` versus `{"error":"...","retry":true}` |
| Header differences | A `Set-Cookie` or cache header on one path only |

The reflected-input case is worth singling out because it inverts the usual test: length varies with *your* payload rather than with account validity, which can mask a real signal. Control for it by using candidate usernames of identical length.

### The other side channels stay open too

Fixing the text does nothing about time or counters. The underlying asymmetry is unchanged:

```text
IF username exists:
    verify password hash        ← expensive
    increment failed attempts   ← state change, observable later
ELSE:
    return error immediately    ← cheap, no state
```

So this note's variant frequently coexists with [[Username-Enumeration-via-Response-Timing|timing]] and [[Username-Enumeration-via-Account-Lock|lockout]] leaks. Test all three before concluding an application is clean.

---

## Finding It

**1. Use fixed-length candidate usernames.** If the application reflects input, varying lengths produce varying responses for reasons unrelated to validity. Pad your candidates to equal length and the noise disappears.

**2. Capture full responses, not summaries.** Headers included — the difference is sometimes a cookie rather than body content.

```bash
for u in known_valid aaaaaaaaaaa; do
  curl -sS -D "/tmp/$u.h" -o "/tmp/$u.b" \
    -w "$u code=%{http_code} len=%{size_download} t=%{time_total}\n" \
    -d "username=$u&password=wrong-on-purpose" https://target.example.com/login
done
diff /tmp/known_valid.b /tmp/aaaaaaaaaaa.b
diff /tmp/known_valid.h /tmp/aaaaaaaaaaa.h
```

A one-byte diff is the finding. So is a header present on only one side.

**3. In Burp, sort the Intruder results by Length.** This is the whole technique for the body case — the valid username's row sits alone at a different value. **Comparer** on two responses shows exactly which byte differs.

**4. Do not stop at the first negative result.** Equal lengths mean this channel is closed, not that the application is safe. Move to timing and lockout.

**5. Sample timing while you are here.** The same Intruder run records response times; sorting that column costs nothing and may hand you the other variant.

**6. Control every finding.** A username you created must sit on the "valid" side and a random string on the "invalid" side, repeatably. A one-off difference is noise.

---

## Exploitation

### Lab walkthrough — PortSwigger `username-enumeration-via-subtly-different-responses`

**Goal:** find the valid username, then its password.

1. Submit an invalid login, send `POST /login` to Intruder, and set the payload position on the username with a fixed dummy password.
2. Load the candidate list and run the attack. Every response carries the same generic error, so a Grep-Match on the message separates nothing.
3. **Sort the results by Length.** One row differs from the rest. If the difference is too small to be obvious, add a **Grep — Extract** rule on the error text and scan the column for the odd one out — the lab's difference is a trailing full stop on one variant of the message.
4. Confirm with **Comparer** against a known-invalid response: the diff is a single character.
5. With the username confirmed, run a second attack with the password as the payload position. The success returns `302`.

Lab: <https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-subtly-different-responses>

> [!tip]
> The habit worth building is checking the Length column on *every* Intruder run, even when a Grep-Match rule already answered the question. It costs one glance and it is how this entire variant is found.

---

## Impact

Identical in kind to the overt variant — a verified username list enabling brute force, stuffing, spraying and targeted phishing — with one aggravating factor worth stating in a report:

**The organisation likely believes this is already fixed.** A previous finding was raised, a change was made, and the issue was closed. Reporting this variant should say so explicitly, because the remediation that matters is not another string edit but a CI assertion that the two responses are byte-identical. Otherwise the same cycle repeats at the next template change.

---

## Detection

> [!warning]
> This is the hardest of the enumeration variants to see. The attacker's requests are byte-for-byte ordinary failed logins — the oracle lives in *your own response*, not in their input. Nothing malformed arrives, so no request-side signature will fire. Detection is aggregate behaviour plus self-audit of the leak you are emitting.

- **Audit your own responses — the one signal available before an incident.** On a schedule, submit a known-valid username and a known-invalid one with the same wrong password against your own login endpoint, many times, and compare the two distributions of response byte length and server processing time. A stable delta means you are leaking right now, whether or not anyone is currently exploiting it. Treat a non-overlapping latency distribution or a constant length difference as an open finding, not a monitoring alert.

- **Telemetry you need.** Per attempt: submitted username, whether it resolved to a real account, source (IP, session, device fingerprint), server processing time, outcome code, and response byte length. If your access log already records the bytes-sent field, you are recording the exact channel being read — you can measure your own leak from logs you already keep.

- **Fan-out shape: one attempt per username.** Enumeration is the transpose of brute force. Brute force is one username with many passwords; enumeration is many usernames each tried exactly once, with the same password. Alert on distinct usernames per source per window, and specifically on a failure sequence in which each username appears once.

- **Password constancy across accounts.** Store a keyed HMAC of each submitted password — never the password itself — alongside the attempt. Many distinct usernames sharing one identical password value from one source is enumeration or a password spray; both deserve the same response, so a single rule covers them.

- **Timing measurement needs repetition.** Network jitter swamps a 100 ms delta, so an attacker measuring latency must sample each username many times. Repeated, identical failed-login requests for the *same* username at a steady inter-arrival interval, with no field varying between them, is an automated measurement run rather than a human retrying a password.

- **Client-behaviour corroboration.** Unattended tooling usually posts to the login endpoint without ever fetching the login page, its stylesheet or its scripts, and mints a fresh anti-CSRF token per request. Weak on its own, useful as a corroborating feature alongside the fan-out rule.

**What this looks like in normal traffic.** Mobile apps, SSO clients and password managers legitimately `POST` credentials without fetching any page assets, so the client-behaviour feature alone is noisy. Synthetic monitors and uptime checks hit the login endpoint on a fixed interval with a fixed username and always fail — that is indistinguishable from a timing-measurement run, so inventory and allow-list them or they will permanently top your alert list. And, as with every source-based rule here, corporate NAT and carrier CGNAT put many real users behind one address; anchor to session or device fingerprint wherever you have one.

---

## Remediation

### 1. Assert byte-equality in CI — the fix that actually holds

Every other control here is a one-time correction that the next template change can undo. A test that submits a valid and an invalid username with the same wrong password and asserts identical status, headers and `Content-Length` is what makes the fix permanent.

```text
assert resp_valid.status  == resp_invalid.status
assert resp_valid.body    == resp_invalid.body      # byte-for-byte
assert resp_valid.headers == resp_invalid.headers
```

### 2. Render one response object for both branches

Not two templates that happen to say the same thing. One error path, one output, reached from both branches — so there is nowhere for a stray full stop to live.

### 3. Do not reflect the submitted username

Echoing input makes response length a function of the payload, which both masks and creates signals. Omit it from the failure page.

### 4. Close the other channels at the same time

Always compute a password hash, including for non-existent accounts, and track failed attempts for unknown usernames too. Fixing bytes while leaving time and counters open moves the attacker to the next channel rather than stopping them.

### 5. Keep headers uniform

No `Set-Cookie`, no differing cache directives on one branch only.

### 6. Rate-limit regardless

Uniformity raises cost; it does not remove guessing. Throttle per account and per real source address.

---

## References

- [PortSwigger Web Security Academy — Username enumeration via subtly different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-subtly-different-responses)
- [OWASP WSTG — 4.3.4 Testing for Account Enumeration and Guessable User Account (WSTG-IDNT-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account)
- [OWASP Cheat Sheet — Authentication and error messages](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages)
- [OWASP Top 10 2021 — A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [CWE-204 — Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)
- [CWE-203 — Observable Discrepancy](https://cwe.mitre.org/data/definitions/203.html)

---

## Related

- [[Username-User-Email-Enumeration]] — the class and its five channels.
- [[Username-Enumeration-via-Different-Responses]] — the overt variant this one survives the fix for.
- [[Username-Enumeration-via-Response-Timing]] — the channel to test next when lengths match.
- [[Username-Enumeration-via-Account-Lock]] — the counter channel, open whenever lockout is per-account.
- [[Testing-for-Weak-Lock-Out-Mechanism]] — the control whose asymmetry creates channel 4.
- [[Intruder]] — length sorting, Grep-Extract and Comparer.
- [[Authentication-Testing]] — the module model and the authentication log.
