# Username Enumeration via Different Responses

The overt case: the application says *"Invalid username"* for one input and *"Incorrect password"* for another. No measurement, no statistics — the oracle is written in the response body in English.

> [!warning] Authorised use only
> The lab's method sweeps a candidate list against a live login and then brute-forces a password. Against a real target that is a credential attack producing failed-login volume against real accounts, and it may lock people out. Use accounts you created, keep candidate lists small, and confirm lockout thresholds are in scope before you start.

---

## Overview

This is channel 1 of the five described in [[Username-User-Email-Enumeration]], and it is the one everybody finds first because it needs nothing but reading. The distinction is not subtle:

| Input | Response |
| --- | --- |
| Valid username, wrong password | *"Incorrect password"* |
| Invalid username | *"Invalid username"* |

Two messages means two branches, and two branches means the application has told you which one you hit. The same shape appears in reset flows (*"Reset link sent"* versus *"Email not registered"*) and registration (*"Email already in use"*).

Because it is textual, this variant has a property the others lack: **it is trivially confirmable and trivially fixable**. There is no distribution to sample, no threshold to establish. One request each way settles it, and the fix is a string change plus a check that both branches now take the same code path.

Classification: [CWE-204](https://cwe.mitre.org/data/definitions/204.html) *Observable Response Discrepancy*, `WSTG-IDNT-04`, feeding **A07:2021**.

---

## How It Works

### Two branches, two messages

```php
// VULNERABLE — the error tells the attacker which lookup failed.
$user = User::findByName($_POST['username']);
if (!$user) {
    return error('Invalid username');              // ← branch A
}
if (!password_verify($_POST['password'], $user->hash)) {
    return error('Incorrect password');            // ← branch B
}
```

The messages exist for a good reason: they are *helpful*. A user who mistyped their email benefits from being told so. That genuine usability argument is why this keeps shipping, and why the fix has to be a product decision rather than only a code change.

### The variants that count as the same flaw

The message is the obvious carrier, but the branch leaks through anything that differs between them:

- **Status code** — `200` for one, `401` or `404` for the other.
- **Redirect target** — `Location: /login?error=nouser` versus `?error=badpass`.
- **A field's presence** — a "Forgot your password?" link rendered only for real accounts.
- **JSON keys** — `{"error":"USER_NOT_FOUND"}` versus `{"error":"BAD_CREDENTIALS"}`, which APIs do constantly because machine-readable error codes are considered good practice.

The API case deserves emphasis: a team that carefully genericises the HTML login page often leaves the JSON endpoint behind it returning precise error codes, because those are documented for client developers.

---

## Finding It

**1. Submit a username you know is invalid, with any password.** Record the exact response.

**2. Submit a username you know is valid, with a deliberately wrong password.** Record that response.

**3. Diff them.** If the bodies differ at all, you have the finding — capture both as evidence.

```bash
for u in carlos definitely_not_a_user_zzz; do
  echo "--- $u"
  curl -sS -d "username=$u&password=wrong-on-purpose" \
    https://target.example.com/login | grep -oE '<p class=is-warning>[^<]*'
done
```

**4. Sweep a candidate list with Burp Intruder.** Payload position on the username, password fixed. Add a **Grep — Match** rule for the invalid-username string; the column of ticks and blanks separates the list in one pass.

**5. Check the reset and registration endpoints too.** They are separate branches with separate messages and are frequently missed when the login is fixed.

**6. Verify the API behind the UI.** Send the same request with `Accept: application/json` or against `/api/login` and read the error code.

---

## Exploitation

### Lab walkthrough — PortSwigger `username-enumeration-via-different-responses`

**Goal:** enumerate a valid username, brute-force its password, and reach the account page. The lab supplies candidate username and password lists.

1. Submit an invalid login and send the `POST /login` request to Intruder.
2. Set a single payload position on the `username` value, leaving the password as a fixed dummy:

   ```http
   POST /login HTTP/2
   Host: target-lab.web-security-academy.net
   Content-Type: application/x-www-form-urlencoded

   username=§invalid-username§&password=example
   ```

3. Load the candidate username list and add a **Grep — Match** rule for `Invalid username`.
4. Run the attack. Exactly one payload lacks the match — that username is valid. Sorting by response length finds it equally well.
5. Start a second attack with the confirmed username fixed and the payload position on the password:

   ```http
   username=confirmed-user&password=§candidate§
   ```

6. The successful password returns `302` rather than `200`. Log in with the pair to solve the lab.

Lab: <https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses>

> [!note]
> Step 4 is where the two-stage structure becomes clear, and it is the transferable part. Enumeration is not the attack — it is the step that makes the *second* attack affordable. Without it, stage two would be a search across both lists multiplied together.

---

## Impact

- **A verified username list**, turning the password search from two unknowns into one.
- **Efficient credential stuffing**, since a breach corpus can be filtered against confirmed accounts before any login is attempted.
- **Viable password spraying** — one common password across the verified list stays under per-account lockout thresholds.
- **Targeted phishing** against confirmed members of the service.
- **Membership disclosure**, which for a sensitive service is the breach on its own.

---

## Detection

Of the enumeration variants this is the easiest to *fix* and, awkwardly, no easier to *detect* than the others — the requests are still ordinary failed logins. What differs is that the leak itself is directly measurable from your own side without any statistics.

- **Self-audit is decisive here.** Submit a known-valid and a known-invalid username with the same wrong password and compare the two response bodies byte for byte. Unlike the timing and length variants there is no distribution to sample: the strings either match or they do not. Assert byte-equality of the two failure responses in CI and this class cannot regress silently.
- **Fan-out shape.** Many distinct usernames from one source, each tried once with the same password — the standard enumeration signature described in [[Username-User-Email-Enumeration]]. This is the primary runtime rule.
- **Grep-driven sweeps are fast.** Because no repetition is needed to beat noise, this variant is enumerated in a single pass at high rate. Expect a short, dense burst rather than the slow repeated sampling that timing attacks require — a tighter window for volume rules, and a reason to alert on rate as well as breadth.
- **Two-stage progression.** The high-value runtime signal is the *transition*: a source producing broad, single-attempt failures across many usernames, then abruptly switching to many attempts against one username. That pivot is enumeration completing and brute force starting, and it is a far stronger indicator than either phase alone.
- **Endpoint breadth.** The same candidate list appearing at `/login`, `/forgot-password` and `/register` in one window.

> [!note]
> **What normal traffic looks like.** Shared egress puts many usernames behind one address, so anchor to session or device fingerprint. A user genuinely working out which of their two email addresses they registered with will produce a handful of distinct usernames — the rule needs a threshold well above that, and the two-stage pivot above is what separates a confused user from an attacker.

---

## Remediation

### 1. One message for every failure

```text
Invalid username or password.
```

Returned for a bad username, a bad password, and a disabled account alike — with the same status code, the same headers and the same redirect target.

### 2. Take the same code path for both branches

Look the user up, and if there is no user, verify the submitted password against a fixed dummy hash anyway. This keeps the branches identical in time as well as in text, closing channel 3 at the same stroke.

### 3. Genericise the API, not only the HTML

`USER_NOT_FOUND` as a machine-readable error code is the same disclosure in a format client developers will argue for. Return one authentication-failure code.

### 4. Apply it to reset and registration

*"If an account exists for that address, you will receive an email"* — sent identically whether or not it does, and the email only goes out if the account exists.

### 5. Assert response equality in CI

A test that submits a valid and an invalid username with the same wrong password and asserts identical status, body and length. This is the control that survives future template edits.

### 6. Rate-limit regardless

Uniform responses raise the cost; they do not remove the ability to guess. Throttle per account and per real source address, and monitor for the fan-out shape above.

---

## References

- [PortSwigger Web Security Academy — Username enumeration via different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses)
- [OWASP WSTG — 4.3.4 Testing for Account Enumeration and Guessable User Account (WSTG-IDNT-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account)
- [OWASP Cheat Sheet — Authentication and error messages](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages)
- [OWASP Top 10 2021 — A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [CWE-204 — Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)

---

## Related

- [[Username-User-Email-Enumeration]] — the class, the five channels, and the shared detection model.
- [[Username-Enumeration-via-Subtly-Different-Responses]] — the same oracle hidden in byte length rather than text.
- [[Username-Enumeration-via-Response-Timing]] — the timing channel, when the text is genuinely uniform.
- [[Username-Enumeration-via-Account-Lock]] — the lockout channel.
- [[Brute-Force-Protection-Rate-Limiting]] — stage two of this lab, and the control that should have stopped it.
- [[Intruder]] — payload positions, Grep-Match and length sorting.
- [[Authentication-Testing]] — the module model and the authentication log detection rests on.
