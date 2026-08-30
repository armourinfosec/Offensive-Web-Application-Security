# Concurrent Session Handling

Multiple simultaneous sessions per account are normal and usually desirable, so the security question is never "are concurrent sessions allowed" but "does the application know they exist, and does a security event actually revoke the ones the user did not intend to keep".

> [!warning] Authorised use only
> Testing this area means deliberately keeping a live session alive across a password change — that is, holding a credential the account owner believes they have revoked. It also means, in the other direction, forcibly terminating sessions, which on a single-session-policy application can lock a real user out of their own account mid-transaction. Test only with written authorisation, use two accounts you control as both "attacker" and "victim", and agree in advance before demonstrating anything that terminates a live session.

---

## How It Works

### Three policies, and their honest trade-offs

| Policy | Behaviour | Where it fits | Cost |
| --- | --- | --- | --- |
| **Unlimited + inventory** | Any number of sessions; the user can see and revoke them individually | Consumer web, SaaS, anything with phones and tablets | Requires a real session registry; needs a UI |
| **Bounded (N sessions)** | Oldest is evicted, or the new login is refused, once N is exceeded | Licensed software, per-seat pricing | Eviction annoys legitimate users; refusal is a lockout vector |
| **Single session** | Last login wins, or first login wins | Banking, trading, high-assurance admin consoles | A known-username attacker can repeatedly evict the victim, or block them entirely |

"Restrict concurrent sessions" is not automatically the secure answer, and reports that recommend it unconditionally get pushed back on for good reason. A single-session policy with **first-login-wins** semantics is a denial-of-service primitive: an attacker who knows a username and password — from a credential-stuffing list, say — can hold a session open permanently and prevent the legitimate owner from ever logging in. A single-session policy with **last-login-wins** is the safer of the two but lets the same attacker evict the victim on demand, which is disruptive and, worse, trains the user to shrug at unexpected logouts.

The control that actually reduces risk in every one of these designs is the same: a **server-side registry of live sessions per user, with the ability to revoke them individually or all at once**. Once that exists, whether you cap the count is a product decision rather than a security one.

### The revocation matrix — the real subject of this note

For each security-relevant event, decide what happens to the *other* sessions. This table is what a tester should hand back to the client, filled in with observed behaviour:

| Event | Other sessions should be | Why |
| --- | --- | --- |
| **Password change** (user-initiated, knowing the old password) | Revoked — except, optionally, the one performing the change | The commonest response to "I think I was hacked"; if it does not revoke, it does nothing |
| **Password reset** (forgotten-password flow) | Revoked, without exception | The account was, by assumption, not under the owner's control |
| **MFA enrolled, changed or removed** | Revoked | An attacker with a live session who adds their own authenticator gains durable access |
| **Email address changed** | Revoked | Email is the recovery channel; a change is an account-takeover step |
| **Role downgraded / permission revoked** | Revoked or re-evaluated on the next request | Otherwise a demoted admin keeps admin until they log out voluntarily |
| **Account disabled, suspended or deleted** | Revoked immediately | The obvious one, and frequently only implemented at the login gate |
| **"Sign out everywhere"** | Revoked, all of them, including refresh tokens | If this button is cosmetic, the whole incident-response story is fiction |
| **Impersonation / support session ends** | The impersonating session revoked | Support tooling is the classic source of long-lived forgotten sessions |
| **Ordinary logout on one device** | *Not* revoked | Logging out on a laptop should not kill the phone; this is the one row where "no change" is correct |

Two rows deserve emphasis because they are the most commonly broken. First, **role downgrade**: authorisation is usually snapshotted into the session at login, so revoking a permission in the admin panel changes nothing until the user next authenticates. Second, **password reset**: the flow that exists precisely because the account may be compromised is often the one that leaves the attacker's session running.

### How the frameworks implement it

| Stack | Mechanism | Behaviour to check |
| --- | --- | --- |
| **Django** | Session auth hash — an HMAC of the password field stored in the session and re-verified per request | Documented as: "Django verifies that the hash in the session for each request matches the one that's computed during the request. This allows a user to log out all of their sessions by changing their password." `update_session_auth_hash(request, user)` deliberately keeps the current session alive and "also rotates the session key" |
| **ASP.NET Core Identity** | Security stamp; `UpdateSecurityStampAsync` invalidates issued cookies | Revocation is only as prompt as `SecurityStampValidatorOptions.ValidationInterval`, which **defaults to 30 minutes** — a revoked session keeps working for up to half an hour unless you shorten it |
| **Spring Security** | `SessionRegistry` plus `sessionManagement().maximumSessions(n)` | Documented default when the cap is exceeded: "a second login will cause the first to be invalidated"; with `.maxSessionsPreventsLogin(true)` "the second login will then be rejected". The default `SessionRegistry` "relies on an in-memory Map", so it does not survive a restart or work across nodes without a shared implementation |
| **PHP** | Nothing built in | `$_SESSION` has no per-user index at all; a registry table keyed by user id must be written by hand |
| **express-session** | Store-dependent | Some stores expose enumeration by user only if you index it yourself; `req.session.regenerate()` affects one session |
| **Stateless JWT** | No registry by construction | Nothing to revoke; see the note below |

### Stateless tokens have no concurrency story

If the credential is a self-contained signed token, "sessions" are not objects the server holds, so none of the rows above can be implemented without adding state back — a denylist, a per-user `token_version` claim compared against the database on every request, or short access tokens with revocable refresh tokens. A product that advertises "sign out of all devices" while validating JWTs purely on signature and `exp` is advertising something it cannot do. See [[JSON-Web-Tokens(JWT)]].

---

## Finding It

### The two-browser matrix

Everything here is tested with two independent clients — two browser profiles, or two curl cookie jars, which is easier to script and impossible to fool yourself with.

```bash
#!/usr/bin/env bash
# concurrent-matrix.sh — establish two sessions, fire an event in one, probe both.
BASE=https://target.example
login() {  # login <jarfile>
  curl -s -o /dev/null -c "$1" -b "$1" -d "user=$USER_NAME&pass=$USER_PASS" "$BASE/login"
}
probe() {  # probe <jarfile> -> status code on a protected page
  curl -s -o /dev/null -w '%{http_code}' -b "$1" "$BASE/account"
}

A=$(mktemp); B=$(mktemp)
login "$A"; login "$B"
echo "baseline    A=$(probe "$A")  B=$(probe "$B")"

# Fire the event from session A only.
curl -s -o /dev/null -b "$A" -c "$A" \
     -d "old=$USER_PASS&new=$NEW_PASS&confirm=$NEW_PASS" "$BASE/account/password"

echo "after event A=$(probe "$A")  B=$(probe "$B")"
# B still 200 -> the other session survived a password change. Finding.
```

Run the same shape for each row of the revocation matrix: password reset via the emailed link, MFA enrolment, email change, admin disable (fired from a third, administrative jar), role downgrade, and the "sign out everywhere" button.

### Does an inventory exist, and is it accurate?

- Look for an active-sessions or devices screen — commonly `/account/security`, `/settings/sessions`, `/account/devices`.
- If it exists, check it is **truthful**: create three sessions and confirm all three appear; revoke one and confirm the revoked token is actually rejected on replay (the same replay test as in [[Logout-and-Session-Timeout-Testing]]); check whether revoking one accidentally kills them all.
- Check what the list leaks. Session inventories routinely display full IP addresses, precise geolocation and User-Agent strings. That is reasonable for the account owner and a privacy problem if a support role or a lower-privileged team member can view another user's list. Test it as an access-control question too — see [[Insecure-Direct-Object-References(IDOR)]].

### Detecting the policy without a UI

```bash
# How many sessions can one account hold? Log in N times and probe every token.
for i in $(seq 1 6); do
  jar=$(mktemp); login "$jar"; echo "$jar" >> jars.txt
done
while read -r j; do printf '%s -> %s\n' "$j" "$(probe "$j")"; done < jars.txt
```

- All `200` → unlimited.
- The earliest jars turning `302`/`401` as later ones are created → bounded, last-login-wins. Note the exact N.
- The *newest* login failing while older ones survive → bounded, first-login-wins (`maxSessionsPreventsLogin`). Flag the lockout risk explicitly.

### Role changes specifically

This is the highest-yield test in the whole note and the one most often skipped:

1. Session A: log in as a user with an elevated role and capture a request only that role can make.
2. Session B (administrative): remove the role.
3. Session A: replay the privileged request.

A `200` means authorisation was snapshotted at login. Combine with [[Access-Control-Vulnerabilities-in-Web-Applications]] and [[User-role-can-be-modified-in-user-profile]] when writing it up, because the fix belongs to the authorisation layer rather than the session layer.

### Timing the revocation

Where sessions *are* revoked, measure how long it takes. ASP.NET Core Identity's 30-minute default validation interval is the classic case: the token keeps working for up to half an hour after the security stamp changes, which is a materially different finding from "revocation works".

```bash
# Poll after firing the revoking event; record the delay until rejection.
START=$(date +%s)
while :; do
  C=$(probe "$B"); NOW=$(date +%s)
  printf '%4ss HTTP %s\n' "$((NOW-START))" "$C"
  [ "$C" = "200" ] || break
  sleep 15
done
```

---

## Exploitation

### The headline scenario: surviving the victim's response

This is the sequence that determines the finding's severity, and it should be reproduced end to end.

**1 — the attacker holds a token obtained by any means** (XSS, a proxy log, a shared machine, a phishing proxy):

```http
GET /account HTTP/1.1
Host: target.example
Cookie: SID=8c1f5b0e9a7d4c22b6e0f3a1d5c98e47
```

```http
HTTP/1.1 200 OK

Signed in as alice@example.com
```

**2 — the victim notices something wrong and changes their password, from their own session:**

```http
POST /account/password HTTP/1.1
Host: target.example
Cookie: SID=b71e0a44c9d38f105e2c7ab6913f4d80
Content-Type: application/x-www-form-urlencoded

old=OldPassw0rd&new=NewPassw0rd!&confirm=NewPassw0rd!
```

```http
HTTP/1.1 302 Found
Location: /account/security?changed=1
```

**3 — the attacker replays the token they captured before the change:**

```http
GET /account HTTP/1.1
Host: target.example
Cookie: SID=8c1f5b0e9a7d4c22b6e0f3a1d5c98e47
```

```http
HTTP/1.1 200 OK

Signed in as alice@example.com
```

The victim has done the single correct thing a user can do, and it achieved nothing. That is the finding: **the account's compromise-recovery control does not work.** Report it with the password-change response in step 2 included, because the "Your password has been changed. Any other devices have been signed out." message the application probably displayed is part of the evidence.

### Persistence variants worth demonstrating

- **Reset-immune session.** Same as above but through the forgotten-password flow. Higher severity: the whole premise of that flow is that the account may be in someone else's hands.
- **MFA-immune session.** The victim enrols a hardware key; the attacker's pre-enrolment session is unaffected and never sees a challenge.
- **Demotion-immune session.** A contractor's admin role is removed at the end of an engagement; their open session keeps the privileges until they choose to log out.
- **Disable-immune session.** An offboarded employee's account is disabled in the identity provider, but the application session created before the change continues to work — a very common finding in SSO deployments where only the login path consults the IdP. See [[OAuth-SAML-and-SSO-Attacks]].
- **Refresh-token survivor.** Sessions are revoked, but the SPA's refresh token is not, so the attacker mints a fresh access token minutes later.

### The other direction: eviction as denial of service

Where the policy is single-session, test whether an attacker who knows the credentials can weaponise it:

- **Last-login-wins:** a script that logs in every few seconds evicts the legitimate user continuously.
- **First-login-wins:** a single held session prevents the owner from logging in at all, and — importantly — usually cannot be cleared by the owner, because clearing it requires logging in.

Pair this with username enumeration ([[Username-Enumeration-via-Different-Responses]]) and it becomes a targeted lockout. Severity is normally Low to Medium, but on a trading or operations console it is not.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Incident response | Highest impact. A stolen session that survives a password reset means the documented recovery procedure does not recover the account |
| Confidentiality / Integrity | High for the duration of the surviving session — full account access with no credential |
| Authorisation | Role and permission changes do not take effect until re-login, so offboarding and least-privilege enforcement are advisory |
| Availability | The inverse case: a strict single-session policy is a targeted lockout primitive against a known account |
| Auditability | Without a session registry there is no answer to "which devices are signed in?", which most privacy and security questionnaires ask |
| Severity | Medium on its own; **High** where password reset fails to revoke; **Critical** where "sign out of all devices" is advertised and non-functional |
| Primary CWEs | [CWE-613](https://cwe.mitre.org/data/definitions/613.html), [CWE-384](https://cwe.mitre.org/data/definitions/384.html), [CWE-807](https://cwe.mitre.org/data/definitions/807.html) |
| OWASP WSTG | WSTG-SESS-06, WSTG-SESS-07 |
| OWASP Top 10 | A07:2021 — Identification and Authentication Failures; A01:2021 for the role-downgrade case |

---

## Detection

### Instrument the registry

None of this is detectable without a per-user session index, which is the same object the remediation needs. Once it exists:

| Signal | Meaning |
| --- | --- |
| One account with sessions from two distant geographies within an implausible interval | "Impossible travel" — the standard concurrent-compromise signal |
| One account with concurrent sessions from unrelated ASNs, or from a datacentre range alongside a residential one | Session sharing, credential sharing, or a stolen token in use |
| Session count for one account rising far above that user's own baseline | Credential stuffing succeeded, or automation is logging in repeatedly |
| A session still making requests after a `password.changed` event for the same user | Revocation failed, or was never implemented — alert on this specifically |
| Two sessions for one user performing interleaved writes to the same resource | Concurrent use rather than one user with several devices |
| A privileged action from a session created before the user's role was granted | Authorisation snapshotting |

### Make revocation observable

```text
session.revoke_all  user=alice  reason=password_change  revoked=4  kept=1(current)
session.rejected    sid=sha256:8c1f…  reason=revoked  ip=203.0.113.9
```

The `revoked=4` count is what turns "we call the revoke function" into evidence that it did something. A revoke event with `revoked=0` on an account that demonstrably had other sessions is a bug report.

### Tell the user

An email on every new session ("New sign-in from Firefox on Windows, Warsaw") and an accurate device list turn the account owner into a detector. It is the cheapest control in this note and consistently the one that catches real compromises first.

---

## Remediation

### 1. Keep a server-side session registry

```sql
CREATE TABLE user_session (
    id            CHAR(64) PRIMARY KEY,          -- SHA-256 of the session identifier, never the raw value
    user_id       BIGINT      NOT NULL,
    created_at    TIMESTAMP   NOT NULL,
    last_seen_at  TIMESTAMP   NOT NULL,
    ip            INET,
    user_agent    TEXT,
    revoked_at    TIMESTAMP   NULL,
    CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES app_user (id)
);
CREATE INDEX ix_user_session_user ON user_session (user_id, revoked_at);
```

Store a **hash** of the identifier: this table would otherwise be a database of live credentials. Keeping revoked rows as tombstones for a short window is what lets you distinguish "revoked" from "never existed" in the logs.

### 2. The cheapest correct fix: a per-user session epoch

If a full registry is too large a change, one integer column achieves most of the benefit:

```sql
ALTER TABLE app_user ADD COLUMN sessions_valid_after TIMESTAMP NOT NULL DEFAULT NOW();
```

Every security event sets `sessions_valid_after = NOW()`, and every request rejects a session whose `created_at` precedes it:

```php
<?php
// Reject any session issued before the user's current epoch.
$created = $_SESSION['auth']['created_at'] ?? 0;
if ($created < $user['sessions_valid_after']) {
    logout_and_destroy();
    header('Location: /login?reason=revoked');
    exit;
}
```

The equivalent for stateless tokens is a `token_version` integer in the user row, mirrored as a claim and compared on every request. Both are one indexed lookup per request and both make "sign out everywhere" real.

### 3. Wire every event in the revocation matrix to it

Password change and reset, MFA changes, email change, role change, disable and delete, and the explicit "sign out everywhere" action. One shared function, called from all of them — duplicated revocation logic is how the reset flow ends up being the one that forgets.

Framework-specific notes:

- **Django** gets password-change revocation for free through the session auth hash; the thing to check is that any custom user model implements `get_session_auth_hash()`, and that custom password-change views call `update_session_auth_hash()` only where keeping the current session alive is intended.
- **ASP.NET Core Identity**: call `UpdateSecurityStampAsync` on every security event, and reduce `SecurityStampValidatorOptions.ValidationInterval` from its 30-minute default to something that matches your incident-response expectations.
- **Spring Security**: use a persistent, cluster-aware `SessionRegistry` — the default is documented as an in-memory `Map`, which is wrong in every multi-node deployment — and remember that custom `UserDetails` implementations must override `equals()` and `hashCode()` for tracking to work.

### 4. Re-evaluate authorisation per request, not per login

Roles and permissions should be read at authorisation time or cached with a short TTL and an explicit invalidation on change. A session that carries `role=admin` as a value written at login is a durable privilege grant.

### 5. Give the user an inventory and a revoke button

List active sessions with device, approximate location, and last-seen time; allow individual and bulk revocation; require the current password or a WebAuthn assertion for bulk revocation so the button is not itself a CSRF-able nuisance. Notify by email on new sessions.

### 6. Choose the concurrency cap deliberately, and document the failure mode

If the client wants a single-session policy, prefer **last-login-wins** with a clear message to the evicted device, and consider a short grace window to avoid mid-transaction eviction. Never ship first-login-wins on an account that cannot be self-recovered — pair it with a documented support path, or an automatic release after an idle interval.

### 7. Bound every session anyway

Idle and absolute timeouts limit how long a missed session survives when revocation fails or is never triggered. See [[Logout-and-Session-Timeout-Testing]].

---

## References

- [OWASP Cheat Sheet — Session Management: Simultaneous Session Logons](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP WSTG — 4.6.6 Testing for Logout Functionality (WSTG-SESS-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/06-Testing_for_Logout_Functionality)
- [CWE-613 — Insufficient Session Expiration](https://cwe.mitre.org/data/definitions/613.html)
- [Django documentation — Session invalidation on password change](https://docs.djangoproject.com/en/5.2/topics/auth/default/#session-invalidation-on-password-change)
- [Spring Security — Session Management: concurrent sessions and `SessionRegistry`](https://docs.spring.io/spring-security/reference/servlet/authentication/session-management.html)
- [Microsoft Learn — `SecurityStampValidatorOptions.ValidationInterval`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.identity.securitystampvalidatoroptions.validationinterval)
- [NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management (session management, reauthentication)](https://pages.nist.gov/800-63-3/sp800-63b.html)

---

## Related

- [[Logout-and-Session-Timeout-Testing]] — single-session invalidation and the timeouts that bound a session nobody revoked.
- [[Session-Management-Vulnerabilities]] — test case 10, which this note expands into a revocation matrix.
- [[Password-Reset]] — the flow whose entire purpose is recovering a compromised account, and which must revoke everything.
- [[Password-Reset-Broken-Logic]] — reset-flow defects that leave the attacker's access intact.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — where the role-downgrade case belongs when you write it up.
- [[User-role-can-be-modified-in-user-profile]] — a worked example of a role change that the session then carries.
- [[JSON-Web-Tokens(JWT)]] — why stateless credentials cannot implement any row of the revocation matrix unaided.
- [[OAuth-SAML-and-SSO-Attacks]] — federated deployments where account disable at the IdP does not reach the application session.
- [[Insecure-Direct-Object-References(IDOR)]] — testing the session-inventory endpoint as an access-control surface.
- [[Username-Enumeration-via-Different-Responses]] — the prerequisite that turns a single-session policy into a targeted lockout.
- [[Session-Fixation]] — the issuance discipline that keeps a registry meaningful across privilege transitions.
