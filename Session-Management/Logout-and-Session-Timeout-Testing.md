# Logout and Session Timeout Testing

Logout and timeout are the only controls that ever *remove* a credential from circulation, and testing them means proving three separate things: that the server destroyed its own record, that time alone eventually does the same, and that no authenticated content survives in the browser once both have happened.

> [!warning] Authorised use only
> Proving that logout is cosmetic requires replaying a real session token after the user believed it was dead, and proving that timeouts are absent means keeping a live credential alive for hours or days. Both leave a working credential in your notes for longer than anyone is comfortable with. Test only with written authorisation, use accounts you control, store the captured tokens where you would store a password, and destroy them at engagement close. Forcing a mass session invalidation to demonstrate a fix is disruptive — agree it in advance.

---

## Overview

"Am I logged out?" is not one question. It is four, and applications routinely pass three and fail the one that matters:

| Question | What it tests | Fails when |
| --- | --- | --- |
| **Did the server destroy the session record?** | Server-side invalidation | The logout handler only sends an expiring `Set-Cookie` |
| **Were the *other* credentials revoked too?** | Completeness | Remember-me cookie, refresh token, API key, or a second device's session survives |
| **Does the session die on its own?** | Idle and absolute timeout | One is implemented, the other is not — or neither |
| **Can authenticated content still be seen?** | Client-side residue | Back button, bfcache, HTTP cache, `localStorage`, or a service worker still holds it |

The first is the highest-severity and the easiest to test; the fourth is the one that produces arguments about severity and needs the most precision to report correctly. OWASP covers the first two under **WSTG-SESS-06** (Testing for Logout Functionality) and the third under **WSTG-SESS-07** (Testing Session Timeout); the underlying weakness is [CWE-613: Insufficient Session Expiration](https://cwe.mitre.org/data/definitions/613.html).

> [!note] Scope of this note
> [[Session-Management-Vulnerabilities]] carries these as test cases 4, 5, 6 and 8 with short Burp-driven steps. **This note owns the invalidation semantics, the timeout taxonomy, the browser-cache and bfcache behaviour, and the framework defaults you will be arguing about in the remediation meeting.** [[Concurrent-Session-Handling]] owns what happens to a user's *other* sessions. [[Cache-Control-for-Sensitive-Responses]] owns the caching headers in general; this note covers only their post-logout consequence.

---

## How It Works

### What "invalidate" has to mean

A logout handler that does this has done nothing:

```php
<?php
// logout_bad.php — COSMETIC. Clears the browser's copy; the server record survives.
session_start();
setcookie(session_name(), '', time() - 3600, '/');
echo "logged out\n";
```

The cookie is a *copy* of the identifier. Deleting a copy from one browser does not affect the server-side record, and any other holder of the value — an attacker with a captured token, a proxy log, a browser on a shared machine, a synced session in another profile — is unaffected. The correct handler destroys the server's state first:

```php
<?php
// logout_good.php
session_start();
$_SESSION = [];                                       // 1. empty the data

if (ini_get('session.use_cookies')) {                 // 2. expire the browser's copy
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires'  => time() - 42000,
        'path'     => $p['path'],
        'domain'   => $p['domain'],
        'secure'   => $p['secure'],
        'httponly' => $p['httponly'],
        'samesite' => $p['samesite'] ?? 'Lax',
    ]);
}
session_destroy();                                    // 3. destroy the server-side record

header('Clear-Site-Data: "cache", "cookies", "storage", "executionContexts"');
header('Cache-Control: no-store');
```

Order matters: `session_destroy()` after the data is cleared, and the expiring cookie must repeat **every** attribute the original had — a mismatched `Path` or `Domain` produces a second cookie rather than deleting the first.

### The three timeouts

| Timeout | Definition | Typical value | What it limits |
| --- | --- | --- | --- |
| **Idle (inactivity)** | Session dies N minutes after the *last request* | 15–30 min (banking 5–15) | Exposure of an abandoned session on a shared or unlocked device |
| **Absolute** | Session dies N hours after *issuance*, regardless of activity | 8–12 h, or one working day | The lifetime of a token that was stolen and is being actively used |
| **Renewal** | Identifier is rotated every N minutes while the session continues | 5–30 min | The usefulness of a token captured mid-session |

An application with only an idle timeout can be kept alive forever by a script polling once a minute — which is exactly what an attacker with a stolen token does. An application with only an absolute timeout leaves an unattended kiosk session live for hours. Both are needed; report the missing one specifically rather than as "weak session timeout".

### Framework defaults you will meet

These are the documented defaults, not recommendations. Every one of them is generous.

| Stack | Setting | Documented default |
| --- | --- | --- |
| PHP | `session.gc_maxlifetime` | `1440` seconds (24 minutes) — and garbage collection is *probabilistic*, driven by `session.gc_probability` / `session.gc_divisor`; on this Kali machine `session.gc_probability` is `0`, with collection run from cron instead, so the value is a floor, never a guarantee |
| PHP | `session.cookie_lifetime` | `0` — browser-session cookie, deleted when the browser process ends |
| Django | `SESSION_COOKIE_AGE` | `1209600` seconds — **two weeks** |
| Django | `SESSION_EXPIRE_AT_BROWSER_CLOSE` | `False` |
| Django | `SESSION_SAVE_EVERY_REQUEST` | `False` — so `SESSION_COOKIE_AGE` behaves as an *absolute* timeout unless you turn this on, in which case it becomes an idle one |
| express-session | `cookie.maxAge` | `null` — browser-session cookie |
| express-session | `rolling` | `false` — the expiry is not extended on each response, so `maxAge` is absolute |
| ASP.NET Core Identity | `SecurityStampValidatorOptions.ValidationInterval` | 30 minutes — the window in which a revoked account's cookie still validates |

The Django pair is the one worth memorising, because "two weeks, absolute, not extended by activity, surviving browser close" is almost never what the client believes their configuration says.

### Stateless tokens cannot be logged out

If the credential is a signed JWT validated purely by signature and `exp`, there is no server-side record to destroy, and "logout" is by construction a client-side cookie deletion. Any copy of the token remains valid until `exp`. The only fixes are a server-side denylist (which reintroduces state), very short access-token lifetimes with revocable refresh tokens, or a per-user token-version claim checked on every request. Test for this explicitly — it is a design finding, not a bug. See [[JSON-Web-Tokens(JWT)]] and [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]].

### Browser-side residue: back button, HTTP cache and bfcache

Three distinct mechanisms, frequently conflated in reports:

1. **HTTP cache.** A response without `Cache-Control: no-store` may be written to disk and re-served to a later user of the machine, or to a shared proxy. This is a genuine data-at-rest issue.
2. **Back/forward cache (bfcache).** The browser keeps a complete in-memory snapshot of the page — DOM and JavaScript heap — so a back navigation restores it instantly *without any network request*. No server-side check can run, because the server is never contacted.
3. **`localStorage` / `sessionStorage` / IndexedDB / service worker caches.** Application data that logout code frequently forgets. See [[HTML5-Storage-Risks]].

bfcache behaviour has changed and testers still quote the old rule. Historically, browsers declined to bfcache a page served with `Cache-Control: no-store`. Google's web.dev bfcache article notes that "there is work underway to change this behavior for Chrome in a privacy-preserving manner", and Chrome's own documentation describes a gradual rollout beginning in **Chrome 116** that allows `no-store` pages into bfcache, with mitigations: the entry is evicted on cookie changes or on use of WebSocket/WebTransport/WebRTC, the bfcache window is reduced to three minutes rather than ten, and enterprises can opt out with the `AllowBackForwardCacheForCacheControlNoStorePageEnabled` policy.

The practical consequences for testing:

- `Cache-Control: no-store` is **not** a reliable bfcache blocker any more. State which engine and version you tested on.
- The cookie-change eviction is why a *correct* logout — one that actually expires the cookie — largely mitigates the Chrome case for `no-store` pages.
- web.dev's recommended application-level control is a `pageshow` handler that reloads when the session cookie has gone, which works in every engine:

```js
// Force a reload if the page was restored from bfcache after the user logged out.
window.addEventListener('pageshow', (event) => {
  if (event.persisted && !document.cookie.includes('sessionmarker=')) {
    location.reload();
  }
});
```

The `sessionmarker` cookie here is a deliberately non-`HttpOnly`, non-sensitive flag that exists only so script can observe whether the session is gone; the real session cookie stays `HttpOnly`.

---

## Finding It

### Test 1 — server-side invalidation (the important one)

Capture an authenticated request, log out **in the browser**, then replay the *original token* from a separate client. Do not test by clicking around the browser after logout; the browser no longer has the cookie, so it will always look correct.

```bash
# 1. Authenticate and keep the token OUT of a jar, so logout cannot touch your copy.
SID=$(curl -s -i -d 'user=alice&pass=hunter2' https://target.example/login \
        | grep -oiP 'PHPSESSID=\K[^;]+')

# 2. Confirm it works.
curl -s -b "PHPSESSID=$SID" https://target.example/account | head -3

# 3. Log out using that same token.
curl -s -o /dev/null -b "PHPSESSID=$SID" https://target.example/logout

# 4. Replay. Anything other than a redirect to login is the finding.
curl -s -i -b "PHPSESSID=$SID" https://target.example/account | head -1
```

Repeat for every logout route the application offers: the menu item, an idle-timeout auto-logout, "log out of all devices", a password change, and account deletion. They are frequently different code paths with different completeness.

### Test 2 — completeness of revocation

For each artefact the login issued, replay it independently after logout:

- The session cookie.
- Any remember-me / persistent cookie — see [[Testing-for-Vulnerable-Remember-Password]] and [[Brute-forcing-a-Stay-Logged-In-Cookie]].
- A bearer token or refresh token issued to the SPA.
- A WebSocket already open at logout time: does it keep delivering authenticated events?
- Any API key or personal access token minted during the session.

A logout that kills the cookie but leaves the refresh token live is a full bypass with an extra step.

### Test 3 — timing the timeouts

Both timeouts need a long-running measurement, so automate it and go and do something else.

```bash
#!/usr/bin/env bash
# session-life.sh — probe until the session dies; distinguishes idle from absolute.
# Usage: session-life.sh <token> <probe-interval-seconds>
SID="$1"; INTERVAL="${2:-60}"; START=$(date +%s)
while :; do
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "PHPSESSID=$SID" \
         https://target.example/account)
  NOW=$(date +%s)
  printf '%5ss  HTTP %s\n' "$((NOW-START))" "$CODE"
  [ "$CODE" = "200" ] || { echo "session died after $((NOW-START))s"; break; }
  sleep "$INTERVAL"
done
```

- Run it with `INTERVAL=60` (active): the moment it dies is the **absolute** timeout. If it never dies, there is no absolute timeout.
- Run it once, then leave the token untouched and probe again after 5, 15, 30, 60 minutes: the first failure bounds the **idle** timeout. If it survives overnight, there is no idle timeout.
- Watch for the identifier changing between probes — that is a renewal policy, which is a good finding to note positively.

Interpretation trap: a session that dies at exactly 24 minutes of idleness in a PHP application is probably not a deliberate policy — it is `session.gc_maxlifetime` at its default, applied whenever garbage collection happened to run. Report the *configured* policy, not the observed accident, and say which you measured.

### Test 4 — client-side residue

```bash
# Do authenticated responses forbid storage?
curl -s -i -b "PHPSESSID=$SID" https://target.example/account \
  | grep -iE '^(cache-control|pragma|expires|clear-site-data|vary)'
```

Then, in a real browser, because none of this is visible over curl:

1. Log in, visit a page containing sensitive data, log out.
2. Press **Back**. If the page renders, determine *why*: check the Network panel — no request at all means bfcache; a request served `(disk cache)` means the HTTP cache; a request that returned `200` from the server means invalidation failed (that is test 1, and a much more serious finding).
3. In Chrome DevTools, the Application panel's **Back/forward cache** section reports whether the page is bfcache-eligible and lists blocking reasons; the `notRestoredReasons` API exposes the same programmatically.
4. Check `localStorage`, `sessionStorage`, IndexedDB and Cache Storage for leftover profile data, tokens or draft content.
5. Repeat on Firefox and Safari — bfcache eligibility rules differ between engines, and a finding that reproduces only on one is still a finding, but must say so.

### Test 5 — is there a logout at all?

Some applications have none, or hide it behind a menu that never renders on mobile. Probe the usual paths and check the response actually invalidates rather than merely redirecting:

```bash
for p in /logout /signout /sign-out /account/logout /auth/logout /api/logout /user/logout; do
  printf '%-20s %s\n' "$p" "$(curl -s -o /dev/null -w '%{http_code}' -b "PHPSESSID=$SID" \
    "https://target.example$p")"
done
```

Also test whether logout is reachable by `GET` from a cross-site context — a logout CSRF is low severity but a real availability nuisance, and it is occasionally chainable ([[Cross-site-Request-Forgery-(CSRF-XSRF)]]).

---

## Exploitation

### Verified cosmetic logout

Produced against `logout_bad.php` above on PHP 8.4.22. The token is held outside the browser throughout, exactly as an attacker who captured it would hold it.

**1 — an authenticated session:**

```http
GET /whoami.php HTTP/1.1
Host: target
Cookie: PHPSESSID=e0b57f46efa91706d0690e40d7a47a20
```

```http
HTTP/1.1 200 OK

session_id: e0b57f46efa91706d0690e40d7a47a20
user: alice
```

**2 — the user logs out. The response looks entirely correct:**

```http
GET /logout_bad.php HTTP/1.1
Host: target
Cookie: PHPSESSID=e0b57f46efa91706d0690e40d7a47a20
```

```http
HTTP/1.1 200 OK
Set-Cookie: PHPSESSID=deleted; expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; path=/

logged out
```

**3 — the original token is replayed and the session is still alive:**

```http
GET /whoami.php HTTP/1.1
Host: target
Cookie: PHPSESSID=e0b57f46efa91706d0690e40d7a47a20
```

```http
HTTP/1.1 200 OK

session_id: e0b57f46efa91706d0690e40d7a47a20
user: alice
```

That third exchange is the entire proof-of-concept, and it is what the report should contain. The `Set-Cookie: …expires=Thu, 01 Jan 1970…` in step 2 is worth quoting alongside it: it is the evidence that the developer believed they had implemented logout.

### Where a surviving session actually gets used

The finding's severity comes from what else in the engagement can supply a token:

- A token captured over plain HTTP, from a proxy or CDN log, or from a URL in `Referer` — see [[Types-of-Session-Hijacking]].
- A token exfiltrated by XSS before the victim logged out; without server-side invalidation, the victim's logout does not help them.
- A shared or public workstation where the previous user pressed Back.
- A token from a laptop that was later reported stolen — the "log out of all devices" button is the control being tested here, and it usually shares the broken code path.
- A support engineer's impersonation session that outlives the ticket.

### The back-button variant, reported honestly

If the server *does* invalidate and the back button still shows the page, the finding is disclosure of cached content, not a session flaw. Write it that way: state the engine and version, whether the source was the HTTP cache or bfcache, and what was visible. A report that calls a bfcache restore "session not invalidated" will be closed as inaccurate, and rightly.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Confidentiality | High where a captured token outlives logout — full account read access with no credential |
| Integrity | High — every authenticated action remains available to the token holder |
| Incident response | Severe. Invalidation is the *containment* control: if it does not work, a disclosed token cannot be revoked and the only remedy is a global secret rotation |
| Shared devices | Direct exposure of one user's data to the next person at the terminal via back button or cached responses |
| Regulatory | Session timeout and logout are explicit requirements in PCI DSS and are audited under most ISMS regimes |
| Severity | Medium alone; **High** when chained with any token-capture primitive; **Critical** where "log out all devices" is the advertised response to a compromise and does not work |
| Primary CWEs | [CWE-613](https://cwe.mitre.org/data/definitions/613.html), [CWE-539](https://cwe.mitre.org/data/definitions/539.html), [CWE-525](https://cwe.mitre.org/data/definitions/525.html) |
| OWASP WSTG | WSTG-SESS-06, WSTG-SESS-07 |
| OWASP Top 10 | A07:2021 — Identification and Authentication Failures |

---

## Detection

### The signal that matters

Log every rejected-token event and every session destruction with a hashed identifier, then alarm on **use of a token after its destruction**:

```text
session.destroy   sid=sha256:41ae…  user=alice  reason=user_logout
session.rejected  sid=sha256:41ae…  reason=destroyed  ip=203.0.113.9  ua="curl/8.5.0"
```

A single rejected-after-logout event may be a stale browser tab. A rejected-after-logout from a **different IP or User-Agent** than the session's history is a stolen token being used, and is one of the highest-fidelity alerts in the whole session-management area. It is also only possible if the server keeps a record that the session existed and was destroyed — an implementation that simply deletes the row cannot distinguish "revoked" from "never existed". Keep tombstones with a short retention.

### Other signals

| Signal | Meaning |
| --- | --- |
| A session whose age exceeds the configured absolute maximum | The timeout is not being enforced on some code path |
| A session kept alive by a metronomic request every N seconds with no other activity | An automated keep-alive against an idle-only timeout |
| A logout request that never reaches the session store | Logout handled entirely in the front end |
| Concurrent use of one identifier before and after a logout event | Two holders, one of whom logged out |
| Authenticated responses leaving the origin without `Cache-Control: no-store` | Cacheable sensitive content; check CDN configuration too |

### Verifying the fix, not just the code

The regression test is a replay: destroy a session server-side, then assert the token is rejected. It belongs in the integration suite, because logout is exactly the code path nobody exercises after the first release.

---

## Remediation

### 1. Destroy the server-side record on every logout path

Menu logout, idle auto-logout, password change, email change, MFA enrolment change, account deletion and administrative disable must all route to one invalidation function. Duplicated logout logic is how one path ends up cosmetic.

### 2. Revoke every artefact, not just the session cookie

Persistent "remember me" tokens, refresh tokens, open WebSockets, server-sent-event streams, and any cached authorisation decisions. In ASP.NET Core Identity, `UpdateSecurityStampAsync` invalidates issued cookies — but only as fast as `SecurityStampValidatorOptions.ValidationInterval`, which defaults to 30 minutes; shorten it if you need prompt revocation. In Django, changing the password rotates the session auth hash and, as the documentation puts it, "allows a user to log out all of their sessions by changing their password" — with `update_session_auth_hash()` keeping the current one alive deliberately.

### 3. Configure both timeouts explicitly

```ini
; php.ini — a starting point for a moderate-risk application
session.gc_maxlifetime  = 1800    ; 30 min idle floor (GC is probabilistic — enforce in app too)
session.cookie_lifetime = 0       ; browser-session cookie
session.cookie_secure   = 1
session.cookie_httponly = 1
session.cookie_samesite = "Lax"
```

Because PHP's garbage collection is probabilistic, enforce the policy in application code rather than relying on the collector:

```php
<?php
// Idle and absolute timeouts, enforced on every request.
$now      = time();
$idleMax  = 1800;      // 30 minutes
$absMax   = 8 * 3600;  // 8 hours

if (isset($_SESSION['auth'])) {
    $idleExpired = ($now - ($_SESSION['auth']['last_seen'] ?? 0)) > $idleMax;
    $absExpired  = ($now - ($_SESSION['auth']['created_at'] ?? 0)) > $absMax;
    if ($idleExpired || $absExpired) {
        logout_and_destroy();                 // the single shared invalidation function
        header('Location: /login?reason=timeout');
        exit;
    }
    $_SESSION['auth']['last_seen'] = $now;    // created_at is NEVER updated here
}
```

The comment on the last line is the whole point: updating `created_at` on activity silently converts the absolute timeout into a second idle timeout.

### 4. Set cache headers on every authenticated response

```http
Cache-Control: no-store
```

`no-store` is the correct directive for responses containing personal data. Note web.dev's advice that where you only need freshness rather than secrecy, `Cache-Control: no-cache` or `max-age=0` revalidates without affecting bfcache eligibility — so do not blanket-apply `no-store` to every response, only to the ones carrying data you would not want written to disk.

### 5. Clear the client on logout

```http
HTTP/1.1 302 Found
Location: /login?logged_out=1
Clear-Site-Data: "cache", "cookies", "storage", "executionContexts"
Cache-Control: no-store
```

Per MDN, `Clear-Site-Data` requires a secure context, its directives must be quoted strings, `"cache"` covers bfcache and pre-rendered pages, `"cookies"` clears the origin *and its subdomains*, and `"executionContexts"` reloads open browsing contexts for the origin — which closes the "another tab is still showing the dashboard" gap. MDN records it as Baseline widely available since September 2023, with some sub-features varying by engine, so keep the server-side invalidation as the real control and treat this as cleanup.

### 6. Handle bfcache explicitly

Add the `pageshow` reload shown earlier. It is engine-independent, survives future changes to `no-store` eligibility, and is the control web.dev itself recommends for exactly this case.

### 7. Give users the tools

An active-sessions list with per-session revocation and a "sign out everywhere" action turns an invisible control into a usable one — and gives your incident responders something to tell a user whose laptop was stolen. See [[Concurrent-Session-Handling]].

---

## References

- [OWASP WSTG — 4.6.6 Testing for Logout Functionality (WSTG-SESS-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/06-Testing_for_Logout_Functionality)
- [OWASP WSTG — 4.6.7 Testing Session Timeout (WSTG-SESS-07)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/07-Testing_Session_Timeout)
- [OWASP Cheat Sheet — Session Management: Session Expiration](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [CWE-613 — Insufficient Session Expiration](https://cwe.mitre.org/data/definitions/613.html)
- [PHP Manual — Session runtime configuration (`session.gc_maxlifetime`, `session.cookie_lifetime`)](https://www.php.net/manual/en/session.configuration.php)
- [PHP Manual — `session_destroy()`](https://www.php.net/manual/en/function.session-destroy.php)
- [Django documentation — Session settings (`SESSION_COOKIE_AGE`, `SESSION_EXPIRE_AT_BROWSER_CLOSE`, `SESSION_SAVE_EVERY_REQUEST`)](https://docs.djangoproject.com/en/5.2/ref/settings/#sessions)
- [Microsoft Learn — `SecurityStampValidatorOptions.ValidationInterval`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.identity.securitystampvalidatoroptions.validationinterval)
- [web.dev — Back/forward cache](https://web.dev/articles/bfcache)
- [Chrome for Developers — bfcache and `Cache-Control: no-store`](https://developer.chrome.com/docs/web-platform/bfcache-ccns)
- [MDN — `Clear-Site-Data`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data)
- [MDN — `Cache-Control`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)

---

## Related

- [[Concurrent-Session-Handling]] — what logout, password change and role change do to a user's other live sessions.
- [[Session-Fixation]] — the issuance end of the same lifecycle; regeneration and destruction are the same discipline.
- [[Session-Management-Vulnerabilities]] — test cases 4, 5, 6 and 8, which this note expands.
- [[Cache-Control-for-Sensitive-Responses]] — the full caching-header policy this note only touches on.
- [[HTML5-Storage-Risks]] — `localStorage` and IndexedDB residue that logout code routinely forgets.
- [[Testing-for-Vulnerable-Remember-Password]] — persistent authentication cookies that survive a correct logout.
- [[Brute-forcing-a-Stay-Logged-In-Cookie]] — a worked example of a persistent cookie as an independent credential.
- [[JSON-Web-Tokens(JWT)]] — why a stateless token cannot be invalidated without reintroducing server-side state.
- [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] — the storage-model comparison behind that limitation.
- [[Cookie-Attributes]] — `Expires`, `Max-Age` and why a deletion cookie must repeat every original attribute.
- [[Types-of-Session-Hijacking]] — where the captured token that outlives logout comes from in the first place.
