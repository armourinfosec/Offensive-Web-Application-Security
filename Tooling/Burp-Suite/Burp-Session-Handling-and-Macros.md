# Burp-Session-Handling-and-Macros

Session-handling rules and macros are the machinery that keeps Burp's tools authenticated during long automated runs, by detecting when a session has died and silently re-establishing it before the next request goes out.

> [!warning] Authorised use only
> A session-handling rule turns a manual test into an unattended one, and unattended tools submit forms, change state, and re-authenticate repeatedly. Configure this only against systems you own or hold explicit written authorisation to test. Repeated automated logins look exactly like credential stuffing to a monitoring team, and can lock out the very account you were given — confirm test credentials and lockout policy with the client first.

> [!important] Burp Suite is not installed on this machine
> `command -v burpsuite` returns nothing here, so none of this was configured or exercised. Every quoted string is taken from PortSwigger's published documentation, cited under [References](#references). The rule-configuration flow is described conceptually rather than as a click path, because reconstructing menu geometry from memory would be guesswork.

---

## Overview

The problem is mundane and it wrecks more test runs than any exotic technique.

You start a scan, or an Intruder attack, or a long [[Burp-Repeater]] session. Forty requests in, the application logs you out — an idle timeout fires, a token rotates, a concurrent-session limit kicks you, or the application invalidates the session because your traffic pattern looked odd. Every subsequent request returns a login page with `200 OK`. The scanner keeps going, dutifully auditing the login page over and over. The results table fills with hundreds of identical, meaningless rows, and you do not notice until the run finishes.

Worse: the run *looks* successful. No errors. No obvious failure. Just a clean report of an application you never actually tested.

Session-handling rules solve this by inserting logic between Burp's tools and the wire. Before a request leaves, and after a response comes back, Burp can evaluate rules that check whether the session is still valid and, if not, repair it.

PortSwigger describes the available rule actions as including: adding "cookies from Burp's cookie jar"; validating "that the current session with that application is still active"; running "a macro to log back in to the application, and update the cookie jar with the resulting session token"; setting "a specific cookie or parameter value"; and invoking "a Burp extension".

Two concepts underpin all of it:

- **The cookie jar** — a shared cookie store, described by PortSwigger as storing all cookies from visited websites and "shared between all of Burp's tools".
- **A macro** — a recorded sequence of one or more requests that Burp can replay on demand, typically a login, and from whose responses values can be extracted.

---

## Installation

Nothing to install. Session-handling rules, macros, and the cookie jar are built into Burp Suite.

They are not available here, because Burp is not installed:

```bash
command -v burpsuite burp
# (no output)
```

### Doing the same job without Burp

The equivalent discipline outside Burp is a login step that runs before your test loop and writes a cookie jar to disk. `curl` supports this directly and is installed here:

```bash
# 1. Log in and persist the resulting cookies
curl -sS -c jar.txt \
     -d 'username=tester&password=REDACTED' \
     -X POST https://target.example/login

# 2. Reuse the jar for every subsequent request
curl -sS -b jar.txt -c jar.txt \
     https://target.example/account/settings

# 3. Detect logout by checking for the invalid-session marker,
#    and re-run step 1 when it appears
if curl -sS -b jar.txt https://target.example/account/settings \
   | grep -q 'Please log in'; then
    echo "session dead, re-authenticating" >&2
fi
```

```bash
# mitmproxy can hold the same logic in an addon script, applied to all
# traffic passing through the proxy regardless of which client generated it
mitmdump -s refresh_session.py -p 8080
```

`ffuf` can carry a static header or cookie for the duration of a run, but has no mechanism to refresh it:

```bash
ffuf -u 'https://target.example/api/v1/FUZZ' -w endpoints.txt \
     -H 'Cookie: session=REDACTED' -mc all -fc 404
```

That gap — *carrying* a credential versus *refreshing* one — is exactly what Burp's session handling adds.

---

## Usage

### Anatomy of a rule

A session-handling rule has two halves: a **scope** that decides when it applies, and a list of **actions** performed in order when it does.

PortSwigger documents rule scope across three dimensions:

| Dimension | Meaning |
| --- | --- |
| **Tools** | Which Burp tools the rule affects — Proxy, Repeater, Intruder, Scanner, and so on. |
| **URL scope** | Which hosts and URL patterns the rule targets. |
| **Parameter scope** | Which request parameters the rule focuses on. |

Getting scope wrong is the commonest failure mode, in both directions. Too narrow and the rule never fires during the run you cared about. Too broad and every request to every host triggers a validation check and possibly a login macro, which makes the run glacial and hammers the login endpoint.

The practical default is: **scope the rule to the target host, and to the tools that actually run unattended** — Scanner and Intruder above all. Proxy traffic comes from your browser, which already maintains its own session; including Proxy in the rule's tool scope can cause the rule to fight the browser over the cookie value.

### The cookie jar

PortSwigger describes the cookie jar as storing all cookies from visited websites and being "shared between all of Burp's tools".

Crucially, **which tools may update the jar is configurable**. The documentation states that by default it updates based on Proxy traffic, and that it can be configured to monitor additional tools: Proxy, Intruder, Scanner, Sequencer, Repeater, and Extensions. It also notes an important exception: "Crawls do not update the cookies stored in the cookie jar."

There is a UI affordance to "Open cookie jar" for manually managing, editing, or removing cookies.

The default — Proxy only — is deliberate and usually correct. It means the authoritative session is the one your browser established, and other tools consume it rather than competing to set it. Widening the update scope has consequences worth understanding before you do it:

- Letting **Intruder** update the jar means a brute-force run that happens to succeed will overwrite your working session with the victim account's session. Every subsequent request in every tool then runs as that user, which quietly invalidates the rest of your testing.
- Letting **Scanner** update the jar means an audit that trips a logout endpoint replaces your good cookie with an empty one.
- Letting **Repeater** update the jar means a manual experiment with a deliberately malformed session cookie propagates that cookie to everything else.

The safe posture is: narrow update scope, broad read scope. Let one trusted source establish the session; let everything else consume it.

That said, the jar being shared is also the thing that makes multi-user testing dangerous. If you are testing horizontal access control by holding two sessions, a single shared jar cannot represent both. Either drive the second identity entirely through explicitly set headers in [[Burp-Repeater]], or use a dedicated authorisation extension such as [[Autorize-Burp-Suite-extension]], which is built for exactly this and maintains a separate second identity.

### Macros

A macro is a recorded sequence of one or more requests that Burp replays on demand. The usual macro is a login:

```http
GET /login HTTP/1.1
Host: target.example
```

```http
POST /login HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 61

username=tester&password=REDACTED&csrf=8f2a1c9d4b6e0713a5c2
```

Two requests, not one, and the reason is the second line of the second request: the CSRF token. It is issued by the `GET /login` response and must be present and current in the `POST`. A single-request macro that hard-codes a token captured last Tuesday will fail as soon as the token rotates.

This is why macros support **extracting a value from one response and injecting it into a later request**. The macro must:

1. Issue `GET /login`.
2. Parse the CSRF token out of that response.
3. Substitute the parsed value into the `POST /login` body.
4. Let the resulting `Set-Cookie` update the cookie jar.

The same mechanism handles anti-automation nonces, one-time form identifiers, and multi-step logins.

Macros are not only for logging in. Other legitimate uses:

- **Re-establishing a multi-step wizard's state** before each request in a flow that only exists mid-wizard.
- **Fetching a fresh CSRF token** to inject into every request in a scan, without logging in at all.
- **Exchanging a refresh token for a fresh access token** in a bearer-token application.
- **Selecting a tenant or context** where the application's state depends on a prior "switch organisation" call.

### The validation-then-repair pattern

The rule that actually keeps a run alive has this shape:

1. **Add cookies from the cookie jar** — so the outgoing request carries whatever session is currently known-good.
2. **Check the session is still valid** — issue a lightweight authenticated request and inspect the response against an expression that indicates a *valid* or an *invalid* session.
3. **If invalid, run the login macro** — which authenticates and updates the cookie jar with the new session token.
4. **Proceed with the original request**, now carrying a working session.

The validation step is where this succeeds or fails, and it hinges on choosing a good indicator.

**Bad indicators:**

- HTTP status code alone. Most applications return `200 OK` for the login page they redirect you to. Status is not a session oracle.
- The presence of a session cookie. An expired cookie is still a cookie.
- Response length. It varies with content.

**Good indicators:**

- A string that only appears when authenticated: the logged-in username, a "Sign out" link, an account number.
- A string that only appears when *not* authenticated: `name="password"`, `Please log in`, a `Location:` header pointing at `/login`.

Prefer matching on the *logged-out* marker where you can, because it is usually a single stable string, whereas the logged-in markers vary per page.

The validation request itself should be cheap and idempotent — a profile endpoint, a "current user" API call, a settings page. Never use a state-changing endpoint; the rule may fire on every single request in a scan.

### A worked configuration

For a typical session-cookie application:

| Setting | Value | Rationale |
| --- | --- | --- |
| Rule scope — tools | Scanner, Intruder | The unattended tools. Exclude Proxy so the browser stays authoritative. |
| Rule scope — URL | `target.example` only | Prevents the rule firing on third-party hosts. |
| Action 1 | Use cookies from the cookie jar | Carry the current session. |
| Action 2 | Check session is valid — request `GET /api/v1/me`, session is invalid if the response contains `"error":"unauthenticated"` | Cheap, idempotent, unambiguous marker. |
| Action 3 (if invalid) | Run macro `login` | Two-request macro that fetches the CSRF token, posts credentials, and updates the jar. |
| Cookie jar update scope | Proxy only | One authoritative source; other tools consume. |

For a bearer-token API, replace the cookie actions: the macro obtains a token, and a "set a specific header/parameter value" action injects it. Note that the sibling course `API-Security-and-Advanced-API-Exploitation` owns API-protocol testing in depth, including its own Burp material; this note stays with the web-application session model.

---

## Key features

| Feature | Why it matters |
| --- | --- |
| Rule scope by tool | Lets automated tools re-authenticate while leaving your browser session untouched. |
| Rule scope by URL | Keeps the rule — and the login macro — off third-party hosts. |
| Rule scope by parameter | Targets rules at the specific parameter carrying session state. |
| Use cookies from the cookie jar | Every tool sends the same current session without manual copying. |
| Check session is valid | The detection half; without it, repair never triggers. |
| Run a macro | The repair half; re-authenticates and refreshes the jar. |
| Set a specific cookie or parameter value | Injects a token into a header or parameter for non-cookie session models. |
| Invoke a Burp extension | Escape hatch for signing, HMAC, or bespoke token derivation — see [[Burp-Extension-Development]]. |
| Macro response extraction | Carries a CSRF token or nonce from one macro request into the next. |
| Configurable cookie-jar update scope | Prevents Intruder or Scanner from overwriting a good session with a bad one. |
| Rules apply in order | Multiple rules can layer — cookie injection, then validation, then a header rewrite. |

---

## Where it fits

Session handling is infrastructure. It does not find bugs; it prevents your bug-finding from silently failing.

It becomes necessary the moment testing stops being a single request at a time:

- **[[Intruder]] and [[Burp-Turbo-Intruder]]** — a brute-force or enumeration run that loses its session halfway through produces a results table where the second half is all identical login pages. Note the interaction with Turbo Intruder specifically: `Engine.THREADED` uses its own HTTP stack and does not route through Burp, so session-handling rules do not apply. `Engine.BURP` and `Engine.BURP2` do route through Burp's stack, which is one of the main reasons to accept their lower throughput.
- **Scanner** ([[Burp-Suite-Dashboard]]) — an audit against an authenticated application is worthless without a maintained session, and this is the single commonest cause of a scan that reports nothing.
- **[[Burp-Repeater]]** — less critical, since you notice a logout immediately, but a rule saves the copy-paste-cookie cycle over a long session.
- **[[Access-Control-Vulnerabilities-in-Web-Applications]] and [[Insecure-Direct-Object-References(IDOR)]]** — testing here means holding multiple identities. Understand the cookie jar's single-session model before you start, and consider [[Autorize-Burp-Suite-extension]] instead.

Related session mechanics elsewhere in the course: [[Cookies]], [[Cookie-Attributes]], [[Session-Management-Vulnerabilities]], and [[Types-of-Session-Hijacking]] cover what a session *is* and how it breaks; this note covers how to keep one alive while you test something else.

---

## Security considerations

> [!caution] Credentials are stored in the macro, and the macro is stored in the project file
> A login macro contains a working username and password in plaintext inside the Burp project or configuration file. That file is now a credential store. Encrypt it at rest, never commit it to a repository, never attach it to a ticket, and destroy it per the engagement's data-handling agreement. If you export configuration to share a rule with a colleague, strip the credentials first.

- **Automated re-authentication looks like an attack.** Repeated logins from one source, sometimes many per minute, is the signature of credential stuffing. It will trigger alerts, rate limits, and lockouts. Tell the client, and check [[Brute-Force-Protection-Rate-Limiting]] to understand what you are about to trip.
- **A misconfigured validation check causes a login storm.** If the "session valid" expression never matches, the macro runs before *every single request* in a scan. That is thousands of logins against a production authentication endpoint. Test the rule against a handful of requests before turning it loose on a scan.
- **A rule scoped too broadly sends credentials off-target.** A URL scope of "any" means the login macro can fire against a third-party host — CDN, analytics, an OAuth provider — sending your client's credentials somewhere they should never go. Always scope to the target host.
- **The cookie jar can silently change identity.** Letting Intruder or Scanner update the jar means a successful credential hit or a logout response can replace your session with someone else's or with nothing. Everything after that point runs as the wrong user, and the results are invalid without being obviously wrong.
- **The jar holds live tokens.** A Burp project file contains working session cookies for the target application. Anyone with the file has the session.
- **Extension-based session actions run arbitrary code.** An extension invoked as a session-handling action sees and can modify every matching request. Same caution as any extension: read it first.
- **Do not test authentication with session handling enabled.** If you are testing the login flow itself, [[Testing-for-Bypassing-Authentication-Schema]], [[Authentication-Testing/Password-Reset|Password Reset]], or [[2FA-simple-bypass]], a rule that helpfully re-authenticates you will mask exactly the behaviour you are trying to observe. Disable it for that work.

---

## Troubleshooting

**Every scan result is the login page.**
The session died and no rule repaired it. Confirm the rule's tool scope actually includes Scanner, and that its URL scope matches the target host as the scanner sees it (including port and subdomain).

**The macro runs but the session is still invalid afterwards.**
Almost always a CSRF token. Confirm the macro has a preceding request that fetches the token, and that the extraction is pulling the *current* value rather than a hard-coded one. Verify by inspecting the macro's recorded responses: a login `POST` that returns the login page again, rather than a redirect, means the token was rejected.

**The validation check reports "valid" when the session is dead.**
The indicator is wrong. Stop using status codes. Pick a string that appears only in the logged-out state — `name="password"` is a reliable choice — and match on its presence to mean invalid.

**The login macro fires on every request and the run crawls.**
The validation expression never matches the valid state. Test the expression by hand: send the validation request with a known-good session and with a known-dead session in [[Burp-Repeater]], and confirm the marker distinguishes them.

**Everything is suddenly running as a different user.**
The cookie jar was updated by a tool you did not expect. Check which tools are permitted to update the jar, narrow it to Proxy, open the cookie jar, and clear the stale entry.

**The rule works in Repeater but not in Turbo Intruder.**
`Engine.THREADED` bypasses Burp's HTTP stack entirely, so session-handling rules never see the traffic. Switch to `Engine.BURP` or `Engine.BURP2` — see [[Burp-Turbo-Intruder]].

**Cookies are not being picked up from browsing.**
PortSwigger documents that crawls do not update the cookie jar. If your session was established by a crawl rather than by browsing through [[Proxy]], the jar will be empty. Browse the login flow manually once.

**The application uses a bearer token, not a cookie, and nothing works.**
The cookie jar does not manage `Authorization` headers. Use a macro to obtain the token plus a "set a specific header/parameter value" action to inject it, or a small extension that does both — see [[Burp-Extension-Development]].

**The session dies for a reason no macro can fix.**
Some applications bind the session to a client fingerprint, an IP address, or a single concurrent connection. If re-authenticating immediately invalidates the previous session and your tools are running in parallel, they will fight each other into a logout loop. Serialise the run, or ask for a per-tool test account.

---

## References

- PortSwigger — *Session handling rules* (rule scope by tool, URL and parameter; the available rule actions): <https://portswigger.net/burp/documentation/desktop/settings/sessions>
- PortSwigger — *Burp's cookie jar* (shared between all tools, configurable update scope, "Open cookie jar", crawls do not update it): <https://portswigger.net/burp/documentation/desktop/settings/sessions#cookie-jar>
- PortSwigger — *Macros* (recording a sequence of requests, extracting values from responses): <https://portswigger.net/burp/documentation/desktop/settings/sessions/macros>
- PortSwigger — *Session handling rules* (rule editor, scope and actions): <https://portswigger.net/burp/documentation/desktop/settings/sessions/session-handling-rules>
- PortSwigger Montoya API JavaDoc — `Http.registerSessionHandlingAction(SessionHandlingAction)`, the extension hook used by the "invoke a Burp extension" action: <https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/Http.html>
- curl project — cookie handling (`-b`, `-c`): <https://curl.se/docs/manpage.html>
- mitmproxy — addon scripting: <https://docs.mitmproxy.org/stable/addons-overview/>

---

## Related

- [[Burp-Repeater]] — where a validation expression is tested by hand before it is trusted in a rule.
- [[Intruder]] — the tool most often ruined by a session dying mid-run.
- [[Burp-Turbo-Intruder]] — session rules apply only to `Engine.BURP` and `Engine.BURP2`, not to `Engine.THREADED`.
- [[Burp-Suite-Dashboard]] — authenticated scanning, the main beneficiary of a working rule.
- [[Burp-Extension-Development]] — the Montoya `SessionHandlingAction` hook for signing and bespoke token logic.
- [[Autorize-Burp-Suite-extension]] — the right tool when you need two identities at once, which one cookie jar cannot represent.
- [[Proxy]] — the default and safest source of cookie-jar updates.
- [[Cookies]] — what the jar is actually storing.
- [[Cookie-Attributes]] — `HttpOnly`, `Secure`, `SameSite` and path scoping, which govern how a session cookie behaves.
- [[Session-Management-Vulnerabilities]] — the flaws you are testing for once the session stays alive.
- [[Types-of-Session-Hijacking]] — how sessions are stolen, as opposed to maintained.
- [[Brute-Force-Protection-Rate-Limiting]] — what repeated automated logins will trip.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — multi-identity testing and why the shared jar complicates it.
