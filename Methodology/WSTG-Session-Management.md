# WSTG Session Management

Session Management is the WSTG category that tests what happens after a successful login: the token that now represents "still authenticated," how it is issued, attributed, exposed, ridden, puzzled, hijacked, and eventually destroyed. It closes the identity-authentication-authorization-session arc this module has built since Identity Management — a perfect login and a correctly enforced role check both protect nothing if the token that stands in for them is predictable or never actually dies.

## Scope of this category

SESS covers eleven checks: session-token generation, cookie attributes, session fixation, exposed session variables, cross-site request forgery, logout, session timeout, session puzzling, session hijacking, and — new in WSTG v5.0-dev — JSON Web Tokens and concurrent-session handling. The boundary with the categories before it: ATHN asks whether the credential presented at login is genuine; SESS asks whether the token issued *after* that login still represents the same, still-valid, still-intended session. A session ID guessable enough to hijack is a SESS finding even when the login that created it was flawless.

## Testing order

Start with the structural checks on the token itself: WSTG-SESS-01 (session-management scheme — format, generation, and predictability) and WSTG-SESS-02 (cookie attributes — `Secure`, `HttpOnly`, `SameSite`), both passive reviews of a token already issued. WSTG-SESS-10⁵ (JSON Web Tokens) belongs in this same structural group when the application uses JWTs, since a token's header and claims need the same well-formed-and-predictable review as any other session identifier. Move next to WSTG-SESS-03 (session fixation) and WSTG-SESS-04 (exposed session variables), both active but reversible when run against accounts you control — fixation plants a known token before authentication, and exposure review checks whether that token then leaks through URLs, logs, or the `Referer` header. WSTG-SESS-09 (session hijacking) synthesises the findings from the four checks above into a single "can a stolen or predicted token actually be replayed" verdict, so it runs once they are done rather than independently. WSTG-SESS-08 (session puzzling) is a deeper logic test — mixing session variables set in one workflow with a check made in another — and follows because it depends on understanding the token and variable landscape the earlier checks just mapped. WSTG-SESS-05 (cross-site request forgery) and WSTG-SESS-11⁵ (concurrent sessions) are the highest-friction active tests: CSRF requires building and delivering a forged cross-origin request, and concurrent-session testing requires holding multiple simultaneous logins open to see whether a security event on one actually revokes the others. WSTG-SESS-06 (logout) and WSTG-SESS-07 (session timeout) run last and deliberately together, because proving either one is broken means killing the very session under test — logout must be attempted only once the earlier structural and hijacking findings have already been extracted from that session, and timeout is confirmed the same way, by waiting it out or forcing the clock and then replaying the now-supposedly-dead token.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-SESS-01 | Testing for Session Management Schema | [[Session-Management/Session-Token-Entropy-Testing\|Session Token Entropy Testing]] — generous reading, see below |
| WSTG-SESS-02 | Testing for Cookies Attributes | [[Session-Management/Cookie-Attributes\|Cookie Attributes]] |
| WSTG-SESS-03 | Testing for Session Fixation | [[Session-Management/Session-Fixation\|Session Fixation]] |
| WSTG-SESS-04 | Testing for Exposed Session Variables | [[Session-Management/Session-Management\|Session Management]] |
| WSTG-SESS-05 | Testing for Cross Site Request Forgery | [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/Cross-site-Request-Forgery-(CSRF-XSRF)\|Cross-site Request Forgery (CSRF / XSRF)]] |
| WSTG-SESS-06 | Testing for Logout Functionality | [[Session-Management/Logout-and-Session-Timeout-Testing\|Logout and Session Timeout Testing]] |
| WSTG-SESS-07 | Testing Session Timeout | [[Session-Management/Logout-and-Session-Timeout-Testing\|Logout and Session Timeout Testing]] |
| WSTG-SESS-08 | Testing for Session Puzzling | [[Session-Management/Session-Puzzling\|Session Puzzling]] |
| WSTG-SESS-09 | Testing for Session Hijacking | [[Session-Management/Types-of-Session-Hijacking\|Types of Session Hijacking]] |
| WSTG-SESS-10⁵ | Testing JSON Web Tokens | [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/JSON-Web-Tokens(JWT)\|JSON Web Tokens (JWT)]] |
| WSTG-SESS-11⁵ | Testing for Concurrent Sessions | [[Session-Management/Concurrent-Session-Handling\|Concurrent Session Handling]] |

One row is a generous reading worth flagging honestly rather than leaving implicit. WSTG-SESS-01 asks about the session-management scheme broadly — token format, generation algorithm, and transport, not only randomness — while its target note is narrowly about measuring statistical entropy from outside the application; the mapping holds for the predictability half of the case but not the format-and-transport half. WSTG-SESS-03, by contrast, is a clean match: its target note self-tags as WSTG-SESS-03 in its own overview, cites CWE-384 and the originating Kolšek research, and states explicitly that it "owns the mechanism, the delivery vectors, the regeneration semantics, and the proof" for pre-authentication fixation — distinguishing itself from its mirror-image sibling, [[Session-Management/Session-Donation|Session Donation]], which covers the post-authentication direction (an attacker handing a victim an already-authenticated session, typically via login CSRF) and sits closer to WSTG-SESS-05. JWT (WSTG-SESS-10⁵) was picked deliberately from a large candidate set — the target note is the single dedicated JWT technique note, not the folder's hub or a `Readme`.

## What "done" looks like

A session-token sample large enough to support an entropy or predictability judgement, plus a separate check of the token's format and transport (cookie versus URL versus body). Every cookie's `Secure`, `HttpOnly`, and `SameSite` attributes recorded per session-bearing cookie, not assumed from one. A fixation and hijacking verdict backed by an actual replayed token, not a theoretical description of how one could be stolen. CSRF findings that include a working forged request against a real state-changing endpoint. Logout and timeout verified by attempting to reuse the token afterward and observing the server reject it, not merely observing the client-side redirect to a login page. For the two v5.0-dev cases: a JWT finding tied to the specific header or claim exploited (`alg: none`, key confusion, missing expiry), and a concurrent-session finding showing whether a password change or explicit logout on one session actually revoked a second, independently-held one.

## Common false positives

- A session cookie cleared client-side on logout, read as the session being destroyed, when the server-side token is still valid and can be replayed.
- A short client-visible "session expired" countdown treated as the real timeout, when the server-side expiry is actually longer or absent.
- A CSRF token present in the form read as CSRF-safe, without confirming the server actually validates it and rejects a request where it is missing or wrong.
- A JWT with a long, random-looking signature assumed to be properly verified, when the server accepts `alg: none` or fails to check the signature at all.
- Two browser tabs on the same device treated as "concurrent sessions" for WSTG-SESS-11⁵, when they may share the same underlying session token rather than representing two independently issued ones.

## Evidence to capture

- A sample of collected session tokens with capture timestamps, for any entropy or predictability claim.
- The `Set-Cookie` header exactly as sent, for every session-bearing cookie's attribute verdict.
- The replayed request and its response, proving a fixated, exposed, or hijacked token still worked.
- The forged CSRF request and the state change it produced.
- The JWT itself (redacted appropriately) and the specific manipulation that bypassed verification.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all eleven cases resolve to a vault target, though WSTG-SESS-01 does so on a generous reading noted above.

## References

OWASP WSTG v4.2 §4.6 [Session Management Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Session-Management/Types-of-Session-Hijacking|Types of Session Hijacking]]
- [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/JSON-Web-Tokens(JWT)|JSON Web Tokens (JWT)]]
- [[Session-Management/Session-Donation|Session Donation]] — the mirror attack to WSTG-SESS-03: the attacker hands the victim an already-authenticated session instead of stealing one.

## Navigation

Previous: [[WSTG-Authorization-Testing]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Input-Validation]]
