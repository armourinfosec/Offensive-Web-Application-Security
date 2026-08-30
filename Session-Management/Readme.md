# Session Management

This module covers how applications keep a user logged in across stateless HTTP requests — cookies, session identifiers, their attributes — and the hijacking, fixation, and invalidation flaws that break them.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

HTTP has no memory. Once a user authenticates, the application must hand out some artefact — almost always a cookie holding a session identifier — that the browser replays on every subsequent request. That artefact *is* the user's identity for the rest of the visit, which makes it one of the highest-value targets in the application. Stealing it, guessing it, fixing it in advance, or simply finding it still valid long after logout all yield the same outcome as knowing the password, without ever touching the login form.

The folder splits into three layers. The **conceptual** notes explain the mechanism: what a cookie is and how PHP sets one, how cookies differ from server-side sessions, and what each cookie attribute (`Secure`, `HttpOnly`, `Domain`, `Path`, `Expires`, and the recommended `SameSite`) actually controls. The **survey** notes catalogue the attacks and the checks: the taxonomy of session hijacking, and a fifteen-case test catalogue with per-case testing steps and expected secure behaviour. The **depth** notes take one lifecycle stage each and carry it end to end with verified HTTP exchanges — issuance and rotation ([[Session-Fixation]], [[Session-Token-Entropy-Testing]]), the contents of the session record ([[Session-Puzzling]]), the reverse-direction attack ([[Session-Donation]]), and destruction ([[Logout-and-Session-Timeout-Testing]], [[Concurrent-Session-Handling]]).

> [!warning] Two overlapping hub notes
> This folder currently has **two** notes that both read as the folder's entry point. [[Session-Management/Session-Management|Session Management]] is the concept primer (what a session is, session-ID requirements, where identifiers can be stored). [[Session-Management-Vulnerabilities]] is a fifteen-item test catalogue with Burp-driven steps. They are not identical, but their scope overlaps — cookie flags, session-ID entropy, and logout invalidation are each discussed in both, and again in [[Cookie-Attributes]]. Read `Session-Management` first for the model and `Session-Management-Vulnerabilities` as the checklist; expect some repetition, and treat the catalogue as authoritative where the two disagree. A future pass should merge the duplicated material. Where the catalogue is terse, the depth notes listed below now own the detail: cases 1 and 7 are expanded in [[Session-Token-Entropy-Testing]], case 3 in [[Session-Fixation]], cases 4–6 and 8 in [[Logout-and-Session-Timeout-Testing]], and case 10 in [[Concurrent-Session-Handling]].

There are still no PortSwigger-style lab write-ups in this folder, and token-based sessions live next door in [[JSON-Web-Tokens(JWT)]] rather than here — those are the remaining gaps. You should arrive already able to read and edit `Set-Cookie` headers, replay a captured request from the command line or a proxy, and reason about what the browser attaches to a cross-site request.

## Learning Objectives

By the end of this module you will be able to:

- Explain how a stateless protocol is made stateful, and where the trust boundary sits between a client-held cookie and server-held session state.
- Read a `Set-Cookie` header and say precisely what `Secure`, `HttpOnly`, `Domain`, `Path`, and `Expires` do — and what their absence exposes.
- Assess session-identifier quality: length, entropy, predictability, and whether the name or value leaks meaning.
- Test the full session lifecycle — issuance, rotation on login and privilege change, timeout, logout invalidation, and concurrent sessions.
- Recognise the distinct routes to session hijacking (sniffing, XSS, MITM, fixation, prediction, sidejacking, referer and log leakage, physical access) and pick the right test for each.
- Report session findings against the OWASP WSTG session-management test cases with concrete reproduction steps.

## Topics Covered

This module contains **12 notes**.

| Note | Topic |
| --- | --- |
| [[Session-Management/Session-Management|Session Management]] | Concept primer — why stateless HTTP needs sessions, what a cookie is, the properties a secure session ID must have (high entropy, ≥128 bits, meaningless, non-reusable, invalidated on logout), and the trade-offs of storing identifiers in URL parameters, hidden form fields, or cookies. |
| [[Session-Management-Vulnerabilities]] | Fifteen-case test catalogue, each with description, impact, Burp-based testing steps, and expected secure behaviour — predictable session IDs, tokens in URLs, no rotation after login, no logout invalidation, cached post-logout pages, weak timeouts, short identifiers, missing logout, insecure credential storage, concurrent sessions, persistent sensitive cookies, missing `Secure`/`HttpOnly`, parent-domain cookie scope, and unnecessary sensitive-data transfer. |
| [[Cookies]] | Annotated PHP source (`cookies.php`, `cookies-2.php`) showing `setcookie()` in use, with inline commentary on what goes wrong when `Secure`, `HttpOnly`, and `SameSite` are omitted and when a static, low-entropy value is used as a session identifier. |
| [[Cookie-Attributes]] | Attribute-by-attribute reference — `Secure`, `Domain`, `Path`, `HttpOnly`, `Expires` — with `Set-Cookie` examples, a browser-console test for `HttpOnly`, and the recommended hardening baseline. |
| [[Cookies-vs-Sessions]] | Side-by-side comparison across definition, storage location, security, authentication usage, lifetime management, performance and scalability, and typical attacks against each. |
| [[Types-of-Session-Hijacking]] | Taxonomy of hijacking routes — packet sniffing, XSS and malicious extensions, session fixation, MITM, CSRF-driven session abuse, ID prediction and brute force, sidejacking, history/log/referer leakage, and physical access to an active session. |
| [[Session-Fixation]] | The planted-identifier attack in full — the three preconditions and why PHP's `session.use_strict_mode` is hardening rather than remediation, every delivery vector from URL parameters to cookie tossing, a verified end-to-end proof, and the per-framework regeneration APIs. |
| [[Session-Donation]] | The mirror image: the attacker donates their own authenticated session so the victim's card, documents or search history land in the attacker's account. Built on the login-CSRF research of Barth, Jackson and Mitchell (ACM CCS 2008). |
| [[Session-Puzzling]] | Session variable overloading (WSTG-SESS-08) — one session key written by two flows, letting a public password-recovery page populate the state the authenticated area treats as proof of identity. Includes a verified authentication bypass and a session-key inventory script. |
| [[Logout-and-Session-Timeout-Testing]] | Server-side invalidation versus cosmetic cookie deletion, idle versus absolute versus renewal timeouts, the documented framework defaults, and the back-button, HTTP-cache and bfcache behaviour that decides whether authenticated content survives. |
| [[Concurrent-Session-Handling]] | Multiple live sessions per account as a policy question rather than a defect: the revocation matrix (what password change, reset, MFA change, role downgrade and "sign out everywhere" must do to the other sessions) and how each framework implements it. |
| [[Session-Token-Entropy-Testing]] | Measuring identifier randomness in practice — sample collection, stripping encoding layers, NIST SP 800-90B min-entropy, and the feasibility table that turns bits into a sentence. Demonstrates why a clean statistical result never proves a generator is strong. |

## Practical Labs

> [!note] Hands-on labs
> [[Lab-DVWA-Weak-Session-IDs]] in the course-wide collection is this module's guided lab — harvest DVWA session identifiers, profile their entropy, and predict the next one. Four of the depth notes here carry their own reproducible local exercises alongside it: [[Session-Fixation]] and [[Logout-and-Session-Timeout-Testing]] share a three-file PHP lab you can run under `php -S`, [[Session-Puzzling]] adds two more files that produce an authentication bypass in three requests, and [[Session-Token-Entropy-Testing]] ships a token profiler you can point at any harvested sample. In the meantime, build the reflexes locally: run the annotated scripts from [[Cookies]] on a local PHP server, then watch the `Set-Cookie` header change as you add and remove `Secure`, `HttpOnly`, and `SameSite`, and confirm with `document.cookie` in the browser console that `HttpOnly` actually hides the value. Work the fifteen cases in [[Session-Management-Vulnerabilities]] against any deliberately vulnerable application you have running — capture forty or more session tokens and push them through Burp Sequencer for an entropy verdict, then check whether the identifier changes at login, whether logout truly invalidates it server-side, and whether the back button still renders an authenticated page afterwards. The capstone that audits credentials, recovery, MFA and session lifetime as one engagement is [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]].

## Best Practices

- Always test invalidation from the server side, not the browser. Delete the cookie locally, then replay the *original* token in Repeater — if it still returns authenticated content, logout is cosmetic.
- Capture the session identifier at three moments: before login, immediately after login, and after a privilege change. An unchanged value at any of those transitions is a fixation finding.
- Judge randomness with a sample, not an eyeball. Sequential values are obvious; weak PRNGs are not, which is what Sequencer is for.
- Check the whole cookie jar, not just the session cookie. Remember-me, CSRF, and preference cookies frequently carry identity or lack flags while the main session cookie is hardened.
- Watch the `Domain` scope. A cookie scoped to a parent domain is exposed to every subdomain, including ones the client does not control.
- Grep proxy history for identifiers in query strings — a token in a URL leaks through browser history, server and proxy logs, and the `Referer` header on any outbound link.
- Test timeout both ways: idle timeout and absolute lifetime. Many applications enforce one and silently ignore the other.
- Test the events that should revoke *other* sessions — password change, password reset, MFA change, role downgrade — with two independent cookie jars, not two tabs of one browser.
- Confirm concurrent-session behaviour explicitly; whether a second login kills the first is a policy decision the client must make consciously.

## Security Considerations

> [!warning] A stolen session is a live user
> Session tokens captured during testing grant real, immediate access to a real account — there is no password prompt standing between you and the data. Treat any token you obtain as a live credential: capture it only within scope, keep it out of shared notes, screenshots, and ticket systems, redact it in the report, and invalidate it as soon as the proof is recorded.

- Never demonstrate hijacking against a genuine end user's session without explicit written authorisation; use two test accounts of your own instead.
- Session fixation and CSRF proofs involve driving another account's browser — keep the target account one you control, and host proof pages somewhere the client has agreed to.
- Forcibly logging out or invalidating sessions during testing is disruptive; agree it in advance if a finding requires it.
- Cookie values pasted into shared tooling (online decoders, formatters, paste sites) are exfiltration. Decode locally.
- Defensively, the recurring fixes across every note here are the same: long, cryptographically random, meaningless identifiers; `Secure`, `HttpOnly`, and a `SameSite` policy on every sensitive cookie; the narrowest workable `Domain` and `Path`; regeneration on authentication and privilege change; server-side invalidation on logout; and both idle and absolute timeouts.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `document.cookie` returns nothing in the console | The cookie carries `HttpOnly` — that is the expected result. Read it from the response headers in Burp or the browser's storage inspector instead. |
| Session cookie never appears in intercepted traffic | It is `Secure`-only and the proxy is downgrading to HTTP, or the request path is outside the cookie's `Path` scope. Proxy over HTTPS with the CA certificate trusted and re-check the scope. |
| Session tokens look random but Sequencer reports low entropy | Too small a sample or tokens collected in one burst. Collect several hundred across a longer window before drawing a conclusion. |
| Replayed token still works after logout | Logout is client-side only — the server never destroyed the session. This is a finding, not a test error; confirm with a clean browser profile. |
| Session ID appears identical before and after login | The application does not regenerate on authentication, which is the precondition for session fixation. Verify across a fresh browser profile to rule out cached values. |
| Cookie set on the login page vanishes on the next request | `Domain` or `Path` is scoped too narrowly, or a `SameSite` policy is dropping it on a cross-site navigation. Compare the `Set-Cookie` attributes against the URL that follows. |
| Two hub notes seem to say different things | Expected — see the overlapping-hubs warning above. Prefer [[Session-Management-Vulnerabilities]] for testing procedure and [[Session-Management/Session-Management|Session Management]] for the underlying model. |

## References

- [OWASP WSTG — Session Management Testing (4.6)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [RFC 6265 — HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/rfc6265)
- [PortSwigger Web Security Academy — Attacking other authentication mechanisms](https://portswigger.net/web-security/authentication/other-mechanisms)
- [PHP Manual — setcookie()](https://www.php.net/manual/en/function.setcookie.php)

## Related Notes

- [[Authentication-Testing/Readme|Authentication Testing]] — the module that precedes this one; a session is only as trustworthy as the login that issued it.
- [[Authentication-Testing/Testing-for-Vulnerable-Remember-Password|Testing for Vulnerable Remember Password]] — persistent "remember me" cookies are long-lived session artefacts and fail in exactly the ways described here.
- [[Authentication-Testing/Brute-forcing-a-Stay-Logged-In-Cookie|Brute-forcing a Stay-Logged-In Cookie]] — a worked example of a predictable, weakly derived persistent cookie being forged outright.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Authentication-Testing/Readme|5. Authentication Testing]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Access-Control-Testing/Readme|7. Access Control Testing]]
