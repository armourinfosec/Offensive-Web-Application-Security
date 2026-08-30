# Cross-Site Request Forgery (XSRF)

This sub-area covers forcing an authenticated victim's browser to submit a state-changing request from an attacker-controlled page, the HTML tags that trigger it silently, the ways anti-CSRF tokens fail to bind a request to a session, the `SameSite` carve-outs that restore exploitability, and how JSON APIs lose the CORS preflight that was protecting them.

> [!info] Sub-area of a module
> Part of **[[Client-Side-Attacks/Readme|Client-Side Attacks]]** in the Advanced Web Application Security Testing course.

## Overview

CSRF exploits a single browser behaviour: cookies are attached to requests based on the *destination* origin, not the origin of the page that initiated them. If an application authorises an action purely on the presence of a valid session cookie, then any page on the internet can cause that action — the victim's browser does the work and supplies the credentials. The attacker never sees the response and does not need to; the damage is the side effect, which is why password changes, email changes, fund transfers, and role assignments are the classic targets.

[[Cross-site-Request-Forgery-(CSRF-XSRF)]] is the conceptual note and carries the foundations. It covers the mechanics, an auto-submitting form proof of concept, the standard defences (anti-CSRF tokens, `Referer` and custom-header checks, `SameSite` cookies, forcing non-simple requests), and then a practical section on **trigger tags** — the `<img>`, `<iframe>`, and `<script>` elements that fire a cross-origin GET the moment the page loads, with no click required. It closes with a discussion of the `SameSite` attribute values (`Strict`, `Lax`, `None`) and a small Python HTTP logging server you can run to capture the headers and body of the forged request, which is exactly the evidence a report needs.

Three notes then take the three questions an engagement actually turns on. [[CSRF-Token-Flaws]] assumes a token is present and asks whether it *binds this request to this user's session* — six named failure modes, each with a reproducible test: validated only when present, not tied to the session, tied to a non-session cookie (double-submit done wrong), validated for one method only, leaked through `Referer` / URL / a redirect, and predictable generation. [[SameSite-Cookie-Bypass]] takes the other half of the question — what the attribute values actually enforce at specification level, why the defaults differ between browsers and have changed over time, and five gadget classes that move a request back inside a carve-out: the Lax-allowing-unsafe window, a same-site open redirect, sibling and subdomain compromise, client-side gadgets on the victim origin, and cookies the site simply never marked. [[CSRF-in-JSON-and-CORS-Contexts]] handles the modern API case: a JSON endpoint is protected by the CORS preflight rather than by any deliberate control, and both a lax server-side content-type check (`text/plain` smuggling from a plain HTML form) and a permissive CORS policy hand that protection straight back — including the `null`-origin variant and the effect of preflight caching.

[[WebGoat]] is the lab companion: how to deploy WebGoat Legacy as a standalone JAR or a Docker container, sample exploit URLs against the transfer-funds lesson, and two CSRF proof-of-concept pages — a plain trigger-tag PoC and a "prompt bypass" page combining a hidden auto-submitted form, a hidden iframe target, and an `onerror` handler to chain a GET and a POST in sequence.

Read this after the XSS sub-area and after Session Management. The two chain constantly: XSS steals the token that CSRF cannot forge, and a `SameSite`-hardened cookie is the reason many textbook CSRF proofs of concept simply do nothing in a modern browser.

> [!tip] Where to go next in the module
> CSRF is one route to "the victim performs the action". [[Clickjacking]] reaches the same outcome through UI redressing rather than request forgery, and survives token and `SameSite` defences because the request is genuinely same-site. [[Open-Redirect-Exploitation]] is the supply of same-site redirectors that [[SameSite-Cookie-Bypass]] gadget 2 depends on, and [[Cross-Origin-Resource-Sharing-(CORS)]] is the misconfiguration that [[CSRF-in-JSON-and-CORS-Contexts]] weaponises.

## Learning Objectives

By the end of this sub-area you will be able to:

- Explain why a valid session cookie alone is not authorisation, and identify which endpoints in an application are CSRF-relevant.
- Build a working proof of concept using an `<img>` or `<iframe>` trigger for GET endpoints and an auto-submitting hidden `<form>` for POST endpoints.
- Determine whether a finding is actually exploitable by checking three things independently: is a token present, is it validated server-side, and what is the session cookie's `SameSite` value.
- Test a token against all six failure modes — omitted, blanked, cross-account, cross-method, leaked outbound, and predictable — rather than concluding "token present, not vulnerable".
- Explain the difference between `SameSite=Strict`, `Lax`, and `None`, what each does to a cross-site GET navigation versus a cross-site subresource request, and why the browser default is not a control you can rely on.
- Identify a same-site redirector or a client-side navigation gadget and use it to move a forged request into a `SameSite` carve-out.
- Recognise when a JSON API is protected only by the CORS preflight, and test both the content-type smuggling path and the reflected-origin path that remove that protection.
- Capture the forged request's headers and body with a local logging server and present that capture as evidence.
- Deploy WebGoat locally and complete its CSRF lessons, including chaining a GET and a POST from a single attacker page.
- Recommend layered remediation — validated per-session tokens, `SameSite` cookies, strict server-side content-type enforcement, and re-authentication on sensitive actions — rather than a single control.

## Topics Covered

This sub-area contains **5 notes**.

| Note | Topic |
| --- | --- |
| [[Cross-site-Request-Forgery-(CSRF-XSRF)]] | The core note: how CSRF works with an auto-submitting form example, prevention (tokens, `Referer`/custom-header checks, `SameSite`, non-simple requests), a token-in-form example, CSRF trigger tags (`<img>`, `<iframe>`, `<script>`) demonstrated against a DVWA password-change endpoint, why those tags work and where they fail, the three `SameSite` values, and a Python HTTP logging server that records GET/POST headers and bodies to `requests.log` |
| [[CSRF-Token-Flaws]] | Six named token-validation failure modes, each with a vulnerable snippet and a reproducible test: token validated only when the parameter is present; token not tied to the session (cross-account reuse); token tied to a non-session cookie, i.e. double-submit done wrong; token validated for one HTTP method only; token leaked through `Referer`, the URL, or a redirect; and predictable token generation — plus a detection workflow (baseline, omit, blank, swap, downgrade to GET) with grep patterns for weak generators and non-constant-time comparison |
| [[SameSite-Cookie-Bypass]] | What each attribute value enforces at specification level, how browser defaults differ and have changed, the Lax carve-out for top-level GET navigation, and five gadget classes that restore exploitability — Lax-allowing-unsafe, same-site open redirect, sibling/subdomain compromise, client-side navigation gadgets on the victim origin, and cookies never marked at all — with `Set-Cookie` inspection across login, refresh, and post-MFA responses, and grep patterns for PHP and Express cookie calls that omit the attribute |
| [[CSRF-in-JSON-and-CORS-Contexts]] | Why a JSON endpoint is protected by the CORS preflight rather than by design, and the two paths that remove it: `text/plain` content-type smuggling from a plain HTML form (with the encoding trick, payload rules, the scripted equivalent, and the server behaviours that enable it) and a permissive CORS policy that returns the preflight, including the `null`-origin variant and preflight caching — with a curl-based baseline/safelisted-content-type comparison and grep patterns for raw-body JSON decoding and origin-reflecting CORS middleware |
| [[WebGoat]] | Lab setup and proofs of concept: WebGoat and WebGoat Legacy repositories, standalone JAR deployment with JRE and port flags, the Docker image alternative, sample transfer-funds exploit URLs, a trigger-tag CSRF PoC, and a "CSRF prompt bypass" HTML page chaining a hidden auto-submitted form, a hidden iframe target, and an `onerror` trigger |

## Practical Labs

> [!note] Hands-on labs
> Build the attacker page and the victim application separately — the whole point is that they must be different origins.
>
> - **WebGoat.** Follow [[WebGoat]] to deploy the standalone JAR or the Docker container, then work the transfer-funds and prompt-bypass lessons. Serve your PoC page from a *different* host or port so the request really is cross-site.
> - **Trigger tags.** Reproduce the `<img>`, `<iframe>`, and `<script>` triggers from [[Cross-site-Request-Forgery-(CSRF-XSRF)]] against a GET-based state change in your own lab app (DVWA's password-change page is the classic target).
> - **Evidence capture.** Run the Python HTTP logging server from the core note on a spare port, point a PoC at it, and read `requests.log` to see exactly which headers and cookies the browser attached.
> - **`SameSite` experiment.** Set the same lab cookie to `Strict`, then `Lax`, then `None; Secure`, and re-run the same PoC each time. Record which triggers still fire — this is the single most useful CSRF exercise in a modern browser.
> - **Token failure matrix.** Take one token-protected endpoint and run the whole matrix from [[CSRF-Token-Flaws]] in order: omit the parameter, blank it, send another account's token, resend a stale one, downgrade POST to GET, and check whether the token appears in a `Referer` or a redirect target. Record which of the six modes the application falls to.
> - **Carve-out gadgets.** With the lab cookie set to `Lax`, try to land a state change anyway using the gadgets in [[SameSite-Cookie-Bypass]] — a top-level GET navigation, then a same-site redirector you add to the lab app yourself.
> - **JSON endpoint.** Add a JSON API route to the lab app that reads the raw body and decodes it without checking `Content-Type`, then reach it from a plain HTML form using the `text/plain` construction in [[CSRF-in-JSON-and-CORS-Contexts]]. Repeat with an origin-reflecting CORS middleware in front of it.
>
> [[Lab-DVWA-CSRF]] in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection is this folder's guided lab — forge a password change from an attacker-hosted page, then turn on the token defence and confirm which request it stops.

## Best Practices

- Enumerate state-changing endpoints first — anything that writes, deletes, transfers, or changes an account attribute. Read-only endpoints are not CSRF targets (they are CORS and XS-Leaks territory).
- Never conclude "vulnerable" from a proxy replay. Repeater reuses your own cookie jar; a real finding must be demonstrated from a separate origin in a real browser session.
- Check the token properly. Remove it, blank it, use another user's token, and reuse a stale one — plenty of applications generate a token and never validate it. [[CSRF-Token-Flaws]] is the full matrix.
- Read the `Set-Cookie` header for the session cookie before building the PoC. `SameSite=Strict` or `Lax` on a POST endpoint usually means the classic PoC will not fire, and the report should say so — then go looking for a carve-out rather than closing the finding.
- Compare `Set-Cookie` across *every* authentication response, not just the first. The attribute is frequently present on login and silently missing on a session refresh or a post-MFA re-issue.
- Do not treat a JSON body as a defence on its own. Test whether the endpoint still accepts the same bytes under a form-safelisted content type; if it does, the preflight was the only thing protecting it.
- Prefer `<img>` or `<iframe>` triggers when the endpoint accepts GET — they need no user interaction at all — and an auto-submitting hidden form for POST.
- Keep the PoC self-contained and non-destructive: change a value to something obviously test-shaped, and record the before-and-after state.
- Capture the raw forged request as evidence rather than only a screenshot of the changed page; the logging server in the core note is there for exactly this.
- Note whether the action requires re-authentication or a second factor. Sensitive-action re-auth is a legitimate compensating control and belongs in the write-up.

## Security Considerations

> [!warning] Every CSRF proof of concept changes real state
> Unlike XSS, there is no read-only version of this attack — a successful CSRF PoC performs the action. Loading your test page while logged into a production account will change that account. Use a disposable lab account on a system you own or are explicitly authorised to test, choose the least destructive endpoint that proves the point, and record what you changed so it can be reverted.

- Host the PoC on a host you control and take it down afterwards. A live auto-submitting exploit page left on the internet is an attack tool anyone can point at a victim.
- Do not embed a real victim's identifiers or a live session in the PoC you hand over; parameterise it and describe the flow instead.
- Cross-account token testing needs *two accounts you own*. Never use a token, session, or identifier belonging to a real user to prove the "token not tied to the session" case.
- The examples in these notes hardcode the original authoring lab's private IP addresses and a DVWA endpoint. Replace them with your own targets before running anything.
- WebGoat is intentionally vulnerable software. Run it bound to a loopback or an isolated lab network, never on a routable interface, and shut the container down when you are finished.
- The defensive stack, in order: a per-session anti-CSRF token that is actually validated server-side, tied to the user, and compared in constant time; `SameSite=Lax` as a baseline and `Strict` for sensitive cookies, set explicitly rather than left to the browser default; requiring a non-simple request (custom header plus a strictly enforced JSON content type) so a preflight is forced and cannot be smuggled past; re-authentication or step-up verification on high-value actions. Treat `Referer` checking as a weak supplementary control only.
- Remember the chain: [[Cross-Site-Scripting(XSS)]] on the same origin reads the anti-CSRF token straight out of the DOM, and a reflected-origin [[Cross-Origin-Resource-Sharing-(CORS)]] policy can leak it cross-origin. Neither token nor `SameSite` survives that, which is why layering matters.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| PoC page loads but the action never happens | The session cookie is almost certainly `SameSite=Lax` or `Strict`, so it is not attached to a cross-site subresource request. Inspect the `Set-Cookie` header and re-test with the cookie set to `None; Secure` in your lab to confirm the mechanism, then work the gadget list in [[SameSite-Cookie-Bypass]]. |
| Request fires but the server returns an error page | A token is being validated. Compare a legitimate request against yours in the proxy and identify the missing parameter or header. |
| Works when replayed in Burp Repeater but not from the browser page | Repeater sends your own cookies from your own client. That is not CSRF. Reproduce from a separate origin in a real browser before reporting anything. |
| `<img>` trigger does nothing | The endpoint probably requires POST, or it rejects the request because there is no acceptable image response. Switch to an auto-submitting hidden form. |
| Form submits but navigates the victim away, revealing the attack | Target the form at a hidden `<iframe>` (`target="iframe1"` with the frame styled `display:none`), as the prompt-bypass PoC in [[WebGoat]] does. |
| Nothing appears in the logging server output | Confirm the server is bound on the interface the browser can reach and that the port is not already in use — the sample binds `0.0.0.0:80`, which needs root and conflicts with any existing web server. Change the port if so. |
| Logging server shows the request but no `Cookie` header | The browser withheld the cookie: `SameSite`, a `Secure` cookie over plain HTTP, a host or path mismatch, or third-party cookie blocking. Check all four. |
| WebGoat JAR starts but the login page is unreachable | The bind address and ports come from the `-Dserver.address` and `-Dwebgoat.port` flags. Confirm they match the address you are browsing to, and check the listener with `netstat -nltup`. |
| Docker WebGoat container exits immediately | The lesson server and the mapped port must agree. Re-check the `-p host:container` mapping and read `docker logs` for the JVM error. |
| Token is present and the PoC fails, but the token never changes between sessions | That is still a finding — a static or predictable token is forgeable. Test a token from one account against another account before concluding the defence is sound; see flaws 2 and 6 in [[CSRF-Token-Flaws]]. |
| Removing the token parameter entirely makes the request *succeed* | Flaw 1 — the guard only runs when the parameter exists. Confirm with the blank-value case too, and report it as a complete bypass rather than a token weakness. |
| POST is rejected but the same action over GET goes through | Flaw 4 — validation is attached to one method. Check every method the route accepts, including `HEAD` and any override header or `_method` parameter the framework honours. |
| JSON endpoint refuses a form-submitted body | The server is enforcing the content type, which is the correct behaviour. Before concluding, retry with the exact `text/plain` byte construction from [[CSRF-in-JSON-and-CORS-Contexts]] — the failure is often the payload encoding, not the server check. |
| Cross-origin `fetch` to the API is blocked in the console but the state still changed | The preflight was answered permissively enough for the request to be sent; the browser only blocked *reading* the response. A blocked read is not a blocked action — verify server-side state before dismissing it. |
| Two testers get different results against the same endpoint | Different browsers, different `SameSite` defaults, or different third-party-cookie settings. Record the browser and version alongside every CSRF result. |

## References

- [PortSwigger Web Security Academy — Cross-site request forgery (CSRF)](https://portswigger.net/web-security/csrf)
- [PortSwigger Web Security Academy — Bypassing SameSite cookie restrictions](https://portswigger.net/web-security/csrf/bypassing-samesite-cookie-restrictions)
- [OWASP Cheat Sheet — Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [MDN Web Docs — Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value)
- [MDN Web Docs — Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [Fetch Standard — CORS protocol and safelisted request headers](https://fetch.spec.whatwg.org/#cors-protocol)
- [WebGoat](https://github.com/WebGoat/WebGoat)
- [WebGoat Legacy](https://github.com/WebGoat/WebGoat-Legacy)

## Related Notes

- [[Clickjacking]] — reaches the same "victim performs the action" outcome through UI redressing, and is unaffected by tokens or `SameSite` because the request is genuinely same-site.
- [[Open-Redirect-Exploitation]] — supplies the same-site redirector that turns a `SameSite=Lax` cookie back into an exploitable one.
- [[Cross-Site-Scripting(XSS)]] — same-origin script execution reads the anti-CSRF token out of the DOM, defeating the primary defence.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — a reflected-origin CORS policy can leak the CSRF token cross-origin and is the precondition for the second path in [[CSRF-in-JSON-and-CORS-Contexts]].
- [[XS-Leaks]] — the read-only counterpart: where CSRF changes state blind, XS-Leaks infer state without reading the response either.
- [[Same-Origin-Policy]] — the boundary CSRF sidesteps by relying on the browser's cookie-attachment rules rather than on reading the response.
- [[Cookies]] — how cookies are scoped and sent is the whole mechanism behind CSRF.
- [[Cookie-Attributes]] — `SameSite`, `Secure`, and `HttpOnly` are the cookie-level controls that decide exploitability.
- [[Session-Management/Session-Management|Session Management]] — CSRF is an attack on how the session is used to authorise actions.
- [[Client-Side-Attacks/Readme|Client-Side Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Client-Side-Attacks/Readme|Client-Side Attacks]]
