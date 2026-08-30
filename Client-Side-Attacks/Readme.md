# Client-Side Attacks

This module covers the vulnerability classes that execute in the victim's browser rather than on the server — cross-site scripting and its defences, cross-site request forgery, prototype pollution, DOM clobbering, client-side template injection and path traversal, clickjacking, `postMessage` abuse, XS-Leaks, HTML injection, CORS misconfiguration, and unvalidated redirects.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Client-side attacks abuse the trust relationship between a browser and an origin. The server may be perfectly hardened against SQL injection and still hand an attacker a full session takeover, because the real vulnerability is that the browser was persuaded to run attacker markup, send an authenticated request it never intended to, or read a response it should not have been allowed to read. Every technique in this module turns on one of three browser primitives: the automatic attachment of cookies to any request to an origin, the Same-Origin Policy and the ways an application relaxes it, and the browser's willingness to parse and execute whatever markup it is given.

The material is organised as five sub-areas plus a set of standalone notes. **Cross-Site Scripting** is the largest sub-area and the one everything else chains into: reflected, stored, and DOM-based execution, the sink/source model that makes DOM XSS a code-reading exercise rather than a payload-spraying one, blind out-of-band execution against internal consoles, and then the two defences taught properly in their own right — Content Security Policy read directive by directive, and Trusted Types, which makes the dangerous sinks refuse plain strings — alongside the CSP weaknesses that let payloads land anyway. **Cross-Site Request Forgery** covers forging state-changing requests from a foreign origin, the HTML tags that trigger them without user interaction, the token-validation flaws that recur across applications, the JSON and CORS contexts where a preflight is the only thing standing in the way, and the `SameSite` carve-outs that every practical bypass lives in. **Prototype Pollution** covers the JavaScript-specific flaw where attacker-supplied keys reach a recursive merge and land on `Object.prototype`, split into the browser variant that escalates to DOM XSS, the Node.js variant that persists across every user's requests and can reach RCE, and the gadget hunt that supplies impact in both. **HTML Injection** covers the markup-only cousin of XSS — defacement, injected phishing forms, `<base>` tag hijacking, iframe-`src` control — plus a substantial body of PHP source review comparing blacklist filtering, whitelist mapping, `htmlspecialchars()`, and `htmlentities()`. **Unvalidated Redirects and Forwards** covers open redirection as a concept, including a graded series of PHP redirect handlers that each try a slightly better validation scheme and each still fail.

The standalone notes cover the classes that do not need a folder of their own. [[Cross-Origin-Resource-Sharing-(CORS)]] is about *reading* rather than writing cross-origin data by abusing reflected `Origin` handling. [[DOM-Clobbering]] turns "HTML injection only" into working exploitation by creating `window` and `document` properties that overwrite the variables a page's own JavaScript depends on — no script required. [[Client-Side-Template-Injection]] gets execution through a framework's expression compiler after the server escaped the HTML perfectly correctly. [[Client-Side-Path-Traversal]] re-points the page's own `fetch()` calls at a different endpoint of the same origin, so the application issues the forged request itself with all of its own credentials and anti-CSRF headers attached. [[postMessage-Vulnerabilities]] is about the sanctioned hole in the Same-Origin Policy and the handlers that forget to ask who sent the message. [[Clickjacking]] and [[XS-Leaks]] are the two classes that achieve impact without executing any script in the target origin at all — one by converting the victim's clicks into authenticated actions under a transparent overlay, the other by inferring cross-origin state through timing, error, framing and cache side channels. [[Open-Redirect-Exploitation]] is the chaining note that decides whether an open redirect is the low-severity finding it is usually triaged as, or an OAuth token theft.

Depth is uneven and worth calling out honestly. The XSS, HTML Injection, and Unvalidated Redirects sub-areas are built around vulnerable PHP source that is reviewed line by line; the newer notes are built around runnable attacker pages and browser-engine behaviour instead. The payload collections (`Generic-XSS-Payloads`, `Open-Redirect-Payload`, `Html-Injection-Payload`) remain raw reference dumps rather than teaching notes, and they hardcode the original authoring lab's addresses.

Read this module after [[Injection/Readme|Injection]] and after the Web Application Fundamentals module — in particular you should already be comfortable with [[Same-Origin-Policy]], how cookies are scoped and attached, and how to read an HTTP request/response pair in a proxy. Familiarity with basic JavaScript and PHP is assumed, because most of the analysis notes work directly from source, and several of the newer notes assume you can read a JavaScript bundle and set a breakpoint in DevTools.

> [!note] Placement
> [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]], [[Content-Security-Policy-Bypass]] and [[Trusted-Types]] sit inside the XSS sub-area because CSP and Trusted Types are taught there as XSS defences. Both are really response-header topics and may move alongside the Cryptography & Configuration material later.
>
> [[Server-Side-Prototype-Pollution]] is filed here rather than in Server-Side Attacks because it is inseparable from the client-side variant — same mechanism, same gadget model, entirely different operational risk. Read it with the rest of the Prototype Pollution sub-area, not on its own.
>
> [[Open-Redirect-Exploitation]] sits at module level rather than inside Unvalidated Redirects and Forwards because it is a chaining note that reaches across OAuth, SSRF, `SameSite`, and `Referer` leakage rather than a note about redirect handlers.

## Learning Objectives

By the end of this module you will be able to:

- Distinguish reflected, stored, and DOM-based XSS by where the untrusted data is stored and where it is rendered, and choose the right test method for each.
- Trace untrusted data from a DOM source to a dangerous sink in JavaScript and prove execution without relying on a payload list.
- Detect and confirm blind XSS using an out-of-band collector rather than an `alert()` you will never see.
- Read a Content Security Policy directive by directive — the `default-src` fallback chain, nonces, hashes, `'strict-dynamic'` — before deciding whether it is weak, and identify the permissive constructs (`unsafe-inline`, `unsafe-eval`, wildcard and `data:` sources, script gadgets on allowed hosts) that defeat it.
- Explain how Trusted Types converts DOM XSS into a type error at the sink, and assess whether an application's enforcement has gaps.
- Build a working CSRF proof of concept using `<img>`, `<iframe>`, and auto-submitting `<form>` triggers, and reason about when `SameSite` and token checks defeat it.
- Test an anti-CSRF token for the validation flaws that actually occur — validated only when present, not tied to the session, tied to the wrong cookie, enforced on one method only, or leaked through a URL or `Referer`.
- Name the `SameSite` carve-outs, and recognise a same-site open redirect or a compromised sibling host as the gadget that moves a request into one of them.
- Recognise a JSON API's CORS preflight as the only thing protecting it from CSRF, and test both the content-type smuggling and permissive-CORS routes around it.
- Confirm prototype pollution safely in both runtimes, separate source from sink from gadget, and escalate a client-side gadget to DOM XSS without overstating a pollutable-but-ungadgeted finding.
- Use DOM clobbering to defeat a JavaScript security check from markup alone, and state which browser engines each clobbering primitive works in.
- Identify client-side template injection by its `{{7*7}}` signature and explain why correct server-side HTML escaping does not prevent it.
- Redirect a page's own `fetch()` calls with `../` sequences and explain why every conventional CSRF defence — token, `SameSite`, custom header — fails against CSPT2CSRF.
- Audit a `postMessage` handler for missing or antipattern origin validation, and audit a sender for `targetOrigin: "*"`.
- Build a transparent-overlay clickjacking proof of concept, calibrate it against a real target, and tell `X-Frame-Options` apart from a CSP `frame-ancestors` directive.
- Construct an XS-Leak oracle from an error event, a frame count, a navigation, or a timing difference, and explain why the same oracle may not work in another browser or another year.
- Separate HTML injection from XSS, and demonstrate real impact from markup alone: defacement, injected credential forms, and `<base>` tag URL hijacking.
- Review PHP output-encoding code and say precisely why a blacklist filter, a `htmlspecialchars()` call with the wrong flags, or an unescaped attribute context still leaves an injection open.
- Detect open redirects, bypass naive validation using userinfo, subdomain, encoding, and scheme tricks, and explain the phishing and token-theft impact.
- Test a CORS implementation by forging the `Origin` header, and tell an exploitable reflected-origin-plus-credentials configuration apart from a harmless wildcard.
- Write each finding with the browser-side impact, the detection signal, and the remediation a developer can actually apply.

## Topics Covered

This module contains **39 notes** — twelve top-level notes plus five sub-areas.

| Note | Topic |
| --- | --- |
| [[Clickjacking]] | UI redressing: framing mechanics and the transparent overlay, calibrating the overlay against a real target, multi-step clickjacking, drag-and-drop and other UI-redress variants, the frame-busting arms race, `X-Frame-Options` versus CSP `frame-ancestors`, what `SameSite` changed, and DoubleClickjacking (2024) — a double-click sequence that defeats every framing defence because it needs no `<iframe>` at all |
| [[Client-Side-Path-Traversal]] | CSPT: attacker-controlled values concatenated into a URL path that the page's own `fetch()` then re-points with `../`, a complete vulnerable application, why every CSRF defence fails against CSPT2CSRF, sink classification by method, second-order CSPT and CSPT2XSS, and real-world cases verified against NVD |
| [[Client-Side-Template-Injection]] | CSTI: why correct server-side HTML escaping does not stop it, AngularJS scope requirements and the sandbox history, payloads by version with a complete vulnerable page, custom interpolation delimiters, three Vue.js cases, why Angular 2+ differs, and other client-side engines |
| [[Cross-Origin-Resource-Sharing-(CORS)]] | How CORS relaxes the Same-Origin Policy, the `Access-Control-*` header set, the six common misconfigurations (origin reflection, `null` origin, wildcard-plus-credentials, weak regex, trusted-subdomain XSS, trusted `http://` siblings), `curl`-based detection, and a working credentialed-exfiltration exploit page |
| [[DOM-Clobbering]] | Script-less injection: named access on `window` and `document`, what can and cannot be overwritten, clobbering a single global, three nested-path techniques (`HTMLCollection`, form clobbering, named iframe `srcdoc`) with the browser engines each works in, and a worked example defeating a JavaScript security check |
| [[Open-Redirect-Exploitation]] | The chains that decide severity: OAuth `redirect_uri` token theft, SSRF allow-list bypass, `SameSite` cookie bypass, phishing from a trusted origin, token leakage via `Referer`, and scheme escalation into script execution — plus verified parser-disagreement and relative-`Location` behaviour, and the bypass families as a checklist |
| [[postMessage-Vulnerabilities]] | Four failure modes: no origin validation at all, the `indexOf`/`startsWith` origin-check antipattern, reaching a DOM XSS sink through the handler, and sending with `targetOrigin: "*"` — including the self-navigating frame, the OAuth popup posting to `window.opener`, and why `event.source` is not a substitute for `event.origin` |
| [[XS-Leaks]] | Inferring cross-origin state without reading a byte of the response: the XS-Search oracle, then the error-event, frame-counting, navigation and window-reference, timing, cache-probing, and element/CSS/`postMessage` channels, why the results are a moving target across browsers and years, and two named 2025 case studies — a Chromium connection-pool socket-priority oracle, and an ETag-length/HTTP-431/`history.length` chain |
| [[CSS-Injection]] | WSTG-CLNT-05: exfiltrating data through attribute-selector and `@import` CSS injection when script execution is blocked, with the sink table and the CSP/CSSOM mitigations that stop it |
| [[Client-Side-Resource-Manipulation]] | WSTG-CLNT-06: attacker-controlled data steering *where* a page's own `iframe`/`script`/`link`/`img`/`object`/XHR sink loads from, the `data:`/`blob:` origin distinction, and how it differs from DOM XSS and client-side path traversal |
| [[Cross-Site-Flashing]] | WSTG-CLNT-08: what Cross-Site Flashing was and where it can still turn up (archived estates, thick-client wrappers, leftover `crossdomain.xml`) — a short, deliberately historical note, since Flash reached end-of-life on 31 December 2020 |
| [[Reverse-Tabnabbing]] | WSTG-CLNT-14⁵: how a `target="_blank"` link without `rel="noopener"` lets the opened page reach back through `window.opener` and silently rewrite the original tab's location — a v5.0-dev case with no numbered equivalent in stable WSTG v4.2 |
| [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Readme\|Cross-Site Scripting (XSS)]] | Eleven notes: XSS fundamentals and types (now including DOMPurify mXSS bypasses), a dedicated stored-XSS treatment, DOM sinks and sources, blind/OOB XSS with XSSHunter-Express, Content Security Policy and its bypasses, Trusted Types, a generic payload reference, a nested-parser XSS fuzzing methodology, and a long PHP vulnerable-code analysis series |
| [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/Readme\|Cross-Site Request Forgery (XSRF)]] | Five notes: CSRF mechanics and trigger tags with a Python request-logging server, seven token-validation flaws (including CORF token fixation, where the secret survives login), `SameSite` carve-outs and the gadgets that reach them, CSRF against JSON APIs and permissive CORS, and WebGoat setup with proof-of-concept pages |
| [[Client-Side-Attacks/Prototype-Pollution/Readme\|Prototype Pollution]] | Four notes: prototype-chain mechanics and the three dangerous keys, the client-side source–sink–gadget hunt escalating to DOM XSS (now with s1r1us et al.'s 2021 real-world case studies), the Node.js variant with non-destructive property-shadowing detection and RCE escalation, and the gadget classes that supply impact |
| [[Client-Side-Attacks/HTML-Injection-Vulnerability/Readme\|HTML Injection Vulnerability]] | Four notes: the HTML injection class and its PHP filter/encoder review series, iframe-`src` injection, a payload reference, and `readfile()` file-disclosure code reviews |
| [[Client-Side-Attacks/Unvalidated-Redirects-and-Forwards/Readme\|Unvalidated Redirects and Forwards]] | Three notes: the open-redirect concept and remediation, nine graded PHP redirect handlers with escalating (and still-broken) validation, and a large filter-bypass payload collection |

## Practical Labs

> [!note] Hands-on labs
> Every attack in this module needs a browser and a target you control — never a live third-party site.
>
> - **Local PHP range.** Most of the analysis notes ship the vulnerable source inline (`xss-1.php` … `xss-7.php`, `html-injection-*.php`, `redirect.php` … `redirect-9.php`). Drop them into a local web root and work through them in order; each file removes one filter weakness so you learn *why* the next bypass is needed. See [[Practical-Labs/Readme|Practical Labs]] for the disposable lab range.
> - **WebGoat.** [[WebGoat]] documents both a standalone JAR and a Docker deployment, with CSRF transfer-funds and prompt-bypass exercises.
> - **Blind XSS collector.** [[XSSHunter-Express-Setup]] stands up a self-hosted out-of-band collector so you can catch payloads that fire in a console you cannot see.
> - **CSRF request inspection.** The Python HTTP logging server in [[Cross-site-Request-Forgery-(CSRF-XSRF)]] captures the headers and body of the forged request, which is what you screenshot for the report.
> - **CORS testing.** Reflect-and-check with `curl` against your own lab API before reaching for a scanner.
> - **Prototype pollution.** Run the `vuln-merge.js` reproduction from [[Prototype-Pollution]] under `node --inspect` and step through the recursion, then reproduce the non-destructive `json spaces` probe from [[Server-Side-Prototype-Pollution]] against a local Express endpoint.
> - **DOM clobbering.** Serve the worked security-check example from [[DOM-Clobbering]] and run it in both Chromium and Firefox — the nested-path techniques do not all behave the same way, and seeing that difference is the lesson.
> - **CSTI.** Stand up the vulnerable AngularJS page from [[Client-Side-Template-Injection]] and confirm the bug with `{{7*7}}` before attempting anything else.
> - **`postMessage`.** Build the listener and the attacker page from [[postMessage-Vulnerabilities]] on two different ports so the origins genuinely differ, then break the `indexOf` origin check.
> - **Clickjacking.** Frame your own lab app behind a transparent overlay using the calibration method in [[Clickjacking]], then add `X-Frame-Options` and a CSP `frame-ancestors` directive in turn and confirm which one your browser honours.
> - **CSPT.** Deploy the complete vulnerable application from [[Client-Side-Path-Traversal]] and prove that the anti-CSRF token travels with your redirected request — that is the whole point of the class.
> - **XS-Leaks.** Build a single oracle from [[XS-Leaks]] against your own lab app and measure its reliability over many trials before trusting it; note your browser and version, because the answer changes.
>
> **Guided labs.** Nine walkthroughs in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection now cover this module end to end:
>
> | Lab | Technique | Level |
> |---|---|---|
> | [[Lab-DVWA-Reflected-XSS]] | Reflected XSS through three DVWA filter levels | Beginner |
> | [[Lab-DVWA-CSRF]] | Forged password change, then the token defence | Beginner |
> | [[Lab-Prototype-Pollution-to-XSS]] | Pollution reaching a DOM sink | Advanced |
> | [[Lab-Prototype-Pollution-Server-Side]] | The Node-side variant, detected non-destructively | Advanced |
> | [[Lab-DOM-XSS-Sink-Hunting]] | Finding sinks in a real SPA bundle | Advanced |
> | [[Lab-CSP-Bypass-with-JSONP]] | An allow-listed CDN gadget defeating a CSP | Advanced |
> | [[Lab-Juice-Shop-XSS-and-CSP]] | XSS and CSP together on Juice Shop | Advanced |
> | [[Lab-WebSocket-Hijacking]] | Cross-site WebSocket hijacking | Advanced |
> | [[Lab-XS-Leaks-Frame-Counting]] | A frame-counting oracle, measured for reliability | Advanced |
>
> The capstone that reports the whole client-side posture as one piece of work is [[Mini-Projects/Client-Side-Security-Review|Client-Side Security Review]].

## Best Practices

- Test in a proxy, not just the address bar — reflected parameters, `Origin` headers, and redirect chains are far easier to see and replay in Burp Repeater.
- Establish the **context** before choosing a payload: HTML body, attribute value, `<script>` block, URL, or JavaScript string each need a different break-out sequence. A payload list is a last resort, not a method.
- For DOM XSS, read the JavaScript. Grep for the sinks (`innerHTML`, `document.write`, `eval`, `setTimeout` with a string, jQuery HTML-inserting methods) and work backwards to the source.
- Use a distinctive, harmless canary string first (`zqxj1234`) to find where input lands, then escalate to a proof of concept. Never use a payload that alters or destroys data.
- Prove impact rather than existence. `alert(1)` demonstrates execution; a cookie or token read demonstrates why anyone should care — and stop at demonstrating it.
- For CSRF, always check the three defences separately: is there a token, is it validated, and is the session cookie `SameSite`? A missing token on a `SameSite=Lax` cookie with a `POST` endpoint is often not exploitable.
- For open redirects, test the whole bypass family (`@` userinfo, `trusted.com.evil.com`, encoded slashes, `//`, `\`, `javascript:`), not just the direct absolute URL — and then work out the chain, because an open redirect's severity comes almost entirely from what it is chained into.
- For prototype pollution, prove pollution and find a gadget as two separate steps, and always test both `__proto__[x]=1` and `constructor[prototype][x]=1`. On the server side, use a non-destructive property-shadowing probe rather than one that can hang the worker for every user.
- Test client-side findings in more than one browser engine. Several DOM clobbering primitives, `SameSite` defaults, and most XS-Leak channels differ between Chromium and Gecko, and a finding written up as universal will be disputed.
- Treat any oracle-based technique statistically. One successful XS-Leak observation is noise; report a measured success rate over many trials, with the browser and version recorded.
- When a page uses a client-side framework, check for template injection before assuming server-side escaping made you safe — `{{7*7}}` in a reflected field costs one request.
- Grep bundles for `addEventListener('message'` and for merge/clone utilities early in the engagement. Both are cheap searches that point straight at the two highest-yield modern client-side classes.
- Record the exact request, the exact response, and the browser and version. Client-side findings are browser-dependent, and a triager who cannot reproduce will close your report.
- Re-test after the fix. Filter-based remediations frequently fall to the next payload in the same family, which is exactly what the graded PHP series in this module demonstrates.

## Security Considerations

> [!warning] These attacks run in a real person's browser
> Every technique in this module is executed by a victim, not by you. A stored XSS payload on a production page fires for every visitor; a blind XSS payload fires inside someone's internal admin console; a CSRF proof of concept changes real account state; an open redirect PoC sent to a real user is phishing. Test only against applications you own or are explicitly authorised to test, and keep proofs of concept non-destructive and self-contained.

- Scope out-of-band collectors carefully. A blind XSS payload can reach systems and third parties outside the engagement scope; agree the collector domain and the data it captures with the client in writing beforehand, and purge captured data afterwards.
- Prefer `alert(document.domain)` or a same-origin canary over exfiltrating cookies. If you must demonstrate token theft, exfiltrate to your own collector, capture one sample, and delete it.
- Do not leave stored payloads behind. Record where you planted each one and remove it, or hand the client a list so they can.
- Payload collections in this module (`Generic-XSS-Payloads`, `Open-Redirect-Payload`, `Html-Injection-Payload`) contain example hosts and IPs from the original authoring lab. Replace them with your own before use; do not fire traffic at addresses you do not control.
- Server-side prototype pollution is the one technique in this module that can take an application down for every user at once, because the pollution persists until the worker process restarts. Get written authorisation, prefer staging, agree a restart procedure in advance, and use the non-destructive detection techniques in [[Server-Side-Prototype-Pollution]].
- XS-Leak proofs of concept interrogate a real person's session on a third-party site. Use only test accounts you have been issued, and never point a leak oracle at an account belonging to someone who has not consented.
- A clickjacking proof of concept converts a real user's clicks into real authenticated actions. Keep the target action reversible, use a test account, and take the PoC page down when you are finished — a live overlay left on the internet is a working attack tool.
- On the defensive side, the durable fixes are contextual output encoding, framework auto-escaping, Trusted Types enforcement, a nonce- or hash-based CSP, `SameSite` cookies plus validated anti-CSRF tokens, `frame-ancestors` on anything that performs a sensitive action, strict server-side allowlists for redirect targets and CORS origins, prototype-less structures or own-key-only traversal wherever untrusted keys are merged, explicit `event.origin` checks in every `message` handler, and treating every trusted subdomain as part of the attack surface. `frame-ancestors` still stops classic iframe-based clickjacking, but DoubleClickjacking (2024) needs no `<iframe>` and defeats it — sensitive double-click/keypress-gated actions need an explicit re-authentication or gesture check on top; see [[Clickjacking]].
- Remember that CORS is not access control and CSP is not a substitute for encoding. Both are defence-in-depth layers on top of correct server-side authorisation and correct output handling.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload appears in the response body but does not execute | You are in a context that does not execute — inside a `<textarea>`, an HTML comment, an attribute value, or already-escaped output. View source (not the rendered DOM) to confirm what actually reached the page, and craft a context-appropriate break-out. |
| `alert(1)` never fires and the console shows a CSP violation | A Content-Security-Policy is blocking inline script. Read the policy header and look for `unsafe-inline`, `unsafe-eval`, wildcard or `data:` sources, or an allowed host serving a script gadget — see [[Content-Security-Policy-Bypass]]. |
| Injection works in the raw response but not in the rendered page | Client-side sanitisation (for example DOMPurify) or framework auto-escaping is running after the response arrives. Check whether the sink is a DOM API, and consider mutation-based (mXSS) parsing quirks. |
| Blind XSS payload planted, nothing ever comes back | Either it never rendered, or your collector is unreachable. Verify the collector responds from the open internet, verify DNS and TLS, and remember blind payloads can take days. Plant payloads in several fields (name, user-agent, referrer, feedback body) rather than one. |
| CSRF proof of concept does nothing when loaded | The session cookie is likely `SameSite=Lax` or `Strict`, so it is not attached to your cross-site request. Confirm the cookie attributes, and check whether the endpoint requires a token or a non-simple content type. |
| CSRF works when you replay in Repeater but not from the attacker page | Repeater reuses your own cookie jar. That is not proof of CSRF — you must demonstrate it from a separate origin in a real browser. |
| `Access-Control-Allow-Origin` reflects your origin but the exploit reads nothing | Check for `Access-Control-Allow-Credentials: true`. Without it the browser will not expose a credentialed response, so the finding is limited to unauthenticated data. |
| Preflight `OPTIONS` returns 200 but the real request is blocked | The preflight response is missing the required `Access-Control-Allow-Methods` or `Access-Control-Allow-Headers` entry for what you are actually sending. Compare the preflight response against the real request. |
| Redirect payload returns "Invalid Redirect URL" | A validation check is in front of the redirect. Read it: prefix regexes fall to `https://trusted.com.evil.com`, `@`-blocking falls to encoded or backslash variants, and hash-based checks fall as soon as the hashing scheme is known. |
| Redirect appears to work but the browser stays put | The `Location` value may be relative, malformed, or the response may lack a 3xx status. Inspect the raw response headers rather than trusting the browser's behaviour. |
| Iframe target renders blank | The target sends `X-Frame-Options` or a CSP `frame-ancestors` directive. That is a legitimate defence — note it, and pivot to a non-framing trigger. Check which header is present, since `frame-ancestors` supersedes `X-Frame-Options` where both apply; see [[Clickjacking]]. |
| Clickjacking overlay lines up in your browser but not in the report reviewer's | The overlay was calibrated against one window size, zoom level and font stack. Re-read the calibration section of [[Clickjacking]] and either pin the frame dimensions or supply a short screen recording alongside the PoC. |
| `?__proto__[x]=1` changes nothing, but the page clearly merges URL parameters | Test the other spelling, `constructor[prototype][x]=1` — a denylist covering only `__proto__` is the most common half-fix. Also try the fragment, which never reaches the server and so never appears in your proxy. |
| Prototype pollution confirmed but no impact can be demonstrated | Pollution without a reachable gadget is a real but lower-severity finding. Enumerate the properties the page reads and never sets, and check every options bag on the page, before writing it up — see [[Prototype-Pollution-Gadgets]]. |
| A server-side pollution probe made the whole application start erroring | You polluted a property the framework depends on. Stop, notify the client, and get the process restarted; the property-shadowing techniques in [[Server-Side-Prototype-Pollution]] exist to avoid exactly this. |
| DOM clobbering payload works in Chromium but not in Firefox | Some nested-path primitives are engine-specific. Use a technique that works in both — form clobbering or a named iframe with `srcdoc` — and state the engine constraint in the finding; see [[DOM-Clobbering]]. |
| `{{7*7}}` renders literally instead of as `49` | Either the page has no client-side template engine in that region of the DOM, or the injection is outside a scope the engine compiles, or the delimiters are customised. [[Client-Side-Template-Injection]] covers all three. |
| `postMessage` payload is ignored by the listener | The handler may check `event.origin`, may require a specific message shape, or may be attached to a different frame than the one you are posting to. Set a breakpoint in the handler rather than guessing. |
| A CSPT payload changes the request path but the server rejects it | The browser normalises `../` before sending, so check what actually left the browser in the network tab rather than what you typed, and confirm the target endpoint accepts the method the vulnerable `fetch()` uses. |
| An XS-Leak oracle gives different answers on repeated runs | That is normal — these are statistical side channels. Measure a success rate over many trials, control for network variance, and record the browser and version, because several channels have been mitigated over time. |

## References

- [PortSwigger Web Security Academy — Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting)
- [PortSwigger Web Security Academy — Cross-site request forgery (CSRF)](https://portswigger.net/web-security/csrf)
- [PortSwigger Web Security Academy — Cross-origin resource sharing (CORS)](https://portswigger.net/web-security/cors)
- [OWASP Cheat Sheet — Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Prototype pollution](https://portswigger.net/web-security/prototype-pollution)
- [PortSwigger Web Security Academy — DOM clobbering](https://portswigger.net/web-security/dom-based/dom-clobbering)
- [PortSwigger Web Security Academy — Clickjacking (UI redressing)](https://portswigger.net/web-security/clickjacking)
- [Gareth Heyes, PortSwigger Research — Widespread prototype pollution gadgets (22 June 2022)](https://portswigger.net/research/widespread-prototype-pollution-gadgets)
- [XS-Leaks Wiki](https://xsleaks.dev/)
- [OWASP Cheat Sheet — Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [MDN Web Docs — Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [MDN Web Docs — Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value)
- [MDN Web Docs — Window.postMessage()](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage)
- [MDN Web Docs — CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors)
- [MDN Web Docs — X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options)
- [MDN Web Docs — Trusted Types API](https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API)

## Related Notes

- [[Same-Origin-Policy]] — the browser boundary that every attack in this module either circumvents or abuses a relaxation of.
- [[Session-Management/Session-Management|Session Management]] — client-side attacks are overwhelmingly a route to the session; cookie attributes are the shared defence.
- [[Cookie-Attributes]] — `HttpOnly`, `Secure`, and `SameSite` decide how far an XSS or CSRF finding actually reaches.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — CSP, `X-Frame-Options`, and `frame-ancestors` are the header-level mitigations for this module.
- [[Analyzing-JavaScript-Files]] — the recon step that finds the message handlers, merge utilities, and DOM sinks these attacks depend on.
- [[Burp-Suite]] — DOM Invader, the server-side prototype pollution scanner extension, and Collaborator for out-of-band confirmation.
- [[JSON-Web-Tokens(JWT)]] — a token read via XSS or a permissive CORS policy becomes a full session hijack.
- [[OAuth-SAML-and-SSO-Attacks]] — open redirects on a registered client are a classic authorisation-code theft primitive.
- [[Injection/Readme|8. Injection]] — the server-side injection surface studied immediately before this module.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Injection/Readme|8. Injection]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Server-Side-Attacks/Readme|10. Server-Side Attacks]]
