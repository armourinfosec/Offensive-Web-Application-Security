# Cross-Site Scripting (XSS)

This sub-area covers getting attacker-controlled JavaScript to execute in another user's browser — reflected, stored, and DOM-based — together with blind out-of-band detection, the Content Security Policy and Trusted Types defences and how CSP is bypassed, and a source-level review of vulnerable PHP.

> [!info] Sub-area of a module
> Part of **[[Client-Side-Attacks/Readme|Client-Side Attacks]]** in the Advanced Web Application Security Testing course.

## Overview

XSS is the client-side flaw that everything else chains through. Once your script runs in the victim's origin, you inherit their session, their DOM, their same-origin fetch privileges, and the ability to read anything the page can read — including anti-CSRF tokens and bearer tokens. That is why an XSS finding on a low-value page is still a high-severity finding: severity comes from the origin, not the page.

The notes split along two axes. The first is *where the untrusted data lives*: reflected off the server in the current response, stored in a database and replayed to every viewer, or never sent to the server at all and handled entirely by client-side JavaScript. [[Cross-Site-Scripting(XSS)]] introduces all three plus the modern evasion families (mutation XSS, polyglots, encoding tricks). [[DOM-Based-Cross-Site-Scripting]] is the deepest note here and treats the client-side variant as a code-reading exercise: it catalogues the DOM sources that carry attacker data and the sinks — `innerHTML`, `document.write()`, `eval()`, `setTimeout()` with a string, jQuery HTML-inserting methods, `location` assignment — that turn that data into execution, then backs the theory with two runnable PHP labs.

The second axis is *what stops you from seeing the result*. [[Blind-XSS]] covers stored payloads that fire in a context you cannot observe — internal admin panels, log viewers, support ticket queues — where an `alert()` is useless and an out-of-band callback is the only signal; [[XSSHunter-Express-Setup]] is the operational companion that stands up a self-hosted collector to catch those callbacks. [[Content-Security-Policy-Bypass]] covers the other obstacle: a policy that blocks your payload, and the permissive directives, wildcard sources, and script gadgets that let it through anyway.

The third axis is *the defences themselves*, taught properly rather than as a footnote to the bypass. [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] is the header note: how a policy is delivered and parsed, the directive set that actually matters, the `default-src` fallback chain, source expressions, nonces, hashes, `'strict-dynamic'`, report-only mode and reporting endpoints, and how to design a policy that is genuinely restrictive rather than decorative. [[Trusted-Types]] goes one level further and removes the string-to-sink step entirely — the two CSP directives that switch it on, the three types and the sinks they guard, writing a policy, the default policy as a legacy bridge, a report-only rollout, current browser support, and an honest section on where Trusted Types does not help. Read those two before [[Content-Security-Policy-Bypass]]; you cannot argue convincingly that a policy is weak until you can read what it is trying to say.

Two notes are reference material rather than teaching notes, and it is worth being clear about that. [[Generic-XSS-Payloads]] is a raw payload list with links to the PortSwigger cheat sheet and the payloadbox list, and it hardcodes the original author's lab IP — replace it before use. [[XSS-Vulnerable-Code-Analysis]] is a long, genuinely useful white-box series that walks seven deliberately vulnerable PHP files from a bare `echo $_REQUEST['user']` through regex blacklists, a filter that still falls to case and event-handler variants, an `htmlentities()`-protected page that is *not* trivially vulnerable, and a file-upload handler where the XSS arrives as uploaded content.

> [!note] Placement and related coverage
> [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]], [[Content-Security-Policy-Bypass]] and [[Trusted-Types]] sit here because both are taught as XSS defences, but they are really response-header topics and may move alongside the course's Cryptography & Configuration material later.
>
> Several routes *into* this sub-area now live elsewhere in the module and are not repeated here. [[Client-Side-Prototype-Pollution]] and [[DOM-Clobbering]] both reach the same DOM sinks without a conventional injection point; [[Client-Side-Template-Injection]] gets execution through a framework's expression compiler after the server escaped the HTML correctly; [[postMessage-Vulnerabilities]] is the cross-origin message source that [[Cross-Site-Scripting(XSS)]] mentions only in passing; and [[Client-Side-Path-Traversal]] redirects a page's own `fetch()` calls rather than injecting script. [[XS-Leaks]] and [[Clickjacking]] are the two client-side classes that achieve impact *without* script execution at all.

## Learning Objectives

By the end of this sub-area you will be able to:

- Classify an XSS finding as reflected, stored, or DOM-based from where the data is stored and where it is rendered — not from the payload that happened to work.
- Identify the injection context (HTML body, attribute, `<script>` block, URL, event handler) and build a break-out for it rather than pasting from a list.
- Grep a JavaScript bundle for dangerous sinks, trace each one back to a DOM source, and prove the flow with a canary before escalating.
- Plant blind XSS payloads in fields likely to be rendered in internal tooling, and stand up an out-of-band collector to catch them.
- Read a `Content-Security-Policy` header and name the specific weakness — `unsafe-inline`, `unsafe-eval`, wildcard or `data:` sources, a trusted host serving a gadget — that makes it bypassable.
- Explain what each CSP directive controls, how the `default-src` fallback chain works, and why a nonce, a hash, or `'strict-dynamic'` changes the analysis — before you attempt a bypass.
- Describe how Trusted Types converts DOM XSS from a codebase-wide review problem into a type error at the sink, and assess whether an application's enforcement has gaps.
- Review PHP output code and explain precisely why a blacklist regex, a case-sensitive filter, or the wrong `htmlspecialchars()` flags still leaves execution possible.
- Recognise that a file-upload endpoint returning attacker-controlled HTML or SVG is an XSS sink, not just a file-handling issue.
- Recommend a remediation that actually closes the class — contextual output encoding, framework auto-escaping, a trusted sanitiser, and a nonce- or hash-based CSP — rather than another filter.

## Topics Covered

This sub-area contains **11 notes**.

| Note | Topic |
| --- | --- |
| [[Cross-Site-Scripting(XSS)]] | The class overview: how XSS works, the three types, risk and impact, prevention, plus modern evasion families (mutation XSS, polyglot payloads, encoding and obfuscation, persistent DOM XSS via storage), a dedicated section on DOMPurify mutation-XSS (mXSS) bypasses, and a prevention checklist |
| [[Fuzzing-XSS-via-Nested-Parsers]] | Black-box fuzzing methodology for XSS bugs caused by two chained parsers (BBCode/Markdown/wikitext plus a regex auto-linker) — cross-product fuzz-list construction and six CVE-attributed real-world findings (MyBB, PMWiki, Rocket.Chat, XMB, PunBB, plus unassigned vBulletin/SCEditor/Vanilla bugs) |
| [[Stored-Cross-Site-Scripting]] | The dedicated treatment of the "most dangerous type" — the injecting request and the firing request are two different requests, often made by two different people, so a victim is attacked with no link and no interaction beyond viewing a page (`WSTG-INPV-02`) |
| [[DOM-Based-Cross-Site-Scripting]] | The deepest note here — what sinks and sources are, tabulated DOM-manipulation, navigation, AJAX, execution and jQuery sinks, prevention guidance, and two runnable PHP DOM XSS labs (`dom-xss.php` and an advanced `dom-xss-2.php`) with challenge and mitigation walkthroughs |
| [[XSS-Vulnerable-Code-Analysis]] | White-box review of seven deliberately vulnerable PHP files (`xss-1.php` … `xss-7.php`): raw `echo` of `$_REQUEST`, regex-blacklist filtering and its bypasses, a case/event-handler filter bypass, an `htmlentities()`-protected page explained as *not* trivially vulnerable, and file-upload-borne XSS |
| [[Blind-XSS]] | Stored XSS that executes out of the attacker's view — where it lands (feedback forms, logs, referrers, ticket systems, admin dashboards), why `alert()` is useless, why callbacks are required, and why impact is high despite detection difficulty |
| [[XSSHunter-Express-Setup]] | Operational guide to self-hosting the XSSHunter-Express blind-XSS collector with Docker Compose: hostname and DNS prep, `docker-compose.yml` environment variables, SMTP notification and Postgres settings, service startup, control panel access, and hardening tips |
| [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] | The defence itself, read as a header: delivering a policy by header or `<meta>` and the parsing rules that decide exploitability, the directive set that matters, the `default-src` fallback chain and what it does *not* cover, source expressions, nonces, hashes, `'strict-dynamic'`, report-only mode and reporting endpoints, and how to design a policy that is actually restrictive |
| [[Content-Security-Policy-Bypass]] | Why CSP fails in practice — `unsafe-inline` and `unsafe-eval`, compromised or overly broad trusted domains, wildcard and `data:`/`blob:` sources, DOM-based bypass, browser bugs, JSONP and script gadgets — plus a directive-by-directive reading of a sample policy and hardening advice |
| [[Trusted-Types]] | Making dangerous DOM sinks refuse plain strings: the `require-trusted-types-for` and `trusted-types` directives, the three types and the sinks each one guards, writing and naming a policy, the default policy as a legacy bridge rather than a destination, a report-only rollout path, browser support, and where Trusted Types does not help |
| [[Generic-XSS-Payloads]] | Raw payload reference: classic `<script>`, `<img onerror>`, `<svg onload>`, media-element and `<body onload>` variants, tag-splitting, attribute break-outs, cookie-exfiltration one-liners, and links to the PortSwigger cheat sheet and the payloadbox list |

## Practical Labs

> [!note] Hands-on labs
> Everything you need for a self-contained XSS range is inline in these notes.
>
> - **Reflected and filtered XSS.** Deploy `xss-1.php` … `xss-7.php` from [[XSS-Vulnerable-Code-Analysis]] into a local web root and work through them in order. Each file tightens the filter by one notch, so the point is not to find *a* payload but to explain why the previous defence failed.
> - **DOM XSS.** [[DOM-Based-Cross-Site-Scripting]] ships `dom-xss.php` and `dom-xss-2.php` with a stated challenge and mitigation section. Solve them by reading the JavaScript, not by spraying.
> - **Blind XSS.** Stand up the collector from [[XSSHunter-Express-Setup]], then plant callbacks in every field of your lab app that an "admin" view might render.
> - **CSP.** Serve the sample policy from [[Content-Security-Policy-Bypass]] over your reflected-XSS page and try to land a payload; then rebuild the policy using the design guidance in [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — nonce-based, no `unsafe-inline`, no wildcards — and observe what changes. Run it in report-only mode first and read the violation reports.
> - **Trusted Types.** Switch on `require-trusted-types-for 'script'` over the DOM XSS labs from [[DOM-Based-Cross-Site-Scripting]] and watch the sink throw. Then write a policy with [[Trusted-Types]], deliberately make it permissive, and confirm that a weak policy re-opens the sink it was supposed to guard.
>
> Four guided labs in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection cover this folder: [[Lab-DVWA-Reflected-XSS]] (three filter levels on a real DVWA container), [[Lab-DOM-XSS-Sink-Hunting]] (finding sinks in a real SPA bundle), [[Lab-CSP-Bypass-with-JSONP]] (an allow-listed CDN gadget defeating a policy) and [[Lab-Juice-Shop-XSS-and-CSP]] (both together on Juice Shop).

## Best Practices

- Fingerprint the context first with a harmless canary (`zqxj1234`), then view the raw response source to see exactly how it was encoded and where it landed.
- Escalate deliberately: canary → break-out proof (`"><b>x</b>`) → execution proof (`alert(document.domain)`). Stop at execution proof unless impact demonstration is in scope.
- Use `alert(document.domain)` rather than `alert(1)` — it tells the triager which origin executed, which matters when frames and sandboxes are involved.
- For DOM XSS, work from the JavaScript source. Search for sinks, then trace each backwards to `location`, `document.referrer`, `window.name`, `postMessage`, or storage.
- Test all three request locations — query string, body, and headers/cookies. `$_REQUEST`-style code in `xss-1.php` reads whichever arrives.
- Plant blind payloads broadly and record where each went, so you can attribute a callback and remove the payload afterwards.
- Read the `Content-Security-Policy` header before you conclude a page is not vulnerable — a blocked payload is not the same as an encoded one.
- Read the policy properly before calling it weak. Work out what `default-src` does and does not cover, whether a nonce or hash is in play, and whether `'strict-dynamic'` changes which host allow-lists still apply — [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] is the reference for that reading.
- If the target enforces Trusted Types, a string-to-sink payload will throw rather than execute. Check for `require-trusted-types-for` in the policy and look for an over-permissive policy or a `default` policy bridge rather than assuming the sink is unreachable.
- Treat file-upload endpoints as XSS surface: HTML, SVG, and misdetected content types served from the application origin execute in that origin.
- When you recommend a fix, name the encoding context. "Sanitise input" is not actionable; "HTML-attribute-encode this value, or bind it with `textContent` instead of `innerHTML`" is.

## Security Considerations

> [!warning] Your payload runs in someone else's browser
> A stored XSS payload executes for every visitor to that page, and a blind payload executes inside an employee's authenticated internal console. Both can reach systems and people outside your engagement scope. Test only against targets you own or are explicitly authorised to test, keep proofs of concept non-destructive, and remove stored payloads when you are done.

- Agree the blind-XSS collector domain and the data it will capture with the client in writing before planting anything, and purge captured payload data and screenshots after reporting.
- Avoid exfiltrating live session cookies as a matter of routine. If token theft must be demonstrated, capture one sample to your own collector and delete it.
- Keep a written inventory of every stored payload you plant, including the field and the record ID, and either clean up yourself or hand the list to the client.
- The payloads in [[Generic-XSS-Payloads]] and the collector configuration in [[XSSHunter-Express-Setup]] contain the original authoring lab's IP addresses, hostnames, and example credentials. Substitute your own — never fire callbacks at addresses you do not control, and never reuse the sample database or SMTP passwords.
- The durable defences, in order of effectiveness: use a framework that auto-escapes by default; encode on output for the specific context; use a maintained sanitiser such as DOMPurify **kept current — pinning an old release is not "using a sanitiser"; see the mXSS bypass chain in [[Cross-Site-Scripting(XSS)]] for four chained ways an outdated one was defeated between 3.1.0 and 3.1.2** when HTML really must be rendered; bind text with `textContent` instead of `innerHTML`; enforce [[Trusted-Types]] so the dangerous sinks reject plain strings outright; deploy a nonce- or hash-based CSP without `unsafe-inline` or `unsafe-eval` as described in [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]]; and set `HttpOnly` on session cookies so a successful XSS cannot read them directly.
- Blacklist filtering is not a defence. The graded PHP series in [[XSS-Vulnerable-Code-Analysis]] exists precisely to demonstrate that each added pattern is bypassed by the next variant.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload is visible on the page as literal text | Output is already HTML-encoded. Check the raw source for `&lt;`/`&gt;`; if the encoding is complete for the context, there is no finding here — move to another sink. |
| Payload reaches the page but does not execute | Wrong context. You may be inside an attribute, a `<textarea>`, a comment, or an existing `<script>` string. Craft a break-out for that specific context instead of retrying the same tag. |
| Console shows "Refused to execute inline script" | A CSP is blocking it. Read the policy properly first with [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]], then look for `unsafe-inline`, wildcards, `data:`, or an allowed host you can abuse — see [[Content-Security-Policy-Bypass]]. |
| Console shows a `TrustedHTML`/`TrustedScriptURL` assignment error | Trusted Types is enforced on that sink, so a plain string is rejected before it is parsed. Check the `trusted-types` directive for a permissive or `default` policy, and read [[Trusted-Types]] for where enforcement has gaps. |
| Policy looks restrictive but your script still loads from an allow-listed host | `'strict-dynamic'` may be present, which makes host expressions inert for scripts and delegates trust to already-trusted script instead. Re-read the policy against the fallback rules in [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] before drawing a conclusion. |
| Works in the HTTP response but not in the browser | Client-side sanitisation or framework escaping runs after delivery. Check whether the value passes through a sanitiser, and consider parser-mutation (mXSS) behaviour. |
| Filter strips `<script>` but you still see your other tags | The filter is a blacklist. Try case variation, tag splitting, event-handler attributes on benign tags (`<img onerror>`, `<svg onload>`, `<body onload>`), and encoded entity forms — the bypass series in [[XSS-Vulnerable-Code-Analysis]] walks these. |
| DOM XSS lab will not trigger | The source may be the fragment (`#`), which is never sent to the server, so a proxy will not show it. Reproduce in a real browser with DevTools and set a breakpoint on the sink. |
| Blind payload planted, no callback ever arrives | Either it never rendered, or the collector is unreachable. Verify the collector answers from the public internet with valid TLS, confirm DNS points at it, and allow days — blind XSS is asynchronous by nature. |
| XSSHunter-Express containers start but the panel is unreachable | Check that the configured `HOSTNAME` actually resolves to the host, that ports 80 and 443 are open for the Let's Encrypt challenge, and that `CONTROL_PANEL_ENABLED` is `true`; then read `docker-compose logs -f`. |
| Uploaded file does not execute as HTML | The server is serving it with a non-rendering content type or a `Content-Disposition: attachment` header, or from a separate origin. Check the response headers of the fetched file, not the upload response. |
| Payload executes for you but not for another user | You are looking at self-XSS — the input is stored per-session or entered by the victim themselves. Establish a delivery path before reporting, or the finding will be closed as informational. |

## References

- [PortSwigger Web Security Academy — Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting)
- [PortSwigger — XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet)
- [PortSwigger Web Security Academy — DOM-based vulnerabilities](https://portswigger.net/web-security/dom-based)
- [OWASP Cheat Sheet — Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [MDN Web Docs — Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy)
- [W3C — Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [MDN Web Docs — Trusted Types API](https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API)
- [W3C — Trusted Types specification](https://w3c.github.io/trusted-types/dist/spec/)
- [DOMPurify — HTML sanitiser](https://github.com/cure53/DOMPurify)
- [xsshunter-express](https://github.com/mandatoryprogrammer/xsshunter-express)
- [Mizu — Exploring the DOMPurify library: Bypasses and Fixes](https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes)
- [Psych0tr1a (PT Swarm) — Fuzzing for XSS via nested parsers condition](https://swarm.ptsecurity.com/fuzzing-for-xss-via-nested-parsers-condition/)

## Related Notes

- [[HTML-Injection-Vulnerability]] — the markup-only sibling class; HTML injection is frequently the foothold that escalates into XSS.
- [[Client-Side-Template-Injection]] — execution through a framework's expression compiler, after the server escaped the HTML correctly.
- [[Client-Side-Prototype-Pollution]] — reaches the same DOM sinks through an inherited property rather than an injection point.
- [[DOM-Clobbering]] — script-less markup that overwrites the globals a page's own JavaScript trusts.
- [[postMessage-Vulnerabilities]] — the cross-origin message channel as an XSS source and a cross-origin write primitive.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — XSS reads the anti-CSRF token from the DOM, defeating the primary CSRF defence.
- [[Cross-Origin-Resource-Sharing-(CORS)]] — a permissive CORS policy plus XSS on any trusted subdomain compounds into full cross-origin data theft.
- [[Same-Origin-Policy]] — the boundary XSS violates by executing inside the target origin.
- [[Cookie-Attributes]] — `HttpOnly` decides whether your executing script can read the session cookie.
- [[Session-Management/Session-Management|Session Management]] — session theft is the usual end goal of an XSS chain.
- [[Client-Side-Attacks/Readme|Client-Side Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Client-Side-Attacks/Readme|Client-Side Attacks]]
