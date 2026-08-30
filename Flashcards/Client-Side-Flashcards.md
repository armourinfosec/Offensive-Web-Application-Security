# Flashcards — Client-Side Security

Recall drills for the browser half of the attack surface — cross-site scripting types and sinks, Content Security Policy directives and their bypasses, cross-site request forgery and SameSite cookies, clickjacking, prototype pollution, DOM clobbering, and cross-site leaks — as single-line cards for the Obsidian spaced-repetition plugin.

Cookie and CORS behaviour below follows the MDN reference; CSP behaviour follows the W3C specification, both cited in [[Flashcards/Readme|the Flashcards Readme]].

## Cross-site scripting — types and sinks

Distinguish reflected, stored and DOM-based XSS in one line each.::Reflected returns the payload in the immediate response, stored persists it server-side and serves it to other users later, and DOM-based never involves the server response body at all — client JavaScript writes attacker-controlled data into a sink.
DVWA fact — what does DVWA return for `GET /vulnerabilities/xss_r/?name=<script>alert(document.domain)</script>` at Security Low?::The script tag is reflected completely unencoded inside a `pre` element, so the browser parses and executes it.
Why is `alert(document.domain)` the preferred proof-of-concept over `alert(1)`?::It shows which origin the script executes in, which is the fact that determines impact — `alert(1)` proves execution but not the security boundary crossed.
Name the classic DOM XSS sources.::`location`, `location.search`, `location.hash`, `document.URL`, `document.referrer`, `window.name`, and `postMessage` event data.
Name the classic DOM XSS sinks.::`innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout` with a string, `Function`, `element.setAttribute` on an event or URL attribute, and `location` assignment.
Why does server-side output encoding not fix DOM-based XSS?::The payload never has to appear in the server's response — the sink is reached entirely inside the browser, often from the fragment, which is never sent to the server.
Which encoding is correct for user data placed inside an HTML attribute value?::HTML-attribute encoding with the attribute quoted, because unquoted attributes can be escaped with a space alone.
Which encoding is correct for user data placed inside a JavaScript string literal?::JavaScript string encoding with the forward slash escaped as well, so that a closing script tag inside the value cannot terminate the block.
What makes a URL context uniquely dangerous for reflected data?::A value beginning with a `javascript:` or `data:` scheme executes on navigation, so the URL scheme must be validated against an allow-list rather than merely encoded.
Why does the fragment after a hash character never reach the server?::Browsers strip the fragment before sending the request, so fragment-driven DOM XSS is invisible in server logs and in a proxy's request history.
What is mutation XSS (mXSS)?::A payload that is harmless when a sanitiser parses it but becomes dangerous after the browser re-serialises and re-parses the DOM, so the sanitised string and the parsed DOM disagree.
Which client-side defence removes whole classes of DOM XSS by design?::Trusted Types, which forbids assigning a plain string to a dangerous sink unless it has passed a registered policy.

## Content Security Policy

Which CSP directive is the fallback for fetch directives that are not specified?::`default-src`.
Which CSP directive replaces the X-Frame-Options header?::`frame-ancestors`, which unlike X-Frame-Options accepts a list of permitted framing origins.
Which two CSP directives does Google's CSP Evaluator insist on beyond script-src?::`object-src 'none'` and `base-uri 'none'`, because plugin content and a rewritten base URI both defeat a script allow-list.
What does a CSP nonce do?::Marks specific inline scripts as author-intended for that one response, so only scripts carrying the matching random value execute.
What happens to `'unsafe-inline'` when a nonce or hash is also present in script-src?::Supporting browsers ignore `'unsafe-inline'` entirely, which is how a policy stays backward compatible with old browsers without weakening modern ones.
What does `'strict-dynamic'` change?::Host and scheme allow-lists in that directive are ignored, and trust propagates instead from an already-trusted script to the scripts it loads.
Why does a JSONP endpoint on an allow-listed host break a CSP?::The endpoint reflects an attacker-chosen callback name into executable JavaScript served from a host the policy already trusts.
Why must a CSP nonce be regenerated per response?::A reusable nonce can be read from a cached or otherwise obtained page and pasted into an injected script, which makes the nonce equivalent to `'unsafe-inline'`.
Which CSP header enforces nothing but still reports?::`Content-Security-Policy-Report-Only`, which is the correct way to trial a policy before enforcing it.
What is the practical limit of CSP as an XSS defence?::It is a second line of defence that reduces exploitability, not a fix — the injection itself is still present and can still be used for content injection, phishing and data exfiltration.
Which directive restricts where forms may submit, and why does it matter?::`form-action` — without it, an injected form can post captured credentials to an attacker's origin even under a strict script policy.

## CSRF and SameSite

State the three conditions a CSRF attack requires.::A state-changing action, a session handled entirely by automatically-sent credentials such as cookies, and request parameters the attacker can predict.
DVWA fact — what does the password-change form at Security Low reveal about DVWA's CSRF posture?::That form carries no `user_token` field at all, while the login and security forms on the same application do — the same codebase is protected in some places and not others.
What is the synchroniser token pattern?::A per-session, unpredictable token is embedded in each state-changing form and verified server-side against the session, so a cross-origin request cannot supply it.
Why is a token in a cookie alone not a CSRF defence?::The browser sends the cookie automatically on the cross-site request too, so it must also be echoed in a header or body field the attacker cannot set.
What does `SameSite=Strict` do?::Sends the cookie only for requests originating from the same site that set it, including top-level navigations from elsewhere, which can log the user out when they follow an inbound link.
What does `SameSite=Lax` do?::Sends the cookie same-site, plus on cross-site requests that are both a top-level navigation and a safe method, which excludes fetch, subresource loads, iframe navigation, POST, PUT and DELETE.
What extra requirement does `SameSite=None` carry?::The `Secure` attribute must also be set, or the cookie is rejected.
What is the "Lax-by-default" two-minute exception?::When Lax is applied as a browser default rather than explicitly, cookies are still sent on cross-site POST if the cookie was set no more than two minutes earlier.
Why is SameSite a mitigation rather than a CSRF fix?::It is browser-dependent, it does not cover same-site sibling subdomains, and a GET endpoint that changes state remains reachable under Lax.
Which request header pair lets a server reject cross-site requests server-side?::Fetch Metadata headers — chiefly `Sec-Fetch-Site`, with `Sec-Fetch-Mode` and `Sec-Fetch-Dest` refining the decision.

## Clickjacking and framing

Define clickjacking.::The target page is framed transparently over attacker-controlled bait, so the victim's click lands on a control in the real, authenticated application.
Which two headers defend against framing, and which is current?::`X-Frame-Options` with `DENY` or `SAMEORIGIN` is the legacy control, and CSP `frame-ancestors` is the current one — the obsolete `ALLOW-FROM` value never worked reliably.
Why can JavaScript frame-busting be defeated?::The framing page can apply the `sandbox` attribute without `allow-top-navigation`, which blocks the busting script's attempt to escape.
What makes X-Frame-Options in a meta tag useless?::It is only honoured as an HTTP response header; browsers ignore it when delivered in a meta element.

## Prototype pollution, DOM clobbering and XS-leaks

What is the exact CWE name for prototype pollution?::CWE-1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')".
Which two property names are the usual prototype pollution vectors?::`__proto__` and `constructor.prototype`.
Why is prototype pollution only half an exploit?::Polluting the prototype changes defaults everywhere, but impact requires a gadget — code that later reads an unset property and uses it in a sink such as an HTML sink, a URL, or a child-process argument.
Name three defences against prototype pollution.::Create option objects with a null prototype, freeze `Object.prototype`, and reject the dangerous keys during input parsing — Node also offers a runtime flag that disables the `__proto__` accessor.
What is DOM clobbering?::Named HTML elements become properties on `document` and `window`, so injected markup with a chosen `id` or `name` can overwrite a variable a script expected to be undefined or trusted.
When is DOM clobbering the attack of choice?::When markup injection is possible but script execution is blocked, for example under a strict CSP that still allows arbitrary HTML.
What is an XS-Leak?::A cross-site attack that infers information about a victim's state on another origin from an observable side effect, without ever reading the cross-origin response.
Name three XS-Leak oracles.::Frame counting via `window.length`, load-versus-error events on embedded resources, and timing differences in cross-origin requests.
Which three response headers form the isolation defence against XS-Leaks?::`Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, and `Cross-Origin-Resource-Policy`.
