# Client-Side Security Review

A capstone that reviews everything one application trusts the browser to enforce — output encoding, Content Security Policy, cross-site request forgery defences, framing controls, prototype pollution and `postMessage` handling — and reports the whole client-side posture as one coherent picture.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host. Bind every
> container to `127.0.0.1` — these applications are deliberately vulnerable, and several ship with
> known-weak credentials. Payloads here execute script in a browser; use a throwaway browser profile
> with no logged-in sessions to anything you care about.

**Type:** Capstone · **Targets:** DVWA plus one JavaScript-heavy application · **Difficulty:** Advanced · **Time:** ~10–12 h · **OWASP:** A03:2021 Injection, A05:2021 Security Misconfiguration

## Overview

Server-side findings are about what the application does with your input. Client-side findings are about what the *browser* does with the application's output — and that makes them harder to assess, because the vulnerability, the exploit and the impact live in three different places. The injection point may be a query parameter; the sink may be a line of JavaScript in a bundle you have to un-minify; the impact may be an administrator's session in a browser you do not control.

Reviewing this area as a whole rather than bug by bug matters because client-side controls are **layered and interdependent**. An unencoded reflection is a high-severity finding if there is no Content Security Policy, a nuisance if there is a good one, and a high again if the policy contains one careless `'unsafe-inline'`. A missing `SameSite` attribute is only interesting if a state-changing endpoint also lacks a token. The review is where those interactions get resolved, and a report that assesses them separately will over-report some findings and under-report others.

### Threat model

Model the client side as four trust relationships the browser maintains on the application's behalf. Each has a control that enforces it, and each finding is a failure of one specific control.

| Trust relationship | The browser's assumption | The control that enforces it | What breaks when it fails |
| --- | --- | --- | --- |
| **Code identity** | Script running on this origin was authored by this origin. | Output encoding, then Content Security Policy as the backstop. | Attacker script runs with full access to the DOM, cookies not marked `HttpOnly`, and the application's API surface. |
| **Request intent** | A request carrying my cookies was one I meant to make. | Anti-CSRF tokens, `SameSite`, origin checks. | Attacker performs state changes as the victim, silently. |
| **Visual integrity** | What I click is what I see. | `X-Frame-Options`, CSP `frame-ancestors`. | Attacker overlays the real UI and harvests clicks — clickjacking. |
| **Cross-origin boundary** | Data and messages from other origins are untrusted until checked. | Same-Origin Policy, CORS configuration, `postMessage` origin validation. | Attacker reads cross-origin data or injects into the page via a message handler. |

The reason to write these four rows out first is that they give you a place to file every observation. "There is no `X-Frame-Options` header" is not a finding by itself; it is a failure of *visual integrity*, and it is a finding only if there is a state-changing UI action worth stealing a click for. Filing it under a trust relationship forces you to ask the follow-up question.

### The two hardest parts

- **Finding DOM sinks.** Reflected and stored XSS announce themselves. DOM-based XSS lives in a minified bundle and only fires under specific fragment or query conditions. Most of this capstone's difficulty is here.
- **Assessing CSP honestly.** A policy that exists is not a policy that works. You will need to read the directives, identify the weakest one, and state precisely whether it blocks the injection you found — not whether it is "good" in the abstract.

## Scope & Rules of Engagement

### Target selection

You need two targets because no single one exercises the whole surface.

- **DVWA** — for the classic server-rendered cases: reflected and stored XSS, and the CSRF inventory. Verified behaviour on this host, so it is your calibration target.
- **A JavaScript-heavy application** — OWASP Juice Shop is the usual choice for its single-page front end and REST back end, which is where DOM-based XSS, prototype pollution, `postMessage` handlers and CSP actually come into play.

> [!important] Verification boundary
> DVWA's behaviour below was **captured live on this host** and is quoted verbatim. Juice Shop was
> **not run here**. Every Juice Shop statement in this note is therefore **illustrative** — it
> describes what to look for and how to test it, not what your instance will return. Confirm every
> response against your own build before it goes anywhere near a report, because the project changes
> between releases. The same applies to any PortSwigger Web Security Academy lab referenced: those
> were not run here either, and their current behaviour should be taken from
> [PortSwigger's own lab pages](https://portswigger.net/web-security).

### Environment

```bash
# 8080 was already in use on the authoring host, so DVWA is bound to 8081.
# Check first — the container will start happily and simply be unreachable if the port is taken:
ss -ltnp | grep -E ':(8080|8081)\b' || echo "both free"

docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Browse `http://127.0.0.1:8081/setup.php`, click **Create / Reset Database**, log in as `admin` / `password`, set Security to **Low** on `/security.php`. Remember that every page needs the session cookie and that POST forms carry a `user_token` value you must scrape from the page HTML before submitting.

For the second target, bind it to loopback on a different port and run it in a browser profile created for this work only:

```bash
# A throwaway Chromium profile: no extensions, no saved sessions, nothing to lose.
chromium --user-data-dir=/tmp/clientside-review --no-first-run \
         --disable-extensions http://127.0.0.1:3000/ &
```

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | HTML and JavaScript served by the loopback targets; their response headers; their message handlers. |
| Out of scope | The browser itself, browser extensions, the host OS, anything not on `127.0.0.1`. |
| Permitted | Manual testing, browser developer tools, `mitmproxy` for header rewriting, `curl`, `httpie`, a local attacker-page server, `python3`. |
| Prohibited | Any payload that calls out to a third-party host. Blind-XSS collectors, external CSP report endpoints and remote script sources are all off limits — run a local listener instead. |
| Payload discipline | Use `alert(document.domain)` or `console.log`, never anything that persists, exfiltrates or defaces beyond the proof. |
| Attacker page | Serve exploit HTML from a second loopback port so that cross-origin behaviour is genuine rather than simulated. |
| Time box | 10–12 hours. |
| Reset point | `docker rm -f dvwa` plus a fresh `setup.php`; delete the throwaway browser profile between runs so cached state cannot fake a result. |

> [!note] Tooling
> Burp Suite is **not** installed on the authoring host, so nothing here depends on it — its DOM
> Invader and Repeater are the standard route for the DOM-sink work and are linked to
> [PortSwigger's documentation](https://portswigger.net/burp/documentation) rather than described
> from memory. `mitmproxy`, `curl`, `httpie` and the browser's own developer tools cover every test
> below. A one-line `python3 -m http.server` is your attacker origin.

## Methodology

Six passes. Do them in order — the CSP pass reinterprets the XSS pass, and the chaining pass reinterprets everything.

### Pass 1 — Output-encoding inventory (~2 h)

Map every place user input reaches the response, then classify each by *context*, because the context determines both the payload and the correct fix.

For each reflection record: the parameter, the sink context (HTML body, attribute value, `<script>` block, URL attribute, CSS, or an event handler), what encoding if any is applied, and whether the reflection persists.

DVWA at Security = Low gives you a clean calibration case. `GET /vulnerabilities/xss_r/?name=<script>alert(document.domain)</script>` reflects the parameter into the response body with **no encoding at all**:

```html
<pre>Hello <script>alert(document.domain)</script></pre>
```

That is the simplest possible case — HTML body context, zero encoding — and it is worth starting here specifically because everything else you find will be a partial version of it. Then raise the security level and re-test: what gets filtered at Medium and High tells you what the developer thought the fix was, and describing that gap is often more valuable in a report than the original finding.

Work systematically through the contexts using [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Cross-Site-Scripting(XSS)|Cross-Site Scripting (XSS)]] for the taxonomy and [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Generic-XSS-Payloads|Generic XSS Payloads]] for context-appropriate probes. Use a unique marker string rather than a payload for discovery — send `zqxj1` and grep the response — so that you find *every* reflection first and only then work out which are exploitable.

### Pass 2 — DOM sink analysis (~2–3 h)

Server-side reflection is only half the surface. Now find the sinks in JavaScript.

```bash
# Pull the bundles down and make them readable before you try to read them.
mkdir -p js && cd js
curl -sS http://127.0.0.1:3000/main.js -o main.min.js
npx js-beautify main.min.js -o main.js 2>/dev/null || python3 -c "print('beautify unavailable; use the browser Sources panel pretty-print')"
```

Then grep for the sink set:

```bash
grep -nE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|setTimeout\(|setInterval\(|new Function|location\s*=|location\.(href|hash|search)|\.src\s*=|jQuery\(|\$\(' js/main.js
```

For each hit, trace backwards to the source. The sources that matter are `location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` event data, and anything read from `localStorage`. A sink is only a finding when a source reaches it without sanitisation — that is exactly the source-to-sink discipline from [[Secure-Code-Review/Source-to-Sink-Taint-Tracing|Source-to-Sink Taint Tracing]], applied to client code.

Note that the fragment (`#...`) is never sent to the server, so a fragment-driven DOM XSS produces **no server-side log entry at all**. Say so in the detection section of your report; it changes what the defender needs to instrument.

Detail the technique from [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting|DOM-Based Cross-Site Scripting]], and check whether the application uses [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Trusted-Types|Trusted Types]], which converts most of this sink list into a runtime error rather than an injection.

### Pass 3 — Content Security Policy assessment (~2 h)

Read the policy directive by directive and produce a verdict, not an adjective.

```bash
# Capture the policy exactly as sent, including any report-only variant.
curl -sSI http://127.0.0.1:3000/ | grep -i 'content-security-policy'
```

Assess in this order:

1. **Is there a policy at all?** If not, record it against code identity and move on — every XSS you found is unmitigated.
2. **Is it enforcing or report-only?** `Content-Security-Policy-Report-Only` blocks nothing. This is a common and easily missed misreading.
3. **What is `script-src`?** Look for `'unsafe-inline'`, `'unsafe-eval'`, a wildcard host, a scheme source like `https:`, or a CDN that hosts user-uploadable content or a known JSONP endpoint. Any one of these can be enough.
4. **Is `object-src 'none'` set?** Without it, a plugin object can be a script-execution route.
5. **Is `base-uri` restricted?** Without it, an injected `<base>` tag can redirect every relative script URL to an attacker host.
6. **Does a nonce actually rotate?** Fetch the page twice and compare. A static nonce is equivalent to `'unsafe-inline'`.
7. **Is `frame-ancestors` present?** If so, it is the modern framing control and it supersedes `X-Frame-Options` in supporting browsers.

The OWASP Content Security Policy Cheat Sheet's recommended strict starter policy is:

```text
Content-Security-Policy: script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none';
```

Use that as your comparison baseline, and state in your report which directive the target is missing relative to it. `'strict-dynamic'`, per the same cheat sheet, tells the browser to trust scripts loaded by an already-trusted script without needing a nonce or hash on each one — which is why it pairs with nonces rather than replacing them.

Now go back to Pass 1 and **re-rate every XSS finding** against the policy you just read. This is the step people skip. Detail on bypass routes is in [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy-Bypass|Content Security Policy Bypass]].

### Pass 4 — Request-intent controls: CSRF, SameSite and CORS (~2 h)

Inventory every state-changing request, then check each against three controls in turn: does it carry an unguessable token, does the session cookie's `SameSite` value prevent cross-site sending, and does the server validate `Origin`?

DVWA gives you the instructive result here, and it is verified. The login form and the security-level form at `/security.php` both include a `user_token` hidden field. The password-change form at `/vulnerabilities/csrf/` at Security = Low includes **no `user_token` field at all**.

That contrast is the whole lesson. The application is not ignorant of CSRF — it implements the defence, correctly, on two forms and omits it on a third. So the finding is not "no CSRF protection"; it is "the CSRF token that this application already generates and validates elsewhere is not applied to the password-change endpoint," and the root cause is that the control is applied per-form rather than centrally in a request filter. That root-cause sentence is what stops the same bug shipping again next quarter.

Then check the adjacent controls: `SameSite` behaviour and its bypasses in [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/SameSite-Cookie-Bypass|SameSite Cookie Bypass]], JSON and content-type edge cases in [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-in-JSON-and-CORS-Contexts|CSRF in JSON and CORS Contexts]], and the CORS configuration itself:

```bash
# Does the server reflect an arbitrary Origin, and does it allow credentials with it?
curl -sSI -H 'Origin: http://evil.localhost' http://127.0.0.1:3000/api/user \
  | grep -iE 'access-control-allow-(origin|credentials)'
```

A reflected `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true` is a serious finding — it makes every authenticated endpoint readable cross-origin. `null` accepted as an origin is the same finding wearing a hat, because a sandboxed iframe can produce it.

### Pass 5 — Framing, prototype pollution and `postMessage` (~2 h)

**Framing.** Check `X-Frame-Options` and CSP `frame-ancestors`, then ask the follow-up question: is there a one-click state-changing action worth framing? Build a proof-of-concept overlay page served from your second loopback port and screenshot it. Technique in [[Client-Side-Attacks/Clickjacking|Clickjacking]].

**Prototype pollution.** Test whether a query string or JSON body can reach `Object.prototype`, then look for a gadget that turns that into script execution.

```text
GET /?__proto__[testprop]=zqxj1 HTTP/1.1
Host: 127.0.0.1:3000
```

Then in the console:

```javascript
// If this returns the marker, Object.prototype was polluted from the query string.
Object.prototype.testprop
```

Pollution alone is usually a medium finding; pollution plus a gadget that reaches a sink is a critical one. Hunt the gadget with [[Client-Side-Attacks/Prototype-Pollution/Prototype-Pollution-Gadgets|Prototype Pollution Gadgets]] and drill the full chain in [[Practical-Labs/Lab-Prototype-Pollution-to-XSS|Lab: Prototype Pollution to XSS]].

**`postMessage`.** Find the handlers and read their first three lines:

```bash
grep -nE "addEventListener\(\s*['\"]message['\"]|onmessage\s*=" js/main.js
```

For each handler ask two questions. Does it check `event.origin` against an allow-list — and is that check a strict comparison rather than `indexOf` or `startsWith`, which `https://good.com.evil.net` defeats? And does the data it receives reach a DOM sink? A handler that fails both is a cross-origin XSS with no server-side trace at all. See [[Client-Side-Attacks/postMessage-Vulnerabilities|postMessage Vulnerabilities]].

While you are here, check for DOM clobbering — HTML injection that does not execute script can still overwrite JavaScript variables through named elements ([[Client-Side-Attacks/DOM-Clobbering|DOM Clobbering]]) — and for open redirects, which are the amplifier that turns several of the above into something worth chaining ([[Client-Side-Attacks/Open-Redirect-Exploitation|Open Redirect Exploitation]]).

### Pass 6 — Chaining and final rating (~1–2 h)

Lay the whole client-side posture out and rate it as a system.

Typical chains worth checking for explicitly:

- **Self-XSS + CSRF.** A reflection that only fires on your own account becomes an attack on somebody else's the moment a state-changing endpoint has no token.
- **Open redirect + weak CSP.** A `script-src` that allows the application's own origin plus an open redirect on that origin can produce an attacker-controlled script URL that the policy accepts.
- **Prototype pollution + a sanitiser's options object.** Pollution that changes a sanitiser's configuration re-opens an XSS that was correctly fixed.
- **Missing `frame-ancestors` + a one-click action.** Clickjacking is only worth reporting when there is something worth clicking.
- **CORS reflection + a token in a JSON response.** Cross-origin read of an anti-CSRF token collapses the CSRF defence entirely.

Rate each finding after the chain is understood, not before.

## Deliverables

1. **Reflection and sink inventory** — a table of every input-to-output path found: parameter, sink context, encoding applied, persistence, exploitable yes/no, and if no, which control stopped it.
2. **CSP assessment** — the policy verbatim, a directive-by-directive verdict, the weakest link named, and a proposed replacement policy measured against the OWASP strict baseline.
3. **State-change control matrix** — every state-changing endpoint against three columns: anti-CSRF token, `SameSite`, `Origin` validation.
4. **Findings report** — one section per finding, using the template in [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], with severity rated *after* the CSP re-rating pass.
5. **Working proofs of concept** — self-contained HTML files served from your attacker origin, each with a comment stating exactly what it demonstrates and what it does not.
6. **Client-side posture summary** — one page for the client's front-end lead: the four trust relationships from the threat model, a verdict on each, and the three changes that would improve the posture most.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Reflection coverage** | Only obvious query parameters. | All parameters, headers, cookies and stored fields checked with a marker string. | DOM sinks traced through the bundle, including fragment-only paths. |
| **Context awareness** | One payload tried everywhere. | Payload chosen per sink context. | Report names the context and the correct encoding function for it. |
| **CSP assessment** | "CSP present" or "CSP missing". | Directives read; the weakest one named. | XSS severities re-rated against the policy, with the reasoning shown. |
| **CSRF analysis** | "No CSRF token." | Per-endpoint inventory across all three controls. | Root cause named — control applied per-form, not centrally. |
| **Proof of concept** | A screenshot of an alert box. | A self-contained page a reviewer can serve and run. | Demonstrates the impact, not just the execution, without causing damage. |
| **Chaining** | Findings rated in isolation. | At least one chain identified and rated as a unit. | Chain drives the posture summary and the remediation order. |
| **Honesty** | Illustrative output presented as captured. | Un-verified target behaviour labelled illustrative. | Reader told exactly which claims to confirm against their own instance, and how. |

## Extensions

- **Write the CSP the client should ship.** Take the target's real script inventory, produce a nonce-based `'strict-dynamic'` policy that permits exactly what the application needs, deploy it with `mitmproxy` header rewriting, and record what broke. Nothing teaches CSP faster than making a real application work under a strict one.
- **Instrument the defender's view.** Stand up a local CSP `report-uri` collector, trigger each of your findings, and record which produce a report and which are invisible. Fragment-driven DOM XSS producing nothing is the result worth writing up.
- **Add Trusted Types.** Enable `require-trusted-types-for 'script'` on the target and re-run Pass 2. Every sink that now throws is a sink Trusted Types would have closed at the source.
- **Attack the mobile view.** Re-run Passes 1 and 5 against the application's mobile or embedded-webview rendering, where framing controls and message handlers are frequently different and weaker.

## References

- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) — source of the strict starter policy quoted above.
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) — the per-context encoding rules Pass 1 depends on.
- [OWASP DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [MDN — Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) · [MDN — Window.postMessage()](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage) · [MDN — SameSite cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- [W3C Trusted Types](https://w3c.github.io/trusted-types/dist/spec/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security) — labs for each technique; not run on this host, so confirm behaviour there.
- [DVWA on GitHub](https://github.com/digininja/DVWA) — the calibration target's documentation.

## Related

- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the general engagement whose client-side phase this capstone replaces.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used for every result here.
- [[Practical-Labs/Lab-DVWA-Reflected-XSS|Lab: DVWA Reflected XSS]] — technique drill for the Pass 1 calibration case.
- [[Practical-Labs/Lab-DVWA-CSRF|Lab: DVWA CSRF]] — technique drill for the Pass 4 inventory.
- [[Practical-Labs/Lab-Juice-Shop-XSS-and-CSP|Lab: Juice Shop XSS and CSP]] — technique drill for Passes 2 and 3 on a modern front end.
- [[Practical-Labs/Lab-Prototype-Pollution-to-XSS|Lab: Prototype Pollution to XSS]] — technique drill for the Pass 5 pollution chain.
- [[Client-Side-Attacks/Readme|Client-Side Attacks]] — the module supplying every technique in this review.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — directive reference behind the Pass 3 assessment.
- [[Client-Side-Attacks/Cross-Origin-Resource-Sharing-(CORS)|Cross-Origin Resource Sharing (CORS)]] — the cross-origin boundary tested in Pass 4.
- [[Web-Application-Fundamentals/Same-Origin-Policy|Same-Origin Policy]] — the rule every control in the threat model is defending.
- [[Flashcards/Client-Side-Flashcards|Client-Side Flashcards]] — recall drills for the facts this review assumes.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.
