# WSTG Client-Side Testing

Client-Side Testing is the WSTG category for vulnerabilities that execute or manifest inside the browser after a request has already returned — DOM manipulation, injected markup and styles, cross-origin messaging and storage, and framing and tab-hijack abuse. It follows WSTG-BUSL because these checks assume the server-side request handling already tested is sound, and instead ask what happens to a response once client-side JavaScript, not the server, is the thing processing untrusted data.

## Scope of this category

CLNT covers fourteen checks: DOM-based script execution, arbitrary JavaScript execution, HTML injection, client-side URL redirection, CSS injection, client-side resource manipulation, Cross-Origin Resource Sharing, legacy Flash-based cross-site scripting, clickjacking, WebSockets, web messaging, browser storage, cross-site script inclusion, and — new in WSTG v5.0-dev — reverse tabnabbing. One boundary is worth stating plainly, because it routinely confuses people and is one of the clearest single justifications for this module existing: WSTG-CLNT-01 is DOM-based XSS, where the vulnerable data flow never leaves the browser, while reflected and stored XSS — where the *server* echoes or persists the payload — are WSTG-INPV-01 and WSTG-INPV-02, tested elsewhere in this module. WSTG-CLNT-08 (Cross Site Flashing) is also worth flagging: its vault target is a deliberately short, historical-reference note rather than active tradecraft — Flash is end-of-life and effectively unreachable in any modern browser, so the note explains what the case was and when a tester might still meet it (archived estates, thick-client wrappers, leftover `crossdomain.xml` files) rather than walking through a live technique.

## Testing order

Start with the two cases that share a single vulnerable pattern: WSTG-CLNT-01 (DOM-based XSS) and WSTG-CLNT-02 (arbitrary JavaScript execution), both traced from the same dangerous-sink analysis and the highest-severity findings in this category — tested independently of the reflected and stored XSS surface already covered by WSTG-INPV-01 and WSTG-INPV-02, since the vulnerable data flow here never touches the server. WSTG-CLNT-03 (HTML injection) and WSTG-CLNT-05 (CSS injection) follow as the markup- and style-injection siblings, testing the same insertion points for a lower-severity but still real defacement or exfiltration primitive. WSTG-CLNT-04 (client-side redirect) and WSTG-CLNT-06 (client-side resource manipulation) test client-side data flows that alter navigation or the resources a page loads, rather than what it renders. WSTG-CLNT-07 (CORS) comes next, since a misconfigured policy widens the blast radius of anything already found. WSTG-CLNT-09 (clickjacking) and WSTG-CLNT-14⁵ (reverse tabnabbing) batch together as the framing and tab-hijack pair — one attacks the page you're viewing, the other the tab you left behind. WSTG-CLNT-10 (WebSockets) and WSTG-CLNT-11 (web messaging) are the cross-origin transport-channel pair, tested once the page's messaging surface is mapped. WSTG-CLNT-12 (browser storage) and WSTG-CLNT-13 (cross-site script inclusion) run last, since both depend on the isolation header posture (COOP/COEP/CORP) already characterised while testing WSTG-CONF-14⁵ in the configuration phase. WSTG-CLNT-08 (Cross Site Flashing) is noted separately and briefly, given its legacy status noted above.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-CLNT-01 | Testing for DOM-based Cross Site Scripting | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting\|DOM-Based Cross-Site Scripting]] |
| WSTG-CLNT-02 | Testing for JavaScript Execution | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting\|DOM-Based Cross-Site Scripting]] |
| WSTG-CLNT-03 | Testing for HTML Injection | [[Client-Side-Attacks/HTML-Injection-Vulnerability/HTML-Injection-Vulnerability\|HTML Injection Vulnerability]] |
| WSTG-CLNT-04 | Testing for Client-side URL Redirect | [[Client-Side-Attacks/Unvalidated-Redirects-and-Forwards/Unvalidated-Redirects\|Unvalidated Redirects]] |
| WSTG-CLNT-05 | Testing for CSS Injection | [[Client-Side-Attacks/CSS-Injection\|CSS Injection]] |
| WSTG-CLNT-06 | Testing for Client-side Resource Manipulation | [[Client-Side-Attacks/Client-Side-Resource-Manipulation\|Client-Side Resource Manipulation]] |
| WSTG-CLNT-07 | Testing Cross Origin Resource Sharing | [[Client-Side-Attacks/Cross-Origin-Resource-Sharing-(CORS)\|Cross-Origin Resource Sharing (CORS)]] |
| WSTG-CLNT-08 | Testing for Cross Site Flashing | [[Client-Side-Attacks/Cross-Site-Flashing\|Cross-Site Flashing]] — legacy/historical only, not active tradecraft, see below |
| WSTG-CLNT-09 | Testing for Clickjacking | [[Client-Side-Attacks/Clickjacking\|Clickjacking]] |
| WSTG-CLNT-10 | Testing WebSockets | [[Practical-Labs/Lab-WebSocket-Hijacking\|Lab: WebSocket Hijacking]] |
| WSTG-CLNT-11 | Testing Web Messaging | [[Client-Side-Attacks/postMessage-Vulnerabilities\|postMessage Vulnerabilities]] |
| WSTG-CLNT-12 | Testing Browser Storage | [[Crypto-and-Configuration/HTML5-Storage-Risks\|HTML5 Storage Risks]] |
| WSTG-CLNT-13 | Testing for Cross Site Script Inclusion | [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Cross-Origin-Isolation-Headers\|Cross-Origin Isolation Headers]] |
| WSTG-CLNT-14⁵ | Testing for Reverse Tabnabbing | [[Client-Side-Attacks/Reverse-Tabnabbing\|Reverse Tabnabbing]] |

## What "done" looks like

Every injection finding (DOM XSS, JavaScript execution, HTML, CSS) reproduced with the specific sink and the exact payload that reached it, not a general statement that user input is unsanitised. The CORS policy's actual `Access-Control-Allow-Origin`/`-Credentials` behaviour recorded against a crafted `Origin` header, not assumed from the presence of any CORS header at all. Clickjacking and reverse-tabnabbing findings backed by a working proof — a framed page or an opened tab that actually demonstrates the primitive, not a missing-header observation alone. WebSocket and web-messaging findings tied to the specific origin check (or its absence) that let an untrusted origin read or write. Browser-storage findings naming the exact item stored insecurely, not a generic claim that `localStorage` is used.

## Common false positives

- A missing `X-Frame-Options` header read as exploitable clickjacking without confirming the page actually frames and that the framed content is worth hijacking clicks on.
- `Access-Control-Allow-Origin: *` flagged as a defect on a genuinely public, unauthenticated API endpoint, where no credentialed data is at risk.
- Client-side input reflected into the DOM through a sink already known to auto-escape (most modern framework template bindings) treated as DOM XSS without confirming the specific sink used is unsafe.
- A `postMessage` handler that checks `event.origin` against a substring match assumed safe, when the check itself is bypassable with a crafted subdomain or path.
- Sensitive-looking data in `localStorage` flagged as a finding on its own, without confirming it is actually reachable by an attacker-controlled script (the storage mechanism is not the vulnerability; the missing origin isolation is).

## Evidence to capture

- The exact payload and sink for every injection finding (DOM XSS, JavaScript execution, HTML, CSS), captured as a reproducible request or DOM trace.
- The full CORS preflight and actual response headers for the crafted-origin request that demonstrated the misconfiguration.
- A screenshot or recording of the working clickjacking or reverse-tabnabbing proof, not just the missing header.
- The WebSocket handshake and the first messages exchanged across the origin boundary that should have been rejected.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all fourteen cases resolve to a vault target. One caveat worth restating here: WSTG-CLNT-08's target is a deliberately short, historical-reference note rather than full modern tradecraft, given Flash's end-of-life status — see the Scope section above and the target note itself for why that is a deliberate choice, not an oversight.

## References

OWASP WSTG v4.2 §4.11 [Client-Side Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting|DOM-Based Cross-Site Scripting]]
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Cross-Origin-Isolation-Headers|Cross-Origin Isolation Headers]]

## Navigation

Previous: [[WSTG-Business-Logic-Testing]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-API-Testing]]
