# Web Application Fundamentals

The course entry module: how HTTP works, how web applications are built and served, where user input enters them, and which methodology and standards frame the testing that follows.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Every technique later in this course — injection, access control bypass, deserialization, request smuggling — is ultimately a manipulation of an HTTP message travelling between a browser and a server. This module builds that base layer: the request/response model, headers, methods and status codes; the anatomy of a URL and its encodings; the difference between statically served files and content generated per-request; and the browser's Same-Origin Policy, which is the boundary that most client-side attacks exist to cross. It also covers the *shape* of the target — endpoints, routes, parameters, and the many channels through which a user's bytes reach server-side code.

Alongside the protocol material sits the engagement framing: a set of reading recommendations, a long ASVS-style verification checklist spanning authentication through supply chain, an OWASP orientation including the Top 10 categories, a note on what counts as informational-only versus a reportable finding, and a PII primer for handling sensitive data responsibly during an assessment.

Two structural caveats, stated plainly. **First, this folder carries three overlapping hub notes** — [[Web-Application-Fundamentals]] (a short curated index of this folder), [[Web-Application]] (a definitional note on what a web app is), and [[Web-Fundamentals]] (a long HTTP/HTML/CSS/JS/URL/proxy/encoding primer). They approach the same ground at different altitudes; prefer the long-form notes and treat the short ones as quick-reference cards. The two near-duplicate HTTP notes that used to sit here have been consolidated into the single long-form [[HTTP-(HyperText-Transfer-Protocol)]]. **Second**, some notes are still link-dumps rather than prose: [[Endpoint]] is a set of wordlist URLs and discovery commands, and [[Parameter]] is a set of untitled candidate-parameter lists under empty headings.

The single most important note here is [[Web-Application-Penetration-Test]] — a ~400-line master index that maps the entire course by sub-topic (SQLi, XSS, authentication, access control, sessions, JWT, file inclusion, tooling, and more). Treat it as the deep topic index for the whole vault's web material; this Readme is the front door, that note is the atlas.

You should already be comfortable with a browser's developer tools, basic Linux command-line use, and reading raw HTTP in an intercepting proxy. No exploitation experience is assumed.

## Learning Objectives

By the end of this module you will be able to:

- Read and construct raw HTTP requests and responses, and explain the role of each method, status-code class, and common header.
- Explain the Same-Origin Policy as a (scheme, host, port) tuple, state precisely what it blocks versus permits, and name the mechanisms that relax it.
- Distinguish statically served files from server-generated content, and legacy monolithic apps from modern SPA/API architectures, and predict how each shifts the attack surface.
- Enumerate an application's endpoints, routes, and parameters, and identify every channel through which user input reaches server-side code.
- Frame an engagement using an OWASP-aligned checklist and a defensible line between informational and reportable findings, and know that the WSTG testing methodology itself is taught in [[Methodology/Readme|2. Methodology]].
- Stand up small local labs (a Flask REST API, a Node static/dynamic server, a legacy-versus-modern pair) and observe protocol behaviour first-hand.

## Topics Covered

This module contains **26 notes**.

| Note | Topic |
| --- | --- |
| [[Web-Application-Penetration-Test]] | **Deep topic index** — master map of contents for the whole course, grouped by sub-topic (fundamentals, recon, Burp tooling, SQLi, XSS, auth, access control, sessions, JWT, file inclusion and more); start here to navigate. |
| **HTTP & the protocol layer** | |
| [[HTTP-(HyperText-Transfer-Protocol)]] | Long-form protocol reference: request lifecycle, request/response structure, methods, status codes, request and response headers, cookies and sessions, HTTPS, versions, content types, HTTP authentication, security headers, common protocol security issues, and HTTP's role in pentesting. |
| [[HTTP-2-Protocol-Fundamentals]] | HTTP/2's binary framing layer: the frame header format, frame types, streams and multiplexing, HPACK header compression and pseudo-headers, the structural (not text-parsed) message-length rules, flow control, and the deprecated `h2c` Upgrade bootstrap versus the current "prior knowledge" mechanism — the substrate assumed by [[HTTP-2-Desync-Attacks]]. |
| [[Web-Fundamentals]] | Broad primer beyond HTTP alone: HTTP and HTML version history, HTML/CSS/JavaScript basics, URL anatomy and schemes, query strings and fragments, a worked request–response cycle, proxies, URL and Base64 encoding, and `robots.txt`. |
| [[HTTP-Methods-API-Endpoint-vs-Server-Level]] | How the same verb behaves differently at the API/application layer versus the web-server layer, with `405 Method Not Allowed` / `Allow` response reading. |
| [[Same-Origin-Policy]] | The browser's core boundary: the origin tuple, what SOP restricts (cross-origin DOM/response/storage reads) versus permits (cross-origin sends), its relationship to CORS, CSP, `postMessage` and cookies, plus weakening surfaces such as origin reflection, JSONP, `document.domain`, and unvalidated message handlers. |
| **Application architecture & content** | |
| [[Web-Application]] | What constitutes a web application: browser-based access, server-side processing, the browser → app server → database tier model, common front/back-end and database technologies, and website-versus-web-app contrast. |
| [[Web-Application-Fundamentals]] | Short curated index of this folder, grouping its notes into core references, HTTP methods, static-versus-dynamic content, and modern-versus-legacy apps. Overlaps with this Readme. |
| [[Static-Files-and-Dynamic-Files-on-the-Server]] | How a server distinguishes files it returns verbatim from content generated at runtime, with request-flow diagrams and per-type examples. |
| [[Static-Websites-vs-Dynamic-Websites]] | Comparison of the two site models across content generation, database use, performance, complexity, security surface, hosting cost, scalability, and interactivity. |
| [[Modern-Web-Applications-vs-Legacy-Web-Applications]] | Architecture comparison — microservices/serverless versus monoliths, SPA front-ends versus server-side rendering, REST/GraphQL/WebSockets versus classic form posts, token versus session authentication, and containerised versus manual deployment. |
| **Entry points, endpoints & parameters** | |
| [[Identify-Application-Entry-Points]] | Short pointer note on mapping injection and entry points through request/response analysis, referencing the OWASP WSTG information-gathering section and attack-surface tooling. |
| [[Endpoint]] | Working notes for endpoint discovery: crawler and directory-brute-force invocations plus a set of wordlist sources. Link-dump rather than prose. |
| [[Web-Application-Endpoints]] | Endpoint taxonomy — API, UI/page, static-resource, authentication/session, and special-function routes — why each is attack surface, and how to discover them via crawling, dev tools, content discovery, and JavaScript analysis. |
| [[Parameter]] | Candidate parameter-name lists grouped by the vulnerability class they commonly gate (RCE, SQLi, LFI, open redirect, SSRF, XSS). Currently raw lists under empty headings. |
| [[Methods-of-Giving-Input-in-Web-Applications]] | The channels user input arrives on — query strings, form bodies, `Referer` and other request headers, `User-Agent`, cookies, `X-Forwarded-*` proxy headers, and upload filenames — each with a concrete injected-payload example. |
| **Methodology, standards & reporting** | |
| [[Recommended-Reading]] | Reading and process orientation for web pentesting: recommended books covering technique, lab-driven campaigns, and end-to-end process, plus a pointer to hands-on academy practice. |
| [[Web-Application-Fundamentals/Checklist|Checklist]] | Long verification checklist organised by domain — authentication, session management, access control, anti-automation, cryptography and storage, security headers, injection prevention, input validation, business logic, client-side, cloud/infrastructure, error handling and logging, supply chain, and external testing. |
| [[OWASP–Open-Worldwide-Application-Security-Project]] | What OWASP is and produces (Top 10, ASVS, ZAP, Cheat Sheets, SAMM, Mobile Top 10), and a walkthrough of the 2021 Top 10 risk categories with examples. |
| [[Web-Applications-Attacks-and-Bypasses]] | Cheat-sheet survey of the attack families ahead: authentication and session bypasses, input-validation attacks, WAF evasion, CSRF protection bypasses, security-header and clickjacking issues, misconfiguration exploits, SSRF and blind SQLi, and the corresponding defences. |
| [[Informational-Only-Issues]] | What is typically non-reportable without demonstrated exploitability — missing headers and cookie flags, version and banner disclosure, unauthenticated/logout CSRF, self-XSS, raw scanner output — and where policy can make them reportable. |
| [[Personally-Identifiable-Information-(PII)]] | Direct, indirect and sensitive PII, the risks of exposure, the regulatory frames that govern it (GDPR, CCPA, HIPAA, PCI-DSS), and handling best practices. |
| [[Sandbox-in-Web-Application-Security]] | Isolation as a control: browser, OS-level, application-level and online analysis sandboxes, and why sandbox escape is a high-impact finding. |
| **Labs** | |
| [[API-HTTP-Methods-Lab]] | Build a small Flask REST API and exercise GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS against it to see how each verb and its responses behave. |
| [[Understanding-Static-Files-and-Dynamic-Files-on-a-Server-Lab]] | Stand up a Node.js server that serves both static files and generated content, then observe the difference in delivery from the client side. |
| [[Modern-Web-Applications-vs-Legacy-Web-Applications-Lab]] | Two-VM lab running a legacy PHP/HTML app and a modern Express-API/SPA side by side; compare request patterns, traffic volume, and page-load behaviour through a browser and proxy. |

## Practical Labs

> [!note] Hands-on labs
> Work the three labs in this folder in order — [[API-HTTP-Methods-Lab]], then [[Understanding-Static-Files-and-Dynamic-Files-on-a-Server-Lab]], then [[Modern-Web-Applications-vs-Legacy-Web-Applications-Lab]] — each against a local VM or container you control, with an intercepting proxy in the loop so every request is visible. Supplement with a deliberately vulnerable application (DVWA, Mutillidae, Juice Shop) or a free web-security academy for SOP and CORS behaviour, which is easier to feel than to read. This module has no lab of its own in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection — its three in-folder labs above are the practical core, and every technique lab in that collection assumes the HTTP and architecture material taught here.

## Best Practices

- Read the raw request and response, not the rendered page — the browser hides headers, redirects, and status codes that decide how a target behaves.
- Proxy everything from the first minute of an engagement; a complete site map built passively while browsing is worth more than any later crawl.
- Map input channels systematically using [[Methods-of-Giving-Input-in-Web-Applications]] as a coverage list — headers, cookies and filenames are missed far more often than form fields.
- Fingerprint the architecture before choosing techniques: a static site, a server-rendered monolith and an API-backed SPA have almost disjoint attack surfaces.
- Confirm which verbs an endpoint accepts (`OPTIONS`, and the `Allow` header on a `405`) before concluding a route is read-only.
- Take notes per endpoint as you go — URL, verbs, parameters, auth state, observed behaviour — so findings can be reproduced and written up without re-testing.
- Encode and decode deliberately: know whether you are looking at URL encoding, Base64, or double encoding before deciding a filter blocked you.

## Security Considerations

> [!warning] Test only what you are authorised to test
> Everything in this module is written for authorised assessment and defensive engineering. Scanning, fuzzing, or enumerating endpoints on systems you do not own or have explicit written permission to test is unlawful in most jurisdictions, regardless of intent or of how "passive" the activity feels. Keep the scope document open beside the proxy.

- Fundamentals are also defensive knowledge: the same SOP, header and content-type understanding that finds bypasses is what lets you configure CORS, CSP and cookies correctly.
- Handle any PII encountered during testing per [[Personally-Identifiable-Information-(PII)]] — collect the minimum needed to prove impact, redact it in reports, and destroy working copies afterwards.
- Do not pad a report with the items in [[Informational-Only-Issues]]; without demonstrated exploitability they dilute genuine findings and erode client trust.
- Run untrusted payloads, samples and third-party tooling inside a sandbox or disposable VM, not on your working host.
- Discovery activity is noisy and can be destructive — brute-forcing paths or replaying `DELETE` against a live API can damage data; agree rate limits and dangerous-verb rules in advance.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| A wikilink from a note in this folder resolves nowhere | Many notes link forward to topics living in sibling module folders that are still being populated; check the target module folder before assuming the link is broken. |
| Browser dev tools show no traffic for an action | The page is a SPA making background API calls, or the response came from cache or a service worker — disable cache, filter on XHR/Fetch, and confirm in the proxy rather than the browser. |
| A request works in the browser but fails when replayed | Session cookie, CSRF token, `Origin`/`Referer` check, or a bound `User-Agent` was not carried over; replay from the proxy's history entry rather than hand-typing the request. |
| Cross-origin JavaScript fails with a CORS error while the same URL loads fine in a tab | SOP blocks the scripted *read*, not the send — the request reached the server. Re-read [[Same-Origin-Policy]] and inspect `Access-Control-Allow-*` on the response. |
| Lab VMs cannot reach each other | Host-only/NAT networking mismatch or a host firewall; the lab notes' IP addresses are illustrative — substitute your own and verify with a simple connectivity check first. |
| Content discovery returns thousands of identical-length hits | The application returns a soft `200` for missing paths; filter by response length or body signature instead of status code alone. |

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top Ten](https://owasp.org/www-project-top-ten/)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [MDN Web Docs — HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP)
- [MDN Web Docs — Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)

## Related Notes

- [[Web-Application-Penetration-Test]] — the deep topic index that maps every technique folder in this course.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — the verification checklist to run an engagement against once the fundamentals are in place.
- [[Same-Origin-Policy]] — the browser boundary that underpins the client-side attack chapters.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Home:** [[Readme|Course Home]]
- **Next:** [[Methodology/Readme|2. Methodology]]
