# PortSwigger Academy Coverage Map

Every topic in the PortSwigger Web Security Academy topic tree, mapped to the notes in this course, with an honest rating for each — including the four topics this course does not cover at all.

> [!info] Module note
> Part of **[[Exam-Preparation/Readme|Exam Preparation]]** in the [[Readme|Advanced Web Application Security Testing]] course.

---

## What this map is, and what it is not

The Web Security Academy is **not a certification** and publishes **no exam objectives**. What it does publish — and what makes it the most useful anchor in this folder — is a **complete, public, enumerable topic tree** with a stated lab count per topic. That tree is a genuine syllabus in everything but name: PortSwigger's own certification preparation guidance points candidates straight at it rather than at a separate objective list.

So this map is a **topic-tree coverage map**. The left column is PortSwigger's taxonomy, copied as published. The right columns are this vault. Nothing here is an exam blueprint, because no exam blueprint exists.

> [!warning] Verify the tree yourself before planning around it
> PortSwigger adds topics and labs continuously — **Web LLM attacks**, **web cache deception** and **NoSQL injection** are all comparatively recent additions. The tree below was read from [portswigger.net/web-security/all-topics](https://portswigger.net/web-security/all-topics) on **2026-08-20**. If your count differs from the counts here, yours is newer and yours wins.

---

## Verified facts about the Academy

| Fact | Value | Where it comes from |
| --- | --- | --- |
| Cost | "100% free" | Academy landing page |
| Topic groups | Three — **Server-side topics**, **Client-side topics**, **Advanced topics** | *All topics* page |
| Topics listed | **31** | *All topics* page, read 2026-08-20 |
| Labs listed | **272** across those 31 topics | Sum of the per-topic counts on the same page |
| Lab difficulty bands | **Apprentice**, **Practitioner**, **Expert** | Used throughout the Academy and in the BSCP preparation guidance |
| Relationship to BSCP | The Academy is the stated preparation route; PortSwigger's own guidance says you "should be comfortably able to complete all of the labs within the Web Security Academy labeled 'Practitioner' or lower" | BSCP *Frequently asked questions* |

The largest single topics by lab count are **Cross-site scripting (30)**, **HTTP request smuggling (22)** and **SQL injection (18)** — a useful signal of where PortSwigger thinks depth lives, and where this course invests most heavily too.

---

## How the ratings work

| Rating | Meaning |
| --- | --- |
| ✅ **Full** | This course has dedicated notes covering the topic at, or beyond, the depth the Academy's practitioner-level labs demand. You can revise the topic entirely from this vault. |
| 🟡 **Partial** | The topic is covered, but thinly, indirectly, or only inside a note about something else. Read the note, then work the Academy labs — they will teach you more than the note does. |
| ❌ **Gap** | This course does not cover the topic. Where the material exists elsewhere in the vault, that is named. Where it does not, the Academy is your only source here. |

A rating grades **the note**, never you. You are covered on a topic when you have solved its practitioner labs without opening the solution — that is the standard the exam guidance sets, and it is the only one worth using.

---

## Server-side topics

| Academy topic | Labs | Rating | Where to revise in this course |
| --- | --- | --- | --- |
| SQL injection | 18 | ✅ | [[Injection/SQL-Injection/Readme\|SQL Injection]] — the largest sub-module in the course: error-based, [[Injection/SQL-Injection/Blind-Injection/Readme\|blind]] (boolean and time), [[Injection/SQL-Injection/Out-of-Band-SQL-Injection-(OOB-SQLi)\|out-of-band]], [[Injection/SQL-Injection/Second-Order-SQL-Injection\|second-order]], [[Injection/SQL-Injection/Using-information_schema-for-SQL-Injection\|information_schema enumeration]] |
| Authentication | 14 | ✅ | [[Authentication-Testing/Readme\|Authentication Testing]] — 26 notes, several named after the Academy's own labs: [[Authentication-Testing/Username-Enumeration-via-Response-Timing\|username enumeration via response timing]], [[Authentication-Testing/2FA-broken-logic\|2FA broken logic]], [[Authentication-Testing/Password-Reset-Poisoning\|password reset poisoning]] |
| Path traversal | 6 | 🟡 | Traversal lives inside [[File-Handling/File-Inclusion-Vulnerability/Readme\|File Inclusion Vulnerability]] and is **PHP-centric**. [[File-Handling/File-Inclusion-Vulnerability/Null-Byte-Injection\|Null-byte injection]] and [[File-Handling/File-Inclusion-Vulnerability/PHP-Wrappers-for-Local-File-Inclusion-Exploitation\|PHP wrappers]] cover the filter-bypass tricks, but there is no stack-agnostic traversal note |
| Command injection | 5 | ✅ | [[Injection/OS-Command-Injection/Readme\|OS Command Injection]], including [[Injection/OS-Command-Injection/Blind-OS-Command-Injection-Example\|blind command injection]]; practised for real in [[Practical-Labs/Lab-DVWA-Command-Injection\|Lab: DVWA Command Injection]] |
| Business logic vulnerabilities | 11 | ✅ | [[Business-Logic-and-Race-Conditions/Business-Logic-Flaw-Taxonomy\|Business Logic Flaw Taxonomy]] and [[Access-Control-Testing/Business-Logic-Vulnerabilities\|Business Logic Vulnerabilities]] |
| Information disclosure | 5 | 🟡 | **No dedicated note.** Nearest material: [[Web-Application-Fundamentals/Informational-Only-Issues\|Informational-Only Issues]] (short), [[Recon-and-Mapping/Analyzing-JavaScript-Files\|Analyzing JavaScript Files]], [[Secure-Code-Review/Git-History-Secret-Mining\|Git History Secret Mining]] |
| Access control | 13 | ✅ | [[Access-Control-Testing/Readme\|Access Control Testing]] — 16 notes that track the Academy's lab list closely, plus [[Access-Control-Testing/Autorize-Burp-Suite-extension\|Autorize]] for systematic matrix testing |
| File upload vulnerabilities | 7 | ✅ | [[File-Handling/File-Upload-Vulnerabilities/Readme\|File Upload Vulnerabilities]] — [[File-Handling/File-Upload-Vulnerabilities/Upload-Filter-Bypass\|filter bypass]], [[File-Handling/File-Upload-Vulnerabilities/Server-Config-File-Upload\|server-config upload]], [[File-Handling/File-Upload-Vulnerabilities/Polyglot-Files\|polyglots]] |
| Race conditions | 6 | ✅ | [[Business-Logic-and-Race-Conditions/Race-Conditions/Readme\|Race Conditions]] — TOCTOU, [[Business-Logic-and-Race-Conditions/Race-Conditions/Limit-Overrun-Races\|limit-overrun]] and the [[Business-Logic-and-Race-Conditions/Race-Conditions/Single-Packet-Attack\|single-packet attack]] |
| Server-side request forgery (SSRF) | 7 | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Readme\|Server-Side Request Forgery]] — [[Server-Side-Attacks/Server-Side-Request-Forgery/Blind-SSRF\|blind SSRF]], [[Server-Side-Attacks/Server-Side-Request-Forgery/SSRF-Filter-Bypass\|filter bypass]], [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Routing-Based-SSRF\|routing-based SSRF]] |
| XXE injection | 9 | ✅ | [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme\|XML External Entity (XXE) Injection]] — six of its notes are written directly against named Academy labs |
| NoSQL injection | 4 | ✅ | [[Injection/NoSQL-Injection-in-Web-Applications\|NoSQL Injection in Web Applications]] — one long note covering both operator and syntax injection |
| API testing | 5 | 🟡 | This course treats APIs as one attack surface among many. The depth is in a **sibling course**: [[API-Security-and-Advanced-API-Exploitation/Readme\|API Security & Advanced API Exploitation]], especially [[API-Security-and-Advanced-API-Exploitation/API-Reconnaissance-and-Discovery/Readme\|API Reconnaissance and Discovery]] |
| Web cache deception | 5 | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Deception\|Web Cache Deception]] — path confusion, delimiter discrepancies, safe testing |

**Server-side score: 11 ✅ · 3 🟡 · 0 ❌.**

---

## Client-side topics

| Academy topic | Labs | Rating | Where to revise in this course |
| --- | --- | --- | --- |
| Cross-site scripting (XSS) | 30 | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Readme\|Cross-Site Scripting (XSS)]] — reflected, stored, [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting\|DOM-based]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Blind-XSS\|blind]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy-Bypass\|CSP bypass]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Trusted-Types\|Trusted Types]] |
| Cross-site request forgery (CSRF) | 12 | ✅ | [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/Readme\|Cross-Site Request Forgery]] — [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-Token-Flaws\|token flaws]], [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/SameSite-Cookie-Bypass\|SameSite bypass]], [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-in-JSON-and-CORS-Contexts\|JSON and CORS contexts]] |
| Cross-origin resource sharing (CORS) | 3 | 🟡 | [[Client-Side-Attacks/Cross-Origin-Resource-Sharing-(CORS)\|CORS]] is a single short note. It explains the model but carries little exploitation detail — the Academy's three labs will teach you more |
| Clickjacking | 5 | ✅ | [[Client-Side-Attacks/Clickjacking\|Clickjacking]] — a long note covering frame busting, `X-Frame-Options`, `frame-ancestors` and multi-step prefilled forms |
| DOM-based vulnerabilities | 7 | ✅ | Spread across [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting\|DOM-Based XSS]], [[Client-Side-Attacks/DOM-Clobbering\|DOM Clobbering]], [[Client-Side-Attacks/Client-Side-Path-Traversal\|Client-Side Path Traversal]], [[Client-Side-Attacks/postMessage-Vulnerabilities\|postMessage Vulnerabilities]] and [[Client-Side-Attacks/XS-Leaks\|XS-Leaks]] |
| WebSockets | 3 | ✅ | Covered, but not where you would look first. WebSockets in APIs carries the full treatment — handshake, framing and masking, missing per-message authorization, CSWSH, token smuggling in the handshake, message tampering, resource consumption, stale authorization, plus `wscat`, Burp and mitmproxy workflows. **This course's own [[Practical-Labs/Lab-WebSocket-Hijacking\|Lab: WebSocket Hijacking]]** builds a vulnerable service and works CSWSH end to end against `SameSite` and an `Origin` allow-list |

**Client-side score: 5 ✅ · 1 🟡 · 0 ❌.**

---

## Advanced topics

| Academy topic | Labs | Rating | Where to revise in this course |
| --- | --- | --- | --- |
| Insecure deserialization | 10 | ✅ | [[Serialization-and-Templating/Insecure-Deserialization/Readme\|Insecure Deserialization]] — [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|gadget chains]], [[Serialization-and-Templating/Insecure-Deserialization/JNDI-Injection-and-Log4Shell\|JNDI injection]], [[Serialization-and-Templating/Insecure-Deserialization/ysoserial\|ysoserial]]. Note that **ysoserial is not installed on this authoring host** — the note documents the tool from its own project documentation, and you must install it yourself to reproduce anything |
| Web LLM attacks | 7 | ❌ | **Gap.** No LLM, prompt-injection or agent-tool-abuse note exists here. The vault's material lives in the sibling AI/ML Penetration Testing course |
| GraphQL API vulnerabilities | 5 | ❌ | **Gap in this course** — GraphQL is mentioned but never taught. The sibling [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme\|GraphQL Security]] module covers introspection, batching, aliasing and depth attacks |
| Server-side template injection | 7 | ✅ | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Readme\|SSTI]] — a per-engine module (Jinja2, Twig, Freemarker, Velocity, Thymeleaf, ERB, Smarty, Handlebars) plus [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-Sandbox-Escapes\|sandbox escapes]] |
| Web cache poisoning | 13 | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning\|Web Cache Poisoning]] — cache-buster methodology, unkeyed inputs, internal vs external, chaining to stored XSS; plus [[HTTP-Desync-and-Caching/Web-Cache-Poisoning-via-Ambiguous-Requests\|via ambiguous requests]] |
| HTTP Host header attacks | 7 | ✅ | [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Readme\|HTTP Host Header Attacks]] — authentication bypass, password-reset poisoning, connection-state attacks, routing-based SSRF |
| HTTP request smuggling | 22 | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Readme\|HTTP Request Smuggling]] — CL.TE, TE.CL, TE.TE, [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks\|HTTP/2 desync]], plus [[HTTP-Desync-and-Caching/Browser-Powered-Desync\|browser-powered desync]] and [[HTTP-Desync-and-Caching/Request-Tunnelling\|request tunnelling]] |
| OAuth authentication | 6 | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme\|OAuth, SAML and SSO Attacks]] — [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Redirect-URI-Attacks\|redirect_uri]], [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-State-CSRF-and-Account-Linking\|state CSRF]], [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OIDC-ID-Token-Attacks\|OIDC ID tokens]] — and goes beyond the Academy with SAML |
| JWT attacks | 8 | ✅ | [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme\|JSON Web Tokens]] — one note per Academy lab (unverified signature, flawed verification, weak key, `jwk`, `jku`, `kid` traversal) |
| Prototype pollution | 10 | ✅ | [[Client-Side-Attacks/Prototype-Pollution/Readme\|Prototype Pollution]] — client-side, server-side and [[Client-Side-Attacks/Prototype-Pollution/Prototype-Pollution-Gadgets\|gadget hunting]] |
| Essential skills | 2 | 🟡 | Split verdict. **Obfuscating attacks using encodings** — no dedicated note; encoding tricks are scattered through the XSS, SQLi and smuggling notes. **Using Burp Scanner during manual testing** — not covered; the Burp notes cover Proxy, Repeater, Intruder, Collaborator, Bambdas and extensions, but not Scanner-assisted manual testing. **Identifying unknown vulnerabilities** (mystery labs) — cannot be taught by a note; use [[Methodology/Readme\|Methodology]] and the unmodified applications in the local range |

**Advanced score: 8 ✅ · 1 🟡 · 2 ❌.**

---

## Overall coverage

| | ✅ Full | 🟡 Partial | ❌ Gap |
| --- | --- | --- | --- |
| Server-side (14 topics) | 11 | 3 | 0 |
| Client-side (6 topics) | 5 | 1 | 0 |
| Advanced (11 topics) | 8 | 1 | 2 |
| **Total (31 topics)** | **24** | **5** | **2** |

Read that as: this course carries you through roughly three-quarters of the Academy tree without leaving the vault, is thin in five places, and simply does not cover two. Both remaining gaps are covered by a sibling course, so neither requires leaving the vault — only knowing where to look.

### The two gaps, in priority order

Both are navigation problems rather than knowledge gaps — the vault covers each in a sibling course.

1. **GraphQL API vulnerabilities** (5 labs) — covered properly by a sibling course, so this is a navigation problem rather than a knowledge gap. Read [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme\|GraphQL Security]] and come back.
2. **Web LLM attacks** (7 labs) — the newest area and the one furthest from this course's subject. The sibling AI/ML Penetration Testing course is the vault's home for it.

### The five thin spots

**Path traversal**, **Information disclosure**, **API testing**, **CORS** and **Essential skills**. Of these, *Information disclosure* and *Essential skills* are the ones that cost marks on a timed practical exam, because both are about noticing things rather than about knowing a technique.

---

## Working the Academy without Burp Suite Professional

Worth saying plainly, because it changes how you plan:

- Burp Suite is **not installed on the machine these notes were written on**. Everything in this vault that references Burp is written from PortSwigger's own documentation, not from a captured session.
- The Academy labs are browser-and-proxy exercises, and many are solvable with any intercepting proxy — `mitmproxy` is installed here — or with `curl` alone.
- The exception is **out-of-band interaction**. Blind SSRF, blind XXE, blind command injection and OOB SQLi labs are written around **Burp Collaborator**, which is a Burp Suite Professional feature. Without it you need a self-hosted OAST endpoint. [[Tooling/Burp-Suite/Burp-Collaborator\|Burp Collaborator]] explains the mechanism; the substitution is yours to arrange.
- If your goal is **BSCP** rather than learning, Burp Suite Professional is not optional — PortSwigger's FAQ states you need "a valid, active Burp Suite Professional license at the time of your certification exam". See [[Exam-Preparation/BSCP-Objective-Mapping\|BSCP Objective Mapping]].

---

## A revision order that uses this map

1. **Work the ❌ rows first, from the Academy directly.** Two topics, twelve labs. They are gaps precisely because no note here will rescue you mid-lab.
2. **Then the 🟡 rows.** Read the note named in the table, then do the labs. The note gives you vocabulary; the labs give you the technique.
3. **Then use the ✅ rows the other way round.** Do the lab first, unaided, and only open the note when you stall. That is the honest test of a ✅ rating — for you, not for the note.
4. **Track by topic, not by lab count.** Thirty XSS labs are not thirty techniques; they are about eight techniques with variations. Stop when the technique is automatic.
5. **Reproduce one Academy technique locally.** The strongest signal that a topic has landed is exploiting it on a target nobody labelled — that is what [[Practical-Labs/Readme\|Practical Labs]] and the local range are for.
6. **Re-read this map's date before trusting it.** The tree grows.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| A topic exists on the Academy but is missing from this map | The map is stale. PortSwigger adds topics. Re-read the *All topics* page and treat the vendor as authoritative. |
| A rating here says ✅ but the lab defeats you | The rating grades note coverage, not your fluency. That is the map working as intended — the note is the reference, the lab is the exam. |
| An out-of-band lab cannot be completed | It needs Burp Collaborator or an equivalent OAST endpoint. Burp Professional is not installed here; arrange your own listener. |
| A lab needs Intruder and it is throttled | Burp Community throttles Intruder. `ffuf` is installed on this host and covers most of the same ground for parameter and value fuzzing. |
| Lab counts here do not match the site | The site is newer. Use the site. |
| You finish a topic and retain nothing | You solved with the solution open. The BSCP guidance is explicit that labs must be completed "without requiring access to the solutions provided" — the same standard is the right one for learning. |

---

## References

- [PortSwigger — All Web Security Academy topics](https://portswigger.net/web-security/all-topics)
- [PortSwigger — Web Security Academy](https://portswigger.net/web-security)
- [PortSwigger — Essential skills](https://portswigger.net/web-security/essential-skills)
- [PortSwigger — Burp Suite Certified Practitioner FAQ](https://portswigger.net/web-security/certification/frequently-asked-questions)
- [PortSwigger — How to prepare for the BSCP exam](https://portswigger.net/web-security/certification/how-to-prepare)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

## Related

- [[Exam-Preparation/Readme|Exam Preparation]] — the hub that explains why this map is the strongest of the four.
- [[Exam-Preparation/BSCP-Objective-Mapping|BSCP Objective Mapping]] — the exam that uses this topic tree as its de-facto syllabus.
- [[Exam-Preparation/eWPTX-Objective-Mapping|eWPTX Objective Mapping]] — the one certification here with a published, weighted blueprint.
- [[Exam-Preparation/OSWE-Objective-Mapping|OSWE Objective Mapping]] — the white-box counterpart to this black-box tree.
- [[Practical-Labs/Readme|Practical Labs]] — local targets for turning Academy technique into unaided repetition.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.
