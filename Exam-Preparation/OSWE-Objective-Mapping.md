# OSWE Objective Mapping

OffSec's published WEB-300 syllabus, chapter by chapter, against this course — with an honest account of where the Secure Code Review module carries you and exactly where it stops.

> [!info] Module note
> Part of **[[Exam-Preparation/Readme|Exam Preparation]]** in the [[Readme|Advanced Web Application Security Testing]] course.

---

## What OffSec publishes, and what it does not

OffSec does **not** publish an exam objective blueprint for OSWE. What it publishes is a **course syllabus** for WEB-300 — a downloadable PDF table of contents — plus a course page describing format and prerequisites. That is a curriculum outline, not an examinable-objective list, and this map is labelled accordingly.

The distinction matters because OSWE is not an exam about topics. It is an exam about a **capability**: given source code and a running application you have never seen, find a chain from unauthenticated to code execution and write a working exploit for it. The syllabus tells you which *kinds* of chain OffSec thinks are instructive; it does not promise those are what you will face.

> [!warning] The published syllabus PDF is older than the course
> The course page states WEB-300 is "organized into 17 in-depth modules" with "20 Challenge Labs". The syllabus PDF at `offsec.com/documentation/awae-syllabus.pdf` — the only publicly downloadable syllabus — carries a **2021** copyright and enumerates **14 chapters**. Both were read on **2026-08-20**. They do not agree, and this map is built on the PDF because it is the only document that actually lists content. Assume the current course contains material this map cannot see, and check OffSec's own pages before booking.

### Verified facts

| Fact | Value | Status |
| --- | --- | --- |
| Course code | **WEB-300**, *Advanced Web Attacks and Exploitation* (historically **AWAE**) | Published |
| Certification | **OSWE** — OffSec Web Expert | Published |
| Exam duration | **48 hours**, proctored | Published on the course page |
| Proctoring | "All exams are proctored by an OffSec employee in a private VPN" | Published |
| Report | "You're required to write a professional report describing your exploitation process for each target"; failure to provide documentation or proof files "may result in partial or zero points" | Published |
| Modules (course page) | 17 | Published |
| Challenge Labs (course page) | 20 | Published |
| Chapters (syllabus PDF) | 14 | Published, 2021 edition |
| Prerequisites | Comfort reading and writing at least one programming language; familiarity with Linux; ability to write simple Python/Perl/PHP/Bash scripts; experience with web proxies; general understanding of web attack vectors | Published |
| **Total points and pass mark** | **Not verified here.** These live in OffSec's Support Portal exam guide, which returns HTTP 403 to automated retrieval | ❌ Unverified — read it yourself while logged in |
| **Tool restrictions** | **Not verified here**, same reason. OffSec restricts automated exploitation tooling on its practical exams; do not assume which, confirm in the exam guide | ❌ Unverified |

Two numbers are deliberately missing above. An exam guide is exactly the document where a fabricated figure does real damage, so nothing is asserted that was not retrieved.

---

## The anchor, stated plainly

**[[Secure-Code-Review/Readme|Secure Code Review]] is this course's OSWE module.** Fourteen notes: a methodology, per-language sink taxonomies for [[Secure-Code-Review/PHP-Sink-Taxonomy|PHP]], [[Secure-Code-Review/Java-Sink-Taxonomy|Java]], [[Secure-Code-Review/DotNet-Sink-Taxonomy|.NET]], [[Secure-Code-Review/Node-JS-Sink-Taxonomy|Node.js]] and [[Secure-Code-Review/Python-Sink-Taxonomy|Python]], plus taint tracing, chain discovery, patch diffing, dependency review, secret mining and rule authoring.

**Where it stops** — and this is the honest part:

| What OSWE needs | Status here |
| --- | --- |
| Reading code to find a sink | ✅ Covered thoroughly, and across five ecosystems |
| Tracing a source to that sink | ✅ [[Secure-Code-Review/Source-to-Sink-Taint-Tracing\|Source-to-Sink Taint Tracing]] |
| Chaining auth bypass into RCE on paper | ✅ [[Secure-Code-Review/Authentication-Bypass-Chain-Discovery\|Authentication Bypass Chain Discovery]] |
| **Running the application under a debugger and stepping through it** | ✅ | [[Secure-Code-Review/Debugging-a-Running-Application\|Debugging a Running Application]] covers Xdebug, Node Inspector, JDWP, debugpy and dnSpy as a review technique, and the breakpoint-the-sink-first method WEB-300 leans on |
| **Writing a single-command, self-contained exploit script** | 🟡 Scripting discipline is covered in [[Secure-Code-Review/Source-Code-Review-Methodology\|Source Code Review Methodology]], but no note walks a full one-shot exploit from unauthenticated request to shell |
| **Static analysis tooling in practice** | 🟡 [[Secure-Code-Review/Static-Analysis-Rule-Authoring\|Static Analysis Rule Authoring]] documents the discipline, but **neither semgrep nor CodeQL is installed on the host these notes were authored on**, so no rule in it is a captured run |

If you take one thing from this map: the course teaches you to *read* code well and does not yet teach you to *debug* it. On a 48-hour white-box exam, the debugger is how you stop guessing.

---

## Syllabus chapter → course coverage

The left column reproduces the WEB-300 syllabus PDF's chapter titles. Sub-bullets summarise that chapter's published sections.

### 1. Introduction · 2. Tools and Methodologies

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Web traffic inspection — Burp Proxy, scope, Repeater, Comparer, Decoder | ✅ | [[Tooling/Burp-Suite/Readme\|Burp Suite]] — [[Tooling/Burp-Suite/Proxy\|Proxy]], [[Tooling/Burp-Suite/Target-Tab-in-Burp-Suite\|scope]], [[Tooling/Burp-Suite/Burp-Repeater\|Repeater]]. Caveat: **Burp is not installed on this authoring host**; these notes are written from PortSwigger's documentation |
| Interacting with web listeners using Python | 🟡 | Not taught here as a subject. The sibling [[Python-for-Security-Professionals/Readme\|Python for Security Professionals]] course covers the request-scripting skill; `python3`, `curl` and `httpie` are installed here |
| Source code recovery — managed .NET, decompiling Java classes | 🟡 | [[Secure-Code-Review/DotNet-Sink-Taxonomy\|.NET Sink Taxonomy]] covers decompilation and names dnSpy; [[Secure-Code-Review/Patch-Diffing\|Patch Diffing]] covers diffing decompiled builds. Java class decompilation is not covered separately |
| Source code analysis methodology — approach, IDE, routing patterns | ✅ | [[Secure-Code-Review/Source-Code-Review-Methodology\|Source Code Review Methodology]] and [[Secure-Code-Review/Framework-Specific-Review\|Framework-Specific Review]] — routing patterns are exactly what the latter is about |
| Debugging, remote debugging | ✅ | [[Secure-Code-Review/Debugging-a-Running-Application\|Debugging a Running Application]] — both attaching a debugger as a technique and exposed debug ports as an attack surface |

### 3. ATutor Authentication Bypass and RCE

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Blind SQL injection review, data exfiltration by response comparison | ✅ | [[Injection/SQL-Injection/Blind-Injection/Readme\|Blind SQL Injection]], [[Injection/SQL-Injection/Blind-Injection/Boolean-based-Blind-SQL-Injection\|boolean-based]] |
| "When `$addslashes` are not" · improper use of parameterization | ✅ | [[Secure-Code-Review/PHP-Sink-Taxonomy\|PHP Sink Taxonomy]] — the note is built around exactly this failure mode |
| Subverting authentication · authentication gone bad | ✅ | [[Secure-Code-Review/Authentication-Bypass-Chain-Discovery\|Authentication Bypass Chain Discovery]], [[Authentication-Testing/Testing-for-Bypassing-Authentication-Schema\|Testing for Bypassing Authentication Schema]] |
| Bypassing file upload restrictions · extension filter bypass · finding writable directories · disclosing the web root | ✅ | [[File-Handling/File-Upload-Vulnerabilities/Upload-Filter-Bypass\|Upload Filter Bypass]], [[File-Handling/File-Upload-Vulnerabilities/Server-Config-File-Upload\|Server Config File Upload]], [[File-Handling/File-Inclusion-Vulnerability/Local-File-Inclusion-to-Remote-Code-Execution-Techniques\|LFI to RCE]] |

### 4. ATutor LMS Type Juggling

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| PHP loose and strict comparisons · string-to-number conversion · magic hashes | ✅ | Covered directly in [[Secure-Code-Review/PHP-Sink-Taxonomy\|PHP Sink Taxonomy]] and [[Secure-Code-Review/Authentication-Bypass-Chain-Discovery\|Authentication Bypass Chain Discovery]], both of which name type juggling and magic hashes explicitly |

### 5. ManageEngine SQL Injection to RCE

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Servlet mappings, source recovery, analysing Java source | 🟡 | [[Secure-Code-Review/Java-Sink-Taxonomy\|Java Sink Taxonomy]] covers the sinks; servlet mapping as a routing problem is in [[Secure-Code-Review/Framework-Specific-Review\|Framework-Specific Review]] |
| Escaping filters with `CHR` and string concatenation | ✅ | [[Injection/SQL-Injection/SQL-Injection-Payload-List\|SQL Injection Payload List]], [[Injection/Generic-Payloads\|Generic Payloads]] |
| PostgreSQL extensions, UDF reverse shell, large objects | ✅ | [[Injection/SQL-Injection/PostgreSQL-Command-Execution\|PostgreSQL Command Execution]] covers `COPY FROM PROGRAM`, large objects, `pg_read_file` and untrusted PLs, verified against a live PostgreSQL instance |

### 6. Bassmaster NodeJS JavaScript Injection

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Plugin analysis, vulnerability discovery, triggering, reverse shell | ✅ | [[Secure-Code-Review/Node-JS-Sink-Taxonomy\|Node.js Sink Taxonomy]] and [[Injection/Code-Injection/Readme\|Code Injection]] |

### 7. DotNetNuke Cookie Deserialization RCE

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Serialization basics, `XmlSerializer` limitations and type confusion | 🟡 | [[Serialization-and-Templating/Insecure-Deserialization/Readme\|Insecure Deserialization]] covers the class of bug; [[Secure-Code-Review/DotNet-Sink-Taxonomy\|.NET Sink Taxonomy]] covers .NET-specific sinks; [[Modern-Web-and-API-Attacks/ASP-NET-ViewState-Attacks\|ASP.NET ViewState Attacks]] is the closest practical .NET deserialization note |
| `ObjectDataProvider`, `ExpandedWrapper`, payload construction | 🟡 | [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|Insecure Deserialization Chains]] explains gadget construction generally, not these gadgets specifically |
| Debugging DotNetNuke with dnSpy, assembly-attribute manipulation | 🟡 | dnSpy is named in [[Secure-Code-Review/DotNet-Sink-Taxonomy\|.NET Sink Taxonomy]], but *debugging as a workflow* is the ❌ gap identified above |

### 8. ERPNext Authentication Bypass and SSTI

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| MVC, metadata-driven architecture, HTTP routing | ✅ | [[Secure-Code-Review/Framework-Specific-Review\|Framework-Specific Review]] |
| Authentication bypass via SQL injection, resetting the admin password | ✅ | [[Injection/SQL-Injection/Authentication-Bypass-SQL-Injection\|Authentication Bypass SQL Injection]], [[Authentication-Testing/Password-Reset-Broken-Logic\|Password Reset Broken Logic]] |
| SSTI discovery, filter evasion, exploitation to command execution | ✅ | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Detecting-SSTI\|Detecting SSTI]], [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-in-Jinja2\|SSTI in Jinja2]], [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-Sandbox-Escapes\|SSTI Sandbox Escapes]] — this is one of the course's deepest modules |

### 9. openCRX Authentication Bypass and RCE

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| "When random isn't" — predictable reset tokens, timing the reset request | ✅ | [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction\|Weak Randomness and Token Prediction]], [[Authentication-Testing/Password-Reset\|Password Reset]] |
| XML entities, external entity processing, CDATA, updating the XXE exploit | ✅ | [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme\|XXE Injection]] — nine notes including error-based and out-of-band exfiltration |
| Remote access to HSQLDB, Java language routines, writing web shells | 🟡 | Web shell writing is covered via [[File-Handling/File-Inclusion-Vulnerability/Local-File-Inclusion-to-Remote-Code-Execution-Techniques\|LFI to RCE]]; embedded-database abuse is not covered |

### 10. openITCOCKPIT XSS and OS Command Injection (black box)

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Building a sitemap, targeted discovery | ✅ | [[Recon-and-Mapping/Readme\|Recon and Mapping]], [[Recon-and-Mapping/Analyzing-JavaScript-Files\|Analyzing JavaScript Files]] |
| DOM-based XSS, advanced XSS exploitation, scraping and exfiltrating via XSS | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/DOM-Based-Cross-Site-Scripting\|DOM-Based XSS]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Blind-XSS\|Blind XSS]] |
| Reading the JavaScript, interacting with a WebSocket server, building a client | ✅ | [[Practical-Labs/Lab-WebSocket-Hijacking\|Lab: WebSocket Hijacking]] builds a WebSocket service and a client from scratch; WebSockets in APIs carries the protocol reference and eight `wscat` recipes, including standing up your own server |
| Command injection discovery and filter bypass | ✅ | [[Injection/OS-Command-Injection/Readme\|OS Command Injection]], [[Injection/OS-Command-Injection/Blind-OS-Command-Injection-Example\|blind variant]] |

### 11. Concord Authentication Bypass to RCE

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Same-Origin Policy, CORS, unsafe CORS headers, SameSite, CSRF | ✅ | [[Web-Application-Fundamentals/Same-Origin-Policy\|Same-Origin Policy]], [[Client-Side-Attacks/Cross-Origin-Resource-Sharing-(CORS)\|CORS]], [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/SameSite-Cookie-Bypass\|SameSite Cookie Bypass]] |
| Insecure defaults as an authentication bypass | ✅ | [[Crypto-and-Configuration/Misconfiguration-Vulnerabilities\|Misconfiguration Vulnerabilities]], [[Authentication-Testing/Testing-for-Default-Credentials\|Testing for Default Credentials]] |

### 12. Server-Side Request Forgery

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| Microservices, web service URL formats | 🟡 | Architectural framing only, in [[Web-Application-Fundamentals/Modern-Web-Applications-vs-Legacy-Web-Applications\|Modern vs Legacy Web Applications]] |
| API discovery via verb tampering | 🟡 | [[Web-Application-Fundamentals/HTTP-Methods-API-Endpoint-vs-Server-Level\|HTTP Methods: API Endpoint vs Server Level]] and [[Access-Control-Testing/Method-based-access-control-can-be-circumvented\|method-based access control bypass]] |
| Blind SSRF, port scanning, subnet scanning, host enumeration | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Blind-SSRF\|Blind SSRF]], [[Server-Side-Attacks/Server-Side-Request-Forgery/SSRF-Filter-Bypass\|SSRF Filter Bypass]] |
| Exploiting headless Chrome, exfiltrating with JavaScript, stealing admin-API credentials | 🟡 | The SSRF-to-internal-service pattern is covered in [[Server-Side-Attacks/Server-Side-Request-Forgery/SSRF-to-Cloud-Metadata\|SSRF to Cloud Metadata]] and [[Server-Side-Attacks/Server-Side-Request-Forgery/Protocol-Smuggling-via-SSRF\|Protocol Smuggling via SSRF]]; headless-browser abuse specifically is not |

### 13. Guacamole Lite Prototype Pollution

| Syllabus section | Rating | Where to revise |
| --- | --- | --- |
| JavaScript prototypes, pollution, black-box and white-box discovery | ✅ | [[Client-Side-Attacks/Prototype-Pollution/Readme\|Prototype Pollution]] and [[Client-Side-Attacks/Prototype-Pollution/Server-Side-Prototype-Pollution\|Server-Side Prototype Pollution]] — the white-box angle is exactly this course's framing |
| Exploitation via EJS and Handlebars to RCE | ✅ | [[Client-Side-Attacks/Prototype-Pollution/Prototype-Pollution-Gadgets\|Prototype Pollution Gadgets]] and [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-in-Handlebars\|SSTI in Handlebars]]; rehearsed in [[Practical-Labs/Lab-Prototype-Pollution-to-XSS\|Lab: Prototype Pollution to XSS]] |

---

## Summary

| Syllabus area | Verdict |
| --- | --- |
| Source-code analysis methodology | ✅ The course's OSWE anchor, and genuinely strong |
| PHP chains (type juggling, `addslashes`, upload bypass) | ✅ Fully covered |
| SSTI, XXE, prototype pollution, SSRF, blind SQLi | ✅ Deeper here than the syllabus requires |
| Java and .NET specifics (servlets, `XmlSerializer` gadgets) | 🟡 Sinks covered, named gadgets not |
| Python request-scripting and one-shot exploit writing | 🟡 Discipline covered, walkthrough missing |
| Debugging a running application | ✅ Covered — [[Secure-Code-Review/Debugging-a-Running-Application\|Debugging a Running Application]] |
| WebSocket client construction | ✅ Covered — see the lab and the API-course protocol note |
| Database-side RCE primitives (PostgreSQL, large objects) | ✅ Covered — [[Injection/SQL-Injection/PostgreSQL-Command-Execution\|PostgreSQL Command Execution]] |
| Headless-browser abuse | 🟡 | Covered as an attack surface — [[File-Handling/File-Upload-Vulnerabilities/Image-and-Document-Parser-Attacks\|Image and Document Parser Attacks]] (wkhtmltopdf / headless-Chrome renderers as an SSRF/file-read primitive) and [[Server-Side-Attacks/Server-Side-Request-Forgery/Blind-SSRF\|Blind SSRF]] (serving JavaScript to a `HeadlessChrome` fetcher). Not covered as an OSWE-style *exploitation harness* you script yourself |
| Static analysis tooling as executed practice | 🟡 Documented; semgrep and CodeQL are not installed here |

**Chapter-level tally across the 12 technical chapters: 8 fully covered · 4 partial · 0 with named ❌ gaps inside them.**

---

## How to prepare from this vault

1. **Start with [[Secure-Code-Review/Source-Code-Review-Methodology|Source Code Review Methodology]] and use it on real code.** [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]] is the capstone; the PHP applications in PHP Open Source Projects are the corpus, and you already have their source.
2. **Debugging is now covered — practise it, do not just read it.** [[Secure-Code-Review/Debugging-a-Running-Application|Debugging a Running Application]] has the setup for every stack; install Xdebug for the PHP targets, attach an IDE, and step through a request. It is the technique that separates reading code from understanding it, and the one WEB-300 leans on hardest.
3. **Write one exploit as a single script.** Not a sequence of Repeater tabs — one file that takes a URL and returns a shell. [[Practical-Labs/Lab-Secure-Code-Review-Walkthrough|Lab: Secure Code Review Walkthrough]] is the guided version; then do it unaided.
4. **Practise the chain shape, not the bug list.** Every WEB-300 case study is authentication bypass followed by code execution. [[Secure-Code-Review/Authentication-Bypass-Chain-Discovery|Authentication Bypass Chain Discovery]] is the note; [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]] is the rehearsal.
5. **The former ❌ gaps are now covered in-course** — debugging and PostgreSQL-side RCE each have a note, and headless-browser abuse is covered as an attack surface within the parser and SSRF notes. What remains is *practice*: debugging is a habit that takes weeks, not an afternoon's reading.
6. **Rehearse the report.** Points are deducted for missing documentation. [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] exists for this, and 48 hours is long enough to forget where a screenshot came from.
7. **Read OffSec's own exam guide before booking.** Points, pass mark and tool restrictions are not reproduced here because they could not be retrieved; they are the facts most worth getting from the source anyway.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| The chapter list here does not match your WEB-300 course | Expected. The public syllabus PDF is the 2021 edition with 14 chapters; the current course advertises 17 modules. Your course material is authoritative. |
| You cannot find the OSWE pass mark in this note | Deliberate — OffSec's exam guide could not be retrieved and no number is invented. Read it in the Support Portal while logged in. |
| You can find bugs by reading but cannot confirm them | You are working without a debugger. [[Secure-Code-Review/Debugging-a-Running-Application|Debugging a Running Application]] has the setup; attach Xdebug or an IDE before anything else. |
| Your exploit works in Repeater but not as a script | Session establishment, CSRF tokens or cookie handling are being done by the browser for you. Rebuild the whole flow in code — that is the actual OSWE skill. |
| Static analysis produces nothing useful | The rule-authoring note is documentation-derived; semgrep and CodeQL are not installed on the authoring host. Install one, write a rule against a bug you already found, then widen it. |
| Prep feels like memorising CVEs | It should not. The exam targets are applications you have not seen; the transferable asset is the taint-tracing habit, not a vulnerability list. |

---

## References

- [OffSec — WEB-300: Advanced Web Attacks and Exploitation (OSWE)](https://www.offsec.com/courses/web-300/)
- [OffSec — AWAE / WEB-300 syllabus PDF (2021 edition)](https://www.offsec.com/documentation/awae-syllabus.pdf)
- [OffSec Support Portal — WEB-300 section](https://help.offsec.com/hc/en-us/sections/6971434412564-Advanced-Web-Attacks-and-Exploitation-WEB-300) (exam guide and FAQ live here; requires a browser session)
- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

## Related

- [[Exam-Preparation/Readme|Exam Preparation]] — the hub, and why only one of these four exams publishes a real blueprint.
- [[Secure-Code-Review/Readme|Secure Code Review]] — the module this map is anchored to.
- [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]] — the white-box capstone.
- [[Practical-Labs/Lab-Secure-Code-Review-Walkthrough|Lab: Secure Code Review Walkthrough]] — a guided source-to-exploit run.
- [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] — the black-box counterpart to this white-box syllabus.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.
