# BSCP Objective Mapping

PortSwigger publishes no examinable-topic list for the Burp Suite Certified Practitioner exam — so this map is built around the one thing it does publish in detail: the exam's **three-stage structure**, mapped stage by stage onto this course.

> [!info] Module note
> Part of **[[Exam-Preparation/Readme|Exam Preparation]]** in the [[Readme|Advanced Web Application Security Testing]] course.

---

## The honest starting point

> [!warning] There is no BSCP syllabus
> PortSwigger publishes the exam **format**, the exam **process**, and **preparation guidance**. It does not publish an enumerated list of examinable topics, objectives or domains. Any "BSCP syllabus" you find elsewhere is somebody's reconstruction.
>
> What PortSwigger says instead is a standard, not a list: *"Before attempting the Burp Suite Certified Practitioner exam, you should be comfortably able to complete all of the labs within the Web Security Academy labeled 'Practitioner' or lower."*
>
> That makes the **Web Security Academy topic tree the de-facto syllabus**, and this vault already maps it in detail. **Do not read this note for topic coverage — read [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] for that.** This note covers what the coverage map cannot: the shape of the exam, and how to convert topic knowledge into a chain that finishes.

Everything below was read from PortSwigger's certification pages on **2026-08-20**. Re-check before booking.

---

## Verified exam facts

| Fact | Value | Source page |
| --- | --- | --- |
| Duration | **Four hours** | *How it works* |
| Targets | **Two applications**, each containing deliberate vulnerabilities | *How it works* |
| Structure | **Three stages per application** | *How it works* |
| Stage 1 | "Access any user account." | *How it works* |
| Stage 2 | "Use your user account to access the admin interface, perhaps by elevating your privileges or compromising the administrator account." | *How it works* |
| Stage 3 | "Use the admin interface to read the contents of `/home/carlos/secret` from the server's filesystem, and submit it using 'submit solution'." | *How it works* |
| Required tool | **Burp Suite Professional**, with a valid active licence at exam time | *How it works*, *FAQ* |
| Project file | You "use a Burp project file for the full period of the exam, and submit that project file for analysis" | *How it works* |
| Proctoring | Automated — "to enable us to verify that you yourself have achieved the certification" | *FAQ* |
| Retakes | None included: "If you wish to retake the exam, you will need to purchase another exam and begin the process again" | *FAQ* |
| Price | "priced in three currencies: US dollars, Pounds Sterling, and Euros" — figures not reproduced here | *FAQ* |
| Validity | "Once acquired, your certification will last for five years." | *Certification* |
| Practice exam | **Two hours**, **one** vulnerable application | *How to prepare* |
| Preparation standard | Every apprentice- and practitioner-level lab, solved "without requiring access to the solutions provided" | *How to prepare*, *Preparation step one* |
| **Pass mark / scoring detail** | **Not published**, and not invented here | — |

> [!note] Read the stage list again — it is the whole exam
> Every BSCP application is the same chain: **get in as anybody → become admin → read one specific file off disk**. Topic knowledge is necessary and not sufficient; what is graded is whether the chain completes. A candidate who knows twenty vulnerability classes but has never linked three of them together will run out of the four hours.

---

## Stage 1 — "Access any user account"

You need *a* session as *any* user. The exam rarely wants you to guess a password.

| Route in | Rating | Where to revise |
| --- | --- | --- |
| Authentication logic flaws — broken 2FA, flawed reset, stay-logged-in cookies | ✅ | [[Authentication-Testing/Readme\|Authentication Testing]] — [[Authentication-Testing/2FA-broken-logic\|2FA broken logic]], [[Authentication-Testing/Password-Reset-Broken-Logic\|password reset broken logic]], [[Authentication-Testing/Brute-forcing-a-Stay-Logged-In-Cookie\|stay-logged-in cookies]] |
| Username enumeration then targeted brute force | ✅ | [[Authentication-Testing/Username-Enumeration-via-Different-Responses\|different responses]], [[Authentication-Testing/Username-Enumeration-via-Subtly-Different-Responses\|subtly different responses]], [[Authentication-Testing/Username-Enumeration-via-Response-Timing\|response timing]], and rate-limit defeats in [[Authentication-Testing/Broken-Brute-Force-Protection-IP-Block\|IP-block bypass]] |
| SQL injection in the login form | ✅ | [[Injection/SQL-Injection/Authentication-Bypass-SQL-Injection\|Authentication Bypass SQL Injection]] |
| Session token weakness or prediction | ✅ | [[Session-Management/Session-Management-Vulnerabilities\|Session Management Vulnerabilities]], [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction\|Weak Randomness and Token Prediction]] |
| JWT verification failures | ✅ | [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme\|JSON Web Tokens]] — unverified signature, weak key, `jwk`, `jku`, `kid` |
| OAuth and SSO flow abuse | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme\|OAuth, SAML and SSO Attacks]] |
| Password reset poisoning via Host header | ✅ | [[Server-Side-Attacks/HTTP-Host-Header-Attacks/Basic-Password-Reset-Poisoning\|Basic Password Reset Poisoning]] |
| Stealing a session from another user (see cross-user, below) | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Readme\|XSS]] into [[Session-Management/Cookie-Attributes\|Cookie Attributes]] |

**Stage 1 verdict: ✅ this course's strongest stage.** Twenty-six authentication notes, a full session module, JWT and OAuth modules.

---

## Stage 2 — "Access the admin interface"

Escalation. Either the application lets your user reach admin functions, or you attack the administrator directly.

| Route up | Rating | Where to revise |
| --- | --- | --- |
| Broken access control on admin functionality | ✅ | [[Access-Control-Testing/Unprotected-Admin-Functionality\|Unprotected Admin Functionality]], [[Access-Control-Testing/Unprotected-Admin-Functionality-with-Unpredictable-URL\|with unpredictable URL]] |
| Role controlled by a request parameter or profile field | ✅ | [[Access-Control-Testing/User-role-controlled-by-request-parameter\|role in request parameter]], [[Access-Control-Testing/User-role-can-be-modified-in-user-profile\|role modifiable in profile]] |
| IDOR onto another user's data or the admin's | ✅ | [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)\|IDOR]], [[Access-Control-Testing/User-ID-controlled-by-request-parameter-with-password-disclosure\|with password disclosure]] |
| Header-, method- or URL-based control that can be circumvented | ✅ | [[Access-Control-Testing/URL-based-access-control-can-be-circumvented\|URL-based]], [[Access-Control-Testing/Method-based-access-control-can-be-circumvented\|method-based]], [[Access-Control-Testing/Referer-based-access-control\|Referer-based]] |
| Multi-step process missing a check on one step | ✅ | [[Access-Control-Testing/Multi-step-process-with-no-access-control-on-one-step\|Multi-step process with no access control on one step]] |
| Stored XSS fired at an administrator | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Blind-XSS\|Blind XSS]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy-Bypass\|CSP Bypass]] |
| CSRF against an admin action | ✅ | [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/Readme\|CSRF]], [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-Token-Flaws\|token flaws]] — and the verified DVWA finding in [[Practical-Labs/Lab-DVWA-CSRF\|Lab: DVWA CSRF]], where one form has an anti-CSRF token and another does not |
| Server-side prototype pollution to add a privilege flag | ✅ | [[Client-Side-Attacks/Prototype-Pollution/Server-Side-Prototype-Pollution\|Server-Side Prototype Pollution]] |
| Cache poisoning or smuggling to reach another user's response | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning\|Web Cache Poisoning]], [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Exploiting-Request-Smuggling\|Exploiting Request Smuggling]] |

**Stage 2 verdict: ✅ well covered.** The [[Access-Control-Testing/Readme|Access Control Testing]] module was clearly written alongside the Academy's access-control labs and reads like a Stage 2 playbook.

---

## Stage 3 — "Read `/home/carlos/secret`"

A file-read primitive, reachable only from the admin interface. This is where candidates run out of clock, because it usually needs a *different vulnerability class* from the two that got you here.

| Primitive | Rating | Where to revise |
| --- | --- | --- |
| Path traversal / local file inclusion | 🟡 | [[File-Handling/File-Inclusion-Vulnerability/Readme\|File Inclusion Vulnerability]] — strong but PHP-centric; the traversal-sequence and filter-bypass tricks are in [[File-Handling/File-Inclusion-Vulnerability/Null-Byte-Injection\|Null-Byte Injection]] and [[File-Handling/File-Inclusion-Vulnerability/PHP-Wrappers-for-Local-File-Inclusion-Exploitation\|PHP Wrappers]]. A verified read of `/etc/passwd` is captured in [[Practical-Labs/Lab-DVWA-File-Inclusion\|Lab: DVWA File Inclusion]] — the same shape of primitive Stage 3 asks for |
| Server-side template injection to file read or RCE | ✅ | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Readme\|SSTI]] — per-engine notes plus [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-Sandbox-Escapes\|sandbox escapes]] |
| Insecure deserialization to RCE | ✅ | [[Serialization-and-Templating/Insecure-Deserialization/Readme\|Insecure Deserialization]] and [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|gadget chains]] |
| XXE file retrieval | ✅ | [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme\|XXE Injection]] — including error-based and out-of-band exfiltration for blind cases |
| OS command injection | ✅ | [[Injection/OS-Command-Injection/Readme\|OS Command Injection]]; verified injected `id` and `uname -a` output in [[Practical-Labs/Lab-DVWA-Command-Injection\|Lab: DVWA Command Injection]] |
| File upload to web shell | ✅ | [[File-Handling/File-Upload-Vulnerabilities/Readme\|File Upload Vulnerabilities]], [[File-Handling/File-Upload-Vulnerabilities/Upload-Filter-Bypass\|Upload Filter Bypass]] |
| SQL injection to file read | 🟡 | The SQLi module is deep on data extraction; **file-read primitives via SQL** are not a dedicated note. Extraction technique in [[Injection/SQL-Injection/Dumping-Data-Injection\|Dumping Data Injection]] |
| SSRF pivoting to an internal service that reads files | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Readme\|SSRF]], [[Server-Side-Attacks/Server-Side-Request-Forgery/Protocol-Smuggling-via-SSRF\|Protocol Smuggling via SSRF]] |

**Stage 3 verdict: ✅ with two 🟡s.** Plenty of primitives are covered; the weak spots are stack-agnostic traversal and SQL-based file read.

---

## The two skills PortSwigger names explicitly

Its preparation guidance singles these out. Both deserve their own treatment because neither is a vulnerability class.

### Cross-user attacks

*"Proficiency in exploiting cross-user attacks."* Stage 2 is usually one: you cannot become admin by asking, so you make the admin act for you. That means stored XSS, CSRF, cache poisoning, request smuggling and host-header poisoning are not separate topics on this exam — they are **delivery mechanisms**, and the payload is whatever Stage 2 needs.

Practise the delivery, not just the payload: [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Blind-XSS|Blind XSS]], [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/Readme|CSRF]], [[HTTP-Desync-and-Caching/Web-Cache-Poisoning|Web Cache Poisoning]], [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/XSSHunter-Express-Setup|XSSHunter Express Setup]] for catching the callback.

### Encodings as evasion

*"Understanding encodings and using them to evade defences."* This is a **🟡 in this course**, and it is the same gap flagged in the Academy map's *Essential skills* row: encoding tricks are scattered through [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Generic-XSS-Payloads|Generic XSS Payloads]], [[Injection/Generic-Payloads|Generic Payloads]] and [[File-Handling/File-Inclusion-Vulnerability/Null-Byte-Injection|Null-Byte Injection]], but no note treats context-specific decoding as a subject. Work the Academy's *Obfuscating attacks using encodings* material directly.

---

## Burp fluency — and a disclosure

The exam is named after the tool, requires a Professional licence, and requires you to submit your project file for analysis. Tool fluency is not optional.

> [!warning] Burp Suite is not installed on the host these notes were authored on
> Every Burp note in this vault — [[Tooling/Burp-Suite/Readme|Burp Suite]], [[Tooling/Burp-Suite/Intruder|Intruder]], [[Tooling/Burp-Suite/Burp-Collaborator|Burp Collaborator]], [[Tooling/Burp-Suite/Burp-Turbo-Intruder|Turbo Intruder]], [[Tooling/Burp-Suite/Burp-Session-Handling-and-Macros|Session Handling and Macros]], [[Tooling/Burp-Suite/Burp-Bambdas|Bambdas]] — is written from PortSwigger's own documentation, **not from a captured session**. Menu paths and option names can drift between Burp releases. Verify every workflow in your own Burp before exam day, because on a four-hour clock a wrong menu path is a real loss.
>
> The tooling actually installed here is `ffuf`, `arjun`, `mitmproxy`, `curl`, `httpie`, `wscat`, `docker` and `python3`. Those are enough to learn the techniques; they are **not** enough to sit this exam.

The Burp capabilities the three stages lean on hardest:

| Capability | Why it matters | Note |
| --- | --- | --- |
| Scope and target mapping | Two applications, four hours; noise costs time | [[Tooling/Burp-Suite/Target-Tab-in-Burp-Suite\|Target Tab]] |
| Repeater discipline | Every stage is iterative request-shaping | [[Tooling/Burp-Suite/Burp-Repeater\|Burp Repeater]] |
| Intruder | Username enumeration, token brute force at Stage 1 | [[Tooling/Burp-Suite/Intruder\|Intruder]] |
| Collaborator | Every blind and out-of-band route, and cross-user callbacks | [[Tooling/Burp-Suite/Burp-Collaborator\|Burp Collaborator]] |
| Session handling and macros | Re-authenticating automatically when the app logs you out mid-attack | [[Tooling/Burp-Suite/Burp-Session-Handling-and-Macros\|Session Handling and Macros]] |
| Scanner during manual testing | Named in PortSwigger's own experienced-tester prep path | ❌ **Not covered in this vault** — work it from the Academy |
| Turbo Intruder | Race conditions and single-packet attacks | [[Tooling/Burp-Suite/Burp-Turbo-Intruder\|Turbo Intruder]] |

---

## A preparation plan

PortSwigger's own guidance splits by experience. Both routes end at the practice exam.

1. **Establish topic coverage first**, using [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]]. Three topics in that map are ❌ gaps in this course; close them from the Academy directly.
2. **Meet the stated standard**: apprentice and practitioner labs, solved without the solution open. That standard is the closest thing to a syllabus PortSwigger offers.
3. **Then stop practising topics and start practising chains.** Pick any local target and force yourself through the exam's shape — any user, then admin, then a file off disk. The applications in Vulnerable Web Application Lab Setup are adequate for this; [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] is the timed version.
4. **Drill contextless recognition.** The Academy's mystery labs exist because Stage 1 gives you no hint about which class you are facing. [[Methodology/Readme|Methodology]] and [[Web-Application-Fundamentals/Checklist|Checklist]] are what you fall back on when nothing is signposted.
5. **Rehearse the clock.** Two applications, three stages each, four hours — roughly forty minutes per stage including reconnaissance. Take the two-hour practice exam before booking.
6. **Rehearse the Burp project file.** It is submitted for analysis. Know how it behaves when it grows large and how you keep it clean.
7. **Do not budget for a retake.** There are none included; a resit is a fresh purchase.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| You want the BSCP objective list and cannot find it here | Because it does not exist. Use the Academy topic tree via the coverage map; that is what PortSwigger points at. |
| You solve labs comfortably but stall in the practice exam | Labs isolate one class; the exam chains three. Practise the chain shape on unlabelled targets. |
| Stage 3 keeps defeating you | Stage 3 needs a server-side execution or file-read primitive that Stages 1 and 2 rarely require. Drill LFI, SSTI, deserialization, XXE and command injection specifically as *file-read* routes. |
| Burp menu paths in these notes do not match your Burp | Expected and disclosed — Burp is not installed on the authoring host and these notes are documentation-derived. Your Burp is authoritative. |
| Out-of-band steps cannot be reproduced while practising | Collaborator is a Professional feature. Practising without it is possible; sitting the exam without Professional is not. |
| You lose time re-authenticating during an attack | Configure session handling rules and a login macro before the exam, not during it. |
| A blog claims a specific BSCP pass mark | Not published by PortSwigger, and not asserted here. Treat it as unverified. |

---

## References

- [PortSwigger — Burp Suite Certified Practitioner](https://portswigger.net/web-security/certification)
- [PortSwigger — How the exam process works](https://portswigger.net/web-security/certification/how-it-works)
- [PortSwigger — How to prepare](https://portswigger.net/web-security/certification/how-to-prepare)
- [PortSwigger — Frequently asked questions](https://portswigger.net/web-security/certification/frequently-asked-questions)
- [PortSwigger — Practice exam](https://portswigger.net/web-security/certification/practice-exam)
- [PortSwigger — All Web Security Academy topics](https://portswigger.net/web-security/all-topics)

---

## Related

- [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] — the de-facto syllabus, and where topic coverage is actually graded.
- [[Exam-Preparation/Readme|Exam Preparation]] — the hub, and the certification landscape in one page.
- [[Access-Control-Testing/Readme|Access Control Testing]] — the Stage 2 playbook.
- [[Tooling/Burp-Suite/Readme|Burp Suite]] — the toolchain the exam is named after, documented from vendor sources.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the timed, chain-shaped rehearsal.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.
