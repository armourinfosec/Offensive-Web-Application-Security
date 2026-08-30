# eWPTX Objective Mapping

INE's published eWPTX domain blueprint, objective by objective, against the notes in this course — including the 25%-weighted domain this course covers least well.

> [!info] Module note
> Part of **[[Exam-Preparation/Readme|Exam Preparation]]** in the [[Readme|Advanced Web Application Security Testing]] course.

---

## What INE actually publishes

This is the **only certification of the four in this folder with a real, weighted objective blueprint**, which is why this map can be objective-by-objective rather than topic-by-topic.

INE publishes, on its eWPTX certification page, seven **domains with percentage weights** and a set of bullet objectives under each. Those bullets are reproduced verbatim in the tables below, because paraphrasing an exam objective is how study notes start lying.

> [!warning] Read the vendor page before you plan
> The blueprint below was read from [ine.com/security/certifications/ewptx-certification](https://ine.com/security/certifications/ewptx-certification) on **2026-08-20**. INE has restructured this certification before — see *A note on lineage* — and the objectives are the vendor's to change without warning.

### Verified facts

| Fact | Value | Status |
| --- | --- | --- |
| Full name | **Web Application Penetration Tester eXtreme** | Published |
| Version number | None stated on the current INE page | Published (as an absence) |
| Format | "a hands-on exam", described as **100% practical** | Published |
| Grading | "Results are on an auto-graded system" | Published |
| Results turnaround | "Results will be delivered within a few hours after completing the exam" | Published |
| Score report | "The eWPTX score report will show performance metrics in each section of the exam" | Published |
| Retake | One free retake included with the voucher, within 14 days of the first attempt; both attempts inside the voucher's 180-day validity | Published |
| Validity | "valid for three years from the date they were awarded" | Published |
| Recommended training | INE's *Advanced Web Application Penetration Testing* learning path | Published |
| **Exam duration** | **Not published on the certification page** | ❌ Absent |
| **Report requirement** | **Not stated on the certification page** | ❌ Absent |
| **Price** | **Not stated on the certification page** | ❌ Absent |
| **Formal prerequisites** | **None stated**; the page describes an intended audience with "advanced penetration testing experience", which is guidance, not a gate | ❌ Absent |

> [!note] A note on lineage — do not trust old write-ups
> eWPTX began life as an **eLearnSecurity** certification, and a large amount of third-party advice online still describes that version: a multi-day black-box engagement graded on a **written professional report**. INE now runs the certification and the page above describes an **auto-graded** exam with results in hours. Those are different exams. Worse, the old vendor domain (`legacy.elearnsecurity.com`) **no longer resolves**, so the historical format cannot be verified from the vendor at all any more. Treat every pre-INE blog post about eWPTX as unverifiable, including any that says "seven days" or "submit a report".

---

## How the ratings work

| Rating | Meaning |
| --- | --- |
| ✅ **Full** | Dedicated notes cover the objective. Revise from this vault. |
| 🟡 **Partial** | Covered indirectly, or only inside notes about other things. Named substitute given. |
| ❌ **Gap** | Not covered here. Where the vault covers it elsewhere, that is named. |

Weights matter more than counts on this exam. A ✅ in a 10% domain is worth less than closing a 🟡 in the 25% domain.

---

## Domain 1 — Web Application Penetration Testing Methodology (10%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Accurately assess a web application based on methodological, industry-standard best practices." | ✅ | [[Methodology/Readme\|Methodology]], [[Web-Application-Fundamentals/Checklist\|Checklist]], [[Web-Application-Fundamentals/Web-Application-Penetration-Test\|Web Application Penetration Test]], [[Web-Application-Fundamentals/OWASP–Open-Worldwide-Application-Security-Project\|OWASP]] |
| "Identify and prioritize testing objectives based on business impact and risk assessment." | 🟡 | [[Web-Application-Fundamentals/Informational-Only-Issues\|Informational-Only Issues]] teaches the triage instinct and Bug Bounty Program Scope covers scoping, but there is no severity-rating or risk-scoring note. [[Mini-Projects/Web-Pentest-Report-Writing\|Web Pentest Report Writing]] is where you practise it |

**Domain verdict: 🟡 mostly covered.** Methodology is documented; *prioritisation* is practised in the capstones rather than taught in a note.

---

## Domain 2 — Web Application Reconnaissance (15%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Perform comprehensive passive and active reconnaissance on designated target web applications by utilizing tools and techniques such as WHOIS lookups, DNS enumeration, and network scanning." | 🟡 | [[Recon-and-Mapping/Readme\|Recon and Mapping]] is the second-largest module in the course and covers subdomain discovery (subfinder, full subdomain enumeration), probing (httpx) and port scanning (naabu). **There is no WHOIS note and no dedicated DNS-enumeration note** — reverse DNS appears only in hakrevdns |
| "Extract information about a target organization's domains, subdomains, and IP addresses." | ✅ | The ProjectDiscovery chain in Recon Tools, plus One-Liners for chaining them |
| "Utilize fuzzing techniques to discover input validation vulnerabilities in web applications." | ✅ | [[Web-Application-Fundamentals/Identify-Application-Entry-Points\|Identify Application Entry Points]] and [[Web-Application-Fundamentals/Parameter\|Parameter]] for the targets; `ffuf` and `arjun` are both installed on this host, and [[Mini-Projects/Full-Web-Application-Assessment\|Full Web Application Assessment]] runs them in anger |
| "Utilize Git-specific tools to automate the discovery of secrets and vulnerabilities in code." | ✅ | [[Secure-Code-Review/Git-History-Secret-Mining\|Git History Secret Mining]] — the exact objective, and a strong note |

**Domain verdict: ✅ strong, with one named hole** (WHOIS and DNS enumeration as first-class techniques).

---

## Domain 3 — Authentication Attacks (15%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Test various authentication methods (e.g., Basic, Digest, OAuth) by executing practical attacks such as credential stuffing and brute force." | 🟡 | Brute force and credential stuffing are covered exhaustively — [[Authentication-Testing/Brute-Force-Protection-Rate-Limiting\|rate limiting]], [[Authentication-Testing/Broken-Brute-Force-Protection-IP-Block\|IP-block bypass]], [[Authentication-Testing/Broken-brute-force-protection-(multiple-credentials-per-request)\|multiple credentials per request]], [[Authentication-Testing/Testing-for-Weak-Lock-Out-Mechanism\|weak lockout]]. **HTTP Basic and Digest specifically** appear only inside [[Web-Application-Fundamentals/HTTP-(HyperText-Transfer-Protocol)\|HTTP]] — no note attacks Digest's nonce handling |
| "Identify common vulnerabilities in SSO implementations and their potential impacts." | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme\|OAuth, SAML and SSO Attacks]] — including [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/SAML-Signature-Wrapping\|signature wrapping]] and [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/SAML-Signature-Exclusion-and-Comment-Injection\|signature exclusion]] |
| "Identify and exploit Session Management vulnerabilities (e.g., session fixation and hijacking)." | ✅ | [[Session-Management/Readme\|Session Management]] — [[Session-Management/Session-Management-Vulnerabilities\|vulnerabilities]], [[Session-Management/Types-of-Session-Hijacking\|hijacking]], [[Session-Management/Cookie-Attributes\|cookie attributes]]; token predictability in [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction\|Weak Randomness and Token Prediction]] |
| "Identify and exploit weaknesses in OAuth and OpenID Connect protocols." | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Redirect-URI-Attacks\|redirect_uri attacks]], [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-State-CSRF-and-Account-Linking\|state CSRF and account linking]], [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Token-Leakage\|token leakage]], [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OIDC-ID-Token-Attacks\|OIDC ID token attacks]] |

**Domain verdict: ✅ the course's strongest domain by weight.** Twenty-six authentication notes plus ten SSO notes against a 15% domain.

---

## Domain 4 — Injection Vulnerabilities (15%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Identify and exploit SQL injection vulnerabilities in web applications, including error-based, blind, and time-based techniques." | ✅ | [[Injection/SQL-Injection/Error-based-Basic-Injection/Readme\|error-based]], [[Injection/SQL-Injection/Blind-Injection/Boolean-based-Blind-SQL-Injection\|boolean-based blind]], [[Injection/SQL-Injection/Blind-Injection/Time-based-Blind-SQL-Injection\|time-based blind]] — one note per named technique, plus a verified UNION extraction in [[Practical-Labs/Lab-DVWA-SQL-Injection\|Lab: DVWA SQL Injection]] |
| "Utilize SQLMap and other tools to automate SQL injection attacks and demonstrate effective exploitation." | 🟡 | [[Injection/SQL-Injection/Sqlmap\|Sqlmap]] and [[Injection/SQL-Injection/Ghauri\|Ghauri]] document both tools — but **sqlmap is not installed on the host these notes were authored on**, so nothing in them is a captured run. Install it and reproduce the flags against your own lab before the exam; do not trust flag syntax you have never executed |
| "Identify and exploit NoSQL injection vulnerabilities in web applications." | ✅ | [[Injection/NoSQL-Injection-in-Web-Applications\|NoSQL Injection in Web Applications]] |
| "Extract sensitive data from compromised databases using advanced querying techniques." | ✅ | [[Injection/SQL-Injection/Using-information_schema-for-SQL-Injection\|information_schema]], [[Injection/SQL-Injection/Dumping-Data-Injection\|Dumping Data]], [[Injection/SQL-Injection/Double-Query-Injection/Readme\|Double Query Injection]], [[Injection/SQL-Injection/Error-based-Basic-Injection/Database-Enumeration\|Database Enumeration]] |

**Domain verdict: ✅ covered, with a tooling caveat.** The course also covers injection classes the blueprint does not name — [[Injection/XPath-Injection\|XPath]], [[Injection/Code-Injection/Readme\|code injection]], [[Injection/OS-Command-Injection/Readme\|OS command injection]] — which is free depth, not wasted effort.

---

## Domain 5 — API Penetration Testing (25%)

**This is the heaviest domain on the blueprint and the weakest area of this course.** Read that sentence twice before planning revision.

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Conduct hands-on penetration tests on API endpoints to identify and exploit vulnerabilities effectively." | 🟡 | [[Web-Application-Fundamentals/API-HTTP-Methods-Lab\|API HTTP Methods Lab]] and [[Web-Application-Fundamentals/HTTP-Methods-API-Endpoint-vs-Server-Level\|HTTP Methods: API Endpoint vs Server Level]] here; the real depth is the sibling course [[API-Security-and-Advanced-API-Exploitation/Readme\|API Security & Advanced API Exploitation]] |
| "Utilize automation tools for API vulnerability testing and demonstrate efficiency in identifying vulnerabilities." | ❌ | Not covered in this course. See [[API-Security-and-Advanced-API-Exploitation/API-Tooling/Readme\|API Tooling]] |
| "Analyze API endpoints for potential parameter manipulation vulnerabilities and demonstrate exploitation techniques." | 🟡 | [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)\|IDOR]] and [[Access-Control-Testing/User-role-can-be-modified-in-user-profile\|mass assignment via profile]] are the transferable notes; [[API-Security-and-Advanced-API-Exploitation/API-Authorization/Readme\|API Authorization]] is the systematic treatment |
| "Conduct tests to identify vulnerabilities related to rate limiting, such as denial-of-service (DoS) attacks and resource exhaustion." | 🟡 | [[Crypto-and-Configuration/Rate-limiting\|Rate limiting]] is a short note; [[API-Security-and-Advanced-API-Exploitation/Resource-Consumption-and-Rate-Limiting/Readme\|Resource Consumption and Rate Limiting]] is the depth |
| "Demonstrate the ability to bypass or manipulate rate limiting mechanisms in a controlled testing environment." | ✅ | Genuinely strong here, because the authentication module attacks rate limits directly: [[Authentication-Testing/Broken-Brute-Force-Protection-IP-Block\|IP-block bypass]], [[Authentication-Testing/Broken-brute-force-protection-(multiple-credentials-per-request)\|multiple credentials per request]], and the race-condition route in [[Practical-Labs/Lab-Race-Condition-Limit-Overrun\|Lab: Race Condition Limit Overrun]] |

**Domain verdict: 🟡 with one ❌ — and it carries a quarter of the exam.** If you are preparing for eWPTX from this vault, the sibling API course is not optional reading.

---

## Domain 6 — Server-Side Attacks (10%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Identify and exploit SSRF (Server-Side Request Forgery) attacks against server-side services." | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Readme\|SSRF]] — [[Server-Side-Attacks/Server-Side-Request-Forgery/Blind-SSRF\|blind]], [[Server-Side-Attacks/Server-Side-Request-Forgery/Protocol-Smuggling-via-SSRF\|protocol smuggling]], [[Server-Side-Attacks/Server-Side-Request-Forgery/SSRF-to-Cloud-Metadata\|cloud metadata]], practised in [[Practical-Labs/Lab-SSRF-and-Cloud-Metadata\|Lab: SSRF and Cloud Metadata]] |
| "Perform deserialization attacks to manipulate server-side objects, leading to arbitrary code execution or privilege escalation." | ✅ | [[Serialization-and-Templating/Insecure-Deserialization/Readme\|Insecure Deserialization]] and [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|gadget chains]]; [[Practical-Labs/Lab-WebGoat-Deserialization\|Lab: WebGoat Deserialization]]. Caveat: **ysoserial is not installed on the authoring host**, so the tool notes are documentation-derived |
| "Perform LDAP injection attacks against web application directories to bypass authentication or extract sensitive information." | ✅ | [[Injection/LDAP-Injection-in-Web-Applications\|LDAP Injection in Web Applications]] — a substantial note, and an unusual one to have; most web courses skip LDAP entirely |

**Domain verdict: ✅ fully covered.** The blueprint's three named objectives are three of this course's better notes.

---

## Domain 7 — Filter Evasion and WAF Bypass (10%)

| Published objective | Rating | Where to revise |
| --- | --- | --- |
| "Analyze and test WAF rules to identify weak configurations, demonstrating practical bypass techniques." | 🟡 | Dedicated material exists, outside this course: WAF Detection and Bypass covers fingerprinting and bypass as a subject, and [[Injection/SQL-Injection/SQLi-WAF-Bypass-Payloads\|SQLi WAF Bypass Payloads]] is in this course. What is still missing is *rule analysis from the defensive side* — reading a rule set and reasoning about what it fails to match |
| "Perform hands-on WAF evasion techniques, such as encoding, obfuscation, and payload fragmentation, to bypass filtering mechanisms." | 🟡 | Evasion is taught per class rather than as a discipline: [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Generic-XSS-Payloads\|Generic XSS Payloads]], [[Injection/Generic-Payloads\|Generic Payloads]], [[File-Handling/File-Upload-Vulnerabilities/Upload-Filter-Bypass\|Upload Filter Bypass]], [[File-Handling/File-Inclusion-Vulnerability/Null-Byte-Injection\|Null-Byte Injection]], and the parser-discrepancy thinking in [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Readme\|HTTP Request Smuggling]] |
| "Bypass input validation mechanisms through obfuscation, payload encoding, and altering content types, focusing on SSRF and XXE exploitation." | ✅ | Exactly matched by [[Server-Side-Attacks/Server-Side-Request-Forgery/SSRF-Filter-Bypass\|SSRF Filter Bypass]] and the parameter-entity and encoding techniques in [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme\|XXE Injection]] |

**Domain verdict: 🟡.** Content-type and encoding evasion are covered, and dedicated WAF fingerprinting/bypass material exists in a sibling course; what remains thin is *reading a rule set from the defensive side*.

---

## Weighted summary

| Domain | Weight | Verdict |
| --- | --- | --- |
| Methodology | 10% | 🟡 documented, prioritisation practised not taught |
| Reconnaissance | 15% | ✅ strong; WHOIS/DNS enumeration missing |
| Authentication Attacks | 15% | ✅ the course's strongest area |
| Injection Vulnerabilities | 15% | ✅ strong; sqlmap not installed here |
| **API Penetration Testing** | **25%** | 🟡 **weakest area against the heaviest domain** |
| Server-Side Attacks | 10% | ✅ fully covered |
| Filter Evasion and WAF Bypass | 10% | 🟡 WAF material lives in a sibling course; rule analysis still thin |

**Objective-level tally: 12 ✅ · 9 🟡 · 1 ❌ across 22 published objectives.**

The shape of that table is the whole message. This course is a strong fit for 50% of the blueprint (Authentication, Injection, Server-Side), an adequate fit for 25% (Methodology, Reconnaissance), and a poor fit for the 25% API domain.

---

## A revision plan that respects the weights

1. **Spend the first third of your time on the API domain**, using the sibling [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]] course, not this one. It is a quarter of the exam and it is where this vault is thinnest.
2. **Close the WAF gap by building, not reading.** Put a filtering reverse proxy in front of a lab target and beat your own rules. There is no note to read; that is the honest position.
3. **Bank the strong domains cheaply.** Authentication, Injection and Server-Side are 40% combined and are already covered. Use [[Flashcards/Injection-Flashcards|Injection Flashcards]] and [[Flashcards/Authentication-and-Session-Flashcards|Authentication and Session Flashcards]] for recall rather than re-reading.
4. **Fix the two small recon holes yourself.** WHOIS and DNS enumeration are half an hour of practice, not a study project.
5. **Install what the notes only describe.** `sqlmap` and `ysoserial` are documented here but not installed here. An auto-graded practical exam is a bad place to discover a flag you have never typed.
6. **Rehearse against a clock.** INE does not publish the duration, so assume it is tighter than you would like and practise accordingly — [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] is the closest local rehearsal.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Third-party guides describe a seven-day exam with a report | They describe the pre-INE eLearnSecurity version. The old vendor domain no longer resolves. Use INE's current page only. |
| You cannot find the exam duration anywhere official | Because INE does not publish it on the certification page. Do not substitute a number from a blog post into your plan. |
| The domain weights here do not match INE's page | The page is newer. Re-read it and re-date this map. |
| You feel ready but keep failing API-shaped tasks | Predictable: 25% of the blueprint is a domain this course only touches. Go to the sibling API course. |
| sqlmap flags from the notes do not behave as described | Those notes are documentation-derived, not captured runs, because sqlmap is not installed on the authoring host. Verify against `sqlmap --help` on your own install. |
| Every WAF bypass attempt feels like guessing | It is, until you have seen rules from the defensive side. Build a rule set and attack it. |

---

## References

- [INE Security — eWPTX certification](https://ine.com/security/certifications/ewptx-certification)
- [INE Security — certifications overview](https://ine.com/security)
- [INE — eWPT certification](https://ine.com/security/certifications/ewpt-certification) (the prerequisite-level sibling exam)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP API Security Project](https://owasp.org/www-project-api-security/)

---

## Related

- [[Exam-Preparation/Readme|Exam Preparation]] — the hub, and the honest statement of what each vendor publishes.
- [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] — free lab practice for most of this blueprint's objectives.
- [[Exam-Preparation/OSWE-Objective-Mapping|OSWE Objective Mapping]] — the white-box exam, where source review replaces reconnaissance.
- [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]] — the sibling course that covers this blueprint's heaviest domain.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the timed rehearsal for a practical web exam.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.
