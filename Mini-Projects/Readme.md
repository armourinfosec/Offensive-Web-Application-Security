# Mini Projects

Fourteen capstone engagements that chain techniques from across the course into end-to-end pieces of work, each judged on a written deliverable rather than on whether a payload fired.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

A lab teaches one technique against a parameter someone has already told you is vulnerable. A capstone teaches the part labs cannot: deciding *where to look* when nobody has signposted the bug, chaining two mediocre findings into one serious one, stopping at the edge of scope, and writing the result up so somebody else can reproduce and fix it. That is what this folder holds — longer, less guided exercises, each with a scope statement, rules of engagement, a methodology to follow, a defined deliverable, and assessment criteria you can grade yourself against honestly.

The fourteen projects are scoped against targets the course has already taught you to stand up, so none of them requires infrastructure you do not have. Between them they cover the whole engagement arc, in roughly the order a real one runs: the recon capstone that maps a surface before anything is sent, a full black-box assessment, six domain deep-dives on the areas that produce the most real-world findings — injection, access control, identity, business logic, client-side, cryptography — a protocol-level assessment of the HTTP chain beneath the application, a combined web-and-API assessment of the same product through both of its front doors, a white-box source review, a retest capstone that asks whether a fix removed the class or merely the payload, a detection-engineering capstone that inverts the whole course, and the report-writing capstone that turns everything you have collected into the artefact a client actually pays for.

Each project shares one anatomy: **Overview → Scope & Rules of Engagement → Methodology → Deliverables → Assessment Criteria → Extensions → References → Related.** The Scope section is not decoration. Deciding in advance what is out of bounds, writing it down, and then holding that line under the temptation of an interesting lead is a professional skill that a lab never exercises, and it is the reason each project starts there rather than with a payload.

> [!important] These are exercises you run, not runs already captured
> Unlike the DVWA labs in [[Practical-Labs/Readme|Practical Labs]], a capstone has no single "correct" captured output — the whole point is that you find what you find. Where a project shows an example, such as the worked finding in [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], it names the target it was produced against. Your results will differ, and that difference is the exercise.

Budget real time. These run 8 to 18 hours each, across several sittings, and rushing one produces a thin deliverable that teaches nothing about the part that is actually hard. Prerequisites are the course to that point, a built range, and comfort issuing HTTP requests by hand — **Burp Suite is not installed on the authoring host**, so the methodologies are written to work with `curl`, `httpie`, `ffuf`, `arjun`, `mitmproxy` and `python3`, and cite vendor documentation where a proxy workflow is the professional answer.

## Learning Objectives

By the end of this module you will be able to:

- Scope a small engagement yourself, including what is explicitly out of scope and why, and hold that line while testing.
- Map an unfamiliar application's attack surface before testing any single parameter.
- Work a systematic test matrix across an entire vulnerability domain rather than chasing whichever bug looks nearest.
- Chain multiple low-severity findings into a demonstrably higher-impact result.
- Review source you have never seen, and anchor every finding to a file and a line number.
- Produce a reproducible proof of concept that a developer can follow without your help.
- Rate and communicate severity in terms of business impact rather than vulnerability class.
- Write a finding — summary, evidence, impact, remediation, retest steps — to a professional standard.

## Topics Covered

| Project | Focus | Targets | Difficulty | Time |
| --- | --- | --- | --- | --- |
| [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] | A complete, evidenced map of one target's attack surface — hosts, routes, parameters, technologies, identities, trust boundaries — delivered before a single payload is sent, with a scope verdict and provenance on every asset. | DVWA and Juice Shop on loopback, plus a paper exercise against a real in-scope bug-bounty programme | Intermediate–Advanced | ~10–12 h |
| [[Mini-Projects/Full-Web-Application-Assessment\|Full Web Application Assessment]] | The whole engagement arc in one time-boxed piece of work — recon, mapping, authentication, access control, injection, client-side, reporting. | DVWA, Juice Shop, or a PHP open-source application | Advanced | ~12–16 h |
| [[Mini-Projects/Injection-Hunt-Project\|Injection Hunt Project]] | Every injection class in one application at once — SQL, command, template, code, NoSQL, LDAP, XPath, XXE — hunted by inventorying entry points and probing per *interpreter* rather than per payload list. | DVWA plus one PHP open-source application; a Node or Python service if you have one | Advanced | ~12–16 h |
| [[Mini-Projects/Access-Control-Matrix-Project\|Access Control Matrix Project]] | The principals × operations × objects grid nobody ever writes down, built and then tested cell by cell, with each failure classified by *kind* so the finding is the pattern rather than the nine separate IDORs. | DVWA plus one multi-role application (Juice Shop or a PHP open-source project) | Advanced | ~12–15 h |
| [[Mini-Projects/Authentication-and-Session-Audit\|Authentication and Session Audit]] | One application's entire identity surface — credentials, recovery, MFA, token issuance, session lifetime and invalidation — delivered as a completed test matrix plus findings. | DVWA plus one application with password reset and MFA | Intermediate–Advanced | ~8–10 h |
| [[Mini-Projects/Business-Logic-Assessment\|Business Logic Assessment]] | The findings no scanner produces: well-formed requests sent in an order, quantity or combination nobody imagined. Model the rules, then bypass, repeat, reorder and race each enforcement point. | OWASP Juice Shop plus one workflow application | Advanced | ~12–16 h |
| [[Mini-Projects/Client-Side-Security-Review\|Client-Side Security Review]] | Everything the application trusts the browser to enforce — encoding, CSP, CSRF defences, framing, prototype pollution, `postMessage` — reported as one coherent posture. | DVWA plus one JavaScript-heavy application | Advanced | ~10–12 h |
| [[Mini-Projects/Cryptographic-Review-Project\|Cryptographic Review Project]] | An inventory of every place one application uses cryptography — tokens, passwords, cookies, links, signatures, transport — audited against what the primitive actually promises, because the finding is almost always a correct algorithm used for the wrong job. | DVWA plus one token-issuing application, plus the padding-oracle and JWT lab targets | Advanced | ~10–14 h |
| [[Mini-Projects/Protocol-Level-Assessment\|Protocol-Level Assessment]] | The HTTP chain rather than the application on it — where CDN, load balancer, proxy, cache and origin disagree about what a request *is* — reported as findings against a chain you assemble yourself. | A chain you assemble: nginx or HAProxy in front of a Python/Node origin, plus DVWA behind a proxy | Advanced | ~12–16 h |
| [[Mini-Projects/API-and-Web-Combined-Assessment\|API and Web Combined Assessment]] | One product through both front doors, with a single organising rule: every control found in the UI is re-tested directly against the API, and every API capability is checked for whether the UI exposes it at all. | OWASP Juice Shop (Angular front end plus REST API) and one PHP open-source application | Advanced | ~12–14 h |
| [[Mini-Projects/Source-Code-Review-Project\|Source Code Review Project]] | White-box review of real published source using the source-to-sink methodology, every finding anchored to `file:line`. | One reader-selected open-source PHP application | Advanced | ~14–18 h |
| [[Mini-Projects/Remediation-Verification-Project\|Remediation Verification Project]] | The retest done properly — not "does my payload still work?" but "is the class gone, is the construct gone, and is there a test that fails if somebody undoes it?" | The vulnerable and fixed variants of this course's lab targets | Advanced | ~10–12 h |
| [[Mini-Projects/Detection-Engineering-Project\|Detection Engineering Project]] | The course inverted: replay your own attacks against instrumented targets, build and measure the detections that would have caught you, and produce a defensible list of the attacks that leave no evidence at all. | The lab targets from this course, plus a log pipeline you assemble | Advanced | ~12–14 h |
| [[Mini-Projects/Web-Pentest-Report-Writing\|Web Pentest Report Writing]] | The deliverable itself — justified severity, reproducible steps, business impact, shippable remediation, retest procedure. | The findings you already hold | Intermediate | ~8–10 h |

### OWASP coverage

| Project | OWASP Top 10:2021 categories exercised |
| --- | --- |
| Recon and Attack Surface Mapping | Applies across all categories — the map sets the ceiling on every finding |
| Full Web Application Assessment | A01, A03, A05, A07 |
| Injection Hunt Project | A03 |
| Access Control Matrix Project | A01 |
| Authentication and Session Audit | A07 |
| Business Logic Assessment | A04 |
| Client-Side Security Review | A03, A05 |
| Cryptographic Review Project | A02 |
| Protocol-Level Assessment | A05, A06 |
| API and Web Combined Assessment | A01, A03, A05 — plus OWASP API Top 10 API1, API3, API5 |
| Source Code Review Project | A01, A03, A07, A08 |
| Remediation Verification Project | Applies across all categories |
| Detection Engineering Project | A09 |
| Web Pentest Report Writing | Applies across all categories |

## Practical Labs

> [!note] Hands-on labs
> Capstones are built on the range, so build the range first: follow Vulnerable Web Application Lab Setup to stand up DVWA — bound to `127.0.0.1:8081` throughout this course, because port 8080 was already occupied on the authoring host — and OWASP Juice Shop, plus at least one of the applications under PHP Open Source Projects. Those PHP applications are the intended target for anything requiring an unguided hunt: no hint text, no scoreboard, and you hold the source, which is exactly the shape of a real assessment. Work the thirty-four labs in [[Practical-Labs/Readme|Practical Labs]] first — a capstone assumes the individual techniques are already fluent and spends its time on judgement instead. Several capstones name specific labs as their prerequisite drill: [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]] before the cryptographic review, [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]] before the protocol-level assessment, [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]] before the API-and-web assessment, and [[Practical-Labs/Lab-Secure-Code-Review-Walkthrough|Lab: Secure Code Review Walkthrough]] before the source review.

## Recommended order

Fourteen capstones is more than anyone runs back to back. Treat the list as three tiers and stop wherever you have what you need.

**Tier 1 — learn the discipline (run all four, in this order).**

1. **[[Mini-Projects/Recon-and-Attack-Surface-Mapping|Recon and Attack Surface Mapping]]** — first, because it is the only one with no exploitation at all, and because every capstone after it is capped by the map you did or did not build. It also forces the scope-reading habit the rest of the folder assumes.
2. **[[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]]** — narrowest scope and a supplied test matrix, so it teaches systematic coverage without also demanding that you choose where to look.
3. **[[Mini-Projects/Client-Side-Security-Review|Client-Side Security Review]]** — still domain-bounded, but the findings only become severe when you combine them, which introduces chaining.
4. **[[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]]** — the first genuinely unbounded one. Do this after two focused runs, not before.

**Tier 2 — the domain deep-dives (pick by what you are weakest at, not by order).**

5. **[[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]]** — the interpreter map is the transferable idea; the payloads you already have.
6. **[[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]]** — the coverage discipline that turns nine IDORs into one finding with nine pieces of evidence.
7. **[[Mini-Projects/Business-Logic-Assessment|Business Logic Assessment]]** — the hardest to start, because there is no signature to look for. Run it after the access-control matrix, whose modelling habit it reuses.
8. **[[Mini-Projects/Cryptographic-Review-Project|Cryptographic Review Project]]** — do the padding-oracle and JWT labs first; without them this one is reading rather than testing.
9. **[[Mini-Projects/Protocol-Level-Assessment|Protocol-Level Assessment]]** — the most dangerous to run carelessly and the most demanding to set up, since you assemble the proxy chain yourself. Read its warning callout before you build anything.
10. **[[Mini-Projects/API-and-Web-Combined-Assessment|API and Web Combined Assessment]]** — best run late, because its whole method is re-testing UI controls against the API, and you need to be quick at both halves.

**Tier 3 — the professional wrapper (what separates a tester from a consultant).**

11. **[[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]]** — a different discipline in kind, and the one that maps onto white-box exams. It comes after the black-box projects because reading code is slower to become productive.
12. **[[Mini-Projects/Remediation-Verification-Project|Remediation Verification Project]]** — needs findings *and* fixes to retest, so it can only follow real work of your own.
13. **[[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]]** — replays your own attacks against instrumented targets, so it is worth nothing until you have attacks worth replaying. It is also the one that most improves the `Detection` section of everything you write afterwards.
14. **[[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]]** — run it against the findings the earlier projects produced. It works best with real material of your own, which is why it comes last rather than first.

## Best Practices

- Write the scope down before you start, and stop at its edge rather than drifting into the interesting thing next door.
- Time-box each capstone. Real assessments end on a date, and prioritising under a clock is part of the skill being taught.
- Take evidence as you go — request, response, timestamp — because reconstructing it afterwards never survives review.
- Keep a running test matrix, not just a findings list. Coverage is part of the deliverable, and "tested, not vulnerable" is a result worth recording.
- Describe impact in terms of what an attacker gains, not in terms of the vulnerability's name.
- Look for the chain. A low plus a low is often a high, and that combination is where capstones separate from labs.
- Include remediation a developer could actually implement, and a retest procedure that confirms it worked.
- Grade yourself against the project's Assessment Criteria honestly, including the criteria you failed.
- Redo one capstone weeks later without your notes; the second run is where the methodology sticks.

## Security Considerations

> [!warning] Capstone skills are engagement skills
> These projects rehearse the full shape of a real assessment, which means they rehearse its legal and ethical constraints too. Everything practised here is lawful only against systems you own or are contracted in writing to test.

- Run capstones exclusively against your own isolated lab targets, bound to `127.0.0.1`, never against a live site chosen because it "looked vulnerable".
- Use a throwaway browser profile for client-side work, with no logged-in sessions to anything you care about.
- Bug-bounty programmes are authorisation *with conditions* — scope, permitted techniques, rate limits and disclosure timelines all bind you.
- Reading published source is lawful; **running** someone else's deployment to confirm a finding is not. Stand up your own instance.
- If a source review turns up a genuine flaw in a maintained project, you are in responsible-disclosure territory: contact the maintainer privately and do not publish a working exploit before they have had a fair chance to fix it.
- Do not exfiltrate, retain, or publish data from a target beyond the minimum needed to prove a finding.
- Destructive proofs of concept belong in a lab; on a real engagement, demonstrate access without causing damage.
- Reports contain working exploitation detail and often extracted data — treat them as sensitive, and store and transmit them accordingly.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| You cannot find anything on an unguided target | You started testing before mapping. Enumerate routes, parameters, roles and file operations first; the map tells you where to test. |
| Every finding feels low severity | You are reporting bugs individually. Look for a chain — a low-impact finding plus a second one often becomes a high. |
| The project sprawls past its time box | Scope was never written down, or it was written and then ignored. Re-read your own Scope section and cut. |
| The proof of concept works for you but not for the reviewer | Hidden state: an existing session, a stale cookie, or a target left in a modified condition. Restore the baseline and reproduce from a clean browser profile. |
| The write-up takes longer than the testing | Evidence was collected after the fact. Capture request/response pairs while testing, not at the end. |
| A capstone stalls with no promising leads | Scope drift or fatigue. Return to the map, pick the least-tested area, and change technique rather than repeating the same payloads. |
| Results are not reproducible on a second run | The target's data changed. Reset the database or recreate the container before each capstone run. |
| A methodology step assumes a proxy you do not have | Burp is not installed on the authoring host, so every step has a documented command-line equivalent. Use the tool the step names; verify Burp menu paths against the vendor documentation for your release. |

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top Ten](https://owasp.org/www-project-top-ten/)
- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [PTES — Penetration Testing Execution Standard](http://www.pentest-standard.org/)
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [CVSS specification](https://www.first.org/cvss/)
- [Bugcrowd Vulnerability Rating Taxonomy](https://bugcrowd.com/vulnerability-rating-taxonomy)

## Related Notes

- [[Mini-Projects/Recon-and-Attack-Surface-Mapping|Recon and Attack Surface Mapping]] — the evidenced map that sets the ceiling on every other capstone.
- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the whole engagement arc against one application.
- [[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]] — every interpreter in one application, hunted by entry-point inventory.
- [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]] — principals × operations × objects, tested cell by cell.
- [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]] — the identity surface, worked as a test matrix.
- [[Mini-Projects/Business-Logic-Assessment|Business Logic Assessment]] — the findings no scanner produces, modelled rather than fuzzed.
- [[Mini-Projects/Client-Side-Security-Review|Client-Side Security Review]] — everything the application trusts the browser to enforce.
- [[Mini-Projects/Cryptographic-Review-Project|Cryptographic Review Project]] — every use of cryptography audited against the property it actually provides.
- [[Mini-Projects/Protocol-Level-Assessment|Protocol-Level Assessment]] — the HTTP chain beneath the application, and where its parsers disagree.
- [[Mini-Projects/API-and-Web-Combined-Assessment|API and Web Combined Assessment]] — one product through both front doors, and the gap between them.
- [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]] — white-box review of real published source.
- [[Mini-Projects/Remediation-Verification-Project|Remediation Verification Project]] — whether a fix removed the class or only the payload.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — the detections that would have caught you, measured rather than assumed.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — turning findings into the artefact a client acts on.
- [[Practical-Labs/Readme|Practical Labs]] — the targets and technique drills these capstones build on.
- [[Practical-Labs/Lab-Secure-Code-Review-Walkthrough|Lab: Secure Code Review Walkthrough]] — the guided source-to-sink drill to run before the source-review capstone.
- [[Exam-Preparation/Readme|Exam Preparation]] — the certification objective maps these capstones exercise.
- [[Flashcards/Readme|Flashcards]] — recall drills for the facts a capstone assumes are already automatic.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.

## Navigation

- **Home:** [[Readme|Course Home]]
