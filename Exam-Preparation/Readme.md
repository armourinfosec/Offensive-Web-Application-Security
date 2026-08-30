# Exam Preparation

Four maps that connect this course's notes to the certifications and learning paths it is aimed at — each built from what the vendor actually publishes, and each honest about what the vendor does not.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

---

## The maps

| Map | What it maps | Use it when |
| --- | --- | --- |
| [[Exam-Preparation/PortSwigger-Academy-Coverage-Map\|PortSwigger Academy Coverage Map]] | All **31 topics** of the Web Security Academy topic tree (272 labs) against this course's notes, graded ✅ Full · 🟡 Partial · ❌ Gap | You want to know what this course actually covers, and which topics you must learn elsewhere |
| [[Exam-Preparation/eWPTX-Objective-Mapping\|eWPTX Objective Mapping]] | INE's **published, weighted** seven-domain blueprint — all 22 objectives, verbatim — against this course | You are preparing for eWPTX and want to spend time in proportion to the domain weights |
| [[Exam-Preparation/OSWE-Objective-Mapping\|OSWE Objective Mapping]] | OffSec's published **WEB-300 course syllabus**, chapter by chapter, against the Secure Code Review module | You are preparing for a white-box, write-your-own-exploit exam |
| [[Exam-Preparation/BSCP-Objective-Mapping\|BSCP Objective Mapping]] | The Burp Suite Certified Practitioner exam's **three-stage structure** against this course, stage by stage | You are preparing for BSCP and need chain-building, not a topic list |

**Headline coverage, in one line each:**

- **Academy** — 24 ✅ · 5 🟡 · 2 ❌ across 31 topics. Gaps: GraphQL and Web LLM attacks — both covered by sibling courses, so both are navigation rather than knowledge gaps.
- **eWPTX** — 12 ✅ · 9 🟡 · 1 ❌ across 22 objectives. The weakest area is API Penetration Testing, which carries **25%** of the exam.
- **OSWE** — 6 chapters fully covered, 4 partial, 2 carrying named gaps. The biggest single gap is **debugging a running application**.
- **BSCP** — Stage 1 and Stage 2 are strongly covered; Stage 3 has two thin spots (stack-agnostic path traversal, SQL-based file read).

---

## The certification landscape — an honest statement

This is the part most course indexes get wrong, so it is stated plainly.

> [!warning] Only one of these four publishes an exam objective list
> Of the four targets in this folder, **exactly one — eWPTX — publishes a weighted objective blueprint** you can map against. The other three publish a topic tree, a course syllabus, or an exam format. Maps built on those are labelled as such, because calling a curriculum outline an "exam blueprint" is how study notes start lying.

Verified against each vendor's own pages on **2026-08-20**:

| Target | Vendor | Format (as published) | Objective list? |
| --- | --- | --- | --- |
| **Web Security Academy** | PortSwigger | Free, self-paced labs. **31 topics, 272 labs**, in three groups (server-side, client-side, advanced). Not a certification — there is no exam | 🟡 A public, enumerable **topic tree** with per-topic lab counts. The best substitute in this folder, and the reason this is the strongest map |
| **BSCP** — Burp Suite Certified Practitioner | PortSwigger | **Four hours**, **two applications**, **three stages** each: reach any user account, reach the admin interface, read `/home/carlos/secret`. Burp Suite Professional required; project file submitted for analysis; automated proctoring; five-year validity; no free retake | ❌ **None.** PortSwigger's stated standard is being able to solve every apprentice- and practitioner-level Academy lab unaided. The Academy tree is the de-facto syllabus |
| **eWPTX** — Web Application Penetration Tester eXtreme | INE | Hands-on and "100% practical", **auto-graded**, results in a few hours, sectional score report, one free retake within 14 days, three-year validity. **Duration and report requirements are not published** | ✅ **Yes** — seven weighted domains and 22 bullet objectives, published on the certification page |
| **OSWE** — OffSec Web Expert (WEB-300) | OffSec | **48-hour proctored** practical exam in a private VPN, professional report required per target, proof files required. Course advertised as 17 modules and 20 Challenge Labs | 🟡 A **course syllabus PDF** — but the only public edition carries a **2021** copyright and lists **14** chapters, against the 17 modules the course page advertises. Points and pass mark live in the Support Portal exam guide, which is not publicly retrievable |

Read that table as: **for three of the four, "objective mapping" means mapping against the closest verifiable public substitute**, and each map says which substitute it used and when it was read.

> [!note] Facts deliberately absent from these notes
> The BSCP pass mark, the BSCP price in figures, the eWPTX exam duration, the eWPTX price, and the OSWE points/pass-mark and tool restrictions are **not stated anywhere in this folder**. Not because they are unimportant — because they could not be retrieved from the vendor, and an exam guide is exactly where an invented number does real damage. Every one of them is a five-minute check on the vendor's own site.

### Choosing between them

They sit at different points on the same axis, which is why all four are here rather than one:

- The **Academy** is free, structured and graded per technique. Everyone starts here regardless of which exam they eventually book.
- **BSCP** tests speed and chaining with a specific toolchain. It is the cheapest way to prove practical web exploitation, and the hardest to fake.
- **eWPTX** tests breadth of advanced technique against a published blueprint, with a quarter of the weight on APIs.
- **OSWE** tests something different in kind: reading source you have never seen and writing a working exploit for it. It is the only one of the four where the deliverable is code.

A candidate who works this course, closes its named gaps, and can chain three vulnerability classes under a clock is prepared for the first three. OSWE additionally requires a habit this course does not yet teach — see its map.

---

## What is not installed on the authoring host

Stated once here so no map has to be read sceptically:

| Tool | Status | Consequence |
| --- | --- | --- |
| `ffuf`, `arjun`, `mitmproxy`, `curl`, `httpie`, `wscat`, `docker`, `python3`, `git` | ✅ Installed | Anything written about these can be reproduced |
| **Burp Suite** (Community or Professional) | ❌ Not installed | Every Burp note is documentation-derived. Menu paths drift between releases — verify in your own Burp. **Burp Professional is mandatory for the BSCP exam** |
| **sqlmap** | ❌ Not installed | The sqlmap note is documentation-derived; verify flags against your own install before an auto-graded exam |
| **ysoserial** | ❌ Not installed | Gadget-chain generation is described, not demonstrated |
| **semgrep**, **CodeQL** | ❌ Not installed | The static-analysis rule-authoring note is a discipline note, not a captured run |

The DVWA material in [[Practical-Labs/Readme|Practical Labs]] is the opposite case: it was captured from a container actually run on this host, bound to `127.0.0.1:8081` because port 8080 was already occupied. Those five labs show real output.

The rest of the lab collection splits three ways, and knowing which is which matters when you are using a lab to judge your own readiness:

| Lab group | Evidence | How to use it for exam prep |
| --- | --- | --- |
| The five **DVWA** labs | Verbatim captured output | If your result differs from the note, the difference is real information about your setup — chase it |
| The **self-hosted** labs — JWT, prototype pollution, race conditions, secure code review, SSRF Part A | Target built from source printed in the note and exercised here | Reproducible end to end; the closest thing in this vault to an exam-condition rehearsal |
| **Juice Shop**, **WebGoat**, SSRF Part B, and the **smuggling** desync figures | Authored from published source and vendor documentation; response bodies labelled illustrative | Confirm against your own instance. Noticing where a reconstruction diverges from reality is itself an exam-relevant skill |

---

## How to use these maps

1. **Start with coverage, not with reading.** Open the [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] and find the ❌ and 🟡 rows. Those are the only places this vault will not carry you, and each one names where to go instead.
2. **Pick your exam, then re-weight.** A ✅ in a 10% domain is worth less than a 🟡 in a 25% one. The eWPTX map is ordered by published weight for exactly this reason.
3. **Grade yourself by doing.** A ✅ grades the *note*, never you. You are covered on a topic when you have exploited it unaided against something that did not signpost the bug.
4. **Practise the exam's shape, not just its content.** BSCP is a three-stage chain. OSWE is source-to-exploit. eWPTX is auto-graded breadth. These are different skills from knowing the vulnerability classes, and each map ends with a plan for its own shape.
5. **Work against a clock early.** Four hours, or 48, or an unpublished duration — pace is a separate skill and it degrades first under pressure.
6. **Re-date a map before trusting it.** Every map records the date its vendor pages were read. PortSwigger adds topics, INE has already restructured eWPTX once, and OffSec's public syllabus is years behind its course. A stale map is a false sense of readiness.

---

## Revision cycle

| Step | Material | Deliverable |
| --- | --- | --- |
| Recall | [[Flashcards/Readme\|Flashcards]] — seven decks across OWASP, injection, client-side, authentication, server-side, crypto and tooling | An honest read on what you have lost |
| Coverage | The ❌ and 🟡 rows of whichever map matches your exam | A shortlist of topics to learn elsewhere |
| Technique | The module note named in that row | One technique understood |
| Repetition | [[Practical-Labs/Readme\|Practical Labs]] — fifteen labs against DVWA, Juice Shop, WebGoat and purpose-built targets, plus [[Practical-Labs/Lab-Template\|Lab Template]] for writing your own | A working exploit reproduced from memory |
| Integration | [[Mini-Projects/Readme\|Mini Projects]] — five timed capstones, 8–18 h each, each with its own assessment criteria | A full assessment run end to end |
| Output | [[Mini-Projects/Web-Pentest-Report-Writing\|Web Pentest Report Writing]] | A report you would submit |

---

## Security considerations

> [!warning] Certification does not extend authorisation
> Passing an exam grants a credential, not permission. Every technique in this course remains lawful only against systems you own or are contracted in writing to test.

- Practise exclusively on your own lab targets and on platforms whose terms explicitly permit it.
- Vendor exam environments carry their own rules — non-disclosure terms, permitted tooling, restrictions on automation. Read and follow them; several of these exams inspect your tooling artefacts afterwards.
- Do not share, seek or repost exam content. Beyond the ethics, it invalidates both the credential and the preparation.
- Bind deliberately vulnerable containers to `127.0.0.1` and treat exam reports and practice write-ups as sensitive — both contain working exploitation detail.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| You cannot find a vendor's objective list | Because three of the four do not publish one. Read the landscape table above and use the substitute the relevant map names. |
| A map's counts differ from the vendor's site today | The site is newer. Vendors change syllabi silently; the vendor always wins, and the map should be re-dated. |
| Revision feels endless and unfocused | You are revising by folder rather than by objective. Work the ❌ and 🟡 rows of one map and stop reading the ✅ rows. |
| You solve guided labs but stall on unguided targets | Practice has been too structured. Move to unmodified applications in the local range, where nothing signposts the bug. |
| Reporting takes longer than exploitation | Evidence is being reconstructed at the end. Capture request/response pairs as you go. |
| A third-party summary contradicts a vendor page | The summary is out of date — this is especially common for eWPTX, whose pre-INE format is widely described online and no longer verifiable. The vendor page wins. |
| A documented tool behaves differently from a note | Check the installed-tools table above. Several tools are documented here but not installed on the authoring host. |

---

## References

- [PortSwigger — All Web Security Academy topics](https://portswigger.net/web-security/all-topics)
- [PortSwigger — Burp Suite Certified Practitioner](https://portswigger.net/web-security/certification)
- [PortSwigger — How the BSCP exam process works](https://portswigger.net/web-security/certification/how-it-works)
- [INE Security — eWPTX certification](https://ine.com/security/certifications/ewptx-certification)
- [OffSec — WEB-300: Advanced Web Attacks and Exploitation (OSWE)](https://www.offsec.com/courses/web-300/)
- [OffSec — AWAE / WEB-300 syllabus PDF (2021 edition)](https://www.offsec.com/documentation/awae-syllabus.pdf)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

## Related

- [[Exam-Preparation/PortSwigger-Academy-Coverage-Map|PortSwigger Academy Coverage Map]] — the strongest map here, and the starting point for all four exams.
- [[Exam-Preparation/eWPTX-Objective-Mapping|eWPTX Objective Mapping]] — the only published, weighted blueprint of the four.
- [[Exam-Preparation/OSWE-Objective-Mapping|OSWE Objective Mapping]] — the white-box syllabus, anchored on Secure Code Review.
- [[Exam-Preparation/BSCP-Objective-Mapping|BSCP Objective Mapping]] — the three-stage chain, mapped stage by stage.
- [[Practical-Labs/Readme|Practical Labs]] — the hands-on track every one of these exams demands.
- [[Mini-Projects/Readme|Mini Projects]] — timed, report-producing capstones that rehearse exam conditions.
- [[Flashcards/Readme|Flashcards]] — recall drills for the facts an exam expects instantly.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.

## Navigation

- **Home:** [[Readme|Course Home]]
