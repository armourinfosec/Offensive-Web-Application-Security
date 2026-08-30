# Methodology

The WSTG methodology module: fifteen notes anchoring a fourteen-note walk through the OWASP Web Security Testing Guide, from scoping an engagement to writing up findings, plus the [[Web-Attack-Research-Index|PortSwigger attack-research index]] that tracks the course's coverage of the field's current techniques — together they tell you in what order and to what standard the rest of this course's material should be tested.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Every other module in this course is organised by **vulnerability class** — injection, session management, access control, cryptography. This module is organised by **testing phase**, and it runs orthogonally to all of them. It is the *method*; they are the *material*. A category router here does not teach a new attack technique; it takes a slice of the OWASP Web Security Testing Guide (WSTG) — one numbered `§4.x` section — and tells you which of the course's own notes already answer each of its test cases, which answer them only partially, and which are not answered anywhere in the vault yet.

The backbone is **WSTG v4.2**, the current stable release, which defines **97** numbered test cases across twelve testing categories (`INFO` through `APIT`). Twelve additional cases exist only in the **v5.0-dev** branch under active development on GitHub; they are included here because they cover real, already-common testing ground (JWTs, OAuth, MFA, GraphQL, BOLA, concurrent sessions), but every one of them is marked with a **⁵** superscript and carries the footnote *"added in WSTG v5.0-dev; not present in stable v4.2"* wherever it is cited, so a case count or an ID copied out of this module can always be traced to the release that defines it. That brings the module's working total to **109** cases.

One ID does not fit the ⁵ convention cleanly. `WSTG-APIT-01` means different things in the two releases: in stable v4.2 it *is* "Testing GraphQL", the section's only defined case; in v5.0-dev it is reassigned to a new "API Reconnaissance" case, and GraphQL is renumbered to `WSTG-APIT-99⁵`. A bare `WSTG-APIT-01` citation is therefore version-ambiguous on its own terms, not just because v5.0-dev added something new — see [[WSTG-API-Testing]] for the full explanation and the reasoning behind treating the two GraphQL rows as the same test under two IDs.

**Coverage, stated honestly.** Of the 109 cases tracked across the twelve category routers, **98** resolve to a vault note that genuinely tests that case (`covered`, clean match), **10** more are marked `covered` but only on a **generous reading** — the target note tests a real part of the case, not the whole of it, and its router says so in prose (`WSTG-ATHN-09`, `-11⁵`, `WSTG-ATHZ-02`, `-03`, `WSTG-BUSL-01`, `-05`, `WSTG-IDNT-01`, `WSTG-INFO-04`, `-10`, `WSTG-SESS-01`), and **1** more is a **hub note** mapping — the router points at a module's own index note rather than a single dedicated technique note (`WSTG-ATHZ-05⁵`). No case in this module is `thin` or an undocumented gap: every case that was previously tested only tangentially has since been given its own dedicated vault note (98 + 10 + 1 = 109).
>
> Three of the 109 tracked IDs deserve a different caveat, not a coverage one. `WSTG-INFO-09`, `WSTG-ERRH-02`, and `WSTG-INPV-03` are retired in the stable WSTG v4.2 release — OWASP's own page for each is a one-line stub whose content was merged into a sibling case within the standard itself, before this module ever routed to a vault note. Each is kept as a full row here, and counted in the 109, purely for citation stability; see the callout in the relevant router ([[WSTG-Information-Gathering]], [[WSTG-Error-Handling]], [[WSTG-Input-Validation]]) for the merge target. Read "109 cases" as 109 citable WSTG IDs, not as 109 independently-testable things — three of them are the same standard content as a sibling ID, filed under two numbers.

## How to Use This Module

Work the module as one ordered walk, not as twelve independent references. Each category router ends with a `Next:` link to the one after it, so once you start at the top you can follow the chain to the end without returning here — this section exists to show the shape of that chain before you start.

1. **[[Scoping-and-Rules-of-Engagement-for-Web-Tests]]** — define scope, authorisation, and rules of engagement before any request leaves your machine. Nothing below this line is lawful without it.
2. **[[WSTG-Information-Gathering]]** (INFO, §4.1) — build the map: fingerprint the stack, enumerate entry points, chart the application's shape. Routes into [[Recon-and-Mapping/Readme|Recon & Mapping]].
3. **[[WSTG-Configuration-and-Deployment-Management]]** (CONF, §4.2) — audit the platform and deployment around the application: headers, admin interfaces, cloud storage, stale files. Routes into [[Crypto-and-Configuration/Readme|Cryptography & Configuration]].
4. **[[WSTG-Identity-Management]]** (IDNT, §4.3) — test how identities are created and governed: registration, provisioning, role definitions. Routes into [[Authentication-Testing/Readme|Authentication Testing]].
5. **[[WSTG-Authentication-Testing]]** (ATHN, §4.4) — test how identities are proven: credentials, lockout, password reset, MFA. Routes into [[Authentication-Testing/Readme|Authentication Testing]].
6. **[[WSTG-Authorization-Testing]]** (ATHZ, §4.5) — test what an authenticated identity can reach: path traversal, privilege escalation, IDOR, OAuth. Routes into [[Access-Control-Testing/Readme|Access Control Testing]].
7. **[[WSTG-Session-Management]]** (SESS, §4.6) — test how a proven identity is remembered across requests: cookies, fixation, hijacking, JWTs. Routes into [[Session-Management/Readme|Session Management]].
8. **[[WSTG-Input-Validation]]** (INPV, §4.7) — the largest category: every injection family plus HTTP-level abuse (verb tampering, parameter pollution, header injection, SSRF). Routes into [[Injection/Readme|Injection]] and [[Server-Side-Attacks/Readme|Server-Side Attacks]].
9. **[[WSTG-Error-Handling]]** (ERRH, §4.8) — what error output and stack traces leak. Routes into [[Crypto-and-Configuration/Readme|Cryptography & Configuration]].
10. **[[WSTG-Weak-Cryptography]]** (CRYP, §4.9) — TLS strength, padding oracles, unencrypted sensitive data, weak encryption. Routes into [[Crypto-and-Configuration/Readme|Cryptography & Configuration]].
11. **[[WSTG-Business-Logic-Testing]]** (BUSL, §4.10) — attacks on the application's rules rather than its parsers: workflow circumvention, rate/number limits, file upload abuse, payment logic. Routes into [[Business-Logic-and-Race-Conditions/Readme|Business Logic & Race Conditions]] and [[File-Handling/Readme|File Handling]].
12. **[[WSTG-Client-Side-Testing]]** (CLNT, §4.11) — everything that executes or is stored in the browser: DOM XSS, CORS, postMessage, WebSockets, browser storage, clickjacking. Routes into [[Client-Side-Attacks/Readme|Client-Side Attacks]].
13. **[[WSTG-API-Testing]]** (APIT, §4.12) — the API-shaped residue left after the rest of the categories: BOLA, GraphQL. Routes into [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]].
14. **[[Evidence-and-Reporting-for-Web-Findings]]** — close the loop: every category router feeds its evidence here, and this is where a finding becomes a report.

```text
Scoping and Rules of Engagement
  ▼  §4.1   INFO   Information Gathering
  ▼  §4.2   CONF   Configuration and Deployment Management
  ▼  §4.3   IDNT   Identity Management
  ▼  §4.4   ATHN   Authentication Testing
  ▼  §4.5   ATHZ   Authorization Testing
  ▼  §4.6   SESS   Session Management
  ▼  §4.7   INPV   Input Validation
  ▼  §4.8   ERRH   Error Handling
  ▼  §4.9   CRYP   Weak Cryptography
  ▼  §4.10  BUSL   Business Logic Testing
  ▼  §4.11  CLNT   Client-Side Testing
  ▼  §4.12  APIT   API Testing
  ▼
Evidence and Reporting for Web Findings
```

In practice the categories are not strictly serial — WSTG itself notes that phases overlap and a real engagement loops back as new entry points surface — but the order above reflects genuine dependency, not just the WSTG document's own section numbering: you cannot usefully test authorization (ATHZ) before you know how authentication works (ATHN), and you cannot fingerprint business logic flaws (BUSL) before you have mapped the application's routes (INFO).

## Learning Objectives

By the end of this module you will be able to:

- Explain why this module is organised by testing phase while the rest of the course is organised by vulnerability class, and use that distinction to decide when to consult a router versus a technique note.
- Name all twelve WSTG v4.2 testing categories in their canonical order and state, for any given vulnerability class taught elsewhere in the course, which category it falls under.
- Distinguish a v4.2 case from a v5.0-dev case by the ⁵ marker, and explain the `WSTG-APIT-01` version-ambiguity as the one case the marker convention cannot resolve on its own.
- Read a category router's "Coverage gaps" section and distinguish a clean match from a `generous reading` or `hub note` mapping, rather than assuming every `covered` row is a dedicated one-to-one match.
- Walk an engagement end-to-end through the module's fourteen-note WSTG sequence, from [[Scoping-and-Rules-of-Engagement-for-Web-Tests]] to [[Evidence-and-Reporting-for-Web-Findings]], citing the exact `WSTG-xxxx-nn` ID behind each finding — and consult the module's fifteenth note, [[Web-Attack-Research-Index]], separately, to check technique currency against the field's own recent research.

## Topics Covered

This module contains **15 notes**: twelve WSTG category routers, two sequence bookends (Scoping and Evidence), and the [[Web-Attack-Research-Index|attack-research index]] — a third non-router note that sits outside the sequential walk. Case counts are `v4.2 + v5.0-dev⁵` where a category has both.

| Note | WSTG | Cases | Routes into |
| --- | --- | --- | --- |
| [[Scoping-and-Rules-of-Engagement-for-Web-Tests]] | — | — | opens the sequence |
| [[WSTG-Information-Gathering]] | INFO §4.1 | 10 | [[Recon-and-Mapping/Readme\|Recon & Mapping]] |
| [[WSTG-Configuration-and-Deployment-Management]] | CONF §4.2 | 11 + 3⁵ | [[Crypto-and-Configuration/Readme\|Cryptography & Configuration]] |
| [[WSTG-Identity-Management]] | IDNT §4.3 | 5 | [[Authentication-Testing/Readme\|Authentication Testing]] |
| [[WSTG-Authentication-Testing]] | ATHN §4.4 | 10 + 1⁵ | [[Authentication-Testing/Readme\|Authentication Testing]] |
| [[WSTG-Authorization-Testing]] | ATHZ §4.5 | 4 + 1⁵ | [[Access-Control-Testing/Readme\|Access Control Testing]] |
| [[WSTG-Session-Management]] | SESS §4.6 | 9 + 2⁵ | [[Session-Management/Readme\|Session Management]] |
| [[WSTG-Input-Validation]] | INPV §4.7 | 19 + 1⁵ | [[Injection/Readme\|Injection]], [[Server-Side-Attacks/Readme\|Server-Side Attacks]] |
| [[WSTG-Error-Handling]] | ERRH §4.8 | 2 | [[Crypto-and-Configuration/Readme\|Cryptography & Configuration]] |
| [[WSTG-Weak-Cryptography]] | CRYP §4.9 | 4 | [[Crypto-and-Configuration/Readme\|Cryptography & Configuration]] |
| [[WSTG-Business-Logic-Testing]] | BUSL §4.10 | 9 + 1⁵ | [[Business-Logic-and-Race-Conditions/Readme\|Business Logic & Race Conditions]], [[File-Handling/Readme\|File Handling]] |
| [[WSTG-Client-Side-Testing]] | CLNT §4.11 | 13 + 1⁵ | [[Client-Side-Attacks/Readme\|Client-Side Attacks]] |
| [[WSTG-API-Testing]] | APIT §4.12 | 1 + 2⁵ | [[Modern-Web-and-API-Attacks/Readme\|Modern Web & API Attacks]] |
| [[Evidence-and-Reporting-for-Web-Findings]] | — | — | closes the sequence |
| [[Web-Attack-Research-Index]] | — | 50 (PortSwigger, not WSTG) | cross-cuts all modules — tracks currency, not a WSTG category |

**Totals: 97 v4.2 cases + 12 v5.0-dev cases = 109.** Of these, 98 are cleanly `covered`, 10 more are `covered` only on a generous reading flagged in their router's table, and 1 more is a `covered` hub-note mapping (98 + 10 + 1 = 109) — see each router's own "Coverage gaps" section for the specific IDs; none carry an undocumented gap or a `thin` reading. Three of the 109 (`WSTG-INFO-09`, `WSTG-ERRH-02`, `WSTG-INPV-03`) are retired merge stubs in stable v4.2, kept as rows for citation stability rather than as independently-testable cases — see "Coverage, stated honestly" above.

## Best Practices

- Read the category router *before* the technique note it points to, not after — the router's "Testing order" section explains why a phase is sequenced where it is, which the technique note itself usually assumes as background.
- Cite findings by their exact `WSTG-xxxx-nn` ID in reports, and append the ⁵ footnote whenever the ID is a v5.0-dev case — a bare ID copied without it silently implies v4.2 coverage that may not exist.
- Treat a router's `generous reading` or `hub note` verdict as a real caveat, not a rounding error: a generously-read case was tested by a note built for a narrower purpose, and a hub-note mapping points at a module's own index rather than one dedicated technique note.
- Do not skip categories to chase interesting findings — a BUSL logic flaw found before ATHN/ATHZ is finished is real, but stopping there leaves the rest of the application's identity and access surface unexamined.
- Route every finding through [[Evidence-and-Reporting-for-Web-Findings]] before considering a category closed; a finding that exists only in scratch notes is not evidence yet.

## Security Considerations

> [!warning] Test only what you are authorised to test
> This module assumes [[Scoping-and-Rules-of-Engagement-for-Web-Tests]] has already been completed and signed. Running any WSTG test case — even the passive INFO checks — against a target without documented authorisation is unlawful in most jurisdictions regardless of intent.

- The `generous reading` and `hub note` rows recorded in each router are an honest coverage statement, not an invitation to skip a WSTG case in a real engagement just because the vault's note only partially covers it — WSTG itself remains the authority; this module is a study aid built against it, not a substitute for it.
- `WSTG-APIT-01`'s version ambiguity is a citation-accuracy issue, not a testing-scope issue — test GraphQL regardless of which ID you file the finding under, and state which WSTG release your ID numbering follows in the report.
- The v5.0-dev cases are drawn from an actively developed branch and can be renumbered or reworded again before the eventual stable release; re-verify an ID against the current [WSTG checklist](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md) before citing it in client-facing material.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| A router cites a `WSTG-xxxx-nn` ID that doesn't match the number you remember from a WSTG PDF or old bookmark | You may be comparing v4.2 against v5.0-dev numbering, or vice versa — check the ⁵ marker and the router's References line for the release it cites, and see the `WSTG-APIT-01` callout in [[WSTG-API-Testing]] for the one case where this bites hardest. |
| A router's "Where it's covered" link leads to a note that only partially matches the WSTG case description | That row is marked `generous reading` or `hub note` for exactly this reason — read the router's own prose beneath the table, which explains what the linked note actually tests versus what WSTG asks for. |
| A category's case count here doesn't match a WSTG PDF you're holding | You're likely holding a different WSTG version, or counting a category's sub-checklist rather than its numbered cases; the counts in the Topics Covered table above are read directly from the case-by-case tsv this module was built from, not estimated. |
| You followed the `Next:` chain from a router and it stopped at [[Evidence-and-Reporting-for-Web-Findings]] with nowhere further to go | You reached the end of the chain — the Evidence note is the last of the module's fourteen sequential notes and deliberately carries no `Next:` of its own (the module's fifteenth note, [[Web-Attack-Research-Index|Web Attack Research Index]], sits outside the walk and is consulted separately); use its `Up:` link to return to this Readme rather than looping into an unrelated module. |

## References

- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/) — the stable backbone this module indexes.
- [OWASP WSTG checklist, master branch (v5.0-dev)](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md) — source for every ⁵-marked case.
- [OWASP Web Security Testing Guide project home](https://owasp.org/www-project-web-security-testing-guide/)

## Related Notes

- [[Methodology/Web-Attack-Research-Index|Web Attack Research Index]] — tracks this course's coverage against PortSwigger's annual Top-10 web hacking techniques (2021-2025), flagging which of the 50 ranked techniques are already taught and which are not, with a reason recorded for each gap.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — the ASVS-style verification checklist this module's test cases feed into.
- [[Web-Application-Fundamentals/Web-Application-Penetration-Test|Web Application Penetration Test]] — the course's deep topic index, organised by vulnerability class rather than testing phase.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.

## Navigation

- **Previous:** [[Web-Application-Fundamentals/Readme|1. Web Application Fundamentals]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Recon-and-Mapping/Readme|3. Recon & Mapping]]
