# Flashcards

Spaced-repetition decks that drill the recallable facts of web application security — the definitions, defences, headers, and identifiers you need instantly rather than after a search.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Most of this course teaches judgement, which flashcards cannot help with. But judgement rests on a layer of hard facts that must be immediate: which header stops which attack, what a given SameSite value actually does, which JWT algorithm confusion is which, what a specific HTTP status implies about a back end. Hesitating on those in an exam costs marks; hesitating on them during an assessment costs hours. That layer is what these decks are for.

Seven decks are now authored, holding **336 cards** in total — 56, 46, 46, 46, 53, 43 and 46 across the seven, as the deck index below records. Every factual claim on a card was checked against a primary source — the published OWASP documents, the IETF RFC, the MDN reference, the vendor's own documentation, or output captured live on the authoring host. Cards that quote captured output are labelled as facts from the DVWA run described in [[Practical-Labs/Readme|Practical Labs]]; cards about tools not installed here say so on the card itself.

## Deck index

| Deck | Cards | Covers |
| --- | --- | --- |
| [[Flashcards/OWASP-Top-10-Flashcards\|OWASP Top 10]] | 56 | The 2021 identifiers and exact titles, what each category means, the lineage from 2017, and the 2025 successor list. |
| [[Flashcards/Injection-Flashcards\|Injection]] | 46 | SQL injection (union, blind, error-based, out-of-band), OS command injection, code and template injection, NoSQL, LDAP and XPath. |
| [[Flashcards/Client-Side-Flashcards\|Client-Side]] | 46 | XSS types and sinks, CSP directives and bypasses, CSRF and SameSite, clickjacking, prototype pollution, DOM clobbering, XS-Leaks. |
| [[Flashcards/Authentication-and-Session-Flashcards\|Authentication and Sessions]] | 46 | Username enumeration, brute force, MFA bypasses, password reset, cookie attributes, fixation, JWT, OAuth and SAML. |
| [[Flashcards/Server-Side-and-Protocol-Flashcards\|Server-Side and Protocol]] | 53 | SSRF and cloud metadata, file inclusion and upload, deserialization, XXE, request smuggling and desync, cache poisoning and deception. |
| [[Flashcards/Cryptography-and-Configuration-Flashcards\|Cryptography and Configuration]] | 43 | Padding oracles, length extension, ECB and CBC misuse, weak randomness, password storage, transport security, headers, CORS, misconfiguration. |
| [[Flashcards/Tooling-and-Methodology-Flashcards\|Tooling and Methodology]] | 46 | Burp Suite components, the reconnaissance chain, the tools installed here, the WSTG phases, risk rating and report structure. |

## How the format works

Every card is a single bare line — no bullet, no numbering — carrying the question, a double-colon separator, and the answer, grouped under an `## Topic` heading. That is the Obsidian **spaced-repetition** plugin's inline format:

```markdown
Which cookie attribute prevents the cookie from being read by client-side JavaScript?::HttpOnly
```

Note the shape precisely: no leading bullet, no trailing period after the question mark, and no spaces around the separator. A card that starts with `-` is a list item and is never scheduled.

| Separator | Card type |
| --- | --- |
| Two colons on one line | Single-line card, asked in one direction only. |
| Three colons on one line | Single-line reversed card, asked in both directions. |
| A lone question mark on its own line | Multi-line card, with the question above and the answer below. |
| A doubled question mark on its own line | Multi-line reversed card. |

These decks use the two-colon single-line form throughout, deliberately: a reversed card only makes sense when the answer uniquely identifies the question, which is rarely true of a security definition.

> [!important] The plugin must be told to scan these files
> By default the plugin only reads notes carrying the `#flashcards` tag. This vault has no tag convention, so the decks carry no tags. Do one of two things in the plugin's settings before your first review: enable **Convert folders to decks and subdecks**, which turns this folder into a deck tree automatically, or add `#flashcards/Web` to the top of each deck note yourself. Nothing is scheduled until one of those is done.

Sub-decks follow the tag path, so `#flashcards/Web/Injection` nests under `#flashcards/Web`. If you prefer folder-based decks, the folder name becomes the deck name and no editing is needed.

## Learning Objectives

By the end of this module you will be able to:

- Recall core web-security definitions and defences without looking them up.
- State the correct defence for a given attack class, and its limitations.
- Name the security-relevant HTTP headers and describe precisely what each one constrains.
- Distinguish attack classes that are commonly confused, such as reflected versus stored versus DOM-based cross-site scripting.
- Recall the OWASP Top Ten identifiers for both the 2021 and 2025 editions, and say which edition a report is mapped to.
- Write your own cards in question-then-double-colon-then-answer form from the material you keep forgetting.

## Why these facts, and what forgetting them costs

Cards were selected for one property: forgetting them changes the outcome of a test or a report. The table below shows the pattern, drawn from cards in each deck.

| Fact | Consequence if forgotten |
| --- | --- |
| `SameSite=Lax` excludes cross-site POST but not a state-changing GET. | You report CSRF on an endpoint the browser already protects, and miss the GET endpoint that is genuinely exploitable. |
| A wildcard allow-origin is rejected on a credentialed request; a reflected origin is not. | You dismiss a reflected-origin CORS policy as equivalent to the wildcard, and hand back a critical finding as informational. |
| `'unsafe-inline'` is ignored when a nonce is present. | You mark a nonce-based CSP as weak because the legacy keyword is still in the header, and lose credibility on the whole report. |
| The `alg` header is attacker-controlled input. | You verify a JWT's signature in a review and call the code correct, missing algorithm confusion entirely. |
| CL.TE means the front end trusts content-length and the back end trusts transfer-encoding. | You test the wrong direction, see nothing, and record a desync-prone stack as not vulnerable. |
| Prototype pollution needs a gadget to have impact. | You report a polluted prototype with no demonstrated consequence, and the finding is closed as theoretical. |
| Escaping does not help in a numeric or ORDER BY context. | You accept an escaping-based fix at retest and sign off an application that is still injectable. |
| HSTS preload requires a max-age of at least 31536000 with includeSubDomains and preload. | You advise a client to submit a domain that will be rejected, or fail to spot why their submission was. |
| DVWA's stored hashes are unsalted MD5. | You describe cracked credentials as a brute-force result rather than a storage failure, and remediate the wrong control. |
| A CVSS base score deliberately excludes environment. | You let a base score set client priority, and the most urgent real risk is scheduled behind a higher-scoring irrelevance. |
| Burp Suite is not installed on this authoring host. | You repeat a menu path from memory that does not exist in the reader's version, and the note stops being trustworthy. |

## Practical Labs

> [!note] Hands-on labs
> Flashcards are recall support, not practice. Pair every deck with the matching work in [[Practical-Labs/Readme|Practical Labs]] — fifteen labs, of which the five DVWA ones carry verbatim captured output — and with the five capstones in [[Mini-Projects/Readme|Mini Projects]]: exploit the bug on a real target first, then drill the facts around it, and the cards stop being trivia. A useful loop is to finish a lab session, note every fact you had to look up mid-exploit, and turn each one into a card — cards written from your own friction are worth far more than cards written from a syllabus.

Where each deck earns its keep:

| Deck | Practise it against |
| --- | --- |
| Injection | [[Practical-Labs/Lab-DVWA-SQL-Injection\|Lab: DVWA SQL Injection]] and [[Practical-Labs/Lab-DVWA-Command-Injection\|Lab: DVWA Command Injection]] |
| Client-Side | [[Practical-Labs/Lab-DVWA-Reflected-XSS\|Lab: DVWA Reflected XSS]], [[Practical-Labs/Lab-DVWA-CSRF\|Lab: DVWA CSRF]], [[Practical-Labs/Lab-Prototype-Pollution-to-XSS\|Lab: Prototype Pollution to XSS]] |
| Authentication and Sessions | [[Practical-Labs/Lab-JWT-Algorithm-Confusion\|Lab: JWT Algorithm Confusion]] and [[Mini-Projects/Authentication-and-Session-Audit\|Authentication and Session Audit]] |
| Server-Side and Protocol | [[Practical-Labs/Lab-SSRF-and-Cloud-Metadata\|Lab: SSRF and Cloud Metadata]], [[Practical-Labs/Lab-DVWA-File-Inclusion\|Lab: DVWA File Inclusion]], [[Practical-Labs/Lab-Request-Smuggling-Detection\|Lab: Request Smuggling Detection]] |
| Cryptography and Configuration | [[Practical-Labs/Lab-Juice-Shop-XSS-and-CSP\|Lab: Juice Shop XSS and CSP]] and [[Mini-Projects/Client-Side-Security-Review\|Client-Side Security Review]] |
| Tooling and Methodology | [[Mini-Projects/Full-Web-Application-Assessment\|Full Web Application Assessment]] and [[Mini-Projects/Web-Pentest-Report-Writing\|Web Pentest Report Writing]] |
| OWASP Top 10 | Every lab's metadata line names the category it maps to — read it before you start, not after. |

## Best Practices

- One fact per card. If the answer needs a comma-separated list of six things, split it.
- Phrase the question so exactly one answer is correct; ambiguous cards teach hesitation.
- Prefer "which defence stops X" over "what is X" — application beats definition.
- Add cards from your own mistakes, not just from the course text.
- Review daily and briefly; the schedule only works if you let the plugin choose the interval.
- Delete or rewrite a card you keep failing rather than grinding it — a persistently failed card is usually a badly written one.
- Keep cards version-neutral, and where a version genuinely matters, put the version on the card so it can be re-checked.
- Never let a double colon appear inside a question or an answer, or the plugin will split the card in the wrong place.

## Security Considerations

> [!warning] Recall is not authorisation
> Memorising an attack does not make performing it lawful. Every technique drilled in these decks is legal only against systems you own or have explicit written permission to test.

- Never put live credentials, tokens, client names, or engagement data on a card — decks get synced, shared, and backed up.
- Keep exploit payloads on cards generic and illustrative; a card is a memory aid, not a weapons cache.
- The DVWA credentials and hashes that appear on cards are the published defaults of a deliberately vulnerable training application, not anyone's secrets.
- Drill the remediation alongside the attack, so recall under pressure produces advice rather than only exploitation.
- Confident recall of a wrong fact is worse than uncertainty — verify a card against a primary source before you trust it.
- Treat any card touching cryptography, protocol detail, or a published list as perishable; the OWASP Top Ten cards already carry two editions for exactly this reason.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Cards are not scheduled for review | The plugin has not been told to scan this folder. Enable "Convert folders to decks and subdecks", or add a flashcards tag to each deck note. |
| A line does not become a card | The separator is wrong, or the question and answer were split across two lines. Keep the whole card on one line with exactly two colons. |
| The plugin treats one card as several | An extra double colon appears inside the question or answer text. Rephrase so the separator occurs once. |
| A heading line becomes a card | A topic heading contains a double colon. Topic headings must be plain text. |
| Reviews take an hour a day | Too many cards were added at once — 336 is more than a single sitting. Add one deck at a time and let the backlog drain. |
| You can recall the answer but cannot use it | The deck outpaced the practice. Go back to the labs — recall without application is exactly the failure mode flashcards invite. |
| A card contradicts a module note | One of the two is out of date. Fix both, and prefer the primary source over either. |
| An OWASP card seems wrong | Check which edition it names. The 2021 and 2025 lists reuse the same identifiers for different categories. |

## References

- [Obsidian spaced-repetition plugin](https://github.com/st3v3nmw/obsidian-spaced-repetition)
- [OWASP Top Ten project](https://owasp.org/www-project-top-ten/)
- [OWASP Top 10:2021](https://owasp.org/Top10/2021/)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [OWASP Web Security Testing Guide (stable)](https://owasp.org/www-project-web-security-testing-guide/stable/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [MDN — Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [MDN — Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin)
- [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [PortSwigger — Burp Suite tools documentation](https://portswigger.net/burp/documentation/desktop/tools)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/rfc9700/)
- [Microsoft Learn — BinaryFormatter security guide](https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide)
- [AWS — Access instance metadata for an EC2 instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html)
- [HSTS preload submission requirements](https://hstspreload.org/)
- [CWE-1321 — Prototype Pollution](https://cwe.mitre.org/data/definitions/1321.html)

## Related Notes

- [[Flashcards/OWASP-Top-10-Flashcards|OWASP Top 10 Flashcards]] — the 2021 and 2025 lists, identifiers and titles.
- [[Flashcards/Injection-Flashcards|Injection Flashcards]] — every injection family, with the captured DVWA facts.
- [[Flashcards/Client-Side-Flashcards|Client-Side Flashcards]] — XSS, CSP, CSRF, clickjacking and the DOM attack surface.
- [[Flashcards/Authentication-and-Session-Flashcards|Authentication and Session Flashcards]] — credentials, cookies, tokens and federation.
- [[Flashcards/Server-Side-and-Protocol-Flashcards|Server-Side and Protocol Flashcards]] — SSRF, deserialization, XXE, desync and caching.
- [[Flashcards/Cryptography-and-Configuration-Flashcards|Cryptography and Configuration Flashcards]] — crypto misuse, headers and misconfiguration.
- [[Flashcards/Tooling-and-Methodology-Flashcards|Tooling and Methodology Flashcards]] — tools, WSTG phases, rating and reporting.
- [[Practical-Labs/Readme|Practical Labs]] — the hands-on work these decks reinforce.
- [[Exam-Preparation/Readme|Exam Preparation]] — the objective maps the decks are weighted against.
- [[Mini-Projects/Readme|Mini Projects]] — capstones that assume this material is already automatic.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.

## Navigation

- **Home:** [[Readme|Course Home]]
