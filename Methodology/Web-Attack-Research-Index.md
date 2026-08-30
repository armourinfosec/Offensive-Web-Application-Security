# Web Attack Research Index

This index tracks PortSwigger's annual Top-10 web hacking techniques (2021-2025 — the 50 community-voted, judge-ranked write-ups from [research/top-10-web-hacking-techniques](https://portswigger.net/research/top-10-web-hacking-techniques)) against what this course actually teaches. It exists so a reader can tell, technique by technique, whether the vault lets them attempt it or only names it.

## How to read this table

This index uses four verdicts. `✅` means an existing note already lets a reader attempt the technique end to end — the linked note is built from (or squarely covers) that exact research. `🟡` (`DEEPEN-EXISTING`) means a note names the general vulnerability class but a reader could not attempt this specific technique from it as written. `⏳` (`TEACH-NEW`) means no note in this course covers it at all; it is queued for a later wave. `⛔` (`SKIP`) means the technique is deliberately out of scope for this course, with a reason. Every `🟡` and `⏳` row's reason is recorded once, by technique name, in [Coverage gaps](#coverage-gaps) below; every `⛔` row's reason is recorded in [Deliberate omissions](#deliberate-omissions) below — neither is repeated in the table.

## 2025

| Year | Technique | Researcher | Verdict | Where it's taught | Primary source |
|---|---|---|---|---|---|
| 2025 | Parser Differentials: When Interpretation Becomes a Vulnerability | @joernchen | 🟡 | — | [write-up](https://www.youtube.com/watch?v=Dq_KVLXzxH8) |
| 2025 | Playing with HTTP/2 CONNECT | @flomb | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks\|HTTP-2 Desync Attacks]] | [write-up](https://blog.flomb.net/posts/http2connect/) |
| 2025 | XSS-Leak: Leaking Cross-Origin Redirects | Salvatore Abello | ✅ | [[Client-Side-Attacks/XS-Leaks\|XS-Leaks]] | [write-up](https://blog.babelo.xyz/posts/cross-site-subdomain-leak/) |
| 2025 | Next.js, cache, and chains: the stale elixir | Rachid Allam | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning\|Web Cache Poisoning]] | [write-up](https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir) |
| 2025 | Cross-Site ETag Length Leak | Takeshi Kaneko | ✅ | [[Client-Side-Attacks/XS-Leaks\|XS-Leaks]] | [write-up](https://blog.arkark.dev/2025/12/26/etag-length-leak) |
| 2025 | SOAPwn: Pwning .NET Framework Apps Through HTTP Client Proxies And WSDL | Piotr Bazydlo | ✅ | [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|Insecure Deserialization Chains]] | [write-up](https://watchtowr.com/wp-content/uploads/SOAPwnwatchtowr_soappwn-research-whitepaper_10-12-2025.pdf) |
| 2025 | Lost in Translation: Exploiting Unicode Normalization | Ryan and Isabella Barnett | ✅ | [[Injection/Unicode-Normalization-Attacks\|Unicode Normalization Attacks]] | [write-up](https://www.youtube.com/watch?v=ETB2w-f3pM4) |
| 2025 | Novel SSRF Technique Involving HTTP Redirect Loops | @shubs | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Server-Side-Request-Forgery\|Server-Side Request Forgery]] | [write-up](https://slcyber.io/research-center/novel-ssrf-technique-involving-http-redirect-loops/) |
| 2025 | ORM Leaking More Than You Joined For | Alex Brown | ✅ | [[Injection/ORM-Leak-Vulnerabilities\|ORM Leak Vulnerabilities]] | [write-up](https://www.elttam.com/blog/leaking-more-than-you-joined-for/) |
| 2025 | Successful Errors: New Code Injection and SSTI Techniques | Vladislav Korchagin | ✅ | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Detecting-SSTI\|Detecting SSTI]] | no write-up linked by source page |

## 2024

| Year | Technique | Researcher | Verdict | Where it's taught | Primary source |
|---|---|---|---|---|---|
| 2024 | Hijacking OAuth flows via Cookie Tossing | Elliot Ward | ✅ | [[Session-Management/Session-Fixation\|Session Fixation]] | [write-up](https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing/) |
| 2024 | ChatGPT Account Takeover - Wildcard Web Cache Deception | Harel | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Deception\|Web Cache Deception]] | [write-up](https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html) |
| 2024 | OAuth Non-Happy Path to ATO | Oxrz | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Token-Leakage\|OAuth Token Leakage]] | [write-up](https://blog.voorivex.team/oauth-non-happy-path-to-ato) |
| 2024 | CVE-2024-4367 - Arbitrary JavaScript execution in PDF.js | Thomas Rinsma | ⛔ | — | [write-up](https://codeanlabs.com/blog/research/cve-2024-4367-arbitrary-js-execution-in-pdf-js/) |
| 2024 | DoubleClickjacking: A New Era of UI Redressing | Paulos Yibelo | ✅ | [[Client-Side-Attacks/Clickjacking\|Clickjacking]] | [write-up](https://www.paulosyibelo.com/2024/12/doubleclickjacking-what.html) |
| 2024 | Exploring the DOMPurify library: Bypasses and Fixes | Mizu | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Cross-Site-Scripting(XSS)\|Cross-Site Scripting (XSS)]] | [write-up](https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes) |
| 2024 | WorstFit: Unveiling Hidden Transformers in Windows ANSI | Orange Tsai and splitline | ✅ | [[Injection/OS-Command-Injection/OS-Command-Injection\|OS Command Injection]] | [write-up](https://blog.orange.tw/posts/2025-01-worstfit-unveiling-hidden-transformers-in-windows-ansi/) |
| 2024 | Unveiling TE.0 HTTP Request Smuggling | Paolo Arnolfo, Guillermo Gregorio, @_medusa_1_ | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Request-Smuggling\|HTTP Request Smuggling]] | [write-up](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/) |
| 2024 | SQL Injection Isn't Dead: Smuggling Queries at the Protocol Level | Paul Gerste | ✅ | [[Injection/Database-Wire-Protocol-Query-Smuggling\|Database Wire Protocol Query Smuggling]] | [write-up](https://media.defcon.org/DEF%20CON%2032/DEF%20CON%2032%20presentations/DEF%20CON%2032%20-%20Paul%20Gerste%20-%20SQL%20Injection%20Isn%27t%20Dead%20Smuggling%20Queries%20at%20the%20Protocol%20Level.pdf) |
| 2024 | Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server | Orange Tsai | ✅ | [[Server-Side-Attacks/Apache-HTTP-Server-Confusion-Attacks\|Apache HTTP Server Confusion Attacks]] | [write-up](https://blog.orange.tw/posts/2024-08-confusion-attacks-en/) |

## 2023

| Year | Technique | Researcher | Verdict | Where it's taught | Primary source |
|---|---|---|---|---|---|
| 2023 | can I speak to your manager? hacking root EPP servers to take control of zones | Sam Curry, Brett Buerhaus, Rhys Elsmore, Shubham Shah | ⛔ | — | [write-up](https://hackcompute.com/hacking-epp-servers/) |
| 2023 | Cookie Crumbles: Breaking and Fixing Web Session Integrity | Marco Squarcina, Pedro Adao, Lorenzo Veronese, Matteo Maffei | ✅ | [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-Token-Flaws\|CSRF Token Flaws]] | [write-up](https://www.usenix.org/conference/usenixsecurity23/presentation/squarcina) |
| 2023 | From Akamai to F5 to NTLM... with love. | D3d and deadvolvo | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Request-Smuggling\|HTTP Request Smuggling]] | [write-up](https://blog.malicious.group/from-akamai-to-f5-to-ntlm/) |
| 2023 | How I Hacked Microsoft Teams and got $150,000 in Pwn2Own | Masato Kinugawa | ⛔ | — | [write-up](https://speakerdeck.com/masatokinugawa/how-i-hacked-microsoft-teams-and-got-150000-dollars-in-pwn2own) |
| 2023 | HTTP Request Splitting vulnerabilities exploitation | Sergey Bobrov | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Request-Smuggling\|HTTP Request Smuggling]] | [write-up](https://offzone.moscow/upload/iblock/11a/sagouc86idiapdb8f29w41yaupqv6fwv.pdf) (dead link — see note) |
| 2023 | Exploiting HTTP Parsers Inconsistencies | Rafael da Costa Santos | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Parser-Inconsistencies\|HTTP Parser Inconsistencies]] | [write-up](https://rafa.hashnode.dev/exploiting-http-parsers-inconsistencies) |
| 2023 | PHP filter chains: file read from error-based oracle | Remi Matasse | ✅ | [[File-Handling/File-Inclusion-Vulnerability/PHP-Wrappers-for-Local-File-Inclusion-Exploitation\|PHP Wrappers for Local File Inclusion Exploitation]] | [write-up](https://www.synacktiv.com/publications/php-filter-chains-file-read-from-error-based-oracle) |
| 2023 | SMTP Smuggling - Spoofing E-Mails Worldwide | Timo Longin | ⛔ | — | [write-up](https://sec-consult.com/blog/detail/smtp-smuggling-spoofing-e-mails-worldwide/) |
| 2023 | Exploiting Hardened .NET Deserialization | Piotr Bazydlo | ✅ | [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization-Chains\|Insecure Deserialization Chains]] | [write-up](https://github.com/thezdi/presentations/blob/main/2023_Hexacon/whitepaper-net-deser.pdf) |
| 2023 | Smashing the state machine: the true potential of web race conditions | James Kettle | ✅ | [[Business-Logic-and-Race-Conditions/Race-Conditions/Single-Packet-Attack\|Single-Packet Attack]] | [write-up](https://portswigger.net/research/smashing-the-state-machine) |

## 2022

| Year | Technique | Researcher | Verdict | Where it's taught | Primary source |
|---|---|---|---|---|---|
| 2022 | Exploiting Web3's Hidden Attack Surface: Universal XSS on Netlify's Next.js Library | Sam Curry and Shubham Shah | ✅ | [[HTTP-Desync-and-Caching/Netlify-NextJS-Image-Optimizer-Chain\|Netlify Next.js Image Optimizer Chain]] | [write-up](https://samcurry.net/universal-xss-on-netlifys-next-js-library/) |
| 2022 | Practical client-side path-traversal attacks | Medi | ✅ | [[Client-Side-Attacks/Client-Side-Path-Traversal\|Client-Side Path Traversal]] | [write-up](https://mr-medi.github.io/research/2022/11/04/practical-client-side-path-traversal-attacks.html) |
| 2022 | Psychic Signatures in Java | Neil Madden | ✅ | [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/JWT-Authentication-Bypass-via-Flawed-Signature-Verification\|JWT Authentication Bypass via Flawed Signature Verification]] | [write-up](https://neilmadden.blog/2022/04/19/psychic-signatures-in-java/) |
| 2022 | Worldwide Server-side Cache Poisoning on All Akamai Edge Nodes | Jacopo Tediosi | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning\|Web Cache Poisoning]] | [write-up](https://medium.com/@jacopotediosi/worldwide-server-side-cache-poisoning-on-all-akamai-edge-nodes-50k-bounty-earned-f97d80f3922b) |
| 2022 | Making HTTP header injection critical via response queue poisoning | James Kettle | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Exploiting-Request-Smuggling\|Exploiting Request Smuggling]] | [write-up](https://portswigger.net/research/making-http-header-injection-critical-via-response-queue-poisoning) |
| 2022 | Bypassing .NET Serialization Binders | Markus Wulftange | ✅ | [[Secure-Code-Review/DotNet-Sink-Taxonomy\|.NET Sink Taxonomy]] | [write-up](https://codewhitesec.blogspot.com/2022/06/bypassing-dotnet-serialization-binders.html) |
| 2022 | Hacking the Cloud with SAML | Felix Wilhelm | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/SAML-Signature-Wrapping\|SAML Signature Wrapping]] | [write-up](https://www.youtube.com/watch?v=WHn-6xHL7mI) |
| 2022 | Zimbra Email - Stealing Clear-Text Credentials via Memcache injection | Simon Scannell | ✅ | [[Server-Side-Attacks/Server-Side-Request-Forgery/Protocol-Smuggling-via-SSRF\|Protocol Smuggling via SSRF]] | [write-up](https://www.sonarsource.com/blog/zimbra-mail-stealing-clear-text-credentials-via-memcache-injection/) |
| 2022 | Browser-Powered Desync Attacks: A New Frontier in HTTP Request Smuggling | James Kettle | ✅ | [[HTTP-Desync-and-Caching/Browser-Powered-Desync\|Browser-Powered Desync]] | [write-up](https://portswigger.net/research/browser-powered-desync-attacks) |
| 2022 | Account hijacking using dirty dancing in sign-in OAuth-flows | Frans Rosen | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Token-Leakage\|OAuth Token Leakage]] | [write-up](https://labs.detectify.com/2022/07/06/account-hijacking-using-dirty-dancing-in-sign-in-oauth-flows/) |

## 2021

| Year | Technique | Researcher | Verdict | Where it's taught | Primary source |
|---|---|---|---|---|---|
| 2021 | Fuzzing for XSS via nested parsers | Psych0tr1a | ✅ | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Fuzzing-XSS-via-Nested-Parsers\|Fuzzing XSS via Nested Parsers]] | [write-up](https://swarm.ptsecurity.com/fuzzing-for-xss-via-nested-parsers-condition/) |
| 2021 | HTTP Smuggling via Higher HTTP Versions | Emil Lerner | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks\|HTTP-2 Desync Attacks]] | [write-up](https://www.slideshare.net/neexemil/http-request-smuggling-via-higher-http-versions) |
| 2021 | Practical HTTP Header Smuggling | Daniel Thatcher | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-Request-Smuggling\|HTTP Request Smuggling]] | [write-up](https://www.intruder.io/research/practical-http-header-smuggling) |
| 2021 | JSON Interoperability Vulnerabilities | Jake Miller | ✅ | [[Server-Side-Attacks/JSON-Interoperability-Vulnerabilities\|JSON Interoperability Vulnerabilities]] | [write-up](https://bishopfox.com/blog/json-interoperability-vulnerabilities) |
| 2021 | Cache Poisoning at Scale | Youstin | ✅ | [[HTTP-Desync-and-Caching/Web-Cache-Poisoning\|Web Cache Poisoning]] | [write-up](https://youst.in/posts/cache-poisoning-at-scale/) |
| 2021 | Hidden OAuth attack vectors | Michael Stepankin | ✅ | [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Redirect-URI-Attacks\|OAuth Redirect URI Attacks]] | [write-up](https://portswigger.net/research/hidden-oauth-attack-vectors) |
| 2021 | Exploiting Client-Side Prototype Pollution in the wild | s1r1us | ✅ | [[Client-Side-Attacks/Prototype-Pollution/Client-Side-Prototype-Pollution\|Client-Side Prototype Pollution]] | [write-up](https://blog.s1r1us.ninja/research/PP) |
| 2021 | A New Attack Surface on MS Exchange | Orange Tsai | ⛔ | — | [write-up](https://blog.orange.tw/2021/08/proxylogon-a-new-attack-surface-on-ms-exchange-part-1.html) |
| 2021 | HTTP/2: The Sequel is Always Worse | James Kettle | ✅ | [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks\|HTTP-2 Desync Attacks]] | [write-up](https://portswigger.net/research/http2) |
| 2021 | Dependency Confusion | Alex Birsan | ✅ | [[Modern-Web-and-API-Attacks/Dependency-Confusion\|Dependency Confusion]] | [write-up](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610) |

## Deliberate omissions

Every `⛔` row above, keyed by technique name. "Low value" is never the reason — each line says specifically why the technique sits outside this course's scope.

- **CVE-2024-4367 - Arbitrary JavaScript execution in PDF.js** (Thomas Rinsma) — Single patched CVE in a third-party JS library (PDF.js), not a general technique.
- **can I speak to your manager? hacking root EPP servers to take control of zones** (Sam Curry, Brett Buerhaus, Rhys Elsmore, Shubham Shah) — Root DNS-registry EPP infrastructure attack, not generic web-application testing surface.
- **How I Hacked Microsoft Teams and got $150,000 in Pwn2Own** (Masato Kinugawa) — Electron desktop-client exploit chain (Pwn2Own), not web-application testing methodology.
- **SMTP Smuggling - Spoofing E-Mails Worldwide** (Timo Longin) — SMTP mail-protocol attack, not an HTTP/web-application surface.
- **A New Attack Surface on MS Exchange** (Orange Tsai) — Product-specific 0-day exploit chain against MS Exchange internals, not generic web-app methodology.

## Coverage gaps

Of the 50 ranked techniques (2021-2025), 44 are already fully attemptable from an existing note (44/50 `✅`). None remain with no note in this course at all (`TEACH-NEW`, marked `⏳`); 1 is named by an existing note that covers the general class but not the specific technique (`DEEPEN-EXISTING`, marked `🟡`); 5 sit outside this course's scope entirely (`SKIP`, marked `⛔` — product-specific 0-days, a non-HTTP protocol, or OS-internals bugs) and are not tracked as course gaps — see [Deliberate omissions](#deliberate-omissions) above. This index is a triage snapshot from 2026-08-30; later waves flip `⏳`/`🟡` rows to `✅` as notes are written or deepened against these sources — see the module Readme.md MOCs for current status. The 2026-08-30 HTTP-Desync-and-Caching wave flipped 13 rows to `✅`; see [[HTTP-Desync-and-Caching/Readme|HTTP Desync & Caching Attacks]] for what changed. A second 2026-08-30 wave (Server-Side-Attacks, Injection, Serialization-and-Templating, and File-Handling clusters) flipped a further 12 rows to `✅`; see the [[Server-Side-Attacks/Readme|Server-Side Attacks]], [[Injection/Readme|Injection Attacks]], [[Serialization-and-Templating/Readme|Serialization & Templating]], and [[File-Handling/Readme|File Handling]] module MOCs for what changed. A third 2026-08-30 wave (Client-Side-Attacks cluster) flipped a further 7 rows to `✅` — one new note (nested-parser XSS fuzzing) and six deepened notes (XS-Leaks × 2, Clickjacking, XSS/DOMPurify mXSS, CSRF-Token-Flaws, Client-Side-Prototype-Pollution) — while Medi's client-side path-traversal row initially stayed `🟡`, since its own primary source had gone dead and had not yet been located in archived form; see [[Client-Side-Attacks/Readme|Client-Side Attacks]] for what changed. A final-review fix, also 2026-08-30, located a working Wayback Machine capture of Medi's write-up (4 June 2025), added his original CSS-injection-via-open-redirect chain to [[Client-Side-Attacks/Client-Side-Path-Traversal|Client-Side Path Traversal]] alongside the existing CSPT2CSRF material, and flipped this row to `✅`. A fourth 2026-08-30 wave (Session-Management, JWT, .NET Secure-Code-Review, and OAuth/SAML clusters) flipped a further 7 rows to `✅` — Session-Fixation.md gained a cookie-tossing-to-OAuth-hijack case study (CVE-2024-21583), JWT-Authentication-Bypass-via-Flawed-Signature-Verification.md gained the Psychic-Signatures ECDSA case study (CVE-2022-21449), DotNet-Sink-Taxonomy.md gained the SerializationBinder-bypass case study (CVE-2022-28684 / CVE-2022-23277), SAML-Signature-Wrapping.md already carried Wilhelm's XSLTC integer-truncation RCE case study (CVE-2022-34169), OAuth-Redirect-URI-Attacks.md gained a `redirect_uri` session-poisoning pattern (CVE-2021-27582), and OAuth-Token-Leakage.md gained two variants covering both Rosen's dirty-dancing chain and Oxrz's Referer-persistence-to-ATO chain — while @joernchen's Parser Differentials talk deliberately stayed `🟡` because the talk video itself is not text-extractable and only its YAML-parser-confusion abstract is confirmed content; see [[Session-Management/Readme|Session Management]], [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]], [[Secure-Code-Review/Readme|Secure Code Review]], and [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme|OAuth, SAML and SSO Attacks]] module MOCs for what changed.

- 🟡 **Parser Differentials: When Interpretation Becomes a Vulnerability** (@joernchen) — [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/Parser-Differentials\|Parser-Differentials.md]] now names the general parser-differential pattern the talk's confirmed abstract describes and cross-references where it shows up elsewhere in this vault, but the abstract's confirmed content is YAML-parser confusion, not an HTTP-specific reproducible technique — the talk video itself was not text-extractable at time of writing — so this row deliberately stays `🟡` rather than flipping to `✅`.

## References

- PortSwigger Research — [Top 10 web hacking techniques](https://portswigger.net/research/top-10-web-hacking-techniques) (hub page for the annual community-voted, judge-ranked lists)
- PortSwigger Research — [Top 10 web hacking techniques of 2021](https://portswigger.net/research/top-10-web-hacking-techniques-of-2021)
- PortSwigger Research — [Top 10 web hacking techniques of 2022](https://portswigger.net/research/top-10-web-hacking-techniques-of-2022)
- PortSwigger Research — [Top 10 web hacking techniques of 2023](https://portswigger.net/research/top-10-web-hacking-techniques-of-2023)
- PortSwigger Research — [Top 10 web hacking techniques of 2024](https://portswigger.net/research/top-10-web-hacking-techniques-of-2024)
- PortSwigger Research — [Top 10 web hacking techniques of 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025)

## Related

- [[Methodology/Readme|Methodology]]
- [[HTTP-Desync-and-Caching/HTTP-Request-Smuggling/HTTP-2-Desync-Attacks|HTTP-2 Desync Attacks]]
- [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]]

## Navigation

Up: [[Methodology/Readme|Methodology]]
