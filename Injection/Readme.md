# Injection Attacks

This module covers the injection family — SQL, OS command, server-side code, XPath, NoSQL and LDAP — where attacker-controlled input crosses from data into the syntax of an interpreter.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Injection happens whenever an application builds a command, query, or program fragment by gluing untrusted input into a string, and then hands that string to an interpreter. The interpreter cannot tell which characters came from the developer and which came from the attacker, so a quote, a semicolon, a backtick, or a `UNION` keyword silently changes what the application asked for. The class is old, extremely well documented, and still the fastest route from "anonymous HTTP request" to "database dump" or "shell on the web server".

This is the largest module in the course, and it is organised by interpreter rather than by payload. **[[Injection/SQL-Injection/Readme|SQL Injection]]** is by far the biggest sub-area: it holds the concept notes, the deliberately vulnerable PHP lab applications, the automation tooling, and three nested sub-folders for the error-based, double-query, and blind techniques. **[[Injection/OS-Command-Injection/Readme|OS Command Injection]]** covers the shell-metacharacter surface including the blind variant. **[[Injection/Code-Injection/Readme|Code Injection]]** covers `eval()`-style server-side code execution and the progressive filter bypasses that follow it.

Three standalone notes sit at the top level for interpreters that are not SQL and not a shell, and they are worth reading together because each one shows the same pattern in a language with a completely different shape. [[XPath-Injection]] is the XML analogue of SQLi — tautology authentication bypass and blind character-by-character extraction with `substring()`. [[NoSQL-Injection-in-Web-Applications]] shows that the flaw need not involve a string at all: MongoDB's query language *is* a document, so the attack is making the application build a nested object where it intended a scalar, which PHP's `parse_str()` and Node's `qs` will do for you the moment a form field is named `username[$ne]`. [[LDAP-Injection-in-Web-Applications]] covers the fully parenthesised prefix grammar of [RFC 4515](https://www.rfc-editor.org/rfc/rfc4515.html) filters, where there are no quotes to escape, no comment marker to end the statement, and the single most valuable payload is a bare `*`.

> [!important] Course boundary — NoSQL and LDAP injection are split with the API course
> Both new notes are written from the **browser-delivered** angle: HTML login and search forms, query-string parameters, and the server-side parameter parsing that turns them into query structures. Their API-parameter counterparts — the same weaknesses reached through a JSON request body, a bearer token and an OpenAPI-driven parameter hunt — are NoSQL Injection and LDAP Injection in APIs in [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]]. Each note states its own boundary in a callout. Read both sides; neither repeats the other.

Three more top-level notes cover injection reached at a layer below the interpreter's own syntax. [[Database-Wire-Protocol-Query-Smuggling]] shows that even a correctly parameterized query is only as safe as the driver's binary wire-protocol framing — an oversized parameter value can overflow the protocol's length field and smuggle a second, fully attacker-controlled SQL or MongoDB command past the database's own message boundary, with no escaping to bypass because the injected command never touches the query parser at all. [[Unicode-Normalization-Attacks]] and [[ORM-Leak-Vulnerabilities]] sit one layer up: the former shows how a WAF, CDN, and application disagreeing about Unicode canonicalization order lets a blocklisted payload through in disguise; the latter shows that an ORM search feature letting a caller choose *which field* to filter on — not just the value — turns the ORM meant to prevent SQL injection into a boolean oracle over every column it can reach, credentials included.

Two of the top-level items are **reference material rather than study notes**. [[Generic-Payloads]] is a bare list of metacharacters and their URL/HTML-encoded forms with no prose — useful as a fuzzing seed list, not as reading. The same applies to [[SQL-Injection-Payload-List]] (roughly 46 KB) and [[Command-Injection-Payload]] (roughly 22 KB) inside the sub-folders: they are dumps to grep, not walkthroughs. They are flagged as such in every table below so you know what you are opening.

You should already be comfortable with HTTP request structure, basic SQL (`SELECT`, `WHERE`, `UNION`, `LIMIT`), and enough PHP to read the vulnerable lab sources. The NoSQL note additionally assumes you can read a small Express handler, and the LDAP note assumes nothing beyond patience with brackets.

## Learning Objectives

By the end of this module you will be able to:

- Recognise the injection pattern in source code — untrusted input concatenated into an interpreter string, or promoted into an interpreter structure — across SQL, shell, PHP, XPath, MongoDB and LDAP sinks.
- Fingerprint an injection point by breaking its syntax, then determine the exact quoting, bracketing or nesting context you have to close.
- Extract database metadata and data using error-based, union-based, double-query, boolean-blind, time-blind, and out-of-band techniques.
- Escalate OS command injection and PHP code injection to an interactive reverse shell, including through naive blacklist filters.
- Bypass a login with a MongoDB operator object submitted from a plain HTML form, and extract field contents character by character with an anchored `$regex`.
- Break an LDAP search filter with `*)(uid=*`, disclose a directory with a bare wildcard, and confirm group membership blindly with substring filters.
- Drive `sqlmap` and `ghauri` competently — risk and level tuning, POST and cookie injection, tamper scripts — instead of firing them blind.
- Write the remediation half of a finding: parameterised queries, argument-array process execution, type-checking before query construction, RFC 4515 escaping, and why escaping alone keeps failing.

## Topics Covered

This module contains **66 notes** — 42 under SQL Injection, 7 under OS Command Injection, 5 under Code Injection, and 12 at this top level. The fifteen entries below are the three sub-area hubs plus those twelve top-level notes; each hub lists its own contents in full.

| Note | Topic |
| --- | --- |
| [[Injection/SQL-Injection/Readme\|SQL Injection]] | Sub-area hub — SQLi concepts, vulnerable PHP labs, `information_schema` enumeration, authentication bypass, sqlmap/ghauri, plus the error-based, double-query, and blind sub-folders. |
| [[Injection/OS-Command-Injection/Readme\|OS Command Injection]] | Sub-area hub — shell metacharacter injection, PHP program-execution functions, blind detection by timing and OAST, and a payload reference. |
| [[Injection/Code-Injection/Readme\|Code Injection]] | Sub-area hub — server-side code execution via `eval()` and friends, ten progressive vulnerable PHP labs, and a payload reference. |
| [[XPath-Injection]] | XPath/XML injection — tautology authentication bypass, blind character-by-character extraction with `substring()` and `string-length()`, the `xcat` tool, and parameterised-XPath remediation. |
| [[NoSQL-Injection-in-Web-Applications]] | MongoDB operator injection from HTML forms and query strings — `$ne`/`$gt` authentication bypass, blind extraction with anchored `$regex`, `$where` JavaScript abuse, and the PHP `parse_str` / Node `qs` parsing that turns `user[$ne]=x` into an operator object. Browser-delivered counterpart to the API course's NoSQL Injection. |
| [[LDAP-Injection-in-Web-Applications]] | RFC 4515 filter grammar and its escapes, `*)(uid=*` authentication bypass, wildcard directory disclosure, blind attribute extraction with substring filters, and Active Directory extensible-match abuse. Browser-delivered counterpart to the API course's LDAP Injection in APIs. |
| [[Generic-Payloads]] | **Reference dump.** Raw metacharacter set plus its URL-encoded, double-URL-encoded, and HTML-entity forms. Fuzzing seed list, no prose. |
| [[Incubated-Vulnerability-Testing]] | Multi-step, stored/second-order injection where the payload is planted in one request and only fires later, when a different function — an export, a scheduled job, an admin review screen — processes the stored data (`WSTG-INPV-14`). |
| [[HTTP-Parameter-Pollution]] | What happens when an application receives the same parameter name more than once and the components that touch it — web server, framework, WAF, downstream service — do not agree on which value counts, letting an attacker smuggle a second value past a filter. |
| [[Server-Side-Includes-Injection]] | Directives the web server itself evaluates while assembling a page; where user input is echoed into a page the server still parses for SSI, an attacker can inject their own directives — on Apache, the most powerful of them runs an OS command. |
| [[IMAP-SMTP-Injection]] | CRLF injection into mail-protocol command lines, where a webmail client, contact form, or registration flow builds a raw IMAP or SMTP command by concatenating user input — a distinct case from generic OAST testing since the target is the mail server's own command parser. |
| [[Format-String-Injection]] | Injection into the template argument of a formatting function itself, not just the data filling it — distinct from the `WSTG-INPV-13` buffer-overflow case that shares the same numbering in a different sub-area. |
| [[Database-Wire-Protocol-Query-Smuggling]] | Overflowing a database driver's 4-byte wire-protocol length field to smuggle a second, unescaped SQL or MongoDB command past a parameterized query — the offset-guessing NOP-sled and trampoline techniques, and the PostgreSQL/MongoDB driver survey. |
| [[Unicode-Normalization-Attacks]] | WAF/backend disagreement over Unicode canonicalization order (CWE-180) — mojibake decoding errors, codepoint-truncation overflow, confusable characters, and case/diacritic length changes defeating a blocklist filter. |
| [[ORM-Leak-Vulnerabilities]] | Field-controllable search/filter parameters turning an ORM into a boolean oracle over any reachable column — relational traversal, deny-list bypass via parser trailing-segment resolution, and Prisma operator-object type confusion. |

## Practical Labs

> [!note] Hands-on labs
> Every technique in this module is taught against locally hosted, deliberately vulnerable applications rather than a third-party target. Build the SQL environment first with [[Sql-Injection(sqli)-Lab-setup]] (MySQL database and `users` table) and [[User-Management-System]] (a small registration/login application used for authentication-bypass and second-order work), then work through the numbered `.php` lab notes in each sub-folder in order. The NoSQL and LDAP notes each carry their own disposable lab — a small Express/MongoDB login application, and a deliberately vulnerable PHP login page pointed at a container-run OpenLDAP directory — build those before touching any shared service, because a bare `*` against a production directory can return tens of thousands of entries. The course-wide DVWA-Lab-Setup and Vulnerable-Web-Applications-for-Penetration-Testing notes under [[Practical-Labs/Readme|Practical Labs]] give you additional disposable targets. Five standalone guided labs in that collection now cover this module end to end: [[Lab-DVWA-SQL-Injection]] and [[Lab-DVWA-Command-Injection]] (both with verbatim captured output from a real DVWA container), [[Lab-LDAP-Injection-Auth-Bypass]] against a containerised OpenLDAP directory, [[Lab-SSTI-Jinja2-to-RCE]] for the template-engine sibling, and [[Practical-Labs/Lab-Unicode-Normalization-Bypass|Lab: Unicode Normalization Bypass]] for the validate-before-canonicalize bug class — a self-built Flask filter defeated twice with confusable collapse and codepoint truncation, plus a Windows/PHP-CGI variant reasoned through from its CVE record rather than executed. The capstone that hunts every interpreter in one application at once is [[Mini-Projects/Injection-Hunt-Project|Injection Hunt Project]].

## Best Practices

- Fingerprint the context before reaching for payloads — submit `'`, `"`, `)`, and `\` separately and read what the parser complains about. Most wasted time in this module comes from firing single-quote payloads at a numeric or double-quoted parameter.
- Prove the injection with a harmless differential first (`AND 1=1` vs `AND 1=2`, or `sleep(5)`) before attempting extraction.
- Enumerate with `information_schema` in a fixed order — databases, then tables, then columns, then rows — and record offsets as you go, so a dropped session does not cost you the whole crawl.
- For NoSQL, test the *parser* before the database: if `param[$ne]=x` in the query string arrives as an object, you have the bug regardless of what the query does with it.
- For LDAP, try the bare `*` first. It is always valid filter syntax, so it produces no parse error and no 500 page — and it turns a lookup for one person into a lookup for everyone.
- Reach for automation only after you have a manual proof-of-concept; `sqlmap` and `ghauri` are far more effective when you can tell them the technique, the parameter, and the injection prefix/suffix.
- Keep GET and POST variants of a lab straight: the same flaw behaves differently once the payload has to survive form encoding rather than URL encoding.
- Record the sink, not just the payload, in your notes — `system()`, `eval()`, `mysqli_query()`, `collection.find()`, `ldap_search()` — because the sink dictates the remediation you will recommend.

## Security Considerations

> [!warning] These techniques execute code and modify data on the target
> A misjudged injection payload can drop tables, write files into the web root, hang the database with a stacked `sleep()`, or stall a MongoDB instance with a `$where` expression evaluated per document. Everything here is documented for use only against systems you own or have explicit written authorisation to test. Run it against the local lab, never against production or a target you have not been scoped for.

- `sqlmap --risk=3` and `--level=5` include payloads that can update or destroy data; keep the default risk unless you are in a lab you can rebuild.
- Writing a web shell via `INTO OUTFILE` or a PHP `fopen()`/`fwrite()` payload leaves a persistent backdoor on the target — clean it up and record it in your report.
- Time-based blind extraction generates thousands of near-identical requests; it is loud, it is slow, and it can degrade the target. Agree the approach with the client before starting.
- Wildcard LDAP searches put measurable load on a domain controller and return live employee data. Treat a directory dump as personal data: capture the minimum needed to prove the finding.
- Blind out-of-band techniques exfiltrate data to an external collaborator host. Confirm that is acceptable under the engagement rules before using DNS or HTTP callbacks.
- Defensively, none of this is fixed by a WAF signature. The fix is parameterised queries, argument-array process execution, removing `eval()`, validating parameter *types* before they reach a query document, and escaping filter metacharacters per RFC 4515 — the notes pair every attack with that remediation.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload returns a blank page with no error | PHP error display is off. See [[Disable-PHP-Error-Display]] to turn it back on in the lab, and switch to blind techniques against real targets. |
| `UNION SELECT` fails with "The used SELECT statements have a different number of columns" | Column count is wrong. Determine it with `ORDER BY n` before building the union — covered in [[Error-based-Basic-Injection]]. |
| Single-quote payloads do nothing but the page still misbehaves | The parameter is numeric or double-quoted, or wrapped in parentheses. Work through the quoting variants in [[Different-forms-of-building-SQL-queries]]. |
| Comment marker `--` seems to be ignored | MySQL requires whitespace after `--`; use `--+`, `-- -`, or `%23` (`#`) instead. |
| Command injection payload returns nothing at all | The output is discarded. Switch to blind detection — timing with `sleep`, or an OAST callback — as shown in [[Blind-OS-Command-Injection-Example]]. |
| `INTO OUTFILE` fails with a privilege or path error | `secure_file_priv` restricts the write path, or the DB user lacks `FILE`. Configuration is covered in [[Dumping-Data-Injection]]. |
| `user[$ne]=x` is rejected or arrives as the literal string `[$ne]` | The framework does not parse bracket nesting, or a schema layer casts to string before the query. Try a JSON body if the endpoint accepts one, and re-read the parsing section of [[NoSQL-Injection-in-Web-Applications]]. |
| LDAP payload produces a generic error rather than a bypass | The filter is balanced differently than you assumed. Count the parentheses in the error, and remember a bare `*` needs no brackets at all — see [[LDAP-Injection-in-Web-Applications]]. |
| `sqlmap` finds nothing on a parameter you injected by hand | Give it the technique and boundaries explicitly (`--technique`, `--prefix`, `--suffix`), supply the session cookie, and raise `--level` for header/cookie parameters. |

## References

- [OWASP — Injection (Top 10 A03:2021)](https://owasp.org/Top10/A03_2021-Injection/)
- [PortSwigger Web Security Academy — SQL injection](https://portswigger.net/web-security/sql-injection)
- [PortSwigger Web Security Academy — OS command injection](https://portswigger.net/web-security/os-command-injection)
- [PortSwigger Web Security Academy — NoSQL injection](https://portswigger.net/web-security/nosql-injection)
- [OWASP — Command Injection](https://owasp.org/www-community/attacks/Command_Injection)
- [OWASP Cheat Sheet — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
- [RFC 4515 — LDAP: String Representation of Search Filters](https://www.rfc-editor.org/rfc/rfc4515.html)
- [OWASP Web Security Testing Guide — Testing for Injection](https://owasp.org/www-project-web-security-testing-guide/)
- [MySQL Reference Manual — INFORMATION_SCHEMA](https://dev.mysql.com/doc/refman/8.0/en/information-schema.html)
- [MongoDB Manual — Query and Projection Operators](https://www.mongodb.com/docs/manual/reference/operator/query/)

## Related Notes

- [[SQL-Injection(SQLi)]] — the anchor concept note for the largest sub-area.
- [[OS-Command-Injection]] — the shell-side equivalent of the same input-to-interpreter flaw.
- [[Code-Injection]] — server-side code execution, the most directly damaging member of the family.
- [[XPath-Injection]] — the XML analogue, useful for seeing the pattern outside SQL.
- [[NoSQL-Injection-in-Web-Applications]] — the same flaw with no string to break out of, reached through an HTML form.
- [[LDAP-Injection-in-Web-Applications]] — filter-metacharacter abuse in intranet login and directory-search forms.
- [[Database-Wire-Protocol-Query-Smuggling]] — reaches the same arbitrary-SQL outcome one protocol layer below the query parser, defeating parameterization itself.
- [[Unicode-Normalization-Attacks]] — the canonicalization-order disagreement that can smuggle any of this module's payloads past a Unicode-naive filter.
- [[ORM-Leak-Vulnerabilities]] — the field-controllable filter pattern that turns the ORMs meant to prevent this module's SQL injection into their own blind-extraction oracle.
- [[JSON-Interoperability-Vulnerabilities]] — the sibling parser-differential class in the [[Server-Side-Attacks/Readme|Server-Side Attacks]] module, applied to JSON documents rather than an interpreter's query syntax.
- [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]] — companion course holding the API-parameter counterparts of the NoSQL and LDAP notes, plus GraphQL injection.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Access-Control-Testing/Readme|7. Access Control Testing]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Client-Side-Attacks/Readme|9. Client-Side Attacks]]
