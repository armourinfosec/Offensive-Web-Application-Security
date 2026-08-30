# Injection Hunt Project

A capstone that hunts every injection class in one application at once — SQL, command, template, code, NoSQL, LDAP, XPath and XXE — by inventorying entry points first and probing by *interpreter* rather than by payload list, then proving each hit safely.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host, with every
> container bound to `127.0.0.1`. Injection proofs execute attacker-chosen code inside somebody
> else's interpreter: a command-injection payload that "just runs `id`" is still arbitrary code
> execution, and a time-based SQL probe is still a denial-of-service load pattern. Lawful only
> against systems you own or are contracted in writing to test.

**Type:** Capstone · **Targets:** DVWA plus one PHP open-source application; a Node or Python service if you have one · **Difficulty:** Advanced · **Time:** ~12–16 h · **OWASP:** A03:2021

## Overview

Injection is taught as a set of separate vulnerabilities and behaves as one phenomenon. In every case a value that the application treated as **data** arrives somewhere that treats it as **code** — a SQL statement, a shell command line, a template, an XML document, an object query, a directory filter, an interpreter's `eval`. The payloads differ because the grammars differ. The hunt does not.

So the productive question is never "does this parameter have SQL injection?" It is: **which interpreters does this application feed, and which parameters reach each one?** Answer that and the payloads follow mechanically. Skip it and you spend the engagement firing a generic payload list at every field and finding whichever bug the list happened to contain.

This capstone is organised around that inversion. Most of its time goes on the entry-point inventory and the interpreter map; the payload work is comparatively short, because by then you know what to send and where.

### Threat model

| Interpreter | Reached by | Signature symptom | Course reference |
| --- | --- | --- | --- |
| SQL engine | Any value in a query | Database error, boolean difference, timing difference | [[Injection/SQL-Injection/SQL-Injection(SQLi)|SQL Injection (SQLi)]] |
| OS shell | File names, hostnames, export/convert features | Command output, timing from `sleep` | [[Injection/OS-Command-Injection/OS-Command-Injection|OS Command Injection]] |
| Template engine | Anything rendered into a template — names, emails, subjects | Arithmetic evaluated (`{{7*7}}` → `49`) | [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Server-Side-Template-Injection(SSTI)|Server-Side Template Injection (SSTI)]] |
| Language `eval` | Calculators, rule engines, formula fields, deserialisers | Arithmetic evaluated, unexpected type errors | [[Injection/Code-Injection/Code-Injection|Code Injection]] |
| Document-store query | JSON bodies on search or login | Operator objects accepted (`{"$ne":null}`) | [[Injection/NoSQL-Injection-in-Web-Applications|NoSQL Injection in Web Applications]] |
| XML parser | File uploads, SOAP, SAML, any XML body | External entity resolved | [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/XML-eXternal-entity(XXE)-Injection|XML External Entity (XXE) Injection]] |
| Directory service | Login forms, user search | Filter metacharacters accepted | [[Injection/LDAP-Injection-in-Web-Applications|LDAP Injection in Web Applications]] |
| XPath processor | Search over XML data | Node-set behaviour changes | [[Injection/XPath-Injection|XPath Injection]] |
| Object deserialiser | Cookies, tokens, cached blobs, upload payloads | Type confusion, gadget-chain errors | [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] |

Add a tenth row for the one people forget: **the second-order sink**. A value stored today and rendered into a report, a log viewer, an admin console or a scheduled job tomorrow is injected into an interpreter you did not see when you sent it. [[Injection/SQL-Injection/Second-Order-SQL-Injection|Second-Order SQL Injection]] is the canonical case, and the same shape exists for every row above.

## Scope & Rules of Engagement

### Target selection

- **DVWA** — the calibration target. Its SQL injection and command injection modules are unambiguous, which lets you validate your probes and your detection assumptions before applying them to something ambiguous. Behaviour at Security = Low is stable and well documented.
- **One PHP open-source application** — the real hunt. No hint text, no scoreboard, and you hold the source, which lets you check every conclusion against the code. Pick from PHP Open Source Projects.
- **Optionally a Node or Python service** you build or already have, to cover the template, `eval` and NoSQL rows that a PHP target may not exercise.

> [!important] Verification boundary
> DVWA's behaviour is the calibration reference used throughout this course. Everything about the
> open-source targets in this note is **illustrative** — it describes what to test, not what your
> instance will return. Confirm every result on your own build and record the version.

### Environment

```bash
ss -ltn | grep -E ':(8081|3306)\b' || echo 'free'
docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Browse `http://127.0.0.1:8081/setup.php`, create the database, log in as `admin` / `password`, and set Security to **Low** on `/security.php`. Remember that POST forms carry a `user_token` you must scrape from the page HTML first.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | Every parameter, header, cookie and uploaded file the loopback targets accept. |
| Out of scope | The container runtime, the host OS, the database server as an independent target. |
| Permitted | `curl`, `httpie`, `ffuf`, `arjun`, `mitmproxy`, `python3`, and reading the target's source. |
| Prohibited | **No out-of-band callbacks to third-party hosts.** No Burp Collaborator, no `interact.sh`, no DNS exfiltration to a public resolver. Run a local listener instead — see the note below. |
| Proof discipline | Prove capability with the least damaging payload that is unambiguous. `id` not `rm`; `SELECT 1` not `DROP TABLE`; `sleep 5` not `sleep 500`. Never write to the database as proof. |
| Time box | 12–16 hours. |
| Reset point | Recreate the container and re-run `setup.php` between passes, because a successful injection can leave the schema modified in ways that change later results. |

> [!note] Out-of-band without a third party
> Blind classes — blind SQLi, blind command injection, blind XXE, blind SSRF — usually want an
> external collector. Do it locally:
>
> ```bash
> python3 -m http.server 9001 --bind 127.0.0.1     # HTTP callback listener
> nc -lvnp 9002                                     # raw TCP listener
> ```
>
> Point payloads at `127.0.0.1:9001`. For DNS-based exfiltration, run a local resolver you control;
> do **not** use a public interaction service from a lab, because you are publishing your target's
> data to a third party.

> [!note] Tooling
> `sqlmap` and `ysoserial` are **not installed on the authoring host**, and Burp Suite is not
> either. That is a constraint worth embracing for this capstone: hand-built probes teach the
> grammar, and a tool that reports "injectable" without showing you the boundary teaches nothing.
> Where a tool is the professional answer, this note cites its documentation —
> [sqlmap](https://sqlmap.org/), [ysoserial](https://github.com/frohoff/ysoserial),
> [Ghauri](https://github.com/r0oth3x49/ghauri) (covered in
> [[Injection/SQL-Injection/Ghauri|Ghauri]]) — and gives a
> manual equivalent.

## Methodology

### Pass 1 — Entry-point inventory (~2.5 h)

Every injection finding is bounded by this list, so build it exhaustively before probing anything.

Enumerate, per endpoint: query parameters, POST body fields (form and JSON), path segments, cookies, and headers the application reads — `User-Agent`, `Referer`, `X-Forwarded-For`, `Host`, `Accept-Language`, and any custom `X-` header the code touches. Headers are the most under-tested surface in this class, and they are frequently logged into a database or rendered into an admin page.

```bash
# Hidden parameters the UI never sends.
arjun -u 'http://127.0.0.1:8081/vulnerabilities/sqli/' -c 5

# Content discovery for endpoints the UI never links.
ffuf -u 'http://127.0.0.1:8081/FUZZ' -w wordlist.txt -mc 200,301,302,401,403
```

Method in [[Web-Application-Fundamentals/Identify-Application-Entry-Points|Identify Application Entry Points]] and [[Web-Application-Fundamentals/Methods-of-Giving-Input-in-Web-Applications|Methods of Giving Input in Web Applications]].

### Pass 2 — Map parameters to interpreters (~2 h)

Now decide, for each entry point, which interpreters it plausibly reaches. Two routes.

**With source** (you have it for the open-source target — use it): grep for the sinks and trace backwards.

```bash
grep -rnE "mysqli_query|->query\(|PDO::query|exec\(|shell_exec|system\(|passthru|popen|" \
          --include='*.php' . | head -40
grep -rnE "eval\(|assert\(|create_function|preg_replace\s*\(.*/e|unserialize\(" \
          --include='*.php' . | head -40
```

Then walk each hit back to a request parameter using [[Secure-Code-Review/Source-to-Sink-Taint-Tracing|Source-to-Sink Taint Tracing]] and the per-language lists in [[Secure-Code-Review/PHP-Sink-Taxonomy|PHP Sink Taxonomy]], [[Secure-Code-Review/Node-JS-Sink-Taxonomy|Node.js Sink Taxonomy]] and [[Secure-Code-Review/Python-Sink-Taxonomy|Python Sink Taxonomy]].

**Without source**, infer from behaviour: a parameter that filters a list is a query; one that names a file is a path and possibly a shell argument; one that appears in an email or a PDF is a template; one that arrives as JSON on a login route may be a document-store query.

Produce a table of parameter → suspected interpreter(s) → priority. Test in priority order. This is what stops the engagement becoming a payload-list sweep.

### Pass 3 — Detect by grammar, not by payload (~3 h)

For each parameter, send the **smallest probe that would break the surrounding syntax**, and compare against a benign baseline. You are looking for a difference, not for an exploit — exploitation comes in Pass 4.

| Interpreter | Probe | What confirms it |
| --- | --- | --- |
| SQL | `'` then `''` then `' AND '1'='1` / `' AND '1'='2` | Error on one, and a *boolean difference* between the last two |
| SQL (blind) | `' AND SLEEP(5)-- -` versus `' AND SLEEP(0)-- -` | Reproducible timing difference; run each three times |
| Shell | `; sleep 5`, `\| sleep 5`, `$(sleep 5)`, backtick-wrapped `sleep 5`, `%0asleep 5` | Timing difference; separators enumerated in [[Injection/OS-Command-Injection/Command-Injection-Separators|Command Injection Separators]] |
| Template | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}` | Literal `49` in the response — see [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Detecting-SSTI|Detecting SSTI]] |
| Code `eval` | `1+1` in a numeric field; `'a'+'b'` in a string field | Evaluated result rather than the literal |
| NoSQL | `{"user":{"$ne":null},"pass":{"$ne":null}}` | Authentication succeeds, or the result set changes |
| XML | A benign internal entity first, then an external one pointed at your local listener | Entity expansion; listener hit |
| LDAP | `*`, `)(cn=*`, `admin)(&` | Result set widens or the filter errors |
| XPath | `' or '1'='1`, `count(/*)` | Node-set change |

Three disciplines that separate a defensible result from a guess:

1. **Baseline first, always.** Send the benign value and record the exact response length, status and time before sending anything hostile.
2. **Confirm timing three times.** A single slow response is a slow server. Alternate `SLEEP(5)` and `SLEEP(0)` and require the pattern to hold.
3. **Distinguish "the input is rejected" from "the interpreter is not reachable".** A WAF `403` is a very different finding from a parameterised query, and only source or further probing tells them apart.

### Pass 4 — Prove impact, minimally (~3 h)

A detected boundary is a suspicion. A report needs a demonstrated capability — and the smallest one that is unambiguous.

- **SQL** — fingerprint the DBMS ([[Injection/SQL-Injection/SQLi-DBMS-Fingerprinting|SQLi DBMS Fingerprinting]]), determine the column count, then retrieve one non-sensitive value such as `version()`. Escalate to schema enumeration only if the scope calls for it; never modify data. Payload references: [[Injection/SQL-Injection/SQLi-Union-Payloads|SQLi Union Payloads]] and [[Injection/SQL-Injection/SQLi-Blind-Payloads|SQLi Blind Payloads]].
- **Command** — `id` and `uname -a`. Nothing else. Blind variants and their exfiltration patterns are in [[Injection/OS-Command-Injection/Blind-Command-Injection-Payloads|Blind Command Injection Payloads]].
- **Template** — escalate from arithmetic to reading one environment variable, and stop. The sandbox-escape chains are in [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/SSTI-Sandbox-Escapes|SSTI Sandbox Escapes]]; use them only when the client asked for demonstrated RCE.
- **Code injection** — per-language notes: [[Injection/Code-Injection/PHP-Code-Injection|PHP Code Injection]], [[Injection/Code-Injection/Python-Code-Injection|Python Code Injection]], [[Injection/Code-Injection/Server-Side-JavaScript-Injection|Server-Side JavaScript Injection]].
- **XXE** — read one predictable, non-sensitive file (`/etc/hostname`), not `/etc/shadow`.

Record for every proof: the exact request, the exact response extract, the timestamp, and what the payload did **not** do.

### Pass 5 — Filters, encodings and WAF behaviour (~2 h)

Where a probe is blocked, characterise the block rather than declaring the parameter safe. The distinction matters enormously for the report: a rejected payload behind a working parameterised query is *not a finding*; a rejected payload in front of a concatenated query is a **filter, and filters are bypassed**.

Work through: character deny-lists, case sensitivity, keyword filters, double encoding, alternate encodings, comment insertion, whitespace substitutes, and case/inline-comment variants. Reference material in [[Injection/SQL-Injection/SQLi-WAF-Bypass-Payloads|SQLi WAF Bypass Payloads]] and [[Injection/OS-Command-Injection/Command-Injection-Filter-Bypass|Command Injection Filter Bypass]].

If you have the source, settle it definitively — look at the query construction. "Filtered but concatenated" and "unfiltered but parameterised" look identical from outside and are opposite findings.

### Pass 6 — Second-order and stored sinks (~1.5 h)

Plant a distinctive, harmless marker in every writable field — `zqxj1'{{7*7}}$(id)` — then walk the entire application looking for where it surfaces: admin pages, exports, PDFs, emails, logs, search indexes, scheduled reports. Anywhere it renders is a sink you have not tested yet; anywhere it renders *evaluated* is a finding.

This pass regularly produces the most severe result of the engagement, because second-order sinks tend to be internal tools written with the assumption that the data is already trusted.

### Pass 7 — Rate, group and write up (~1.5 h)

Group by **root cause**, not by parameter. Twelve injectable parameters in one file that builds queries by concatenation is one finding with twelve pieces of evidence, and the remediation is one change. Reporting it as twelve findings inflates the count and hides the fix.

Rate by demonstrated capability and reachable data, and say explicitly what you did not attempt and why.

## Deliverables

1. **Entry-point inventory** — every parameter, header, cookie and file field, with the endpoints that accept them.
2. **Interpreter map** — parameter → suspected interpreter → priority → tested → result, including every "tested, not injectable" row. Coverage is part of the deliverable.
3. **Probe log** — for each tested parameter, the baseline and the probe responses, so a reviewer can see the difference you saw.
4. **Findings report** — grouped by root cause, using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], each with a minimal reproduction and an explicit statement of what the proof did not do.
5. **Filter analysis** — where input was blocked, what the block was, and whether the underlying construct is still unsafe.
6. **Remediation guidance per class** — parameterised queries, `execve`-style argument arrays, sandboxed or logic-less templates, safe deserialisation, with a code example in the target's own language.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Inventory** | Visible form fields. | Hidden parameters, headers and cookies included. | Second-order and stored sinks enumerated too. |
| **Interpreter mapping** | One payload list fired everywhere. | Parameters classified by likely interpreter. | Mapping derived from source, with `file:line` for each sink. |
| **Detection rigour** | A single anomalous response. | Baseline captured; timing confirmed repeatedly. | "Rejected" distinguished from "not reachable", with evidence. |
| **Proof discipline** | Destructive or maximal payloads. | Minimal proof of capability. | Report states what was proved and what was deliberately not attempted. |
| **Coverage honesty** | Only findings listed. | Negative results recorded. | Untested areas named, with the reason. |
| **Grouping** | One finding per parameter. | Grouped by file or component. | Grouped by root cause, with one remediation per group. |
| **Safety** | Callbacks to third-party collectors. | Local listeners only. | No data left the host, and the report says so. |

## Extensions

- **Write detections for what you found.** Every probe in Pass 3 has a log signature; build the rules and test them. That is [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]], and running it immediately after this one is the most valuable pairing in the course.
- **Diff a patched release.** Take a target with a known fixed version, diff the two, and locate the injection from the patch alone — [[Secure-Code-Review/Patch-Diffing|Patch Diffing]].
- **Build a per-class regression test.** One request per finding, asserting the fix holds. Hand it over; it is what stops the bug returning.
- **Author static-analysis rules** for the sink patterns you found by hand — [[Secure-Code-Review/Static-Analysis-Rule-Authoring|Static Analysis Rule Authoring]]. Note that `semgrep` and `codeql` are not installed here, so write the rules against their published documentation and validate the logic by hand.

## References

- [OWASP Top 10 2021 — A03: Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Input Validation Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · [CWE-78](https://cwe.mitre.org/data/definitions/78.html) · [CWE-94](https://cwe.mitre.org/data/definitions/94.html) · [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html)
- [sqlmap](https://sqlmap.org/) and [Ghauri](https://github.com/r0oth3x49/ghauri) — documentation for the automated route not installed here.

## Related

- [[Injection/Readme|Injection]] — the module supplying most of this capstone's techniques.
- [[Serialization-and-Templating/Readme|Serialization and Templating]] — the template, XXE and deserialisation rows of the interpreter table.
- [[Secure-Code-Review/Source-to-Sink-Taint-Tracing|Source-to-Sink Taint Tracing]] — the method behind Pass 2 when you hold the source.
- [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]] — the white-box counterpart, which finds the same bugs from the other direction.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — building the log rules that catch the probes used here.
- [[Practical-Labs/Lab-DVWA-SQL-Injection|Lab: DVWA SQL Injection]] — the calibration drill for the SQL row.
- [[Practical-Labs/Lab-DVWA-Command-Injection|Lab: DVWA Command Injection]] — the calibration drill for the shell row.
- [[Practical-Labs/Lab-WebGoat-Deserialization|Lab: WebGoat Deserialization]] — the drill for the deserialiser row.
- [[Practical-Labs/Lab-Prototype-Pollution-Server-Side|Lab: Prototype Pollution Server Side]] — the modern JavaScript variant of "data becomes code".
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used here.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]
