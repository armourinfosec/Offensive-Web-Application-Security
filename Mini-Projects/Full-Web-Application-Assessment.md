# Full Web Application Assessment

An end-to-end capstone that runs one application through the whole engagement arc — reconnaissance, mapping, authentication, access control, injection, client-side testing and reporting — as a single time-boxed piece of work with one written deliverable.

> [!warning] Authorized use only
> Run this only against the disposable targets described below, on an isolated host. Bind every
> container to `127.0.0.1` — these applications are deliberately vulnerable, and several ship with
> known-weak credentials. Nothing in this project is lawful against a system you do not own or have
> written authorisation to test.

**Type:** Capstone · **Targets:** DVWA, OWASP Juice Shop, or a PHP open-source application · **Difficulty:** Advanced · **Time:** ~12–16 h across several sittings · **OWASP:** A01, A03, A05, A07:2021

## Overview

Every lab in this course hands you a parameter and tells you what is wrong with it. An assessment does neither. You are given a hostname, a set of credentials, a date by which you must stop, and the expectation that you will return a document somebody can act on. The skill this capstone builds is the one that sits *between* techniques: deciding where to spend the next hour when nothing has broken yet.

### Threat model

Write the threat model before you test. It is the artefact that turns "poking at a website" into an assessment, and it is the first thing a reviewer will read.

Model the target as four assets and three actors.

| Element | Question to answer before testing | Why it drives the test plan |
| --- | --- | --- |
| **Asset: user data** | What personal or financial records does the application hold, and which endpoints read or write them? | Points you at access-control and injection testing on those specific routes. |
| **Asset: credentials** | Where are passwords, tokens and reset secrets created, stored, transmitted and compared? | Defines the authentication test surface. |
| **Asset: the session** | What proves identity on each request — a cookie, a bearer token, a signed blob? | Determines whether you attack the token or the transport. |
| **Asset: the host** | Does the application ever execute, include, deserialize or fetch something derived from input? | Points you at command injection, file inclusion, SSRF and deserialization. |
| **Actor: anonymous** | What can a caller with no credentials reach? | Baseline for every access-control test — anything reachable here that should not be is a finding on its own. |
| **Actor: authenticated low-privilege** | What is the intended capability of an ordinary user? | The reference point for horizontal and vertical escalation. |
| **Actor: administrator** | What can an administrator do that would be catastrophic if a user could do it? | Defines the "worst case" you are trying to demonstrate. |

The threat model produces a hypothesis list, and the hypothesis list is what you test. "Order history is per-user, so there is probably an `id` parameter somewhere that is not checked against the session" is a testable claim. "Let's try some SQLi" is not.

### Why the deliverable is the point

You are not graded on how many bugs you find. You are graded on whether a developer who has never spoken to you can read your document, reproduce every finding on a clean instance, understand what an attacker gains, and ship a fix. A single well-evidenced high-severity finding with a working proof of concept beats a list of twenty header observations.

## Scope & Rules of Engagement

Write this section into your own report first, then work to it. Copy the table, fill it in, and treat the boundary as real.

### Target selection

Pick **one** primary target and commit to it for the whole engagement.

- **DVWA** — best if this is your first full assessment. The bugs are real and reachable, and you have verified walkthroughs in [[Practical-Labs/Lab-DVWA-SQL-Injection|Lab: DVWA SQL Injection]] and its siblings to fall back on if you stall. The weakness is that you already know where the bugs are, which removes the hunting practice.
- **OWASP Juice Shop** — a modern JavaScript single-page application with a REST back end. Good for practising API mapping and client-side work. It keeps a challenge scoreboard, which is a hint channel; disable or ignore it if you want an honest hunt.
- **A PHP open-source application** — from PHP Open Source Projects. This is the hardest and the most realistic: ordinary business code with no hint text, no scoreboard, and no guarantee that any given bug class is present. Choose this for a second or third run.

### Environment

Stand the target up bound to loopback only. The command below is the one used to capture this course's DVWA transcript — note the port.

```bash
# Port 8080 was already in use on the authoring host, so DVWA is bound to 8081.
# Check before you start, or the container will start and be unreachable at the port you expect:
ss -ltnp | grep -E ':(8080|8081)\b' || echo "both free"

docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Then browse to `http://127.0.0.1:8081/setup.php`, click **Create / Reset Database**, log in as `admin` / `password`, and set the DVWA Security level on `/security.php`. Start at **Low** to confirm your tooling and evidence pipeline work end to end, then repeat the interesting findings at **Medium** and **High** — the difference between the levels is the filter you must defeat, and describing that difference is worth a paragraph in your report.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | The single target application on `127.0.0.1`, all of its routes, parameters, cookies and headers. |
| Out of scope | The Docker daemon, the host OS, the container runtime, anything on the network beyond loopback. |
| Permitted | Manual testing, an intercepting proxy, `ffuf`, `arjun`, `curl`, `httpie`, `mitmproxy`, custom scripts. |
| Prohibited | Attacking any host you did not stand up yourself; any traffic leaving the machine. |
| Denial of service | Out of scope. Do not fuzz for crashes, and cap concurrency so you can distinguish a real timing signal from your own load. |
| Data handling | Extracted data stays in the lab. Redact hashes and personal data in the report body; keep raw evidence in an appendix or a separate encrypted file. |
| Time box | 12–16 hours. Stop when it expires and write up what you have — that constraint is part of the exercise. |
| Reset point | `docker rm -f dvwa` plus a fresh `setup.php` run, or a VM snapshot for the PHP applications. Take the snapshot **before** you start. |

> [!note] Tooling reality check
> Burp Suite, `sqlmap`, `semgrep` and `ysoserial` are **not** installed on the authoring host, so nothing
> in this capstone depends on them. `ffuf`, `arjun`, `mitmproxy`, `curl`, `httpie`, `wscat`, `docker`,
> `python3` and `git` are. Where a Burp workflow is the industry-standard route, this note names the
> feature and points at [PortSwigger's documentation](https://portswigger.net/burp/documentation)
> rather than describing menus it has not verified. `mitmproxy` covers the intercept-and-replay role
> for everything here.

## Methodology

Work the phases in order. Each has an explicit exit condition — do not move on until you can state it.

### Phase 1 — Reconnaissance and fingerprinting (~1 h)

Establish what you are looking at before you interact with it as a user.

```bash
# Server, framework and header baseline. Save it; you will diff against it later.
curl -sSI http://127.0.0.1:8081/ | tee evidence/01-baseline-headers.txt
```

Record: server banner, framework fingerprints, cookie names and attributes, which security headers are present and which are missing, and whether TLS is in play at all. Cross-reference the missing headers against [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — but resist writing them up as findings yet. Missing headers are usually informational; see [[Web-Application-Fundamentals/Informational-Only-Issues|Informational Only Issues]] for how to grade them honestly.

**Exit condition:** you can describe the technology stack and the session mechanism in three sentences.

### Phase 2 — Content discovery and attack-surface mapping (~2 h)

Enumerate routes and parameters, then draw the map. This is the phase people skip and then regret.

```bash
# Directory and file discovery. -mc all + -fs filters out the uniform 404 body length;
# find that length first with a deliberate miss.
curl -sS -o /dev/null -w '%{size_download}\n' http://127.0.0.1:8081/definitely-not-here

ffuf -u http://127.0.0.1:8081/FUZZ \
     -w /usr/share/wordlists/dirb/common.txt \
     -mc all -fs <that-size> \
     -t 20 -o evidence/02-content-discovery.json -of json
```

```bash
# Hidden parameter discovery on an endpoint you already know accepts input
arjun -u 'http://127.0.0.1:8081/vulnerabilities/sqli/' \
      -c 10 -oJ evidence/03-params-sqli.json
```

Keep concurrency low (`-t 20`, `-c 10`). A lab container on loopback will happily serve a thousand requests a second and give you false negatives from its own saturation.

Now build the map as a table with one row per endpoint: method, path, parameters, required role, and what the endpoint appears to *do* (read, write, execute, fetch, include, render). The last column is the one that drives Phase 5 — an endpoint that includes a file is a file-inclusion candidate whether or not you have a payload in mind. Use [[Web-Application-Fundamentals/Identify-Application-Entry-Points|Identify Application Entry Points]] as the checklist for what counts as an entry point, and [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] when the target is a single-page application whose routes live in a bundle rather than in the sitemap.

**Exit condition:** a written endpoint table with no `?` in the "required role" column.

### Phase 3 — Authentication testing (~2 h)

Test the credential lifecycle, not just the login form. Work the matrix from [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]] if you want the full treatment; for a general assessment, cover at minimum:

- Default and weak credentials — DVWA ships `admin` / `password`, which is a finding you should still write up, because "the vendor documented it" is not a mitigation.
- Username enumeration through differing responses, timing, or lockout behaviour.
- Rate limiting and lockout on the login endpoint.
- Password reset: token entropy, token lifetime, single use, and whether the reset link's host is derived from a request header.
- Multi-factor implementation, if present, including whether the second step is enforced server-side.

### Phase 4 — Session and access-control testing (~2 h)

This is where the highest-severity findings usually live, and it needs two authenticated sessions to do properly. Create two low-privilege accounts and one administrator; keep three separate cookie jars.

```bash
# Three isolated sessions, one cookie jar each
curl -sS -c jars/alice.txt -d 'username=alice&password=...' http://127.0.0.1:8081/login.php
curl -sS -c jars/bob.txt   -d 'username=bob&password=...'   http://127.0.0.1:8081/login.php
curl -sS -c jars/admin.txt -d 'username=admin&password=password' http://127.0.0.1:8081/login.php
```

Then test every cell of the role/resource matrix:

- **Horizontal** — replay Alice's request with Bob's cookie. If Bob gets Alice's record, that is an IDOR; see [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|Insecure Direct Object References (IDOR)]].
- **Vertical** — replay an administrative request with a low-privilege cookie, and separately with no cookie at all.
- **Method** — if `GET /admin/user` is blocked, try `POST`, `PUT` and header overrides; see [[Access-Control-Testing/Method-based-access-control-can-be-circumvented|Method-based access control can be circumvented]].
- **Path** — case changes, trailing slashes, encoded separators; see [[Access-Control-Testing/URL-based-access-control-can-be-circumvented|URL-based access control can be circumvented]].
- **Multi-step** — complete step one legitimately, then jump straight to step three; see [[Access-Control-Testing/Multi-step-process-with-no-access-control-on-one-step|Multi-step process with no access control on one step]].

Also test the session itself: fixation across the login boundary, invalidation on logout, timeout, and the cookie's `Secure`, `HttpOnly`, `SameSite` and `Path` attributes against [[Session-Management/Cookie-Attributes|Cookie Attributes]].

### Phase 5 — Injection and server-side testing (~3 h)

Drive this from the "what the endpoint does" column of your map, not from a payload list. Each of these has a dedicated lab if you need the technique refreshed first.

On DVWA at Security = Low, the following are verified as reachable and are the reference outputs for your evidence appendix.

**SQL injection.** `GET /vulnerabilities/sqli/?id=<payload>&Submit=Submit`. The payload `1' UNION SELECT user, password FROM users#` returns:

```text
ID: 1' UNION SELECT user, password FROM users#  First name: admin    Surname: admin
ID: 1' UNION SELECT user, password FROM users#  First name: admin    Surname: 5f4dcc3b5aa765d61d8327deb882cf99
ID: 1' UNION SELECT user, password FROM users#  First name: gordonb  Surname: e99a18c428cb38d5f260853678922e03
ID: 1' UNION SELECT user, password FROM users#  First name: 1337     Surname: 8d3533d75ae2c3966d7e0d4fcc69216b
ID: 1' UNION SELECT user, password FROM users#  First name: pablo    Surname: 0d107d09f5bbe40cade3de5c71e9e9b7
ID: 1' UNION SELECT user, password FROM users#  First name: smithy   Surname: 5f4dcc3b5aa765d61d8327deb882cf99
```

Two columns work because the original query selects exactly two — `first_name` and `last_name`. The hashes are unsalted MD5: `5f4dcc3b5aa765d61d8327deb882cf99` is `password` and `e99a18c428cb38d5f260853678922e03` is `abc123`. That second fact is what turns a database-read finding into an authentication finding, and your report should make that chain explicit rather than leaving it to the reader.

**OS command injection.** `POST /vulnerabilities/exec/` with `ip=127.0.0.1; id; uname -a`:

```text
4 packets transmitted, 4 packets received, 0% packet loss
uid=33(www-data) gid=33(www-data) groups=33(www-data)
Linux a6301f3d35d5 6.19.14+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 6.19.14-1+kali1 x86_64 GNU/Linux
```

Note the ordering: the ping output completes *first*, then the injected commands run. The separator appends rather than replaces, which is the detail that tells you the input is concatenated into a shell string rather than passed as an argument vector.

**Local file inclusion.** `GET /vulnerabilities/fi/?page=/etc/passwd`:

```text
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
```

Beyond these, work the rest of the server-side surface as your map suggests: server-side request forgery on any endpoint that fetches a URL ([[Server-Side-Attacks/Server-Side-Request-Forgery/Server-Side-Request-Forgery|Server-Side Request Forgery]]), template injection on anything that renders user input into a page server-side ([[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Detecting-SSTI|Detecting SSTI]]), and deserialization on any parameter that looks like a serialized blob ([[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]]).

### Phase 6 — Client-side testing (~2 h)

Cover reflected, stored and DOM-based cross-site scripting, cross-site request forgery, clickjacking, and the CORS configuration. The full treatment is [[Mini-Projects/Client-Side-Security-Review|Client-Side Security Review]]; in a general assessment, spend the time on whichever of those your map says is reachable.

On DVWA at Low, `GET /vulnerabilities/xss_r/?name=<script>alert(document.domain)</script>` reflects the input completely unencoded:

```html
<pre>Hello <script>alert(document.domain)</script></pre>
```

The CSRF page is the more interesting observation, and it is a *negative-space* finding: the password-change form at `/vulnerabilities/csrf/` at Security = Low contains **no `user_token` field at all**, while the login and security forms on the same application do. Two forms, one application, one protected and one not — that inconsistency is the finding, and it is far more useful to a developer than "CSRF token missing" stated in isolation, because it tells them the control exists and was simply not applied here.

### Phase 7 — Analysis, chaining and reporting (~2–3 h)

Stop testing. Lay every observation out and look for chains before you assign severity, because severity is a property of the chain, not of the individual bug.

The DVWA material above chains cleanly: SQL injection reads the `users` table → the table stores unsalted MD5 → two hashes crack to `password` and `abc123` → those are valid application credentials → the reflected XSS now has an authenticated context to steal from, and the command injection gives you `www-data` on the host. Written as four findings, that is a medium, a medium, a high and a high. Written as one chain, it is "unauthenticated-to-host-compromise" and the client will fix it this week.

Then write the report using [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]], which carries the finding template and a fully worked example built on the SQL injection above.

## Deliverables

Produce all five. The report is the primary artefact; the rest are its supporting evidence.

1. **Threat model** (½–1 page) — the asset and actor table from the Overview, filled in for your target, plus the hypothesis list it produced.
2. **Attack-surface map** (a table, however long it needs to be) — every endpoint, its method, parameters, required role, and what it does. Include endpoints you tested and found sound; coverage is a deliverable.
3. **Assessment report** (the main document) — executive summary, scope and rules of engagement, methodology, findings ranked by severity, and a remediation summary the client can hand to a sprint planner. One finding per section, each with summary, affected endpoint, reproduction steps, evidence, impact, severity with rationale, remediation, and retest procedure.
4. **Evidence appendix** — the raw request and response pairs, timestamped, one file per finding. `mitmproxy`'s flow dumps or saved `curl -v` output are both acceptable; screenshots are acceptable for anything that only manifests in a browser.
5. **Retest plan** — for each finding, the exact single request or action that will show whether the fix landed. This is what makes your report usable three sprints from now.

Suggested layout:

```text
assessment-<target>-<date>/
├── report.md
├── threat-model.md
├── attack-surface-map.md
├── retest-plan.md
└── evidence/
    ├── 01-baseline-headers.txt
    ├── 02-content-discovery.json
    ├── 03-params-sqli.json
    ├── F-01-sqli-union-users.txt
    ├── F-02-command-injection-id.txt
    └── ...
```

## Assessment Criteria

Score yourself honestly against this. The pass mark is every row at "Competent" or better.

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Threat model** | Written after testing, to justify what you happened to find. | Written first, and visibly drove the test plan. | Produced hypotheses that led to findings a payload list would have missed. |
| **Coverage** | Only the endpoints you found interesting. | Every endpoint on the map was touched, and the map is complete. | Endpoints tested and found sound are documented with what was tested. |
| **Evidence** | Prose descriptions of what happened. | Complete request and response pairs for every finding. | Evidence is timestamped, reproducible from a clean instance, and independently sufficient. |
| **Chaining** | Findings listed individually. | At least one chain identified and its combined impact stated. | Chain drives the executive summary and the remediation priority. |
| **Severity rationale** | A rating with no working. | A rating with a stated reason and an explicit CVSS vector where used. | Rationale distinguishes base-metric score from real business impact, and says which is which. |
| **Remediation** | "Sanitise input." | A specific, implementable fix per finding, at the right layer. | Fixes address the class, not just the instance, and name the systemic control that was missing. |
| **Reproducibility** | Works on your instance. | A reader can reproduce every finding from the report alone. | Includes the reset procedure needed to get back to the baseline first. |
| **Honesty** | Un-captured output presented as real. | Every quoted response was actually observed. | Anything illustrative is labelled as such, with the reader told to confirm locally. |

> [!tip] The single most common failure
> Reporting a technique instead of an impact. "SQL injection in the `id` parameter" is a technique.
> "An authenticated low-privilege user can read every stored credential hash, two of which crack to
> valid passwords in under a second" is an impact. The second sentence gets fixed.

## Extensions

- **Repeat at a higher security level.** Redo the DVWA findings at Medium and High, and write a short section on what filter was added at each step and how it was defeated — or why it could not be.
- **Swap black-box for white-box.** Run the same target again with the source open, using [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]], and compare the two findings lists. The delta — what you missed from outside, and what looked bad in the code but was not reachable — is the most instructive artefact this course produces.
- **Assess an unfamiliar target cold.** Take one of the PHP open-source applications you have never opened, give yourself eight hours, and produce the same deliverable set. No walkthrough exists for these, which is the point.
- **Map to a certification.** Tag each finding against the objectives in [[Exam-Preparation/Readme|Exam Preparation]] to see which objectives your assessment exercised and which you have never touched.

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) — the phase structure and test IDs this methodology follows.
- [OWASP Top Ten](https://owasp.org/www-project-top-ten/) — the risk categories used in the metadata line.
- [CVSS v3.1 Specification Document](https://www.first.org/cvss/v3.1/specification-document) — metric definitions and the qualitative severity ranges.
- [DVWA on GitHub](https://github.com/digininja/DVWA) — the target's own documentation and security levels.
- [ffuf documentation](https://github.com/ffuf/ffuf) · [Arjun](https://github.com/s0md3v/Arjun) · [mitmproxy docs](https://docs.mitmproxy.org/stable/) — the tools used above.
- [PortSwigger Burp Suite documentation](https://portswigger.net/burp/documentation) — for the Burp workflows this note deliberately does not describe.

## Related

- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template and worked example this capstone's report deliverable uses.
- [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]] — the deep version of Phases 3 and 4, with a full test matrix.
- [[Mini-Projects/Client-Side-Security-Review|Client-Side Security Review]] — the deep version of Phase 6.
- [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]] — the white-box counterpart to run against the same target.
- [[Practical-Labs/Lab-DVWA-SQL-Injection|Lab: DVWA SQL Injection]] — technique drill for the Phase 5 injection work.
- [[Practical-Labs/Lab-DVWA-Command-Injection|Lab: DVWA Command Injection]] — technique drill for the command-execution surface.
- [[Practical-Labs/Lab-DVWA-File-Inclusion|Lab: DVWA File Inclusion]] — technique drill for the file-handling surface.
- [[Methodology/Readme|Methodology]] — the course's general testing methodology note.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — the module behind Phases 1 and 2.
- [[Access-Control-Testing/Readme|Access Control Testing]] — the module behind Phase 4.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.
