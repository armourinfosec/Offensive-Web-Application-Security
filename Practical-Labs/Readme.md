# Practical Labs

The course's hands-on wing — thirty-six guided labs, the reproducible vulnerable targets they run against, and a template for writing your own.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Reading about a web vulnerability and exploiting one are different skills. This folder closes that gap. It holds the **range** — the deliberately vulnerable applications you stand up on your own hardware, under Vulnerable Web Application Lab Setup — and the **exercises** that walk you from a blank terminal to a working proof of concept against them. Every attack class taught elsewhere in the course is meant to terminate here, in something you actually typed against something that actually broke.

Each lab follows one shape, defined by [[Practical-Labs/Lab-Template|Lab Template]]: a stated objective, prerequisites, an environment setup you can copy and paste, a numbered walkthrough with **complete HTTP requests**, the concrete proof that you succeeded, what a defender would have seen in the logs, the fix that removes the flaw, cleanup, and a troubleshooting table. Labs are 40 to 90 minutes each and graded Beginner, Intermediate or Advanced.

The single most important thing to understand about this collection is **where its evidence comes from**, so it is stated before anything else.

> [!important] Evidence provenance — read this before you trust any output
> The **eight DVWA labs** were run for real. A `vulnerables/web-dvwa` container was started on the authoring host, bound to `127.0.0.1:8081` (port 8080 was already occupied — the setup steps keep that conflict check, because it is the kind of detail that eats twenty minutes when it is left out), and every response body in those eight notes is **verbatim captured output**.
>
> The **twenty-four labs against self-hosted targets** build their own small services from source printed in the note — Flask, Node, PHP, `nginx:alpine`, `osixia/openldap` — and were exercised on the same host. Each names the runtime it was verified on (Python 3.13.14 / Flask 3.1.3, Node v24.18.0, PHP 8.2.33, slapd 2.4.57 and so on) in its own provenance callout, because those versions are load-bearing: the server-side prototype pollution lab in particular depends on Node's version and says so.
>
> Six of those labs need a **real browser** and were driven through Chrome 151 — headless over the Chrome DevTools Protocol for the DOM XSS, CSP/JSONP and OAuth labs, and through Playwright for the WebSocket hijacking and XS-Leaks labs; the CORS lab used the same engine reporting `Chrome/151.0.0.0`. Browser behaviour in this area is versioned and engine-specific, so confirm those results in the engines your target's users actually have, and record which you tested. Part A of the SSRF lab was captured here; Part B was not — see the callout under its table.
>
> The labs against **OWASP Juice Shop**, **OWASP WebGoat**, and the **PortSwigger Academy** smuggling targets were **not executed here**. Those notes were authored from each project's published source, repository and documentation, and every response body in them is labelled **illustrative** in the note itself. Treat them as a reconstruction to confirm against your own instance, never as captured traffic.
>
> Individual labs restate their own provenance in a callout near the top. Where a single lab mixes both — the SSRF lab and the smuggling lab do — the callout says which half is which.

A second constraint shapes the walkthroughs. **Burp Suite is not installed on the authoring host**, and neither are `sqlmap`, `ysoserial`, `semgrep` or `CodeQL`. Rather than reciting menu paths from memory, the labs drive everything with tooling that *is* present — `curl`, `httpie`, `ffuf`, `arjun`, `mitmproxy`, `wscat`, `ldapsearch`, `python3`, `docker`, and headless Chrome driven over the DevTools Protocol or Playwright where a real rendering engine is unavoidable — and cite vendor documentation where a Burp workflow is the professional answer. That is a deliberate trade: raw requests are slower than a proxy, and far better at teaching what the proxy is doing for you.

Before you start, be comfortable with the HTTP request/response cycle, Docker basics, and reading a `docker logs` tail. You also need somewhere safe to run all of this — see the security note below, because it is not optional.

## Learning Objectives

By the end of this module you will be able to:

- Build an isolated, repeatable web-application test range on a local Docker host, and verify it is up before testing anything.
- Exploit each major OWASP Top Ten category against a target you built yourself, using raw HTTP rather than a point-and-click proxy.
- Write a complete request by hand, read the response for the signal that proves exploitation, and keep that pair as evidence.
- Chain a finding through to demonstrable impact instead of stopping at "the parameter is injectable".
- Describe what each attack looks like from the defender's side, in the specific log lines it produces.
- Apply and re-test the remediation, so you know what a successful fix looks like from the outside.
- Reset a target to a known-good state so a failed attempt does not poison the next one.
- Write your own lab to the same standard using [[Practical-Labs/Lab-Template|Lab Template]].

## Topics Covered

### The range

| Note | Topic |
| --- | --- |
| Vulnerable Web Application Lab Setup | Build instructions for the local range — DVWA, OWASP Juice Shop, four PHP open-source applications — plus a catalogue of further public practice targets. |
| [[Practical-Labs/Lab-Template\|Lab Template]] | The skeleton every lab below follows, including the evidence-labelling rule. Copy it when you write your own. |

### Labs with captured output — DVWA

The eight labs run for real on this host against `vulnerables/web-dvwa` at `127.0.0.1:8081`. Responses are verbatim — if yours differ, the difference is real information about your setup, which is why these are the labs to start with.

| Lab | Module | Difficulty | Time | OWASP |
| --- | --- | --- | --- | --- |
| [[Practical-Labs/Lab-DVWA-SQL-Injection\|Lab: DVWA SQL Injection]] | Injection | Beginner | ~45 min | A03:2021 |
| [[Practical-Labs/Lab-DVWA-Command-Injection\|Lab: DVWA Command Injection]] | Injection | Beginner | ~45 min | A03:2021 |
| [[Practical-Labs/Lab-DVWA-Reflected-XSS\|Lab: DVWA Reflected XSS]] | Client-Side Attacks | Beginner | ~40 min | A03:2021 |
| [[Practical-Labs/Lab-DVWA-CSRF\|Lab: DVWA CSRF]] | Client-Side Attacks | Beginner | ~45 min | A01:2021 |
| [[Practical-Labs/Lab-DVWA-File-Inclusion\|Lab: DVWA File Inclusion]] | File Handling | Intermediate | ~60 min | A01:2021 |
| [[Practical-Labs/Lab-DVWA-File-Upload\|Lab: DVWA File Upload]] | File Handling | Intermediate | ~60 min | A04:2021 |
| [[Practical-Labs/Lab-DVWA-Brute-Force\|Lab: DVWA Brute Force]] | Authentication Testing | Beginner | ~50 min | A07:2021 |
| [[Practical-Labs/Lab-DVWA-Weak-Session-IDs\|Lab: DVWA Weak Session IDs]] | Session Management | Beginner | ~45 min | A02:2021 |

### Labs against a target you build

Twenty-four labs, listed by module. The vulnerable service is printed in full inside the note and stood up locally, so the lab is reproducible without an external dependency and a successful exploit consumes only your own state. Every response body was captured on the authoring host against that service; the six browser-driven labs (DOM XSS, CSP/JSONP, OAuth theft, WebSocket hijacking, XS-Leaks, CORS) were captured in Chrome 151 and are the ones most likely to drift as engines change.

| Lab | Module | Difficulty | Time | OWASP |
| --- | --- | --- | --- | --- |
| [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation\|Lab: Mass Assignment Privilege Escalation]] | Access Control Testing | Intermediate | ~50 min | A01:2021 |
| [[Practical-Labs/Lab-Business-Logic-Negative-Quantity\|Lab: Business Logic Negative Quantity]] | Business Logic and Race Conditions | Intermediate | ~60 min | A04:2021 |
| [[Practical-Labs/Lab-Race-Condition-Limit-Overrun\|Lab: Race Condition Limit Overrun]] | Business Logic and Race Conditions | Advanced | ~60 min | A04:2021 |
| [[Practical-Labs/Lab-DOM-XSS-Sink-Hunting\|Lab: DOM XSS Sink Hunting]] | Client-Side Attacks | Advanced | ~75 min | A03:2021 |
| [[Practical-Labs/Lab-CSP-Bypass-with-JSONP\|Lab: CSP Bypass with JSONP]] | Client-Side Attacks | Advanced | ~65 min | A05:2021 |
| [[Practical-Labs/Lab-Prototype-Pollution-to-XSS\|Lab: Prototype Pollution to XSS]] | Client-Side Attacks | Advanced | ~45 min | A03:2021 |
| [[Practical-Labs/Lab-Prototype-Pollution-Server-Side\|Lab: Prototype Pollution Server-Side]] | Client-Side Attacks | Advanced | ~60 min | A03:2021 |
| [[Practical-Labs/Lab-WebSocket-Hijacking\|Lab: WebSocket Hijacking]] | Client-Side Attacks | Advanced | ~60 min | A01:2021 |
| [[Practical-Labs/Lab-XS-Leaks-Frame-Counting\|Lab: XS-Leaks Frame Counting]] | Client-Side Attacks | Advanced | ~60 min | A01:2021 |
| [[Practical-Labs/Lab-CORS-Misconfiguration\|Lab: CORS Misconfiguration]] | Crypto and Configuration | Intermediate | ~55 min | A05:2021 |
| [[Practical-Labs/Lab-Padding-Oracle-Decryption\|Lab: Padding Oracle Decryption]] | Crypto and Configuration | Advanced | ~75 min | A02:2021 |
| [[Practical-Labs/Lab-Cache-Deception\|Lab: Cache Deception]] | HTTP Desync and Caching | Advanced | ~60 min | A05:2021 |
| [[Practical-Labs/Lab-LDAP-Injection-Auth-Bypass\|Lab: LDAP Injection Auth Bypass]] | Injection | Advanced | ~70 min | A03:2021 |
| [[Practical-Labs/Lab-Unicode-Normalization-Bypass\|Lab: Unicode Normalization Bypass]] | Injection | Intermediate | ~50 min | A03:2021 |
| [[Practical-Labs/Lab-JWT-Algorithm-Confusion\|Lab: JWT Algorithm Confusion]] | Modern Web and API Attacks | Advanced | ~50 min | A02:2021 |
| [[Practical-Labs/Lab-Open-Redirect-to-OAuth-Theft\|Lab: Open Redirect to OAuth Theft]] | Modern Web and API Attacks | Advanced | ~70 min | A01:2021 |
| [[Practical-Labs/Lab-Recon-Attack-Surface-Mapping\|Lab: Recon and Attack Surface Mapping]] | Recon and Mapping | Intermediate | ~55 min | A05:2021 |
| [[Practical-Labs/Lab-Secure-Code-Review-Walkthrough\|Lab: Secure Code Review Walkthrough]] | Secure Code Review | Advanced | ~75 min | A01:2021 |
| [[Practical-Labs/Lab-XXE-File-Disclosure\|Lab: XXE File Disclosure]] | Serialization and Templating | Intermediate | ~60 min | A05:2021 |
| [[Practical-Labs/Lab-SSTI-Jinja2-to-RCE\|Lab: SSTI Jinja2 to RCE]] | Serialization and Templating | Intermediate | ~55 min | A03:2021 |
| [[Practical-Labs/Lab-Insecure-Deserialization-PHP\|Lab: Insecure Deserialization PHP]] | Serialization and Templating | Advanced | ~60 min | A08:2021 |
| [[Practical-Labs/Lab-Host-Header-Password-Reset\|Lab: Host Header Password Reset]] | Server-Side Attacks | Intermediate | ~50 min | A07:2021 |
| [[Practical-Labs/Lab-SSRF-and-Cloud-Metadata\|Lab: SSRF and Cloud Metadata]] | Server-Side Attacks | Intermediate | ~80 min | A10:2021 |
| [[Practical-Labs/Lab-Blind-SSRF-with-OOB\|Lab: Blind SSRF with OOB]] | Server-Side Attacks | Advanced | ~85 min | A10:2021 |

> [!note] The SSRF lab is deliberately split
> Part A runs against a local simulator and its output was captured here. Part B targets a cloud instance metadata service, which was **not** exercised on this host — its responses are illustrative and drawn from the provider's documentation. Confirm Part B against your own instance, in your own account.

### Labs authored from project documentation

Not executed here. Every response body is an illustrative reconstruction; source excerpts quoted from the upstream repository are verbatim, and the notes distinguish the two.

| Lab | Module | Target | Difficulty | Time | OWASP |
| --- | --- | --- | --- | --- | --- |
| [[Practical-Labs/Lab-Juice-Shop-Broken-Access-Control\|Lab: Juice Shop Broken Access Control]] | Access Control Testing | OWASP Juice Shop | Intermediate | ~75 min | A01:2021 |
| [[Practical-Labs/Lab-Juice-Shop-XSS-and-CSP\|Lab: Juice Shop XSS and CSP]] | Client-Side Attacks | OWASP Juice Shop | Advanced | ~90 min | A03:2021 |
| [[Practical-Labs/Lab-WebGoat-Deserialization\|Lab: WebGoat Deserialization]] | Serialization and Templating | OWASP WebGoat | Advanced | ~90 min | A08:2021 |
| [[Practical-Labs/Lab-Request-Smuggling-Detection\|Lab: Request Smuggling Detection]] | HTTP Desync and Caching | Academy lab or self-hosted proxy pair | Advanced | ~90 min | A05:2021 |

> [!danger] The smuggling lab is the one to read twice before running
> A successful desync probe leaves bytes buffered on a connection a front-end proxy will reuse for **somebody else**. It is one of the very few web tests that can cause a user-visible outage from a single request. Run it only against a target that exists for that purpose, and never against a bug-bounty scope that does not name request smuggling explicitly in writing.

## Practical Labs

> [!note] Suggested order
> Build the range first: follow DVWA-Lab-Setup for a classic PHP target with adjustable difficulty, then OWASP-Juice-Shop-Installation for a modern single-page application with a REST backend. The two are complementary — DVWA teaches the vulnerability in isolation with the source right there, Juice Shop teaches it buried in a realistic application. Then work the eight DVWA labs in order: they are the ones with verified captured output against a stock container anyone can pull, so if your result differs from the note, the difference is real information about your setup, and that makes them the right calibration exercise before anything else. From there take the twenty-four self-hosted labs, which are the densest technique per minute in the folder; they are grouped by module in the table above, so you can run them alongside the module you are reading rather than front to back. Do the six browser-driven ones with a throwaway Chrome profile and record your engine version next to each result. Leave the documentation-derived labs until you are confident enough to notice when a reconstructed response does not match what your instance actually returns — that noticing *is* the skill. The PHP applications under PHP Open Source Projects carry no hints and no scoreboard, and are the right place to test whether the technique transferred; Vulnerable-Web-Applications-for-Penetration-Testing lists externally hosted lab series for topics the local range does not cover.

## Best Practices

- Verify the target is up — and on the port you think it is — before the first payload. A silent bind failure looks exactly like a hardened application.
- Check for a port conflict before starting a container. DVWA is bound to `8081` throughout this folder for precisely that reason.
- Snapshot or note the reset command for each target immediately after a clean install, so you can roll back instead of rebuilding.
- Work one vulnerability class at a time; a target reconfigured for three experiments at once teaches you nothing reliable.
- Capture the request and the response together, at the moment it works. Reconstructing evidence afterwards never survives review.
- Keep notes on the requests that did **not** work; negative results are what distinguish a methodology from guesswork.
- Raise difficulty deliberately. On DVWA, solve at low, then repeat the same finding at medium and high rather than moving to a new bug.
- Always run the Remediation section and re-test. Learning what a fixed application looks like from the outside is half the value of a lab.
- Run Cleanup when you finish. A deliberately vulnerable container left listening is a vulnerable container left listening.

## Security Considerations

> [!warning] These targets are designed to be broken into
> Every application referenced here ships with real, exploitable vulnerabilities and often with weak or default credentials. Exposing one to the internet — or to a corporate LAN — hands an attacker a working foothold on your machine and, from there, on your network. Treat the range as hostile infrastructure that you happen to own.

- Bind every container to `127.0.0.1`, not to `0.0.0.0`. The lab setup steps do this explicitly; do not "temporarily" undo it.
- Run targets on an isolated host-only or internal virtual network, never on a bridged interface shared with production systems.
- Never place lab applications on a machine that also holds credentials, client data, or engagement artefacts.
- Do not reuse any password from your real life in a lab, even once, even temporarily.
- Techniques practised here are lawful only against systems you own or have explicit written authorisation to test.
- Public practice platforms have their own rules of engagement — read them before pointing an automated scanner at anything hosted by someone else.
- The SSRF and smuggling labs reach beyond the application under test by design. Both carry extra warnings; those warnings are the reason the labs are safe to publish.
- Shut down or remove lab containers when you are not using them rather than leaving vulnerable services listening indefinitely.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `docker run` fails with a port-already-allocated error | Something already owns the port. Check with `ss -ltnp` and pick another — this is exactly why DVWA is on `8081` here rather than `8080`. |
| Target application is unreachable from your browser | The service is bound to loopback on a different host than your browser, or the container is still starting. Confirm with `docker ps` and `curl -I http://127.0.0.1:8081/`. |
| DVWA shows a setup page instead of the login | The database was never created. Use the **Create / Reset Database** button on `setup.php`, then log in with the published default credentials. |
| An exploit that worked yesterday now fails | Application state drifted — a record was deleted, the security level was changed, or a previous payload is still stored. Reset the database or recreate the container. |
| A response in the note does not match yours | Check the lab's provenance callout. If the output is labelled illustrative, your instance is the authority and the note is a reconstruction — record what you actually saw. |
| A Burp menu path in a note does not exist in your Burp | Burp is not installed on the authoring host, so every Burp reference here is documentation-derived and versions drift. Follow the vendor documentation for your release. |
| Blank page or PHP source shown instead of rendered output | The PHP module or a required extension is not enabled. Enable it, restart the web server, and read the error log rather than guessing. |
| Node-based target refuses to start | The installed Node.js major version does not match what the release expects. Install the version the release notes call for and retry. |
| A smuggling probe produces no timing difference | Most likely the stack simply is not vulnerable, which is the common and correct result. Confirm the harness itself works against a known-good target before concluding anything about the stack. |

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top Ten](https://owasp.org/www-project-top-ten/)
- [DVWA — Damn Vulnerable Web Application](https://github.com/digininja/DVWA)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [Pwning OWASP Juice Shop — companion guide](https://pwning.owasp-juice.shop/)
- [OWASP WebGoat](https://owasp.org/www-project-webgoat/)
- [PortSwigger Web Security Academy — all labs](https://portswigger.net/web-security/all-labs)
- [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [OWASP Vulnerable Web Applications Directory](https://owasp.org/www-project-vulnerable-web-applications-directory/)
- [Docker documentation — port publishing](https://docs.docker.com/engine/network/)

## Related Notes

- [[Practical-Labs/Lab-Template|Lab Template]] — the skeleton and evidence rules every lab here follows.
- Vulnerable Web Application Lab Setup — build the range these labs run against.
- DVWA-Lab-Setup — the classic PHP target with adjustable difficulty levels.
- OWASP-Juice-Shop-Installation — the modern single-page-application target.
- Vulnerable-Web-Applications-for-Penetration-Testing — catalogue of public practice targets across web, API, mobile, and cloud.
- [[Mini-Projects/Readme|Mini Projects]] — the fourteen capstone engagements that chain these lab skills together.
- [[Flashcards/Readme|Flashcards]] — recall drills for the facts a lab assumes you already know.
- [[Exam-Preparation/Readme|Exam Preparation]] — certification objective maps that these labs feed.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content.

## Navigation

- **Home:** [[Readme|Course Home]]
