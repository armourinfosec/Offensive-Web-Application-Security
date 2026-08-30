# Web Testing Tooling

This module covers the proxy-centred toolchain a web application tester works from day to day — Burp Suite, the Logger++ extension and its offline filtering workflows, and the browser add-ons that sit alongside them.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Almost every technique in the rest of this course is executed through an intercepting proxy. Before you can test authentication, access control, injection, or business logic, you need a working man-in-the-middle position over your own browser traffic: a listener the browser trusts, a CA certificate installed so HTTPS is readable, a scope definition that keeps automated tooling off assets you are not authorised to touch, and a way to search the resulting traffic log for the handful of requests that actually matter. That plumbing is what this module is about.

The notes here split into three clusters. The two top-level notes are reference lists: [[Addons-and-Extensions]] collects the Firefox and Chrome add-ons used for proxy switching, technology fingerprinting, and cookie editing; [[Links-and-Tools]] is a very short scratch list of two external practice/reference sites. The [[Tooling/Burp-Suite/Readme|Burp Suite]] sub-cluster is the largest part of the module. Alongside the original tab tour — Proxy, Target, Intruder, Dashboard, Extensions and the exported Settings artefact — it now covers the six pieces that turn Burp from a traffic viewer into a testing platform: the manual differential loop in [[Burp-Repeater]], scripted high-volume and gate-synchronised delivery in [[Burp-Turbo-Intruder]], table filtering and custom columns in [[Burp-Bambdas]], out-of-band proof of otherwise invisible bugs in [[Burp-Collaborator]], unattended re-authentication in [[Burp-Session-Handling-and-Macros]], and the Montoya extension API in [[Burp-Extension-Development]]. The [[Tooling/Logger++-Filter/Readme|Logger++ Filter]] sub-cluster covers a large catalogue of Logger++ filter expressions plus `jq` and Python recipes for post-processing exported logs.

> [!warning] Read this before relying on the module
> **Burp Suite is not installed on this machine.** Every menu path, engine name, API signature and payload domain in the Burp sub-cluster is cited from PortSwigger's own documentation and public example repositories rather than verified against a running binary — re-check UI details against the Burp version you actually have, because tab layouts and setting locations move between releases. Two notes are also raw artefacts rather than written material: `Settings.md` is a TLS pass-through regex list plus a full exported Burp settings JSON, useful as a config file to read and adapt but not as an explanation, and the `jq` note is a tab-indented command list rather than a walkthrough. The short tab-tour notes — `Proxy`, `Intruder`, `Burp-Suite-Dashboard`, `Burp-Suite-Extensions` — still describe what each tab contains rather than teaching a workflow through it; the depth in this module lives in the Repeater, Turbo Intruder, Bambdas, Collaborator, session-handling and extension-development notes.

You should already be comfortable reading raw HTTP requests and responses, and know what a TLS certificate chain is, before working through this module. Everything downstream in the course assumes you can intercept, edit, and replay a request without thinking about it.

## Learning Objectives

By the end of this module you will be able to:

- Put a browser behind an intercepting proxy and install the proxy CA certificate into both the browser and the Linux system trust store so HTTPS traffic is readable.
- Explain what each of the main Burp tabs covered here does — Proxy, Target, Repeater, Intruder, Dashboard, Extensions — and when you would reach for each.
- Define engagement scope precisely, both through the GUI and through an importable project-options JSON file using regex host and file patterns.
- Run the manual differential loop in Repeater: change one variable, reissue, diff the response, and decide what the difference proves.
- Choose the right Intruder attack type (sniper, battering ram, pitchfork, cluster bomb) for a given payload-position problem, and recognise when the problem needs a Turbo Intruder script and a gate instead.
- Prove a vulnerability that produces no visible response by driving it out of band through Collaborator or a self-hosted alternative.
- Express a filter that no checkbox can — a Bambda over proxy history, or a custom column that decodes part of each request.
- Keep automated tools authenticated across long runs with session-handling rules, a macro, and the shared cookie jar.
- Decide when a repeated manual task justifies writing a Montoya-API extension, and hook Burp's traffic from one.
- Select and justify a set of BApp Store extensions and browser add-ons for a given testing task.
- Write Logger++ filter expressions to isolate interesting traffic, and post-process exported Logger++ JSON with `jq` or Python to produce per-extension, per-status, and per-keyword URL lists.

## Topics Covered

This module contains **2 top-level notes** and **2 sub-clusters** (16 further notes).

| Note | Topic |
| --- | --- |
| [[Addons-and-Extensions]] | Curated Firefox and Chrome add-on links — FoxyProxy, User-Agent switchers, Wappalyzer/BuiltWith/WhatRuns fingerprinting, retire.js, cookie editors, DotGit, Authenticator. |
| [[Links-and-Tools]] | Very short link stub — two external practice/reference sites only. |
| [[Tooling/Burp-Suite/Readme\|Burp Suite]] | Sub-cluster (13 notes): tab tour, CA certificate setup, scope definition, Repeater's differential loop and group sends, Intruder attack types, Turbo Intruder engines and gates, Bambdas, Collaborator and OAST, session-handling rules and macros, Montoya extension development, BApp extensions, exported settings. |
| [[Tooling/Logger++-Filter/Readme\|Logger++ Filter]] | Sub-cluster (3 notes): Logger++ filter expression catalogue plus `jq` and Python post-processing of exported logs. |

## Practical Labs

> [!note] Hands-on labs
> Practise against a deliberately vulnerable target you control — a local OWASP Juice Shop or DVWA instance is enough. Work through: proxy the browser and confirm HTTPS is readable end to end; add the target to scope and then export that scope as project-options JSON and re-import it into a fresh project; drive one request through the Repeater differential loop until you can state exactly which input changes the response; run an Intruder attack against a login form and sort results by response length; write one Bambda that hides static assets and one custom column that surfaces a value you care about; place an out-of-band payload in a field and watch for the interaction; install Logger++, write a filter that shows only JSON API responses containing a secret-looking keyword, export the log, and reproduce the same result offline with `jq`. A dedicated lab note for this module does not exist yet — the course-wide `Practical-Labs/` collection is where it will live when written.

## Best Practices

- Set scope before you start browsing, not after — untargeted crawl and audit traffic against out-of-scope hosts is the fastest way to breach an engagement's rules.
- Keep the proxy CA certificate installation reversible: know the removal command before you run the installation command, and remove it when the engagement ends.
- Use TLS pass-through for noisy third-party hosts (telemetry, CDNs, browser vendor endpoints) so the traffic log stays readable.
- Filter out static assets early — images, fonts, CSS, source maps — so HTTP history contains signal rather than page furniture.
- Change one variable per Repeater send. A response that differs after three simultaneous edits tells you nothing about which edit caused it.
- Reach for a script only after the manual loop has failed: Repeater proves the behaviour, Turbo Intruder scales it, and a Montoya extension automates it permanently.
- Export logs and process them offline. A saved Logger++ JSON plus a scripted filter is repeatable and diffable; clicking through a GUI is neither.
- Treat any Bambda, script, or extension from a blog post as untrusted code — it runs with the proxy's privileges and sees every byte of engagement traffic.
- Give Burp enough heap before a long crawl rather than restarting mid-engagement after an out-of-memory stall.
- Prefer a dedicated testing browser profile. Burp's built-in browser keeps no extensions, logins, or saved passwords, which makes it safe for throwaway testing but unsuitable as your daily driver.

## Security Considerations

> [!warning] An intercepting proxy is a deliberate man-in-the-middle
> Installing a proxy CA certificate into the system trust store means any traffic on that machine can be silently decrypted by whatever holds the corresponding key. Do this only on a dedicated testing host, never on a personal or production machine, and remove the certificate afterwards. Everything in this module is for systems you own or have explicit written authorisation to test.

- Traffic logs are evidence and they are full of secrets: session cookies, bearer tokens, and any credentials you or the application transmitted. Treat exported Logger++ JSON as sensitive material — store it encrypted and destroy it at the end of the engagement.
- Automated crawl-and-audit tasks send real payloads. They can create records, trigger emails, exhaust rate limits, and take fragile applications down. Confirm the client accepts active scanning before enabling it.
- Intruder brute-force runs lock accounts. Agree lockout handling and target accounts with the client in advance.
- High-volume scripted attacks are a different risk class again: agree a request-rate ceiling and a testing window before pointing a scripted engine at a live application, and have a contact who can stop you.
- Out-of-band payloads make the target's infrastructure connect to a host you control. Confirm out-of-band testing is in scope, never point a target at a third party's server, and remove OAST payloads from stored content when you finish.
- Session-handling rules turn a manual test into an unattended one. Repeated automated logins look exactly like credential stuffing to a monitoring team and can lock the very account you were issued.
- The exported settings JSON in `Settings.md` reflects one particular workstation's configuration. Read it before importing rather than trusting it wholesale — imported configuration silently changes listener, scope, and interception behaviour.
- Browser add-ons run with access to every page you visit. Install them in the testing profile only, and prefer well-known, actively maintained ones.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Browser shows a certificate warning on every HTTPS site | The proxy CA certificate is not trusted by the browser. Download it from the proxy's own web interface and import it into the browser's authority store; for command-line tools, convert it and add it to the system trust store instead. |
| Command-line tools (`curl`, directory brute-forcers) fail with TLS errors through the proxy | Those tools use the system trust store, not the browser's. Add the converted certificate to the system CA directory and refresh the store, or point the tool at the certificate file explicitly. |
| HTTP history is drowning in images, fonts, and CSS | Apply the HTTP history filter to hide static MIME types and extensions; the extension list in `Settings.md` is a ready-made starting point, and a Bambda expresses the cases the checkboxes cannot. |
| Third-party telemetry and CDN hosts flood the log | Add them to the proxy's TLS pass-through list so they bypass interception entirely. |
| Burp becomes unresponsive or dies during a long crawl | Java heap exhaustion. Raise the maximum heap in the `.vmoptions` file and cap the RAM percentage, then restart. |
| A wildcard hostname works in the scope GUI but not in an imported project-options file | The file format needs an explicit regex with `useRegex` enabled — a bare `*.example.com` is a GUI convenience, not a valid file-format value. |
| Intruder runs at a crawl | The Community edition rate-limits Intruder by design. Use a smaller payload set, the Turbo Intruder extension, or the Professional edition. |
| Automated tools start returning the login page mid-run | The session died and nothing re-established it. Configure a session-handling rule with a validation check and a repair macro. |
| An out-of-band payload never produces an interaction | Either the vulnerability is absent, or egress is filtered. Test DNS separately from HTTP before concluding anything — DNS often escapes where outbound HTTP does not. |
| A Logger++ filter returns nothing | Field names are case-sensitive and typed — string fields need `CONTAINS`/`MATCHES`, numeric fields need the comparison operators. Check the operator table before assuming the traffic is absent. |
| Extension output or decode errors are invisible | Check the Dashboard event log; extension stack traces and proxy errors surface there rather than in the tab you were using. |

## References

- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [Burp Repeater documentation](https://portswigger.net/burp/documentation/desktop/tools/repeater)
- [Burp Intruder positions](https://portswigger.net/burp/documentation/desktop/tools/intruder/positions)
- [Turbo Intruder extension](https://github.com/PortSwigger/turbo-intruder)
- [Bambdas documentation](https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas)
- [Burp Collaborator documentation](https://portswigger.net/burp/documentation/collaborator)
- [Session handling rules](https://portswigger.net/burp/documentation/desktop/settings/sessions)
- [Montoya API JavaDoc](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/)
- [BApp Store](https://portswigger.net/bappstore)
- [Logger++ filter reference](https://coreyarthur.com/logger-filters/)
- [jq manual](https://jqlang.github.io/jq/manual/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## Related Notes

- [[Recon-and-Mapping/Readme|Recon & Mapping]] — the site map and scope built here feed directly into mapping the attack surface.
- [[Authentication-Testing/Readme|Authentication Testing]] — Intruder and the proxy are the tools those tests are executed with.
- [[Business-Logic-and-Race-Conditions/Readme|Business Logic & Race Conditions]] — Repeater group sends and Turbo Intruder gates are how the race work in that module is delivered.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Recon-and-Mapping/Readme|3. Recon & Mapping]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Authentication-Testing/Readme|5. Authentication Testing]]
