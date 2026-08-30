# Burp Suite

This sub-cluster covers the Burp Suite tools used in this course — Proxy, Target, Repeater, Intruder, Turbo Intruder, Bambdas, Collaborator, session handling, the Dashboard and the extension API — together with CA-certificate setup on Kali and an exported settings artefact.

> [!info] Part of a module
> Belongs to **[[Tooling/Readme|Web Testing Tooling]]**.

## Overview

Burp Suite is the intercepting proxy that most web application testing is conducted through. It sits between the browser and the target, decrypting HTTPS with its own CA certificate, recording every request and response, and exposing that traffic to a set of tools: a site map, a scope filter, a manual request editor, an automated attack engine, a scan dashboard, an out-of-band interaction server, and an extension API. The notes here work through those pieces.

[[Burp-Suite]] is the entry point — what the tool is, the edition differences, the typical workflow, and the practical setup steps: installing the CA certificate on Kali (DER to CRT conversion, system trust store, verification with `curl`, and cleanup), and raising the Java heap through the `.vmoptions` file. [[Proxy]] and [[Target-Tab-in-Burp-Suite]] cover the two tabs you live in: interception, HTTP history and filtering; and the site map, scope definition, and issue definitions.

The manual half of the toolchain is [[Burp-Repeater]]: getting a request into a tab, running the differential loop — change one variable, reissue, diff — organising tabs, and the three documented group send modes, one of which is the parallel send that race testing depends on. [[Intruder]] explains the four attack types and the response columns you use to spot a hit; [[Burp-Turbo-Intruder]] picks up where Intruder's throughput and control run out, covering the script structure, the engine types, and the gates that release a queued burst simultaneously. [[Burp-Collaborator]] covers out-of-band testing: how a DNS or HTTP callback proves a vulnerability that produces no visible response, how to encode data into an interaction, and what a private Collaborator server or `interactsh` offers instead.

The analysis and automation half is [[Burp-Bambdas]] — short Java snippets that filter, annotate, and add custom columns to traffic tables — and [[Burp-Extension-Development]], which covers the Montoya API: the `BurpExtension` entry point, the `MontoyaApi` surface, hooking traffic with an `HttpHandler`, and registering UI and session hooks. [[Burp-Session-Handling-and-Macros]] is the note that makes unattended runs viable at all: rule scope, the shared cookie jar, macros, and the validation-then-repair pattern that detects a dead session and silently re-establishes it.

[[Burp-Suite-Dashboard]] describes the scan modes and live tasks, and [[Burp-Suite-Extensions]] is an annotated list of BApp Store extensions grouped by purpose.

> [!warning] Honest state of this cluster
> **Burp Suite is not installed on this machine.** Nothing here was executed against a running binary: every menu path, engine name, payload domain and API signature is cited from PortSwigger's own documentation, JavaDoc, and public example repositories. Re-verify UI details against the Burp version in front of you, since tab layouts and setting locations move between releases, and note that several features described here — Collaborator, scanning, and Intruder at usable speed — are Professional-only. Coverage is also uneven by design of its history: the six long notes (Repeater, Turbo Intruder, Bambdas, Collaborator, session handling, extension development) teach a workflow, while [[Proxy]], [[Intruder]], [[Burp-Suite-Dashboard]] and [[Burp-Suite-Extensions]] remain short tab descriptions. [[Settings]] is now a configuration hub rather than a dump: the proxy, scope and TLS material it used to carry has moved into [[Burp-Proxy-Configuration]], [[Burp-Scope-and-Target]] and [[Burp-TLS-and-Certificates]], and what remains is the two-tier user/project settings model, the Repeater, Sessions, Sequencer and Logger++ option blocks, JVM tuning, and the export/import discipline.

[[Target-Tab-in-Burp-Suite]] is the strongest of the original tour notes: it works through the project-options JSON scope format in detail, including why GUI-style `*.example.com` wildcards do not work in the file format and must become explicit anchored regexes with `useRegex` enabled.

## Learning Objectives

By the end of this sub-cluster you will be able to:

- Route a browser through Burp and install Burp's CA certificate into both the browser and the Linux system trust store, then verify interception with `curl` and remove the certificate cleanly afterwards.
- Distinguish Community, Professional and Enterprise editions and explain which capabilities the free edition withholds.
- Use interception, actions, and HTTP history filtering to isolate the requests worth examining.
- Define engagement scope through the GUI and through an importable project-options JSON file using anchored host and file regexes.
- Run the Repeater differential loop deliberately — one variable per send — and diff two responses to establish what a change actually proved.
- Send a group of Repeater tabs in sequence or in parallel, and state the prerequisites and limits of each mode.
- Pick the correct Intruder attack type for a given number of payload positions and payload sets, and read the results table for anomalies.
- Write a Turbo Intruder script, choose an engine, and use a gate to release a queued burst simultaneously rather than merely quickly.
- Prove a blind vulnerability out of band, distinguishing a DNS-only interaction from a full HTTP callback and explaining what each implies.
- Write a Bambda that filters proxy history on logic no checkbox can express, and one that adds a computed custom column.
- Configure a session-handling rule with a validation macro so automated tools stay authenticated across a long run.
- Write a minimal Montoya-API extension that hooks requests and responses, and judge when writing one is worth the effort.
- Choose between crawl-only, crawl-and-audit, API-only scans and passive live tasks according to how intrusive you are allowed to be.
- Select BApp Store extensions appropriate to a testing goal — authorisation, parameter discovery, token handling, protocol abuse, or recon.
- Raise Burp's heap allocation so long crawls do not stall.

## Topics Covered

This sub-cluster contains **16 notes**.

| Note | Topic |
| --- | --- |
| [[Burp-Suite]] | What Burp is, its core tools table, typical workflow, edition comparison, HTTPS interception theory, step-by-step CA certificate installation and removal on Kali, and `.vmoptions` heap tuning. |
| [[Proxy]] | The Proxy tab: intercept on/off, request actions, Burp's built-in Chromium browser, HTTP history and its filters, and proxy options including match-and-replace and invisible proxying. |
| [[Target-Tab-in-Burp-Suite]] | Site map and filters, scope definition via GUI and regex, the project-options JSON scope format in depth with worked examples, header matching, scope import/export, and issue definitions. |
| [[Burp-Repeater]] | Manual request editing: getting a request into a tab, the differential loop, tab organisation, the three group send modes including parallel send, response diffing with Comparer, and the `curl`/mitmproxy equivalents of the same loop. |
| [[Intruder]] | Attack positions and the four attack types (sniper, battering ram, pitchfork, cluster bomb), a brute-force login walkthrough, payload sources, and response-analysis columns. |
| [[Burp-Turbo-Intruder]] | The scripted alternative to Intruder: when it wins, script structure, the `RequestEngine` and its engine types, reading responses, gates for synchronised release, and multi-endpoint and multi-gate race sequencing. |
| [[Burp-Collaborator]] | Out-of-band application security testing: the interaction flow, what it detects that in-band testing cannot, DNS versus HTTP interactions, payload generation and placement, encoding data into an interaction, polling and correlation, private Collaborator servers and `interactsh`. |
| [[Burp-Bambdas]] | Short Java snippets over traffic tables: the `boolean` contract and `requestResponse`/`Utilities` surface, worked filters for noise reduction and error disclosure, structured parameter access, custom columns that decode a JWT or flag slow responses, and where Bambdas can be used. |
| [[Burp-Session-Handling-and-Macros]] | Keeping automated tools authenticated: anatomy of a session-handling rule, rule scope by tool/URL/parameter, the shared cookie jar, recording macros and extracting response values, the validation-then-repair pattern, and a worked configuration. |
| [[Burp-Extension-Development]] | The Montoya API: how it differs from the legacy API, the `BurpExtension` entry point, a minimal worked extension, the `MontoyaApi` surface, hooking traffic with an `HttpHandler`, a custom session-token extension, and UI hooks. |
| [[Burp-Suite-Dashboard]] | Scan types (crawl and audit, crawl only, API-only), live audit versus live passive crawl, and the event log as a debugging surface. |
| [[Burp-Suite-Extensions]] | Annotated BApp Store list grouped by scanning/automation, authorisation and session testing, application-specific checks, token handling, upload testing, recon, protocol abuse, utilities, and TLS auditing. |
| [[Settings]] | Configuration hub: the user-versus-project settings tiers, the Repeater, Sessions, Sequencer and Logger++ option blocks, JVM and heap tuning via `user.vmoptions`, hotkeys, and the export/import workflow including a secret-scanning script for exported settings files. |
| [[Burp-Proxy-Configuration]] | Proxy listeners and binding modes, invisible proxying, request/response/WebSocket interception rules, the HTTP history filter, match-and-replace, response modification, upstream and SOCKS proxy chaining with the DNS-leak trap, and connection timeouts — with the `mitmproxy` and `curl` equivalent for each. |
| [[Burp-Scope-and-Target]] | Normal versus advanced scope control, the project-options regex pitfalls (apex versus wildcard, `^/$` versus `^/.*$`, anchoring), out-of-scope request handling, why scope discipline is a legal control rather than a filter, site-map hygiene including the `show_4xx: false` trap, and enforcing scope by hand across `ffuf`/`arjun`/`curl`. |
| [[Burp-TLS-and-Certificates]] | The CA certificate and its risk, DER-to-PEM conversion, per-client trust installation for Firefox, Chrome/NSS, the Kali system store, `curl`/Python/Node/Java, Android and iOS, TLS negotiation and mutual-TLS client certificates, and the full TLS pass-through host list with its CloudFront trap. |

## Practical Labs

> [!note] Hands-on labs
> Run a local vulnerable target you control and work end to end: proxy the browser, install and verify the CA certificate, browse the application to populate the site map, restrict scope to that host, then export the scope as project-options JSON and re-import it into a fresh project to confirm the regex form is correct. Send one interesting request to Repeater and run the differential loop until you can state exactly which parameter changes the response, then duplicate that tab into a group and send it in parallel to see what the group modes do. Send a login request to Intruder, run a cluster-bomb attack over a small username and password list, and identify the valid pair by response length rather than status code — then reproduce the same attack as a Turbo Intruder script with a gate. Place an out-of-band payload in a field that might be handled server-side and watch for a DNS interaction. Finally write one Bambda that hides static assets, configure a session-handling rule with a login macro, and re-browse the application to confirm the tools stay authenticated. There is no dedicated Burp lab in the course-wide `Practical-Labs/` collection, and there will not be one while Burp is absent from the authoring host — a lab whose output could not be captured would break that collection's evidence rule. What exists instead are labs that run the same workflow through the tools that *are* installed, and they are the honest substitute: [[Lab-DVWA-Brute-Force]] is the Intruder exercise driven with `ffuf`, [[Lab-Mass-Assignment-Privilege-Escalation]] is the parameter-discovery exercise driven with `arjun` (and is explicit about why it finds nothing), [[Lab-Juice-Shop-Broken-Access-Control]] uses `mitmproxy` where the proxy workflow is the point, [[Lab-WebSocket-Hijacking]] uses `wscat` in place of the WebSockets tab, and [[Lab-Blind-SSRF-with-OOB]] replaces Collaborator with a fifty-line Node DNS/HTTP listener and states plainly what that costs you. Run the exercise above against your own Burp installation and compare.

## Best Practices

- Define scope first and keep automated tools restricted to it; intercept-all is fine for reading traffic, but audit tasks must never wander.
- Convert and install the CA certificate into the system trust store as well as the browser — command-line tools do not read the browser's store.
- Keep a project per engagement so scope, history, and issues stay separated and are easy to hand over or delete.
- Store scope definitions as JSON in the engagement notes so the same scope can be reproduced exactly on another machine or by another tester.
- Hide static content in HTTP history early; the signal-to-noise ratio of a filtered history is what makes manual review feasible.
- Change one variable per Repeater send and rename each tab after what it proves — a tab called `4` is worthless an hour later.
- Escalate deliberately: prove it in Repeater, scale it in Intruder or Turbo Intruder, automate it in an extension. Skipping straight to a script usually means scripting the wrong thing.
- Start with the smallest Intruder payload set that could demonstrate the issue, then widen. Large cluster-bomb runs are slow, loud, and often unnecessary.
- Agree an out-of-band testing window and be ready to account for every interaction that appears in the client's egress logs.
- Read an extension's or Bambda's source and provenance before running it — both execute with Burp's privileges and see all your traffic.
- Check the Dashboard event log whenever something behaves unexpectedly; extension errors and interception failures are reported there and nowhere else.

## Security Considerations

> [!warning] Burp is a controlled man-in-the-middle — treat it accordingly
> Trusting Burp's CA certificate system-wide means any process holding the matching private key can decrypt that host's TLS traffic. Install it only on a dedicated testing machine, and remove it when you are done. Active scans, Intruder attacks and Turbo Intruder scripts send real, potentially destructive payloads at a live application — run them only against targets you own or have explicit written authorisation to test, and only within the agreed window.

- A Burp project file contains full request and response bodies: session tokens, credentials, personal data. It is sensitive evidence — encrypt it at rest and destroy it per the engagement's data-handling agreement.
- Intruder brute-force runs trip lockouts and alerting. Confirm test accounts and lockout policy with the client beforehand.
- Turbo Intruder is designed for volume its own documentation measures in billions of requests. Agree a rate ceiling and a stop contact before you run one against a live application.
- Crawl-and-audit will submit forms. On a live application that means created records, sent emails, and possibly state changes that cannot be undone. Prefer crawl-only or passive live tasks unless active auditing is explicitly sanctioned.
- Out-of-band payloads cause real outbound connections from the client's network, which may themselves be reportable security events. Never point a target at a third party's server, and remove OAST payloads from stored content when you finish.
- Session-handling rules make tools run unattended, and unattended tools re-authenticate repeatedly — which looks exactly like credential stuffing to a monitoring team and can lock the account you were issued.
- Importing someone else's settings JSON silently changes listeners, scope, and interception rules. Read the file before importing it.
- An extension or match-and-replace rule that rewrites every request is also altering the evidence you will later screenshot. Note any such rule in the finding.
- Burp's built-in browser deliberately forgets extensions, logins, and saved passwords — convenient for testing, but never use it as if it were a hardened browser.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Every HTTPS site shows a certificate error | Burp's CA is not trusted. Fetch it from Burp's own web interface with the proxy enabled and import it into the browser's authority store. |
| `curl` or a scanner fails TLS verification through the proxy | Those tools use the system trust store. Convert the DER certificate to CRT, place it in the system CA directory and refresh the store, or pass the certificate to the tool explicitly. |
| Browser force-upgrades every request to HTTPS and interception behaves oddly | The browser's always-use-secure-connections setting is on. Disable it in the testing profile. |
| Site map is empty despite browsing | Traffic is not reaching the listener, or the display filter is hiding it. Check the proxy listener is running on the configured port and reset the site map filter. |
| Wildcard host in imported project options matches nothing | The file format requires an anchored regex with `useRegex` set to `true`; the GUI's `*.example.com` shorthand is not valid there. |
| A Repeater response differs but you cannot say why | More than one thing changed between sends. Reset to the baseline tab and reintroduce a single edit at a time. |
| Scans reach hosts you did not intend to touch | Scope is too broad or the task was started with an out-of-scope seed. Narrow the include rules, add explicit excludes, and restart the task. |
| Burp freezes or crashes during a large crawl | Java heap exhaustion. Increase the maximum heap and the RAM percentage cap in the `.vmoptions` file, then restart. |
| Intruder is extremely slow | Community edition throttles Intruder. Reduce the payload set, or use Turbo Intruder or Professional. |
| A Turbo Intruder run finishes instantly with identical responses | The gate was never opened, or the payload marker was never substituted. Confirm the gate name matches and that the queued requests actually differ. |
| An out-of-band payload produces no interaction | Either the sink is absent or egress is filtered. Check DNS separately from HTTP — DNS frequently escapes networks that block outbound HTTP. |
| Automated tools start returning the login page mid-run | The session expired and no rule repaired it. Add a session-handling rule with a validation check and a login macro. |
| A Bambda fails to compile | The snippet must be a lambda *body* returning `boolean` for a filter; check you have not pasted a full method, and that field access matches the Montoya types. |
| An installed extension does nothing | Check the Dashboard event log for a load error — usually a missing Jython/JRuby environment or an unsupported API version. |
| Third-party hosts flood the log with unreadable TLS | Add those hosts to the TLS pass-through list so Burp relays them without decrypting. |

## References

- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [Burp Repeater](https://portswigger.net/burp/documentation/desktop/tools/repeater)
- [Sending HTTP requests in a group](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group)
- [Burp Intruder positions](https://portswigger.net/burp/documentation/desktop/tools/intruder/positions)
- [Turbo Intruder](https://github.com/PortSwigger/turbo-intruder)
- [Burp Collaborator](https://portswigger.net/burp/documentation/collaborator)
- [Out-of-band application security testing (OAST)](https://portswigger.net/burp/application-security-testing/oast)
- [Bambdas](https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas)
- [PortSwigger Bambda library](https://github.com/PortSwigger/bambdas)
- [Session handling rules](https://portswigger.net/burp/documentation/desktop/settings/sessions)
- [Creating Burp extensions](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating)
- [Montoya API JavaDoc](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/)
- [Burp target scope](https://portswigger.net/burp/documentation/desktop/settings/project/scope)
- [BApp Store](https://portswigger.net/bappstore)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)

## Related Notes

- [[Addons-and-Extensions]] — browser-side add-ons that complement Burp, including proxy switching and cookie editing.
- [[Logger++-Filter]] — the Logger++ extension's filter language, used to search the same traffic Burp records.
- [[Tooling/Logger++-Filter/Readme|Logger++ Filter]] — sibling sub-cluster covering log export and offline filtering.
- [[Single-Packet-Attack]] — the delivery technique Repeater's parallel send and Turbo Intruder's gates exist to enable.
- [[Tooling/Readme|Web Testing Tooling]] — parent module hub.

## Navigation

- **Home:** [[Tooling/Readme|Web Testing Tooling]]
