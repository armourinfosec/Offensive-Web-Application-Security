# Links and Tools

A curated index of the tools, practice targets, and reference sources this course draws on — organised by where each one sits in a web application test, with a pointer to the note that covers it in depth.

> [!warning] Authorized use only
> Every offensive tool listed here sends real traffic and real payloads. Point them only at systems you own or have explicit written authorisation to test. A scanner run against a host you do not have permission to touch is an unauthorised-access offence in most jurisdictions, regardless of intent.

---

## Overview

This is the module's map of the toolchain rather than a bookmark dump. Notes elsewhere in the course teach individual tools; this note answers the earlier questions — *what exists, at which stage do I reach for it, and where is it documented?*

The organisation follows the shape of an engagement:

1. **Position** — get a proxy between you and the application.
2. **Discover** — find hosts, endpoints, and parameters.
3. **Reduce** — turn raw output into a clean target list.
4. **Test** — probe a specific vulnerability class.
5. **Verify and record** — reproduce, evidence, and report.

Nothing here replaces methodology. The tools are how you execute [[Methodology/Readme|Methodology]] and work through [[Web-Application-Fundamentals/Checklist|Checklist]]; they are not a substitute for either.

---

## How to Use This Index

- **Follow the wikilink, not the external URL, first.** Where a course note exists it carries verified usage, flags taken from the tool's own `--help`, and worked examples. External links are for upstream documentation and updates.
- **The "On this box" column** records whether the tool resolved via `command -v` on the Kali workstation these notes were written on. It tells you what is already installed here; it is not a claim about your machine. Check your own with `command -v <tool>`.
- **Verify flags against your installed version.** Flags in this course were read from real `--help` output, but tools move. `<tool> -h` before you copy a command from any note.
- **Prefer the smallest tool that answers the question.** A single `curl` with the right header often settles what a scanner would take twenty minutes and a thousand requests to guess at.

---

## 1. Proxy and Interception — the position everything else depends on

| Tool | Purpose | Note |
| --- | --- | --- |
| Burp Suite | The intercepting proxy the whole course is executed through. | [[Burp-Suite]] |
| Burp Proxy tab | Intercept, HTTP history, per-tab options. | [[Proxy]] |
| Burp Target tab | Site map and scope definition. | [[Target-Tab-in-Burp-Suite]] |
| Burp Intruder | Payload positions and the four attack types. | [[Intruder]] |
| Burp Dashboard | Crawl/audit tasks, resource pools, event log. | [[Burp-Suite-Dashboard]] |
| Burp settings | Listeners, TLS pass-through, interception rules, session handling, JVM heap. | [[Settings]] |
| BApp extensions | ActiveScan++, Param Miner, JWT Editor, Upload Scanner, HTTP Request Smuggler, Logger++. | [[Burp-Suite-Extensions]] |
| Autorize | Replays a high-privilege user's requests as a low-privilege one — the fastest access-control test there is. | [[Autorize-Burp-Suite-extension]] |
| Logger++ | Records every exchange across every Burp tool into one searchable, exportable grid. | [[Logger++-Filter]] |
| Browser add-ons | FoxyProxy, Wappalyzer, retire.js, cookie editors, DotGit. | [[Addons-and-Extensions]] |

Offline processing of a Logger++ export:

- [[Logger++-Filter-with-jq-(JSON)]] — shell pipelines for one-off questions.
- [[Logger++-Filter-with-Python]] — a reusable script producing diffable per-extension, per-keyword, and per-status URL lists.

External: [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop) · [BApp Store](https://portswigger.net/bappstore) · [Logger++ source](https://github.com/nccgroup/LoggerPlusPlus)

---

## 2. Discovery and Mapping

### Host and subdomain discovery

| Tool | On this box | Purpose | Note |
| --- | --- | --- | --- |
| `subfinder` | ✔ | Passive subdomain enumeration from many sources. | subfinder |
| `amass` | ✔ | Deeper, slower attack-surface mapping including active resolution. | — |
| `chaos` | — | ProjectDiscovery's public DNS dataset client. | Chaos |
| `mksub` | ✔ | Generates permuted subdomain candidates from a wordlist. | mksub |
| `naabu` | ✔ | Fast port scan to find which discovered hosts serve anything. | naabu |
| `nmap` | ✔ | Detailed service and version fingerprinting once the surface is known. | — |
| `httprobe` | ✔ | Simple "is there HTTP/HTTPS here" prober. | httprobe |
| `httpx` | ✔ | The modern replacement: probes, follows, and reports status/title/tech per host. | httpx-Usage-Guide |

Wordlists and resolver lists for this stage: Subdomain-Wordlist, Resolvers, Full-Subdomain-Enumeration, Usernames-Wordlist.

### Crawling and URL collection

| Tool | On this box | Purpose | Note |
| --- | --- | --- | --- |
| `katana` | ✔ | Modern crawler with headless-browser support for JavaScript-rendered apps. | katana |
| `hakrawler` | ✔ | Fast crawler that pulls links out of responses and JS. | Hakrawler |
| `gospider` | ✔ | Crawler with sitemap/robots parsing and subdomain extraction. | GoSpider |
| `gau` | ✔ | Pulls known URLs from public archives — finds routes crawling misses. | getallurls-(gau) |
| `waybackurls` | ✔ | The same idea against the Wayback Machine specifically. | waybackurls |
| `paramspider` | ✔ | Mines archives specifically for parameterised URLs. | — |
| `arjun` | ✔ | Brute-forces *hidden* parameters a given endpoint accepts. | — |
| `gowitness` | ✔ | Screenshots a URL list so you can triage hundreds of hosts visually. | gowitness |

Collection strategy and the combined pipeline: [[Get-all-urls]], Recon-Tools, One-Liners.

### Content and technology discovery

| Tool | On this box | Purpose | Note |
| --- | --- | --- | --- |
| `ffuf` | ✔ | General-purpose fuzzer — directories, files, vhosts, parameters, values. | — |
| `feroxbuster` | ✔ | Recursive content discovery. | — |
| `gobuster` | ✔ | Directory, DNS, and vhost brute forcing. | — |
| `dirsearch` | ✔ | Content discovery with a strong built-in wordlist. | — |
| `whatweb` | ✔ | Fingerprints server software, frameworks, and CMS. | — |
| `wafw00f` | ✔ | Identifies which WAF sits in front of the target. | — |
| `wpscan` | ✔ | WordPress-specific enumeration and vulnerability lookup. | — |
| SecLists | ✔ (`/usr/share/seclists`) | The wordlist collection everything above consumes. | Wordlists |

External: [SecLists](https://github.com/danielmiessler/SecLists) · [ffuf](https://github.com/ffuf/ffuf) · [ProjectDiscovery](https://github.com/projectdiscovery)

---

## 3. Reducing Output to a Target List

The most under-rated category. Recon produces hundreds of thousands of lines; these collapse them into something a human can act on.

| Tool | On this box | Purpose | Note |
| --- | --- | --- | --- |
| `anew` | ✔ | Appends only lines not already in the file — makes any pipeline idempotent and shows you what is *new*. | anew |
| `uro` | ✔ | Removes URLs that differ only in a useless way (same route, different id). | uro |
| `qsreplace` | ✔ | Substitutes every query-string value with a payload — the bridge from URL list to test. | qsreplace |
| `unfurl` | ✔ | Splits URLs into domains, paths, parameter names, or key/value pairs. | unfurl |
| `hakcheckurl` | ✔ | Checks status codes across a URL list. | hakcheckurl |
| `jq` | ✔ | Processes every JSON-emitting tool's output; the backbone of offline triage. | [[Logger++-Filter-with-jq-(JSON)]] |
| `split` | ✔ | Chops giant lists into chunks a scanner can survive (GNU coreutils — already everywhere). | split |
| `duplicut` | — | Deduplicates very large wordlists without exhausting RAM. | Duplicut |
| `gargs` | — | Runs a command in parallel across lines of input. | gargs |
| `js-beautify` | — | Reformats minified JavaScript so it can be read and grepped. | js-beautify |
| `notify` | ✔ | Pipes findings straight into a chat channel from a long-running pipeline. | notify |
| `osmedeus` | — | Framework that chains many of the above into one workflow. | osmedeus |

Applying these to captured proxy traffic rather than recon output: [[Logger++-Filter-with-Python]], [[Analyzing-JavaScript-Files]], [[API-Keys---KeyHacks]].

---

## 4. Vulnerability-Class Tooling

| Class | Tool | On this box | Where covered |
| --- | --- | --- | --- |
| SQL injection | `sqlmap` | ✔ | [[Sqlmap]] |
| SQL injection | `ghauri` | — | [[Ghauri]] |
| Command injection | `commix` | ✔ | — |
| XSS | `dalfox` | ✔ | — |
| XSS | `xsstrike` | ✔ | — |
| Blind XSS | XSS Hunter Express | — | [[XSSHunter-Express-Setup]] |
| SSTI | `sstimap` | ✔ | [[Server-Side-Template-Injection(SSTI)]] |
| File inclusion | LFISuite | — | [[LFISuite]] |
| JWT | `jwt_tool` | — | [[jwt_tool]] |
| Deserialization | `ysoserial` | — | [[ysoserial]] |
| Templated checks | `nuclei` | ✔ | nuclei |
| Legacy web scan | `nikto` | ✔ | — |
| TLS configuration | `sslscan`, `openssl s_client` | ✔ | [[Cryptographic-Vulnerabilities]] |
| Security headers | `curl -I` + review | ✔ | [[Analyse-HTTP-Response-Security-Headers]] |

> [!warning] Automated exploitation tools are loud and destructive
> `sqlmap`, `commix`, and `nuclei` in aggressive modes will write to databases, execute commands, create records, and trip every alert the target has. Agree active testing with the client first, start at the lowest risk level, and never point them at anything you have not confirmed is in scope.

Payload collections in this course, for when a tool is the wrong answer and hand-crafting is the right one:

- [[Generic-Payloads]] — cross-class starting points.
- [[SQL-Injection-Payload-List]] and [[Authentication-Bypass-Payloads-SQL-Injection]]
- [[Generic-XSS-Payloads]]
- [[Command-Injection-Payload]] and [[Code-Injection-Payloads]]
- [[Html-Injection-Payload]]
- [[Open-Redirect-Payload]]
- [[Server-Side-Request-Forgery-(SSRF)-Payloads]]
- [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Payloads\|XXE payloads]]

External: [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) · [sqlmap](https://sqlmap.org/) · [nuclei](https://github.com/projectdiscovery/nuclei)

---

## 5. Practice Targets

Everything in this course should be practised against a target you control or one that explicitly invites testing.

| Target | What it is good for | Note |
| --- | --- | --- |
| OWASP Juice Shop | Modern JavaScript SPA with a broad, gamified vulnerability set. | Owasp-Juice-Shop, OWASP-Juice-Shop-Installation, OWASP-Juice-Shop-Solutions |
| DVWA | Classic PHP app with adjustable difficulty — ideal for seeing the same bug at four security levels. | DVWA-Lab-Setup |
| SQLi lab set | Purpose-built error-based, blind, and double-query injection exercises. | [[Sql-Injection(sqli)-Lab-setup]] |
| PHP JWT lab | Token forgery against a deliberately weak implementation. | [[PHP-JWT-Vulnerability-Lab]] |
| Real-world PHP projects | Unmodified open-source applications — bugs you have to *find*, not ones planted for you. | PHP Open Source Projects |
| Wider catalogue | Other intentionally vulnerable applications worth deploying. | Vulnerable-Web-Applications-for-Penetration-Testing |

External: [PortSwigger Web Security Academy](https://portswigger.net/web-security) — free, browser-based labs that pair directly with the technique modules in this course · [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) · [DVWA](https://github.com/digininja/DVWA)

---

## 6. Reference and Reading

| Source | Why it is in this list |
| --- | --- |
| [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | The test-case catalogue this course's methodology is structured around. |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | The remediation half — what to write in the fix section of a finding. |
| [OWASP Top Ten](https://owasp.org/www-project-top-ten/) | The vocabulary clients already know; see [[OWASP–Open-Worldwide-Application-Security-Project]]. |
| [PortSwigger Research](https://portswigger.net/research) | Where request smuggling, web cache poisoning, and much else was first published. |
| [MDN HTTP reference](https://developer.mozilla.org/en-US/docs/Web/HTTP) | Authoritative on headers, methods, status codes, and cookie attributes. |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Broad per-class payload and technique reference. |
| [CWE](https://cwe.mitre.org/) | Weakness classification for reports. |
| [NVD](https://nvd.nist.gov/) | Authoritative CVE records — see Common-Vulnerabilities-and-Exposures-(CVE). |
| [Exploit-DB](https://www.exploit-db.com/) | Public exploit archive; verify before running anything from it. |
| [jq manual](https://jqlang.github.io/jq/manual/) | Reference for the offline triage workflows in this module. |

Source-level review: [[Source-Code-Review-Methodology]].

---

## 7. Original Scratch Links

The two links this note began as, kept and annotated:

- <http://testforiframe.site/> — a third-party page used in this vault as the `src` of an injected iframe when demonstrating frame-injection impact; it appears in [[Generic-XSS-Payloads]].
- <https://bugbountyworld.com/> — a bug-bounty community/resource site recorded in the original note. Not independently verified here.

> [!warning] Do not point payloads at third-party hosts during an engagement
> Using someone else's domain as an iframe `src`, an SSRF callback, or a blind-XSS collector sends the target's data to a party who is not covered by your authorisation, and quietly discloses the client's traffic to them. For proofs of concept use a host you control, or a purpose-built collaborator/interaction server that you own — see [[XSSHunter-Express-Setup]] for the self-hosted pattern. Third-party demo hosts also expire and change ownership; a payload that pointed somewhere harmless last year may not now.

---

## Security Considerations

- **Scope binds the tools, not the other way round.** Configure scope in the proxy ([[Target-Tab-in-Burp-Suite]]) and pass explicit target lists to CLI tools. A wildcard that resolves to a shared-hosting neighbour is an unauthorised test.
- **Recon output is client data.** Subdomain lists, URL corpora, screenshots, and Logger++ exports describe the client's attack surface. Encrypt at rest, keep out of public repositories, destroy at engagement close.
- **Tools from the internet run with your privileges.** Prefer distribution packages and official release binaries; read installer scripts before piping them to a shell; run untrusted tooling in a container or VM.
- **Nuclei templates and scanner payload sets are executable content.** Review what a template does before running it against production, and pin the template version you tested with so a later update does not change your results silently.
- **Rate limits and availability.** Content discovery, `sqlmap`, and Sequencer live capture all generate request volumes that can degrade a production service. Throttle deliberately and agree the ceiling in writing.
- **Everything is logged.** Assume the client's SOC sees every request. Coordinate with them, or expect — and welcome — a detection response.

---

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [ProjectDiscovery tooling](https://github.com/projectdiscovery)
- [SecLists](https://github.com/danielmiessler/SecLists)
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [jq manual](https://jqlang.github.io/jq/manual/)

---

## Related

- [[Addons-and-Extensions]] — the browser-side half of this index.
- [[Burp-Suite]] — the proxy every workflow here is built around.
- [[Burp-Suite-Extensions]] — BApps that extend the proxy into each vulnerability class.
- [[Settings]] — the Burp configuration that makes the rest of the toolchain usable.
- Recon-Tools — the recon cluster these discovery entries index.
- One-Liners — worked pipelines chaining the reduction tools together.
- [[Methodology/Readme|Methodology]] — the process the tools execute.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — the coverage list to work through with them.
- [[Web-Application-Penetration-Test]] — the parent discipline note.
