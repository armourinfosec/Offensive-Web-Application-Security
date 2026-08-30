# Reconnaissance and Attack Surface Mapping

This module covers how a web application tester discovers, enumerates, and maps everything a target exposes — hostnames, live services, URLs, endpoints, parameters, and the JavaScript that describes them — before any exploitation begins.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Recon is the phase that decides how good the rest of the test will be. Every later module in this course — injection, access control, session handling, desync — needs a target list to work against, and that list is produced here. The distinguishing skill of an advanced tester is not knowing one more payload; it is finding the forgotten staging host, the unlinked admin route, or the API path buried in a minified bundle that nobody thought was reachable.

The work splits into two halves that are run together rather than in sequence. **Passive discovery** asks third parties what they already know about the target: certificate transparency logs, passive DNS, and web archives. It sends nothing to the target and is safe to run during scoping. **Active discovery** touches the target directly — probing hosts for live HTTP services, crawling the link graph, and rendering client-side routes — and therefore requires authorization and scope discipline. Neither half is sufficient alone: archives remember endpoints the crawler will never see, and the crawler sees endpoints that no archive has ever recorded.

The notes at this level cover the analysis end of that pipeline: pulling URLs together from multiple sources, mining JavaScript files for endpoints and leaked credential material, and the reference lists for validating recovered API keys. The tooling that produces the raw material lives in the **Bug Bounty** sub-tree, which holds the recon toolchain, wordlist sources, and program-scope material.

Be aware of the current state of this material. The four top-level notes here are working command logs rather than finished prose — useful as a reference for the exact pipeline, thin as teaching material. They are queued for rewrite to the standard used by katana, waybackurls and subfinder in the Recon-Tools folder. You should already be comfortable with HTTP, DNS, and shell pipelines before working through them.

## Learning Objectives

By the end of this module you will be able to:

- Distinguish passive from active discovery and choose the right one for the current phase of an engagement.
- Assemble a URL corpus for a target from archive sources, active crawling, and JavaScript extraction, then normalise and deduplicate it.
- Mine JavaScript bundles for API routes, hidden endpoints, and hard-coded secrets, and validate what you find.
- Confirm which discovered URLs are still live, so that findings rest on reachable endpoints rather than archive artefacts.
- Read a bug bounty program's scope statement and translate it into a defensible target list.

## Topics Covered

This module contains **8 notes** at the top level.

| Note | Topic |
| --- | --- |
| [[Get-all-urls]] | The URL-collection pipeline — gau, katana, waybackurls and subjs merged, filtered with `uro`, checked for liveness, plus a Python helper that downloads and beautifies each `.js` file. |
| [[Analyzing-JavaScript-Files]] | Crawling for `.js` files, filtering them by status code, scanning them with template-based tooling, and grepping the downloaded bundles for secret-like keywords. Links to online beautifiers and deobfuscators. |
| [[API-Keys---KeyHacks]] | Pointer note to the KeyHacks reference for verifying whether a recovered API key is live and what it can reach. Currently links only. |
| [[Login-Logging]] | Terminology note distinguishing *login* (a user authenticating) from *logging* (a system recording events) — a distinction that matters when writing findings. |
| [[Search-Engine-Discovery-and-Information-Leakage]] | `site:`, cache, and archive-based leakage hunting against third-party search indexes — entirely off-target, no request ever reaches the application (`WSTG-INFO-01`). |
| [[Subdomain-Takeover]] | Finding and claiming dangling DNS records that still point at a deprovisioned cloud resource or third-party service (`WSTG-CONF-10`). |
| [[HTTP-Incoming-Request-Monitoring]] | Passive, server-side monitoring of background HTTP traffic a browser-facing tester never sees — reverse proxy, port forwarding, or packet capture (`WSTG-INPV-16`). |
| [[Webserver-Metafiles]] | Reviewing `robots.txt`, `sitemap.xml`, `security.txt`, `humans.txt`, and ACME well-known paths for disclosed directories, hidden hosts, and metadata leaked to automated agents (`WSTG-INFO-03`). |

### Sub-areas

| Folder | Contents |
| --- | --- |
| Bug Bounty | Program fundamentals and scope, the recon tool index, wordlist and resolver sources, and community reading lists. |

## Practical Labs

> [!note] Hands-on labs
> Build the full chain against a domain you own or a target with an explicit public bug bounty scope: enumerate names passively, probe them for live HTTP, crawl each live host, merge in archive URLs, deduplicate, and confirm liveness. Then take the JavaScript files that fall out and grep them for endpoint and secret patterns. Compare what the passive sources found against what the crawler found — the delta in both directions is the lesson. [[Practical-Labs/Lab-Recon-Attack-Surface-Mapping|Lab: Recon and Attack Surface Mapping]] walks a smaller, single-target version of this chain end to end: metafile disclosure, active fingerprinting, content-discovery brute forcing, and JavaScript endpoint/secret mining against a self-built target, including the negative result of a generic wordlist missing what the metafiles already disclosed.

## Best Practices

- Run passive sources first. They cost the target nothing and shape how you spend the active budget.
- Merge every source into one accumulating file rather than treating each tool's output separately — duplicates across sources are the norm.
- Always finish with a liveness pass. An archived URL is trivia until it responds.
- Keep the scope boundary in the pipeline, not in your head: filter output by in-scope hostnames before anything active runs.
- Record which tool and which source produced each finding. When a client asks how you found a host, "it was in the output" is not an answer.
- Re-run recon periodically during a long engagement. Deployments ship new endpoints mid-test.

## Security Considerations

> [!warning] Recon output routinely contains other people's assets and live secrets
> Passive sources return hosts that merely *look* like they belong to the target — shared CDN infrastructure, third-party SaaS on a subdomain, and namesake domains owned by unrelated organisations. Probing those is unauthorized activity against a party who never agreed to be tested. Confirm ownership before anything active touches a host.

- Archived JavaScript and configuration files frequently contain API keys and tokens that are still valid years later. Treat anything recovered as sensitive client material: handle it under the engagement's data-handling rules, report it, and never use it to reach further.
- Sending the client's domain to dozens of third-party data providers is itself a disclosure. On a confidential engagement, agree that up front.
- Crawling generates real load. Bound depth, duration, and concurrency against production systems.
- Headless crawling executes the target's JavaScript on your machine. Against an untrusted target that is a code-execution surface — isolate it.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Passive enumeration returns almost nothing | No provider API keys configured; free sources alone give a thin baseline. Populate the provider config and re-run with all sources enabled. |
| Huge URL list, nothing useful in it | Expected raw output. Filter by extension, keep only parameterised URLs, collapse near-duplicates, then check liveness. |
| A modern single-page app yields only a handful of URLs | Routes are constructed client-side. Enable JavaScript crawling, and fall back to headless rendering if that is still thin. |
| Crawl wanders onto hosts outside the engagement | Default crawl scope is usually the root domain. Tighten it to the exact FQDN or supply an explicit in-scope regex. |
| Every archived URL returns 404 | Normal, and the reason the liveness pass exists. The small set that still answers is the finding. |
| Secret-keyword grep over `.js` files is all false positives | Minified bundles match many keywords incidentally. Beautify first, then review matches in context before reporting. |

## References

- [OWASP Web Security Testing Guide — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/)
- [ProjectDiscovery documentation](https://docs.projectdiscovery.io/)
- [Internet Archive — Wayback Machine](https://web.archive.org/)
- [KeyHacks — validating leaked API keys](https://github.com/streaak/keyhacks)

## Related Notes

- Bug Bounty — the toolchain, wordlists, and program-scope material that feed this module.
- katana — the active crawler used throughout the URL-collection pipeline.
- waybackurls — the archive source that complements active crawling.
- subfinder — passive subdomain enumeration, the step before probing and crawling.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Methodology/Readme|2. Methodology]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Tooling/Readme|4. Tooling]]
