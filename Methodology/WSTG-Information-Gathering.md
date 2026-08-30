# WSTG Information Gathering

Information Gathering is the WSTG category that builds the map before anything is attacked: search-engine exposure, server and framework fingerprints, and the routes, parameters, and architecture the rest of the assessment will exercise. It runs first because every later category inherits its blind spots — an endpoint never enumerated here is never tested at all.

## Scope of this category

INFO covers ten passive-to-light-active checks: search-engine and cache discovery, webserver and framework fingerprinting, metafile review (`robots.txt`, `sitemap.xml`, `.well-known/`), application-on-webserver enumeration, webpage-content review for leaked data, entry-point identification, execution-path mapping, and architecture mapping. It deliberately excludes exploitation — no payload is sent to confirm a finding here, only observation of what a normal or lightly probing request reveals. Configuration weaknesses, authentication flaws, and injection all belong to categories that follow once this map exists.

## Testing order

Work passive before active, and broad before deep. Start with search-engine review (WSTG-INFO-01) — it queries third-party caches and archives entirely off-target, so it carries no risk of touching the target at all. Metafile review (WSTG-INFO-03) follows: a single, low-noise GET against files the server already intends to publish, but unlike the search-engine leg it is a live request and does land in the target's access log. Next comes fingerprinting (WSTG-INFO-02, -08, -09): identify the server, framework, and application stack from headers, cookie names, and error shapes, because everything downstream — which attack classes are worth prioritising — depends on knowing the target. Only after the stack is known does content and entry-point work make sense: review webpage content for leakage (WSTG-INFO-05), identify entry points (WSTG-INFO-06), enumerate co-hosted applications (WSTG-INFO-04), and map execution paths (WSTG-INFO-07) — spidering and content discovery are far more efficient once you know what technology you are enumerating and what its default paths look like. Architecture mapping (WSTG-INFO-10) closes the category, synthesising the previous nine into a model of components and trust boundaries. Doing this in reverse — brute-forcing content before fingerprinting the stack — wastes wordlist budget on paths that could never exist on this platform.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-INFO-01 | Conduct Search Engine Discovery Reconnaissance for Information Leakage | [[Recon-and-Mapping/Search-Engine-Discovery-and-Information-Leakage\|Search Engine Discovery and Information Leakage]] |
| WSTG-INFO-02 | Fingerprint Web Server | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] (Pass 2) |
| WSTG-INFO-03 | Review Webserver Metafiles for Information Leakage | [[Recon-and-Mapping/Webserver-Metafiles\|Webserver Metafiles]] |
| WSTG-INFO-04 | Enumerate Applications on Webserver | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] — generous reading, see below |
| WSTG-INFO-05 | Review Webpage Content for Information Leakage | [[Modern-Web-and-API-Attacks/CI-CD-Pipelines\|CI/CD Pipelines]] |
| WSTG-INFO-06 | Identify Application Entry Points | [[Web-Application-Fundamentals/Identify-Application-Entry-Points\|Identify Application Entry Points]] |
| WSTG-INFO-07 | Map Execution Paths Through Application | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] (Pass 3) |
| WSTG-INFO-08 | Fingerprint Web Application Framework | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] (Pass 2, Case 1) |
| WSTG-INFO-09 | Fingerprint Web Application | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] (Pass 2, Case 2) — retired ID, content merged into WSTG-INFO-08 in v4.2; retained here for citation stability, see callout below |
| WSTG-INFO-10 | Map Application Architecture | [[Mini-Projects/Recon-and-Attack-Surface-Mapping\|Recon and Attack Surface Mapping]] — generous reading, see below |

> [!warning] `WSTG-INFO-09` is a retired stub in v4.2
> The current WSTG v4.2 text for `WSTG-INFO-09` (Fingerprint Web Application) is a one-line merge stub: "This content has been merged into: Fingerprint Web Application Framework" — WSTG-INFO-08, its sibling case in this same category. The ID is retained here for citation stability. This router still treats them as two operational questions — Pass 2's Case 1 (the framework) and Case 2 (the specific product and version) — because they drive different next steps, even though OWASP's own v4.2 page no longer separates them.

Six of the ten rows resolve to the same capstone, `Recon and Attack Surface Mapping`, and that note earns most of them honestly — Pass 2 genuinely fingerprints the server (INFO-02), and Pass 3's four-source route enumeration genuinely maps execution paths (INFO-07). Two rows do not hold up as cleanly. INFO-04 ("Enumerate Applications on Webserver" — distinct co-hosted apps, vhosts, and subdomains sharing an IP) is only implied by the capstone's host/origin pass, not tested as its own step. INFO-10 ("Map Application Architecture") likewise borrows from the identity-and-trust-boundary pass and the deliverable's component diagram, but the note never produces a dedicated architecture artefact — a component-and-trust diagram with data flows — the way WSTG intends. INFO-08 and INFO-09 (framework fingerprint vs. application fingerprint — a meaningful WSTG distinction, since a framework version and an application's own version are different facts) are each answered by their own dedicated Case 1 / Case 2 subsection in Pass 2, not one undifferentiated paragraph — INFO-09's case is retained as a distinct row above for citation stability even though OWASP itself folded it into INFO-08 in v4.2 (see callout above).

## What "done" looks like

An entry-point inventory (every route, method, and parameter with its discovery source), a technology fingerprint (server, framework, and application versions distinguished from one another, each backed by the header, cookie name, or error shape that established it — not one paragraph covering all three), and an architecture map (components, trust boundaries, and the validating side of every hop, not a route list restated as a diagram). Search-engine and metafile findings are triaged for genuine leakage — internal hostnames, credentials, internal comments, staging URLs — rather than logged as raw cache hits or `robots.txt` lines with no follow-up. A tester who cannot say which of the ten IDs came back thin, or which came back empty, is not done, however much raw output they collected.

## Common false positives

- CDN or WAF banners fingerprinted as the origin server, when the origin behind them runs something else entirely.
- Stale search-engine or archive caches reporting content that has already been removed from the live site.
- An error page emitted by a proxy, WAF, or framework default handler and misattributed to the application, when the application's own error handling was never actually reached.
- A `robots.txt` disallow entry treated as evidence a sensitive path exists, when it may be defensive boilerplate copied from a template and points at nothing live.
- A parked or redirecting subdomain fingerprinted as though it were a live, in-scope application.

## Evidence to capture

- Raw response headers and cookie names, each with a capture timestamp.
- Cache and archive URLs with their capture dates, for every search-engine or archive finding.
- The discovery source for every route — spider, client bundle, content discovery, or documentation — so a reviewer can judge how thorough the sweep was.
- Version evidence for every fingerprint claim: the exact header, cookie, or error string, never an assertion without the artefact behind it.
- The architecture diagram itself, with the justification for each trust boundary noted alongside it.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all ten cases resolve to a vault target, though WSTG-INFO-04 and WSTG-INFO-10 do so on generous readings as noted above. WSTG-INFO-09 is a special case, not a gap: its v4.2 text is a retired merge stub (content folded into WSTG-INFO-08), so the row above is kept distinct here for citation stability rather than reflecting an ongoing standard-level distinction — see the callout above the table.

## References

OWASP WSTG v4.2 §4.1 [Information Gathering](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/).

## Related

- [[Mini-Projects/Recon-and-Attack-Surface-Mapping|Recon and Attack Surface Mapping]]
- [[Web-Application-Fundamentals/Identify-Application-Entry-Points|Identify Application Entry Points]]

## Navigation

Previous: [[Scoping-and-Rules-of-Engagement-for-Web-Tests]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Configuration-and-Deployment-Management]]
