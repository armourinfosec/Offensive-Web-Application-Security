# WSTG Configuration and Deployment Management

Configuration and Deployment Management is the WSTG category that tests the platform an application runs on rather than the application itself: network and server hardening, file and permission exposure, admin-interface reach, HTTP method and browser-security-header behaviour, and — new in WSTG v5.0-dev — a URL-parsing edge case where the edge and the origin disagree about what a path means. It follows Information Gathering because most of these checks depend on the fingerprint and route inventory that category produces.

## Scope of this category

CONF covers fourteen checks across infrastructure and application layers: network and platform configuration, file-extension and backup-file exposure, admin-interface enumeration, HTTP method handling, HSTS, cross-domain policy files, file permissions, subdomain takeover, cloud storage misconfiguration, and — added in v5.0-dev — Content Security Policy, a URL-parsing discrepancy between edge and origin (path confusion), and other HTTP security header misconfigurations. It excludes the application's own business logic and input handling; a misconfigured `TRACE` method or an open `.git/` directory is a platform failure, not a code-level vulnerability, even though both can be catastrophic. Where a case shades into a specific header, policy, or parsing mechanism, the deep mechanics live in the notes this category routes to — this note stays at "is the check performed, and against what." **A boundary mismatch is worth stating rather than hiding:** WSTG-CONF-10 (subdomain takeover) routes to `Recon-and-Mapping/`, not this module — dangling-DNS discovery is an asset-inventory technique built on the same reconnaissance surface as subdomain enumeration, not a review of a component's own configuration once its existence is already known. Every other case in this category routes here as expected.

## Testing order

Start at the infrastructure layer before the application layer, because a misconfigured proxy or exposed management port can make every application-level finding moot. Test network and platform configuration first (WSTG-CONF-01, -02), then sweep for exposed files — old backups, unreferenced files, sensitive extensions (WSTG-CONF-03, -04) — since these are static artefacts independent of runtime behaviour. Enumerate admin interfaces next (WSTG-CONF-05), because finding one changes the risk calculus for everything after it. HTTP method and browser-security-header behaviour (WSTG-CONF-06, -07, -12⁵, -14⁵) come next as a group, since they are all requests against the same live endpoints and batch efficiently. Test path confusion (WSTG-CONF-13⁵) once the admin-interface and platform passes have established the routing topology — proxy, CDN, origin — because it is not a header check: it is a discrepancy between what the edge and the origin each think a request path means, the same mechanism behind web cache deception, and probing it well requires already knowing where edge and origin diverge. Cross-domain policy and permission checks (WSTG-CONF-08, -09) follow, and subdomain takeover and cloud storage (WSTG-CONF-10, -11) run last, since both need the asset inventory from Information Gathering already complete — you cannot check a subdomain for takeover risk before you know it exists.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-CONF-01 | Test Network Infrastructure Configuration | [[Crypto-and-Configuration/Network-Infrastructure-Configuration-Testing\|Network Infrastructure Configuration Testing]] |
| WSTG-CONF-02 | Test Application Platform Configuration | [[Crypto-and-Configuration/Misconfiguration-Vulnerabilities\|Misconfiguration Vulnerabilities]] |
| WSTG-CONF-03 | Test File Extensions Handling for Sensitive Information | [[Crypto-and-Configuration/Directory-Listing-and-Exposed-Files\|Directory Listing and Exposed Files]] |
| WSTG-CONF-04 | Review Old Backup and Unreferenced Files for Sensitive Information | [[Crypto-and-Configuration/Directory-Listing-and-Exposed-Files\|Directory Listing and Exposed Files]] |
| WSTG-CONF-05 | Enumerate Infrastructure and Application Admin Interfaces | [[Access-Control-Testing/Unprotected-Admin-Functionality\|Unprotected Admin Functionality]] |
| WSTG-CONF-06 | Test HTTP Methods | [[Web-Application-Fundamentals/HTTP-Methods-API-Endpoint-vs-Server-Level\|HTTP Methods: API Endpoint vs Server Level]] |
| WSTG-CONF-07 | Test HTTP Strict Transport Security | [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HSTS\|HSTS]] |
| WSTG-CONF-08 | Test RIA Cross Domain Policy | [[Crypto-and-Configuration/Cross-Domain-Policy-Files\|Cross-Domain Policy Files]] |
| WSTG-CONF-09 | Test File Permission | [[Crypto-and-Configuration/File-Permission-Testing\|File Permission Testing]] |
| WSTG-CONF-10 | Test for Subdomain Takeover | [[Recon-and-Mapping/Subdomain-Takeover\|Subdomain Takeover]] |
| WSTG-CONF-11 | Test Cloud Storage | [[Crypto-and-Configuration/Cloud-Storage-Testing\|Cloud Storage Testing]] |
| WSTG-CONF-12⁵ | Testing for Content Security Policy | [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy\|Content Security Policy]] |
| WSTG-CONF-13⁵ | Test Path Confusion | [[HTTP-Desync-and-Caching/Web-Cache-Deception\|Web Cache Deception]] |
| WSTG-CONF-14⁵ | Test Other HTTP Security Header Misconfigurations | [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Analyse-HTTP-Response-Security-Headers\|Analyse HTTP Response Security Headers]] |

The three v5.0-dev cases land cleanly — CSP, path confusion, and the general header-misconfiguration sweep each have a dedicated note. WSTG-CONF-11 now has its own dedicated cloud-storage note as well, covering public S3/Azure Blob/GCS bucket misconfiguration directly rather than as an incidental mention inside the general file-exposure note.

## What "done" looks like

A configuration checklist with a pass, fail, or not-applicable verdict recorded against every one of the fourteen cases — silence on a case reads as an omission, not a pass. HTTP method and header behaviour captured per endpoint, not per host, since a reverse proxy or CDN can enforce different rules on different paths of the same site. Every admin interface, backup file, and exposed management endpoint logged with its access path, HTTP status, and whether authentication was required. For the three v5.0-dev cases: the CSP policy as actually served, not as documented; the path-confusion probe showing whether edge and origin agreed on the normalised path for one request; and a verdict on every header in WSTG's "other" list, not only the well-known ones.

## Common false positives

- A 403 on a suspected admin path read as "not present," when it is actually present but IP- or network-restricted.
- A missing security header on an intermediate redirect, when the final response in the chain sets it correctly.
- A `TRACE` or other method rejected with 405 at the edge (a CDN or reverse proxy), read as "method disabled" — but the origin behind it may still accept the method directly; the edge's rejection says nothing about the origin.
- A CSP reported as strict because the header is present, when it still allows `unsafe-inline` or a wildcard source that defeats it.
- A cloud storage bucket returning `AccessDenied` misread as "not misconfigured," when its existence and naming convention are themselves useful recon for a later, better-scoped request.

## Evidence to capture

- Full request/response pairs for every method and header test, including the exact verb and headers sent.
- The exact URL and HTTP status for every exposed file, backup, or admin interface found.
- Screenshots or raw header dumps for every CSP, HSTS, and cross-domain policy verdict.
- For path confusion: the edge-normalised and origin-normalised responses to the same request, captured side by side.
- The scope or policy text authorising any active check, subdomain takeover probes especially — these findings are argued from the response and the authorisation together.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all fourteen cases resolve to a vault target.

## References

OWASP WSTG v4.2 §4.2 [Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Crypto-and-Configuration/Directory-Listing-and-Exposed-Files|Directory Listing and Exposed Files]]
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Analyse-HTTP-Response-Security-Headers|Analyse HTTP Response Security Headers]]

## Navigation

Previous: [[WSTG-Information-Gathering]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Identity-Management]]
