# Search Engine Discovery and Information Leakage

Search engines have already crawled and cached most of what an organization has ever published, which makes them a passive, zero-touch source of information the target's own servers will never see requested.

> [!info] WSTG-INFO-01
> This note covers **WSTG-INFO-01 — Conduct Search Engine Discovery Reconnaissance for Information Leakage**, the first test case in the OWASP WSTG v4.2 Information Gathering chapter.

## Overview

Search engines index a site by crawling links and sitemaps, then ranking pages on tags such as
`<title>` and their associated content. A compliant crawler skips anything named in `robots.txt`,
but `robots.txt` and `noindex` meta tags are opt-out controls, not access controls — they only work
if someone remembers to maintain them. When they lapse, or were never written for a page that later
became sensitive, the index ends up holding content the owner never intended to publish.

WSTG splits the technique into two angles:

- **Direct methods** — searching the indexes and cached content themselves for the target's own
  material: exposed admin panels, staging subdomains, backup files, error pages.
- **Indirect methods** — searching forums, mailing-list archives, code-sharing sites, and tendering
  or procurement portals for sensitive design and configuration detail that staff or contractors
  posted *about* the target, rather than the target hosting it directly.

Everything here is passive with respect to the target: queries go to the search provider, not to the
target's infrastructure, so this reconnaissance can run before scoping paperwork is finalized. The
one exception is following a link the search engine returns — at that point you are touching the
target and normal authorization rules apply.

## How to Test

WSTG frames the objective as: *"Identify what sensitive design and configuration information of the
application, system, or organization is exposed directly (on the organization's website) or
indirectly (via third-party services)."* In practice that means querying for material such as:

- network diagrams and configuration snippets
- archived posts and emails from administrators or key staff
- logon procedures and internal username formats
- usernames, passwords, and private keys accidentally committed or pasted publicly
- third-party or cloud service configuration files
- verbose error message content that reveals internal paths or stack details
- development, test, UAT, and staging versions of the site

### Query more than one engine

WSTG is explicit that testing should not stop at one provider, because crawl recency and ranking
differ across engines and each surfaces different material:

| Engine | Why it's worth a separate query |
| --- | --- |
| Google | Largest index; broadest operator support; still the primary `cache:` source |
| Bing | Second largest; supports advanced keywords; indexes some content Google misses |
| DuckDuckGo | Aggregates multiple sources; does not log queries, which reduces information leakage about the tester |
| Startpage | Serves Google's results without the tracking, for the same reason |
| Common Crawl | Open, downloadable crawl dataset — useful for offline bulk grepping rather than one-off queries |
| Internet Archive Wayback Machine | Historical snapshots of pages that have since been edited or removed |
| Shodan | Indexes internet-connected devices and services rather than pages — banners, exposed panels, open ports |
| Baidu | China's dominant engine; indexes region-specific content the Western engines rarely reach |
| binsearch.info | A search engine for binary Usenet newsgroups |

### Search operators

Search operators take the form `operator:query` and are supported, with variations, by most of the
engines above:

| Operator | Effect |
| --- | --- |
| `site:` | Limits results to a domain, e.g. `site:owasp.org` |
| `inurl:` | Restricts to results with the keyword in the URL |
| `intitle:` | Restricts to results with the keyword in the page title |
| `intext:` / `inbody:` | Searches only the page body |
| `filetype:` | Matches a specific file extension, e.g. `filetype:php` |

```text
site:target.example filetype:pdf
site:target.example inurl:admin
intitle:"index of" site:target.example
```

### Cached content

The `cache:` operator retrieves a search engine's stored copy of a page, which can still hold content
that has since been edited or removed from the live site. WSTG notes that at time of writing "the
most useful source... is Google," though `cache:` availability has narrowed over time as engines have
scaled back this feature — treat the Wayback Machine as the more durable fallback for the same goal.

```text
cache:target.example
```

### Google hacking / dorking

Chaining operators together to surface a specific class of sensitive file is called *Google hacking*
or *dorking*, and WSTG notes the technique transfers to any engine that supports the same operators,
not just Google. The **Google Hacking Database** (part of Exploit-DB) organizes known dork strings
into categories worth working through systematically:

| Category | Finds |
| --- | --- |
| Footholds | Exposed shells, admin bypasses |
| Files containing usernames | Leaked user lists |
| Sensitive directories | Backup, config, or log directories left indexable |
| Web server detection | Version banners and default install pages |
| Vulnerable files | Known-vulnerable scripts still deployed |
| Vulnerable servers | Servers with a known exploitable misconfiguration |
| Error messages | Stack traces and debug output |
| Files containing juicy info | Credentials, keys, internal documentation |
| Files containing passwords | Password lists, `.htpasswd`, config dumps |
| Sensitive online shopping info | Exposed order or payment data |

```text
filetype:log inurl:"error" site:target.example
filetype:env "DB_PASSWORD" site:target.example
filetype:sql "INSERT INTO" site:target.example
```

Run every dork you actually intend to use — a stale or over-broad query wastes time and, on some
engines, can trip anti-automation throttling. Bishop Fox's **Google Hacking Diggity Project** extends
the same idea with dork sets for other engines, including Bing and Shodan.

### Indirect leakage

Search the same operators against code hosting (GitHub/GitLab code search), paste sites, and public
Q&A/forum platforms for the target's domain, internal hostnames, or a distinctive internal error
string — administrators and developers post configuration snippets and stack traces in public
troubleshooting threads far more often than the direct-search angle alone would suggest.

## Detection

Search-engine reconnaissance against your own published content is, by definition, invisible to
you — the requests never reach your servers. What *is* visible:

- Referrer headers showing traffic arriving from a search results page for an unusual query, visible
  in web analytics or WAF logs.
- A spike in requests to a page shortly after it starts ranking for a sensitive dork — a signal that
  someone found it via search rather than navigation.
- Third-party breach-monitoring or brand-protection services that alert on new indexed content
  matching your domain.

## Remediation

1. **Treat `robots.txt` and `noindex` as intent, not access control.** Anything that must not be
   public needs authentication, not just a crawler opt-out — `robots.txt` is itself public and tells
   an attacker exactly which paths you consider sensitive.
2. **Review what is already indexed, on a recurring basis**, not just before this test runs.
   Deployments and content changes continuously; a quarterly `site:` sweep of your own domain catches
   drift.
3. **Use each engine's removal tooling** (Google Search Console's outdated-content tool, Bing
   Webmaster Tools) to force re-crawl or removal once a leak is found and fixed — deleting the page
   does not clear a stale cache on its own.
4. **Keep staging and pre-release hosts out of the public DNS/CDN path entirely**, or gate them
   behind authentication, so they are never reachable by a crawler in the first place.
5. **Train staff on where sensitive configuration ends up**: public tickets, forum posts, and
   paste-sharing for "quick help" are a recurring source of indirect leakage that no server-side
   control can prevent.

## References

- [OWASP WSTG v4.2 — WSTG-INFO-01: Conduct Search Engine Discovery Reconnaissance for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/01-Conduct_Search_Engine_Discovery_Reconnaissance_for_Information_Leakage)
- [Google Hacking Database (Exploit-DB)](https://www.exploit-db.com/google-hacking-database)
- [Bishop Fox — Google Hacking Diggity Project](https://www.bishopfox.com/resources/tools/google-hacking-diggity/)
- [Shodan](https://www.shodan.io/)
- [Internet Archive — Wayback Machine](https://web.archive.org/)
- [Common Crawl](https://commoncrawl.org/)

## Related

- [[Get-all-urls]] — the active-collection counterpart: archive and crawl sources that complement a search-engine pass.
- [[Analyzing-JavaScript-Files]] — mining what a crawler or archive turns up for endpoints and secrets.
- [[Directory-Listing-and-Exposed-Files]] — the backup and version-control artefacts that dorking frequently surfaces.
- [[Debug-and-Error-Leakage]] — the error-message content that indexed pages sometimes expose.
- [[API-Keys---KeyHacks]] — validating any credential material recovered from indexed or cached content.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.
