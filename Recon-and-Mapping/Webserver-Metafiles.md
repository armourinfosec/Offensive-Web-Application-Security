# Webserver Metafiles

A handful of small text files sit at or near a site's root purely to talk to automated agents — crawlers, security researchers, ACME clients — and every one of them is a request an attacker can make with a single unauthenticated `GET`, before touching anything else on the target.

> [!info] WSTG-INFO-03
> This note covers **WSTG-INFO-03 — Review Webserver Metafiles for Information Leakage**, from the OWASP WSTG v4.2 Information Gathering chapter.

## Overview

These files exist to declare intent to a well-behaved client: "don't crawl this", "here is my URL inventory", "email us about vulnerabilities". None of them enforce anything — a file is just text a browser or bot chooses to honour. The testing insight worth internalising before anything else:

**A metafile that tells crawlers to stay away from `/admin/` is not protecting `/admin/`. It is advertising that `/admin/` exists, to anyone who reads the file instead of obeying it.** `robots.txt` in particular is a *disclosure* surface dressed up as a control. WSTG frames the objective as identifying "hidden obfuscated paths [and] functionality through analysis of metadata files" — the word doing the work there is *hidden*, not *protected*.

The files covered here are `robots.txt`, `sitemap.xml`, `security.txt`, `humans.txt`, and content published under `/.well-known/`. Retrieval is passive with respect to authorization concerns — every request is a plain `GET` a browser would make anyway — but treat what you find as a target list, not as evidence of a vulnerability on its own.

## How to Test

Every file below can be pulled with `curl` or `wget`; WSTG notes explicitly that "any actions performed... with `wget` could also be done with `curl`". A DAST crawler (Burp, ZAP) will also pick most of these up automatically during a passive crawl, and search engines index `Disallow`'d paths via Google dorking (`inurl:`) even when the site itself never links to them — see [[Search-Engine-Discovery-and-Information-Leakage]] for that angle.

```bash
for f in robots.txt sitemap.xml humans.txt security.txt .well-known/security.txt; do
  printf '%-28s ' "$f"
  curl -sS -o /dev/null -w '%{http_code}\n' "https://target.example/${f}"
done
```

### robots.txt

Defined by the **Robots Exclusion Protocol**, RFC 9309 — the file lives at the web root and tells conforming crawlers which paths not to fetch:

```text
User-agent: *
Disallow: /admin/
Disallow: /internal-api/
Disallow: /backup/
Allow: /internal-api/health
Sitemap: https://target.example/sitemap.xml
```

What to do with it:

- **Read every `Disallow` line as a path hint, not a boundary.** `/admin/`, `/backup/`, `/internal-api/` are exactly the paths worth requesting directly, and worth feeding into a directory brute-force wordlist — see [[Directory-Listing-and-Exposed-Files]].
- **RFC 9309 compliance is opt-in.** A malicious or simply non-compliant crawler ignores the file outright; WSTG makes the same point. Never write "protected by robots.txt" in a report — there is no protection to describe.
- **Check for a `Sitemap:` directive** — `robots.txt` frequently points straight at the sitemap, saving you the guess.
- Third-party archives (Wayback Machine, Common Crawl) sometimes retain pages a site later added to `Disallow`, so a disallowed path can still be reachable through history even if the live crawler now skips it.

### sitemap.xml

Not an IETF standard — it follows the community **Sitemaps XML protocol** (sitemaps.org), a URL inventory search engines use to crawl efficiently and testers use to enumerate content thoroughly:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://target.example/</loc></url>
  <url><loc>https://target.example/account/settings</loc></url>
</urlset>
```

Large sites publish a **sitemap index** pointing to nested per-section sitemaps rather than one flat file — check `sitemap.xml` for a `<sitemapindex>` root element and follow every `<loc>` it lists, since each nested file can hold URLs the top-level one omits. Sitemaps enumerate *known* content the site wants indexed, which is the opposite bias to `robots.txt` — combine both for a fuller picture: sitemap for what they publicize, `Disallow` for what they'd rather you didn't find.

### security.txt (RFC 9116)

A machine-parsable file publishing how to report a vulnerability, standardised in **RFC 9116**. Two requirements matter for testing:

- It **MUST** be placed at `/.well-known/security.txt`. A copy at the bare root (`/security.txt`) is permitted for legacy clients, but if both exist the `.well-known/` copy is authoritative.
- The `Contact:` field **MUST** always be present, and `Expires:` **MUST** always be present and appear only once (RFC 3339 timestamp, recommended under a year out — a stale `Expires` value is itself worth noting, since it means nobody has revisited the file).

```text
Contact: mailto:security@target.example
Expires: 2027-06-01T00:00:00.000Z
Encryption: https://target.example/pgp-key.txt
Canonical: https://target.example/.well-known/security.txt
Policy: https://target.example/security-policy
```

Read it for a live disclosure channel (useful once you actually find something), for a `Policy:` link that may define scope or safe-harbour terms relevant to your own engagement's rules, and for `Canonical`/`Acknowledgments` URLs that sometimes leak a bug-bounty program or a staff/handle list — OSINT value beyond the technical content.

### humans.txt

An informal, non-standardised convention crediting the people behind a site — team names, roles, sometimes a careers link. WSTG notes it "often (though not always) contains information [about] career job sites/paths." Treat any name or role found here as input to reconnaissance for phishing pretexting or username-format guessing — see [[Personally-Identifiable-Information-(PII)]] — rather than as a technical finding.

### .well-known/

**RFC 8615** reserves `/.well-known/` at the root of `http`/`https` origins as the registered location for site-wide metadata, replacing the older RFC 5785. `security.txt` is one entry; others worth checking on any engagement include:

```bash
curl -sS https://target.example/.well-known/security.txt
curl -sS https://target.example/.well-known/change-password   # W3C well-known change-password redirect
curl -sS https://target.example/.well-known/openid-configuration
curl -sS https://target.example/.well-known/oauth-authorization-server
curl -sS https://target.example/.well-known/acme-challenge/    # ACME/Let's Encrypt validation
```

The registry itself — IANA's Well-Known URI list — is the authoritative catalogue of what could be present; walk it rather than guessing names, since new entries are added over time. `openid-configuration` and `oauth-authorization-server` in particular can disclose an authorization server's full endpoint map, supported grant types, and signing-key JWKS URL in one request.

### META tags cross-check

WSTG also asks you to regex the page `<HEAD>` for `<META NAME="ROBOTS" ...>` and compare it against the `robots.txt` `Disallow` list — a page missing from `robots.txt` but tagged `NOINDEX` server-side (or vice versa) means the two controls disagree, which is worth noting when a client asks "is this page actually hidden."

## Detection

Requests for `security.txt`, `humans.txt`, or a sitemap index are not inherently suspicious — legitimate crawlers and researchers request them routinely, so alerting on the request alone produces noise. What is worth watching:

- A `robots.txt` fetch immediately followed by direct requests to every path named in its `Disallow` list — that sequence is someone reading the file as a target list rather than honouring it.
- Repeated `.well-known/` enumeration against names not in the IANA registry, which indicates a scanner walking a wordlist rather than a standards-aware client.

## Remediation

1. **Never rely on `robots.txt` or a `NOINDEX` meta tag as an access control.** Anything that must not be reachable needs authentication or network restriction — the disallow entry itself will be read by testers and search-index scrapers alike.
2. **Audit what `Disallow` currently names.** If a path is sensitive enough to exclude from crawling, ask why it isn't also excluded from public reachability entirely.
3. **Keep `security.txt`'s `Expires` field current.** A lapsed value signals an abandoned disclosure channel and undermines the researcher trust the file exists to build.
4. **Scope `.well-known/` deliberately.** Don't let a default framework install leave `openid-configuration` or similar metadata endpoints publicly reachable if the corresponding service isn't meant to be internet-facing.
5. **Review `humans.txt` for what it actually reveals** — a generic thanks page is fine; a full staff directory or internal career-portal URL is free OSINT for a social-engineering engagement.

## References

- [OWASP WSTG v4.2 — WSTG-INFO-03: Review Webserver Metafiles for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [RFC 9309 — Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)
- [RFC 9116 — A File Format to Aid in Security Vulnerability Disclosure (security.txt)](https://www.rfc-editor.org/rfc/rfc9116.html)
- [RFC 8615 — Well-Known Uniform Resource Identifiers (URIs)](https://www.rfc-editor.org/rfc/rfc8615.html)
- [IANA — Well-Known URIs registry](https://www.iana.org/assignments/well-known-uris/)
- [sitemaps.org — Sitemaps XML format](https://www.sitemaps.org/protocol.html)

## Related

- [[Practical-Labs/Lab-Recon-Attack-Surface-Mapping|Lab: Recon and Attack Surface Mapping]] — hands-on lab exercising this technique end to end.
- [[Search-Engine-Discovery-and-Information-Leakage]] — the passive-search counterpart; `robots.txt` disallow entries and third-party archives both feed this angle.
- [[Directory-Listing-and-Exposed-Files]] — turning a `Disallow`'d path or `.well-known/` hint into a confirmed exposed artefact.
- [[Personally-Identifiable-Information-(PII)]] — classifying names and roles found in `humans.txt` or `security.txt`.
- [[Web-Fundamentals]] — general HTTP/HTML background this note assumes.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.
