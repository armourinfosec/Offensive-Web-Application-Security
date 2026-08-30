# Subdomain Takeover

A subdomain takeover happens when a DNS record still points at a resource the target no longer
controls — a deleted GitHub Pages site, a decommissioned S3 bucket, an expired second domain behind
a CNAME — and the service on the other end will hand that endpoint to whoever registers it next. The
attacker doesn't break anything; the target already broke it by leaving the pointer behind.

> [!info] WSTG-CONF-10
> This note covers **WSTG-CONF-10 — Test for Subdomain Takeover**, from the OWASP WSTG v4.2
> Configuration and Deployment Management Testing chapter. It is flagged as the highest-value gap in
> this module's OWASP coverage — a common, high-impact, and genuinely findable class of bug.

## Overview

WSTG defines the vulnerability by two conditions that must both hold:

1. "The victim's external DNS server subdomain record is configured to point to a non-existing or
   non-active resource/external service/endpoint."
2. "The service provider hosting the resource/external service/endpoint does not handle subdomain
   ownership verification properly."

The first condition — a dangling record — happens constantly, and for boring reasons: a project
migrates off a PaaS, a marketing microsite is decommissioned, a developer spins up a demo bucket and
forgets to remove the CNAME once the demo ends. The DNS record survives the resource it once pointed
at because nobody's process includes "delete the DNS record" as a step of "delete the thing."

The second condition is what turns an orphaned record into a vulnerability rather than a dead link.
Multi-tenant cloud services identify which customer a request belongs to by the `Host` header alone,
not by anything cryptographic — so if the provider lets *any* account claim *any* unclaimed custom
domain without proving control of it first, an attacker who notices the dangling CNAME can register
the same resource name on the provider and the provider will now serve the attacker's content under
the victim's subdomain.

Impact scales with what the affected record type controls:

- **`A` / `CNAME` records** hand over one hostname — enough to phish under a trusted domain, harvest
  session cookies scoped to the parent domain (see [[Cookie-Attributes]] for the `Domain` attribute
  that makes this possible), bypass a
  CSP or CORS allowlist that trusts `*.victim.com`, or receive OAuth redirect callbacks the
  application trusts.
- **`MX` records** intercept mail sent to that subdomain — useful for password-reset flows and
  account-verification emails.
- **`NS` records** are the severe case: delegating a subdomain's *nameserver* to an attacker-claimable
  resource hands over the entire DNS zone underneath it, not just one name. WSTG calls this out
  explicitly as the record type with the highest potential impact.

## How to Test

### Black-box: enumerate and identify dangling records

Start from the same subdomain list any recon pass produces —
passive enumeration,
brute forcing, search engines, or certificate-transparency logs. Resolve every name and watch for
these signals, which WSTG calls out as worth pursuing:

- `NXDOMAIN` — the name doesn't resolve at all.
- `SERVFAIL` — the authoritative server failed to answer.
- `REFUSED` — the query was actively refused.
- `no servers could be reached` — the authoritative nameservers themselves are unreachable.

`dnsrecon` sweeps a domain's subdomains and prints each record it finds:

```bash
dnsrecon -d victim.example
```

```text
[-] DNSSEC is not configured for victim.example
[*] A subdomain.victim.example 192.0.2.44
[*] CNAME staging.victim.example fictitioussubdomain.otherhost.example
```

For a `CNAME` result, resolve the target directly and check the response code:

```bash
dig CNAME fictitioussubdomain.otherhost.example
```

```text
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 42950
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
```

`NXDOMAIN` here is the signal worth following up — the CNAME target itself doesn't exist. `whois` on
a resolved `A` record's IP, or simply reading the CNAME's target hostname, usually fingerprints the
hosting provider:

```bash
whois 192.0.2.44 | grep -i "orgname"
```

```text
OrgName: Example Cloud Hosting, Inc.   # untested — illustrative output, not a live host
```

### Confirming exploitability against a fingerprint

A dangling record alone is not proof — you also need the provider to be one that doesn't verify
ownership. **can-i-take-over-xyz** (maintained by EdOverflow) is the community-maintained reference
for this: a table of hosting providers, each marked **Vulnerable**, **Not vulnerable**, or
**Edge case**, with the exact response text (a fingerprint) that confirms a given service will let
you claim an unclaimed custom domain. A handful of entries from that table, quoted for reference:

| Provider | Status | Fingerprint |
| --- | --- | --- |
| AWS S3 | Vulnerable | `The specified bucket does not exist` |
| AWS Elastic Beanstalk | Vulnerable | `NXDOMAIN` |
| Bitbucket | Vulnerable | `Repository not found` |
| WordPress.com | Vulnerable | `Do you want to register *.wordpress.com?` |
| ngrok | Vulnerable | `Tunnel *.ngrok.io not found` |
| GitHub Pages | Edge case | `There isn't a GitHub Pages site here.` |
| Heroku | Edge case | `No such app` |
| Shopify | Edge case | `Sorry, this shop is currently unavailable.` |
| Fastly | Not vulnerable | `Fastly error: unknown domain:` |

> [!warning] The classic GitHub Pages example is out of date
> WSTG's own worked scenario claims a subdomain pointed at a decommissioned GitHub Pages site can be
> reclaimed by any GitHub account. GitHub added custom-domain ownership verification in 2018, and
> **can-i-take-over-xyz now lists GitHub Pages as an "Edge case"**, not straightforwardly
> "Vulnerable" — it still returns the tell-tale 404 page, but claiming the domain now generally
> requires the attacker to already control a repository that had the domain configured before, or
> depends on the account/organization's specific configuration state. The scenario is worth keeping
> for the *mechanism* it teaches — a decommissioned service leaving a live DNS pointer — but do not
> assume it still works exactly as WSTG's older narrative describes; always re-check the current
> status and fingerprint against the live can-i-take-over-xyz table before reporting, since providers
> patch this class of bug regularly and the table is actively maintained against exactly that drift.

Once you have a fingerprint match, confirm by requesting the subdomain directly and reading the body:

```bash
curl -sS https://staging.victim.example/
```

```http
GET / HTTP/1.1
Host: staging.victim.example

HTTP/1.1 404 Not Found
Content-Type: text/html

<html><body>Repository not found</body></html>   <!-- untested — illustrative fingerprint match -->
```

A response matching the provider's known fingerprint — a 404 page, a "repository not found" message,
an "unclaimed" landing page — confirms the record is dangling *and* the provider is claimable. At
that point, stop: registering the resource to prove impact is a real claim action against a live
third-party service and needs to be scoped and authorized explicitly, see Security Considerations
below.

### `NS` record testing

List the domain's authoritative nameservers:

```bash
dig ns victim.example +short
```

```text
ns1.victim.example
nameserver.expireddomain.example
```

Any nameserver hostname that resolves outside the target's own infrastructure is worth checking
against the same registrar-availability question — if `expireddomain.example` itself is available
for registration, the delegated subdomain and everything under it is takeable. This is the highest-
severity variant WSTG describes, since registering the expired domain hands over the *entire* zone
delegated to it, not a single hostname.

### Automating the sweep

Manual `dig`/`whois` triage does not scale past a handful of hosts. Purpose-built tools automate the
enumerate-and-fingerprint loop against the can-i-take-over-xyz fingerprint set — **subzy**,
**Subjack**, and **nuclei**'s bundled `takeovers` template pack are the common choices; each
periodically syncs against the same community fingerprint list, so keep the tool itself updated
rather than trusting a stale bundled copy. This vault does not yet carry a dedicated note for any of
the three — treat any command beyond what's shown here as something to verify against that tool's own
`--help` output before running it.

### Gray-box testing

WSTG notes that when the DNS zone file is available directly, "DNS enumeration is not necessary. The
testing methodology is the same" from that point on — walk every record in the zone file instead of
enumerating subdomains blind, then apply the same dangling-record and fingerprint checks above.

## Detection

- **Continuous DNS zone monitoring** is the primary control: diff the zone against the previous known
  good state, and alert on any record whose target stops resolving or starts returning a
  provider-specific "unclaimed" response.
- **Decommissioning checklists that include DNS** turn this from a monitoring problem into a
  process problem solved at the source — the record should never go stale in the first place.
- **Certificate transparency monitoring** on the parent domain sometimes reveals a takeover in
  progress before it's reported: an attacker who successfully claims a subdomain and provisions TLS
  for it generates a CT log entry for a certificate the target never requested.
- On the defender side, a takeover in progress on your own infrastructure looks like a spike in
  requests to a hosting provider's "claim this domain" flow for a hostname under your zone — most
  providers do not expose this to the domain owner directly, which is exactly why zone monitoring
  matters more than provider-side alerting here.

## Remediation

1. **Remove the DNS record the moment the resource behind it is decommissioned.** This is WSTG's
   stated fix in one line: "the vulnerable DNS resource record(s) should be removed from the DNS
   zone." Make it a mandatory step of the decommissioning process, not a follow-up task.
2. **Monitor the zone continuously**, not just at test time — WSTG explicitly recommends "continuous
   monitoring and periodic checks... as best practice," and the reason is that this class of bug is
   introduced by routine operational churn, not by a one-time misconfiguration.
3. **Prefer providers with mandatory domain-ownership verification** for anything reachable under a
   production zone — a TXT-record or file-based proof-of-ownership step before a custom domain goes
   live is exactly what closes WSTG's second precondition.
4. **Treat expired second-level domains referenced by CNAME the same as any other decommissioned
   resource** — renew or remove the CNAME before the domain itself is allowed to lapse.
5. **Scope `NS` delegation tightly.** Delegating a subdomain's nameservers to a third party is a much
   larger trust grant than a single `A`/`CNAME` record; review whether full delegation is actually
   needed versus a narrower record type.

## Security Considerations

> [!warning] Claiming a resource is an action against a third-party provider, not just the target
> Registering an S3 bucket, GitHub repository, or Heroku app name to prove a takeover creates a real
> account and resource on someone else's platform, under a name the target still expects to control.
> Get explicit scope approval before claiming anything, prefer a passive fingerprint match as proof
> whenever the program's rules allow it, and if you do claim a resource, host nothing beyond a
> minimal, clearly-labeled proof file at an obscure path — never deface the index or serve anything
> that could be mistaken for a genuine phish, and release or hand back the claimed resource
> immediately after the finding is accepted.

## References

- [OWASP WSTG v4.2 — WSTG-CONF-10: Test for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)
- [can-i-take-over-xyz (EdOverflow)](https://github.com/EdOverflow/can-i-take-over-xyz) — the canonical, actively maintained fingerprint list this test methodology depends on.
- [HackerOne — A Guide to Subdomain Takeovers](https://www.hackerone.com/blog/guide-subdomain-takeovers)
- [dnsrecon](https://github.com/darkoperator/dnsrecon)
- [subzy](https://github.com/PentestPad/subzy)
- [nuclei — takeovers templates](https://github.com/projectdiscovery/nuclei-templates)

## Related

- subfinder and amass — passive subdomain enumeration that produces the candidate list this test sweeps.
- dig and Whois — the DNS resolution and registrar-lookup commands used throughout this test.
- [[Get-all-urls]] — the broader active-collection pipeline this test's enumeration step slots into.
- nuclei — template-driven scanning, including the `takeovers` template pack referenced above.
- [[Cookie-Attributes]] — the `Domain` attribute mechanics behind why an `A`/`CNAME` takeover can also compromise session cookies scoped to the parent domain.
- [[Misconfiguration-Vulnerabilities]] — the parent checklist this DNS-level finding sits alongside.
- [[Network-Infrastructure-Configuration-Testing]] — the component-level configuration review immediately preceding this test in WSTG's chapter ordering.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.
