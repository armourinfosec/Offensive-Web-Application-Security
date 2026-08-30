# Network Infrastructure Configuration Testing

A single misconfigured or unpatched component anywhere in a web application's supporting
infrastructure — the web server, an admin interface, an authentication back end, a reverse proxy —
can undermine the security of the whole deployment, regardless of how carefully the application
itself was built.

> [!info] WSTG-CONF-01
> This note covers **WSTG-CONF-01 — Test Network Infrastructure Configuration**, the first test case
> in the OWASP WSTG v4.2 Configuration and Deployment Management Testing chapter.

## Overview

Modern web deployments are rarely one server running one application. A single host or cluster
routinely fronts hundreds of applications behind shared load balancers, reverse proxies,
authentication services, and databases. WSTG frames this test as infrastructure-first rather than
application-first: before testing the application's logic, review the platform it stands on, because
"it takes only a single vulnerability to undermine the security of the entire infrastructure."

This test follows on from architecture mapping (WSTG-INFO-10, Map Application Architecture — not yet
covered in this vault) and covers five review activities:

1. Identify each infrastructure element and how it affects the application's security.
2. Review every element for known vulnerabilities.
3. Review the administrative tools used to maintain those elements.
4. Review authentication mechanisms on those elements, to confirm they cannot be manipulated
   externally to gain access.
5. Maintain a change-controlled list of the ports the application actually requires, so anything
   else reachable is a deviation to investigate.

## How to Test

### Known server vulnerabilities

The example WSTG gives is a web server flaw that lets a remote, unauthenticated user upload or
replace files — an attacker could use it to swap application content or inject code that then
reaches the back-end database. Testing this remotely, without insider knowledge, has real limits
worth stating up front:

- **Banner-based detection is unreliable in both directions.** An administrator who has hardened or
  stripped the `Server:` header defeats version fingerprinting even on a genuinely vulnerable
  install. Conversely, distributions such as Debian, Red Hat, and SuSE routinely back-port security
  fixes into an old-looking version string, so a scanner that keys purely on the reported version
  number flags a host that is actually patched.
- **Automated scanners only see exposed components.** They fingerprint the web server well but
  typically miss the authentication back end, the database, and any reverse proxy sitting in front —
  exactly the components WSTG asks you to review individually.
- **Public vulnerability data is incomplete.** Not every vendor discloses issues publicly, and some
  ship fixes without an advisory. Coverage is strongest for widely deployed products and weakest for
  niche or internal-only ones.

Because of those gaps, WSTG's stated preference is testing with insider information — known
versions, release notes, and applied patches — so findings can be checked against vendor advisories
directly rather than inferred from a banner. Where only black-box access is available, capture
whatever version and header data is exposed and treat it as a lead to confirm, not a finding on its
own. `nmap -sV` interrogates every open port it finds and reports the software and version string
each service actually presents:

```bash
nmap -sV -p- target.example
```

The dedicated `banner` NSE script does the same thing more directly for text-protocol services —
it opens a connection and reports whatever the service says first, which for HTTP is usually the
`Server:` line and for many other protocols is a version string sent unprompted:

```bash
nmap -sV --script=banner -p 21,22,25,80,110,443 target.example
```

```text
21/tcp open  ftp
|_ banner: 220 FTP version 1.0\x0D\x0A
```

For the web tier specifically, `curl -I` is the lightest way to pull the same header data without a
full port sweep, and is worth running against every virtual host individually since a shared
front-end proxy can mask per-backend version differences:

```bash
curl -sS -I https://target.example
```

```http
HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
Date: Thu, 20 Aug 2026 10:04:11 GMT
Content-Type: text/html; charset=UTF-8
```

Cross-check whatever version string comes back against the distribution's advisory tracker before
concluding anything — an `Apache/2.4.41` banner on Ubuntu can be running a fully back-ported, patched
build despite the old-looking number, exactly per the caveat above. `httpx` is the faster option
once you have more than a handful of hosts to sweep, trading per-host depth for throughput:

```bash
httpx -u https://target.example -sc -title -td -o headers.txt
```

`-sc` prints the status code, `-title` the page title, and `-td` a technology-detection guess based
on response fingerprints. Port and service enumeration in general is covered in depth in
Nmap(Network-Mapper) and Nmap-Scripting-Engine(NSE)–Script-Scan; this test applies that
output to the specific question of known, disclosed vulnerabilities in what gets identified.

### End-of-life software

A component past its vendor's support window will not receive further patches, and advisories often
stop listing the unsupported version explicitly — so a vulnerability can be public and unfixed for
that install with no corresponding warning. Confirming a component's exact version against its
vendor's support lifecycle page is worth doing as a distinct step, separate from vulnerability
scanning, since an EOL finding on its own is reportable regardless of whether a specific CVE has been
matched to it yet.

### Administrative tools

Every infrastructure element needs something to maintain it — static content, application source,
and authentication data all go through some administrative path. WSTG lists the common shapes this
takes: a web-server-bundled admin console, a plain-text configuration file edited directly on the
host, an OS-level GUI, or file maintenance over FTP, WebDAV, NFS, or CIFS. Applications frequently
add their own admin interface on top of these.

For each administrative mechanism found:

- **Determine what controls access to it**, and whether that information is discoverable online —
  vendor documentation for a product's admin console is often public even when the target's specific
  instance is not.
- **Change every default username and password.** This is called out explicitly in WSTG as a
  standalone check; see [[Testing-for-Default-Credentials]] for the testing methodology.
- **Treat outsourced hosting as higher risk by default.** When a third party manages content or the
  entire server, WSTG notes the admin interface is frequently exposed to the public internet because
  a dedicated management-only network path is more expensive than reusing the public one. Confirm
  whether that is the case here, and whether the interface is reachable from anywhere other than the
  provider's known management ranges.

### TLS and transport posture

Transport-layer configuration — supported protocol versions, cipher suites, and certificate hygiene —
is part of network infrastructure configuration but carries enough depth to warrant its own toolbox;
see TLS-SSL-Auditing for the full command set (`testssl.sh`, `sslscan`, `sslyze`, and the relevant
NSE scripts) and severity guidance per finding.

### Port list change control

Maintain an explicit, versioned list of the ports the application requires — the load balancer's
listener, the origin's HTTP(S) ports, and nothing else reachable from outside the trust boundary.
Compare a fresh scan against that list on a schedule; anything present that is not on the list is
either an undocumented service someone forgot to remove, or a live compromise indicator.

## Detection

Infrastructure-level reconnaissance overlaps heavily with what any external scanner produces, so
detection is mostly about baselining what is normal for the environment:

- Repeated connections probing multiple ports across a short window from one source is scan
  behavior — most perimeter firewalls and IDS/IPS already alert on this by default.
- Requests to known admin-console paths (`/manager/html`, `/phpmyadmin/`, vendor-specific console
  paths) from outside known management-network ranges are a strong signal on their own.
- A burst of authentication attempts against an administrative interface, especially using common
  default-credential pairs, should alert independently of the rate-limiting controls covered in
  [[Rate-limiting]].
- TLS handshakes deliberately negotiating a deprecated protocol version (SSLv3, TLS 1.0) from a
  single source are consistent with an automated TLS auditing tool rather than normal client traffic.

## Remediation

1. **Inventory every infrastructure component and its administrative path** as part of the
   architecture documentation, not as a one-off exercise.
2. **Subscribe to vendor advisories for every component in the stack**, not only the application
   framework, and track each component's support end date so an EOL deadline is visible before it
   arrives rather than discovered during an incident.
3. **Move administrative interfaces off the public path.** Bind them to a management network, require
   a VPN or bastion host, and never rely on an unlisted URL as the only control — see
   [[Directory-Listing-and-Exposed-Files]] for how routinely unlisted paths are still found.
4. **Change every default credential on every component**, not only the application's own login —
   see [[Testing-for-Default-Credentials]].
5. **Apply the same authentication and monitoring rigor to third-party-managed infrastructure** as to
   in-house infrastructure; an outsourcing arrangement does not reduce the attacker's opportunity.
6. **Keep a change-controlled port list and diff every scan against it**, so an unexpected open port
   is caught as a deviation rather than absorbed into "that's just how it's always been."
7. **Harden TLS configuration** per TLS-SSL-Auditing and re-scan after every platform or load
   balancer change, since TLS termination points are a common place for a hardened baseline to drift.

## References

- [OWASP WSTG v4.2 — WSTG-CONF-01: Test Network Infrastructure Configuration](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration)
- [NIST National Vulnerability Database](https://nvd.nist.gov/)

## Related

- [[Misconfiguration-Vulnerabilities]] — the parent checklist this test slots into as items covering known-vulnerable components and default credentials.
- TLS-SSL-Auditing — the full TLS/cipher/certificate toolbox referenced above.
- Nmap(Network-Mapper) and Nmap-Scripting-Engine(NSE)–Script-Scan — port and service enumeration this test consumes.
- [[Testing-for-Default-Credentials]] — the standalone check called out for every administrative interface found here.
- [[Directory-Listing-and-Exposed-Files]] — how unlisted admin paths and configuration files are actually found.
- [[Debug-and-Error-Leakage]] — verbose error output as another infrastructure-level disclosure surface.
- [[File-Permission-Testing]] — the resource-level counterpart to this component-level review.
- [[Rate-limiting]] — throttling administrative logins against the brute-force scenario noted above.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — module map of content.
