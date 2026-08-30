# Misconfiguration Vulnerabilities

Security misconfiguration is the class of finding where nothing in the code is wrong — the application, server, framework, or platform is simply deployed with insecure defaults, leftover artefacts, or protections that were never switched on.

---

## Overview

Misconfiguration findings dominate real engagements because they require no developer mistake. A default admin account nobody changed, a directory listing nobody disabled, a `.git` folder nobody excluded from the deploy, a verbose stack trace nobody suppressed in production — each is a configuration decision that was never made rather than a bug that was introduced.

Three properties make this class distinctive for a tester:

- **It is found early and cheaply.** Most of it surfaces in the first hour, from responses you are already collecting during mapping.
- **It is wide, not deep.** The same fifteen checks apply to almost every target, which makes them ideal as a repeatable checklist rather than a bespoke investigation.
- **Severity varies enormously.** Exposed source code or default credentials is critical. A missing `X-Permitted-Cross-Domain-Policies` header is noise. Grading honestly is the hard part — see [[Informational-Only-Issues]].

This note is the checklist itself: fifteen checks, each with what it is, how to test it, and what the fix is. The header-specific checks (items 11 and 12) are covered in far more depth in [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] and [[Analyse-HTTP-Response-Security-Headers]].

> [!warning] Authorised testing only
> Several checks below issue destructive or state-changing requests — `PUT` and `DELETE` probes, file uploads, credential attempts against live login forms. Run them only against systems you are explicitly authorised in writing to test, inside the agreed window, and coordinate anything that could write to or alter the target.

---

## How to Use This Checklist

Work the fifteen items in order during the configuration-review phase, after host discovery and route mapping but before targeted attack work. For each item, record:

1. **The evidence** — the exact request and the exact response, not a scanner line.
2. **The reachability** — is it exposed to the internet, to authenticated users only, or to the internal network?
3. **The concrete consequence in this application** — "directory listing is enabled" is weak; "directory listing on `/backups/` exposes a database dump containing password hashes" is a finding.

Tooling used throughout, all verified present on this machine: `curl 8.20.0`, `nuclei v3.11.0`, `httpx v1.10.0`, `nikto 2.6.0`, `sslscan 2.1.5` (OpenSSL 3.6.3), `Nmap 7.99`, `gobuster 3.8.2`, `whatweb`, `wpscan`, `trufflehog`.

A broad first pass that touches most of the list at once:

```bash
nikto -h https://target.example -ssl -output nikto-report.txt
nuclei -u https://target.example -tags misconfig,exposure,default-login -silent -nc -duc
whatweb -a 3 https://target.example
```

Then verify every automated hit by hand before it goes in a report.

---

## Software and Credential Configuration

### 1. Using Components with Known Vulnerabilities

Not updating or patching libraries, frameworks, or software components used in the application.

An outdated dependency is a configuration failure in the maintenance sense: the code is fine, the version is not. This is the single most reliable path from "no findings" to remote code execution, because the exploit already exists and is public.

**How to test**

```bash
whatweb -a 3 https://target.example
httpx -u https://target.example -td -title -server -silent -duc
nuclei -u https://target.example -tags cve,tech -silent -nc -duc
```

For WordPress targets, `wpscan` enumerates core, theme, and plugin versions specifically.

**How it fails**

Version banners are frequently removed while the vulnerable component stays in place, so absence of a version string proves nothing. Conversely, a reported version may be a distribution-backported package that carries security fixes without a version bump — never report a version-based finding as confirmed without a behavioural check.

**Fix:** maintain a dependency inventory, run automated dependency scanning in CI, and patch on a defined schedule rather than on discovery.

---

### 2. Default Credentials in Use

Failure to change default usernames and passwords that come with hardware or software.

**How to test**

Identify the technology first, then try only its documented defaults — this is targeted verification, not brute force.

```bash
nuclei -u https://target.example -tags default-login -silent -nc -duc
```

Common surfaces: admin consoles, database managers, CI runners, printers, IP cameras, monitoring dashboards, and message brokers reachable from the application tier.

> [!warning] Never spray credentials
> Attempting many passwords against a live login is a lockout and denial-of-service risk and is usually outside scope unless explicitly authorised. See [[Testing-for-Default-Credentials]] and [[Testing-for-Weak-Lock-Out-Mechanism]].

**Fix:** force a credential change at first boot, remove default accounts entirely rather than renaming them, and put an inventory check for default accounts in the deployment pipeline.

---

### 3. Weak SSL/TLS Server Configuration

Misconfigured SSL/TLS settings, such as allowing deprecated protocols or weak ciphers, expose servers to attacks.

**How to test**

```bash
sslscan --no-failed target.example:443
nmap --script ssl-enum-ciphers -p 443 target.example
openssl s_client -connect target.example:443 -servername target.example </dev/null
```

`sslscan --show-certificate` adds full certificate detail; `--targets=<file>` scans a host list. The `testssl.sh` script is the other standard tool for this check — it is **not installed on this machine**, so consult its own `--help` for options rather than assuming flags.

**What to look for:** deprecated protocol versions still enabled, anonymous or export-grade cipher suites, no forward secrecy, certificate name mismatch, an expired or self-signed certificate on a production host, and weak signature or key sizes.

**Fix:** restrict to current TLS versions and a modern cipher list, enable forward secrecy, and pair the fix with a long-lived HSTS policy — see [[Cryptographic-Vulnerabilities]].

---

## Information Disclosure

### 4. Server-Side Source Code Exposed

Improper access controls or misconfigurations that cause source code files to be accessible publicly.

Source disclosure is high severity because it hands over database credentials, API keys, signing secrets, and the logic of every other control in one step.

**How to test**

```bash
# Version-control metadata left in the web root
curl -sS -o /dev/null -w '%{http_code}\n' https://target.example/.git/HEAD
curl -sS https://target.example/.git/config

nmap --script http-git -p 443 target.example

# Editor swap files and alternate extensions that bypass the interpreter
gobuster dir -u https://target.example -w /usr/share/wordlists/dirb/common.txt \
  -x php,php~,phps,bak,old,txt,inc,swp -k -q
```

Also test whether the interpreter is actually processing the file: requesting `index.php.bak` or `index.php~` frequently returns raw PHP where `index.php` executes it. `.env`, `config.php`, `web.config`, and `application.yml` are the highest-value targets.

**Fix:** deploy build artefacts rather than working copies, exclude VCS metadata from the document root, and configure the server to refuse the backup and swap extensions outright.

---

### 5. Verbose Error Messages

Allowing detailed error messages to be shown to end-users instead of properly handling exceptions and errors.

**How to test**

Provoke errors deliberately: a single quote in a parameter, a string where an integer is expected, an array where a scalar is expected, an oversized value, a missing required parameter, an invalid content type.

```bash
curl -sS "https://target.example/item?id='" | head -40
curl -sS -X POST -H 'Content-Type: application/json' -d '{"id":[]}' https://target.example/api/item
```

**What leaks:** absolute filesystem paths, framework and language versions, database engine and table names, internal hostnames and IPs, and full stack traces mapping the code structure. A database error is also the primary oracle for error-based [[SQL-Injection(SQLi)]], which makes this item both a finding and an enabler.

**Fix:** generic error pages in production, detailed diagnostics to a log only, and a correlation ID shown to the user so support can find the real trace.

---

### 9. Web Service Information Exposed

Misconfiguration that reveals detailed information about web services (e.g. version numbers, server info) to unauthorized users.

**How to test**

```bash
curl -sS -D - -o /dev/null https://target.example/ | grep -iE '^(server|x-powered-by|x-aspnet|x-generator|via)'
httpx -u https://target.example -server -td -silent -duc
```

Also check machine-readable metadata endpoints commonly left public: API schema documents, GraphQL introspection, `/actuator` and similar management endpoints, `server-status`, and monitoring interfaces.

**Fix:** suppress version tokens at the server and framework level, and treat management or metadata endpoints as authenticated surface rather than as internal-only by convention.

---

### 10. Internal Email Address Leakage

Misconfiguration that exposes internal email addresses in error messages, auto-generated content, or HTML source.

**How to test**

```bash
curl -sS https://target.example/ | grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' | sort -u
```

Extend the same grep across crawled pages, JavaScript bundles, PDF and Office document metadata, and email headers from any automated message the application sends.

**Impact:** internal addresses feed username enumeration, phishing and pretexting, and password-reset abuse. On its own it is low severity; combined with [[Username-User-Email-Enumeration]] it becomes the input to a credential attack. See also [[Personally-Identifiable-Information-(PII)]].

**Fix:** route external contact through a role address, strip metadata from published documents, and never surface a developer or system address in an error path.

---

### 14. Internal IP Address Leakage

Configuration issues where internal IP addresses are inadvertently exposed in headers, error messages, or responses.

**How to test**

```bash
curl -sS -D - https://target.example/ \
  | grep -oE '\b(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9.]+\b' | sort -u
```

Frequent sources: `X-Forwarded-For` echoed back, custom debug headers from a load balancer, `Location` headers on a redirect, WebRTC or configuration JSON in the front end, and stack traces.

**Impact:** by itself, informational. Its real value is as reconnaissance for [[Server-Side-Request-Forgery]] and for post-compromise pivoting, because it names live internal ranges without any internal access.

**Fix:** rewrite headers at the edge, use relative redirects, and never echo an internal address into a response.

---

## Access Control and Content Handling

### 6. Sensitive Page Exposed

Poor access control settings lead to sensitive pages being accessible without proper authentication or authorization.

**How to test**

Enumerate paths, then request each one **without** a session and compare responses:

```bash
gobuster dir -u https://target.example -w /usr/share/wordlists/dirb/big.txt -t 20 -k -q
ffuf -u https://target.example/FUZZ -w /usr/share/wordlists/dirb/big.txt -mc 200,301,302,401,403
```

A `403` is not the end of the test — a page that returns `403` to `GET` may return content to `POST`, to a different case, or with a path-traversal-style suffix. That territory belongs to [[Access-Control-Vulnerabilities-in-Web-Applications]] and [[Unprotected-Admin-Functionality-with-Unpredictable-URL]].

**Fix:** deny by default and grant explicitly; enforce authorisation server-side in a single middleware rather than per-handler.

---

### 7. Web Server Directory Listing

Directory listing enabled on the web server, allowing attackers to view and access directory contents.

**How to test**

```bash
curl -sS https://target.example/uploads/ | head -30
nuclei -u https://target.example -tags exposure,listing -silent -nc -duc
```

A listing page titled "Index of /" confirms it. Upload directories, backup directories, and `/includes/` are where it does actual damage, because listing turns "you would have to guess the filename" into "here is the filename".

**Fix:** disable the auto-index module or directive globally, and place an index file in every servable directory as defence in depth.

---

### 8. Malicious File Accepted in Upload

Insufficient validation or misconfiguration of file upload settings that permit the upload of harmful files.

The configuration half of this problem is the server's willingness to *execute* what was written. Even with perfect validation, an upload directory inside the document root with the PHP handler enabled is one bypass away from remote code execution.

Test the configuration specifically: can a file reach the document root, is the extension handler active there, and is the response `Content-Type` trusted? A missing `X-Content-Type-Options: nosniff` on user content lets a benign-typed file be sniffed and rendered as HTML — stored XSS from an upload with no code flaw at all.

Full methodology, bypasses, and payloads are in [[File-Upload-Vulnerabilities]].

**Fix:** store uploads outside the document root, serve them from a separate origin through a handler that sets an explicit `Content-Type` plus `nosniff` and `Content-Disposition: attachment`, disable script execution in the upload path at the server level, and generate server-side filenames.

---

### 13. Insecure HTTP Methods

Misconfigured web servers that allow dangerous HTTP methods (`PUT`, `DELETE`, etc.) to be accessible unnecessarily.

**How to test**

```bash
curl -sS -X OPTIONS -D - -o /dev/null https://target.example/
nmap --script http-methods --script-args http-methods.test-all -p 443 target.example
```

A real response showing the advertised methods on a hardened host:

```text
allow: GET, HEAD
```

`OPTIONS` is advisory only — servers routinely under-report or over-report. Probe the methods that matter directly against a path you are authorised to touch, and read the status code:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -X PUT  https://target.example/test.txt --data 'x'
curl -sS -o /dev/null -w '%{http_code}\n' -X TRACE https://target.example/
```

`TRACE` reflects the request back and historically enabled cross-site tracing; `PUT` and `DELETE` on a writable path are direct file write and delete. Also test method-based access-control bypass — sending `HEAD` or an unusual method where the authorisation filter only matches `GET` and `POST` — covered in [[Method-based-access-control-can-be-circumvented]] and [[HTTP-Methods-API-Endpoint-vs-Server-Level]].

> [!warning] `PUT` and `DELETE` write to the target
> These probes create or destroy content. Only issue them against paths you are authorised to modify, use a clearly named throwaway filename, and clean up.

**Fix:** allowlist the methods each route needs and reject the rest at the server or gateway, not in application code.

---

### 15. Temporary or Backup Files Found

Lack of proper file management or access control, resulting in temporary or backup files being accessible publicly.

**How to test**

`gobuster`'s `--discover-backup` (`--db`) appends backup extensions to every successful hit automatically:

```bash
gobuster dir -u https://target.example -w /usr/share/wordlists/dirb/common.txt --db -k -q
gobuster dir -u https://target.example -w /usr/share/wordlists/dirb/common.txt \
  -x bak,old,orig,save,swp,tmp,zip,tar.gz,sql -k -q
```

Editor and tooling artefacts worth requesting explicitly: `index.php~`, `.index.php.swp`, `config.php.bak`, `database.sql`, `backup.zip`, `.DS_Store`, `Thumbs.db`.

**Impact:** the same as item 4 — raw source and credentials — but arriving through file naming rather than through VCS metadata. Database dumps found this way are frequently the highest-severity finding in an engagement.

**Fix:** deploy from a build artefact, never edit in place on a live server, and configure the web server to refuse the backup and editor extensions regardless of what ends up on disk.

---

## Header and Transport Hardening

### 11. Strict Transport Security Not Set

Lack of configuration for HTTP Strict Transport Security (HSTS), which prevents HTTP-based attacks like man-in-the-middle attacks.

**How to test**

```bash
curl -sS -L -D - -o /dev/null http://target.example/ | grep -iE '^(HTTP/|location:|strict-transport)'
```

Check the **HTTPS application response**, not the HTTP-to-HTTPS redirect — HSTS is only honoured over HTTPS by design, so a redirect legitimately carries no header. Read the `max-age`: a value of a few seconds is present and useless. HSTS is also ignored entirely for hosts addressed by IP, so it will never appear to work on a `http://192.168.x.x` lab target.

**Fix:** `Strict-Transport-Security: max-age=31536000; includeSubDomains`, added at the edge. Audit every subdomain before adding `includeSubDomains`, and treat preloading as a one-way door needing client sign-off. Full detail in [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]].

---

### 12. Lack of Clickjacking Protection

Failing to set `X-Frame-Options` or `Content-Security-Policy` headers, leaving the application vulnerable to clickjacking.

**How to test**

```bash
curl -sS -D - -o /dev/null https://target.example/ | grep -iE '^(x-frame-options|content-security-policy)'
```

Both mechanisms must be read together: where a browser supports CSP `frame-ancestors`, it takes precedence and `X-Frame-Options` is ignored, so a permissive `frame-ancestors` silently overrides a strict `X-Frame-Options: DENY`. Check the pages worth clickjacking — fund transfer, permission change, account deletion — not the homepage.

Demonstrate it **on your own lab copy** with a local page containing an `<iframe>` pointing at the sensitive route; the browser console names the policy that blocked it, if any.

**Fix:** `Content-Security-Policy: frame-ancestors 'none'` (or an explicit partner list) plus `X-Frame-Options: DENY` for older clients. Never recommend `X-Frame-Options: ALLOW-FROM` — it was never broadly implemented. See [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] and [[Analyse-HTTP-Response-Security-Headers]].

> [!warning] These headers do not stop DoubleClickjacking
> `frame-ancestors`/`X-Frame-Options` block only *framed* clickjacking. DoubleClickjacking (Paulos Yibelo, 2024) never puts the target in an `<iframe>`, so neither header has anything to act on. Sensitive double-click- or keypress-gated actions need an explicit interaction-design backstop on top of the headers — see [[Client-Side-Attacks/Clickjacking|Clickjacking]].

---

## Impact

| Check | Typical severity | Why |
| --- | --- | --- |
| 4 — Source code exposed | Critical | Credentials, secrets, and the logic of every other control in one request. |
| 15 — Backup / temp files | Critical | Same disclosure, plus database dumps. |
| 2 — Default credentials | Critical | Direct authenticated access, often administrative. |
| 1 — Known-vulnerable components | High to critical | Public exploit already exists; frequently RCE. |
| 8 — Malicious upload accepted | High to critical | Code execution or stored XSS depending on handler configuration. |
| 6 — Sensitive page exposed | High | Unauthenticated access to privileged functionality. |
| 13 — Insecure HTTP methods | Medium to high | `PUT` on a writable path is file write; method confusion bypasses authorisation. |
| 3 — Weak TLS configuration | Medium to high | Depends on what is still enabled and on network position. |
| 7 — Directory listing | Medium | Severity comes entirely from what is in the directory. |
| 5 — Verbose errors | Low to medium | Reconnaissance, and an oracle for injection testing. |
| 9 — Service info exposed | Low | Version disclosure aids targeting; no direct access. |
| 11 — HSTS not set | Low | Requires a network position to exploit. |
| 12 — No clickjacking protection | Informational to medium | Noise on a read-only page; real on a state-changing one. |
| 14 — Internal IP leakage | Informational to low | Reconnaissance for SSRF and pivoting. |
| 10 — Internal email leakage | Informational to low | Phishing and enumeration input. |

Severity is contextual. The same directory listing is informational on an image folder and critical on a backup folder — grade on what the specific target exposes, and see [[Informational-Only-Issues]] before writing anything up as high.

---

## Detection

What these checks look like from the defensive side:

- **Directory brute force** is unmistakable: hundreds to thousands of requests from one source, overwhelmingly `404`, in a short window with sequential wordlist ordering. Alert on 404 rate per source, not on any individual request.
- **Backup-extension probing** shows as requests for `.bak`, `.old`, `.swp`, `.zip`, and `~`-suffixed paths — none of which a legitimate client ever requests. This is a high-signal, near-zero-false-positive detection.
- **VCS metadata requests** (`/.git/HEAD`, `/.git/config`, `/.svn/`) likewise have no legitimate source. Alert on the first one.
- **`OPTIONS`, `TRACE`, `PUT`, and `DELETE`** against paths that never receive them are worth alerting on outright.
- **Scanner fingerprints:** `nikto` and `nuclei` send identifiable default User-Agents and generate distinctive request bursts; `gobuster` advertises `gobuster/<version>` unless `--random-agent` is used. Absence of these strings does not mean absence of scanning.
- **Error-rate spikes** with unusual parameter shapes (quotes, brackets, oversized values) indicate someone is farming verbose errors — which is also the opening move of injection testing.
- **Proactive controls:** run the same checklist yourself from CI against a deployed build. Assert that VCS metadata is unreachable, that backup extensions return `403`/`404`, that directory listing is off, that only the intended methods are allowed, and that the header set is present *with acceptable values* on authenticated routes and error pages — not just on `/`.

---

## Remediation

1. **Deploy from build artefacts, never from a working copy.** This alone removes items 4 and 15 — no VCS metadata, no editor swap files, no in-place edits on a live server.
2. **Harden centrally.** Header policy, allowed methods, directory listing, and version-token suppression belong in one reverse-proxy or middleware configuration, not scattered per-route. Route-level configuration is why coverage is always inconsistent.
3. **Deny by default.** Allowlist the HTTP methods each route needs, allowlist the file extensions the server will serve, and require authorisation for everything not explicitly public.
4. **Remove defaults rather than renaming them.** Delete default accounts, sample applications, and demo content at install time; enforce a credential change on first boot.
5. **Separate production error handling from diagnostics.** Generic page to the user with a correlation ID, full trace to the log only.
6. **Isolate user uploads.** Outside the document root, served from a separate origin, with an explicit `Content-Type`, `nosniff`, `Content-Disposition: attachment`, and script execution disabled in that path.
7. **Patch on a schedule.** Maintain a dependency inventory, scan it automatically, and treat the inventory as a deliverable rather than as tribal knowledge.
8. **Modernise TLS and pair it with HSTS.** Current protocol versions, a modern cipher list, forward secrecy, and a one-year `max-age` once every subdomain has been audited.
9. **Make configuration testable.** Every item above should have an automated assertion in the pipeline so a regression fails the build instead of appearing in the next penetration test.
10. **Re-test after remediation.** Configuration fixes are frequently applied to the one route in the report rather than to the class of problem. Verify breadth, not just the specific evidence.

---

## References

- [OWASP Top 10 — A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Top 10 — A06:2021 Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
- [OWASP Web Security Testing Guide — Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN — HTTP request methods](https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods)
- [Nikto](https://github.com/sullo/nikto) · [sslscan](https://github.com/rbsec/sslscan) · [gobuster](https://github.com/OJ/gobuster) · [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — items 11 and 12 in full, plus every other defensive header.
- [[Analyse-HTTP-Response-Security-Headers]] — the practical header-testing workflow.
- [[Cryptographic-Vulnerabilities]] — item 3 in depth, and the wider crypto configuration review.
- [[Web-Applications-Attacks-and-Bypasses]] — attack-family reference these misconfigurations feed into.
- [[Informational-Only-Issues]] — grading configuration findings honestly.
- [[File-Upload-Vulnerabilities]] — item 8 in full, with bypasses and payloads.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — item 6 beyond simple path discovery.
- [[Method-based-access-control-can-be-circumvented]] — the authorisation half of item 13.
- [[HTTP-Methods-API-Endpoint-vs-Server-Level]] — where method restrictions are actually enforced.
- [[Testing-for-Default-Credentials]] — item 2 as a structured test.
- [[Server-Side-Request-Forgery]] — what internal-address leakage from item 14 enables.
- [[Personally-Identifiable-Information-(PII)]] — classifying what item 10 exposes.
- [[Username-User-Email-Enumeration]] — the follow-on to leaked internal addresses.
- [[SQL-Injection(SQLi)]] — verbose errors from item 5 as an injection oracle.
- nuclei — the template scanner used throughout this checklist.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — the course-wide testing checklist this module plugs into.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub.
