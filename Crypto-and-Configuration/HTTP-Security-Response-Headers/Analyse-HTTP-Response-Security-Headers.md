# Analyse HTTP Response Security Headers

This note is the hands-on counterpart to [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]]: how to pull a live target's response headers, judge the values rather than the names, and cover the routes a scanner will not reach on its own.

---

## Overview

Header analysis is the cheapest useful test in a web engagement. One request per route gives you a read on the target's client-side defensive posture — and, more often, evidence that nothing was configured. It costs nothing, disturbs nothing, and produces findings you can hand to the client on day one.

The trap is that it is *too* easy to automate. A scanner grades a single response from the front page and prints a letter. Real coverage questions are:

- Does the authenticated area carry the same headers as the marketing homepage?
- Does the API respond with them? Does the 404? Does a file download?
- Is the `Content-Security-Policy` enforcing, or is it the report-only variant?
- Are these headers coming from the application, or bolted on by a CDN that only sees cached responses?

The workflow below goes manual first (`curl` and a proxy), then automated (`nuclei`, `httpx`), then scripted for breadth — in that order, because the automated results are only interpretable once you know what a single response looks like.

> [!warning] Authorised testing only
> Even passive header enumeration is traffic against infrastructure you do not own. Run it only against targets covered by written authorisation, inside the agreed window. Online checkers additionally hand your target URL to a third party — see Security Considerations.

---

## Installation

| Tool | Status on this machine | Install |
| --- | --- | --- |
| `curl` | `curl 8.20.0` — installed | Present on virtually every Linux and macOS system; `apt install curl`. |
| `nuclei` | `v3.11.0` — installed | ProjectDiscovery template scanner; see nuclei. |
| `httpx` | `v1.10.0` — installed | ProjectDiscovery HTTP prober; see httpx-Usage-Guide. |
| `sslscan` | `2.1.5` (OpenSSL 3.6.3) — installed | For the TLS half of the configuration review. |
| `nikto` | `2.6.0` — installed | Broad web-server misconfiguration scan that also flags absent headers. |
| `shcheck` | **not installed here** | See below. |
| Burp Suite | See [[Burp-Suite]] | Proxy-driven, route-by-route inspection. |

### shcheck

`shcheck` is a small Python scanner dedicated to security response headers — you give it a URL, it requests it and prints which headers are present and which are missing. It is a convenient single-purpose alternative to writing your own `curl` loop.

```bash
git clone https://github.com/santoru/shcheck.git
cd shcheck/
pip3 install shcheck
python shcheck.py http://192.0.2.30/php/
python shcheck.py http://192.0.2.30/php/security-related-headers.php
python shcheck.py https://www.thehackersworld.com
```

> [!note] Flags not verified locally
> `shcheck` is **not installed on this machine**, so the invocations above are the usage recorded from the project's own documentation and from earlier lab sessions — the basic `python shcheck.py <url>` form. Consult `python shcheck.py --help` on a system where it *is* installed before relying on any additional option; do not assume flags that are not in that output.

### Online checker

<https://securityheaders.com/> grades a public URL from a browser and produces a shareable report. Useful for a quick external sanity check and for showing a client something visual — but it only sees one unauthenticated response, and it submits the URL to a third party.

---

## Usage

### 1. Dump the headers for one response

`-D -` writes the received headers to stdout; `-o /dev/null` discards the body.

```bash
curl -sS -D - -o /dev/null https://github.com/
```

Real output, trimmed to the security-relevant lines:

```text
HTTP/2 200
cache-control: max-age=0, private, must-revalidate
strict-transport-security: max-age=31536000; includeSubdomains; preload
x-frame-options: deny
x-content-type-options: nosniff
referrer-policy: origin-when-cross-origin, strict-origin-when-cross-origin
content-security-policy: default-src 'none'; base-uri 'self'; child-src ...
```

Filter to just the headers you care about:

```bash
curl -sS -D - -o /dev/null https://www.cloudflare.com/ \
  | grep -iE '^(strict-transport|content-security-policy|x-frame|x-content-type|referrer-policy|permissions-policy|cross-origin-)'
```

Real output:

```text
strict-transport-security: max-age=31536000; includeSubDomains
cross-origin-opener-policy: unsafe-none
cross-origin-resource-policy: cross-origin
permissions-policy: geolocation=(), camera=(), microphone=()
referrer-policy: strict-origin-when-cross-origin
x-content-type-options: nosniff
x-frame-options: SAMEORIGIN
```

Read the values: `cross-origin-opener-policy: unsafe-none` and `cross-origin-resource-policy: cross-origin` are the *permissive* settings. A presence-only scanner scores those as configured. They are not restrictions.

### 2. Follow the redirect chain

The single most common false result is grading the HTTP-to-HTTPS redirect instead of the application. `-L` follows redirects and `-D -` prints headers for **every** hop:

```bash
curl -sS -L -D - -o /dev/null http://github.com/ | grep -iE '^(HTTP/|location:|strict-transport)'
```

Real output:

```text
HTTP/1.1 301 Moved Permanently
Location: https://github.com/
HTTP/2 200
strict-transport-security: max-age=31536000; includeSubdomains; preload
```

The 301 carries no HSTS at all — correct behaviour, since HSTS is only honoured over HTTPS, but it also means a scanner that stops at the first response would report HSTS as missing. Confirm where in the chain you actually are with `-w`:

```bash
curl -sS -o /dev/null -L -w '%{http_code} %{url_effective} %{num_redirects}\n' http://developer.mozilla.org/
```

```text
200 https://developer.mozilla.org/en-US/ 2
```

### 3. Check an authenticated route

This is the step scanners skip and the step that produces the finding. Replay a real session cookie against a route that matters:

```bash
curl -sS -D - -o /dev/null \
  -b 'session=REPLACE_WITH_YOUR_OWN_SESSION' \
  https://target.example/account/settings
```

Compare that header set against the homepage. Also check an error response and a static asset, since both are commonly served by a different handler:

```bash
curl -sS -D - -o /dev/null https://target.example/this-path-does-not-exist
curl -sS -D - -o /dev/null https://target.example/static/app.js
```

### 4. Script the comparison across routes

A short wrapper that reports present-vs-missing for the full header set. This script was run to produce the output shown below it:

```bash
#!/usr/bin/env bash
# hdr.sh <url> - report which security response headers are present
WANT=(strict-transport-security content-security-policy x-frame-options
      x-content-type-options referrer-policy permissions-policy
      cross-origin-opener-policy cross-origin-embedder-policy
      cross-origin-resource-policy cache-control)

hdrs=$(curl -sS -L -D - -o /dev/null -m 15 "$1" | tr -d '\r')
for h in "${WANT[@]}"; do
    val=$(printf '%s\n' "$hdrs" | grep -i "^${h}:" | head -1 | cut -d: -f2- | sed 's/^ //')
    if [ -n "$val" ]; then printf '[+] %-30s %s\n' "$h" "${val:0:70}"
    else                   printf '[-] %-30s MISSING\n' "$h"; fi
done
```

```bash
./hdr.sh https://developer.mozilla.org/en-US/
```

Real output:

```text
[+] strict-transport-security      max-age=63072000
[+] content-security-policy        default-src 'self'; script-src 'report-sample' 'self' 'wasm-unsafe-eva
[+] x-frame-options                DENY
[+] x-content-type-options         nosniff
[+] referrer-policy                strict-origin-when-cross-origin
[-] permissions-policy             MISSING
[-] cross-origin-opener-policy     MISSING
[-] cross-origin-embedder-policy   MISSING
[-] cross-origin-resource-policy   MISSING
[+] cache-control                  public, max-age=3600
```

Feed it a route list to get coverage rather than a single grade:

```bash
while read -r u; do echo "### $u"; ./hdr.sh "$u"; done < routes.txt
```

### 5. Automated check with nuclei

The bundled `http-missing-security-headers` template checks a single response against a list of header matchers. Its matcher names are the headers it looks for: `strict-transport-security`, `content-security-policy`, `permissions-policy`, `x-frame-options`, `x-content-type-options`, `x-permitted-cross-domain-policies`, `referrer-policy`, `cross-origin-embedder-policy`, `cross-origin-opener-policy`, `cross-origin-resource-policy`, plus `missing-content-type` and `content-type-charset-specification`.

```bash
nuclei -u https://developer.mozilla.org -id http-missing-security-headers -silent -nc -duc
```

Real output:

```text
[http-missing-security-headers:cross-origin-opener-policy] [http] [info] https://developer.mozilla.org/en-US/
[http-missing-security-headers:cross-origin-resource-policy] [http] [info] https://developer.mozilla.org/en-US/
[http-missing-security-headers:permissions-policy] [http] [info] https://developer.mozilla.org/en-US/
[http-missing-security-headers:x-permitted-cross-domain-policies] [http] [info] https://developer.mozilla.org/en-US/
[http-missing-security-headers:cross-origin-embedder-policy] [http] [info] https://developer.mozilla.org/en-US/
```

Each line is a *missing* header, and each is severity `info`. This template detects absence only — it says nothing about whether a present policy is weak. Run it across a list and pass a session header for authenticated routes:

```bash
nuclei -l urls.txt -tags headers,misconfig -severity info,low -silent -nc -duc -o headers.txt
nuclei -u https://target.example -id http-missing-security-headers -H 'Cookie: session=...' -silent -duc
```

### 6. Bulk triage with httpx

`httpx` is the right tool when you have hundreds of hosts and want the header values in a machine-readable form. `-irh` includes response headers in the JSON output; `-fr` follows redirects so you grade the application rather than the redirect.

```bash
echo "https://developer.mozilla.org" | httpx -silent -json -irh -fr -duc \
  | jq -c '{url, status_code,
            hsts: .header.strict_transport_security,
            xfo:  .header.x_frame_options,
            xcto: .header.x_content_type_options,
            rp:   .header.referrer_policy}'
```

Real output:

```text
{"url":"https://developer.mozilla.org","status_code":200,"hsts":"max-age=63072000","xfo":"DENY","xcto":"nosniff","rp":"strict-origin-when-cross-origin"}
```

Header names in the JSON are lower-cased with hyphens replaced by underscores. Without `-fr` the same command returns a 302 with every header `null` — a redirect, not the application.

### 7. In Burp Suite

For route-by-route reality, browse the application through the proxy and read headers from the Proxy history rather than issuing separate requests — this guarantees you are looking at exactly what the browser received, including anything a CDN added on the way. See [[Proxy]] and [[Burp-Suite]]. Logger++ makes the same data filterable across the whole session; see [[Logger++-Filter]].

### 8. The TLS half of the same review

HSTS is meaningless if the TLS configuration underneath it is weak, so the header pass and the transport pass belong together:

```bash
sslscan --no-failed target.example:443
nmap --script ssl-enum-ciphers -p 443 target.example
nikto -h https://target.example -ssl -output nikto-report.txt
```

`nikto` (2.6.0 here) reports missing headers alongside a much broader set of server misconfigurations — see [[Misconfiguration-Vulnerabilities]].

---

## Key Flags

`curl` 8.20.0, flags taken from `curl --help all` on this machine:

| Flag | Purpose |
| --- | --- |
| `-D, --dump-header <file>` | Write received headers to a file; `-D -` writes to stdout. |
| `-o, --output <file>` | Write the body to a file; `-o /dev/null` discards it. |
| `-i, --show-headers` | Include response headers in the normal output stream. |
| `-I, --head` | Send `HEAD` — fast, but some servers answer `HEAD` differently from `GET`. |
| `-L, --location` | Follow redirects; with `-D -` prints headers for every hop. |
| `-s, --silent` / `-S, --show-error` | Quiet progress but still surface errors. Use together. |
| `-H, --header <header>` | Add a request header (`Host:`, `User-Agent:`, `Cookie:`). |
| `-b, --cookie <data\|file>` | Send cookies from a string or a cookie file. |
| `-c, --cookie-jar <file>` | Save received cookies — useful for reading `Set-Cookie` attributes. |
| `-X, --request <method>` | Force a method, e.g. `-X OPTIONS`. |
| `-k, --insecure` | Skip TLS verification — for lab targets with self-signed certs only. |
| `-w, --write-out <format>` | Print `%{http_code}`, `%{url_effective}`, `%{num_redirects}` after transfer. |
| `-m, --max-time <s>` / `--connect-timeout <s>` | Bound the request so a scripted loop cannot hang. |
| `--http1.1` / `--http2` | Force a protocol version; header casing and framing differ between them. |
| `--resolve <host:port:addr>` | Test a specific back-end while keeping the real `Host` header. |

`nuclei` v3.11.0, flags from `nuclei -h`:

| Flag | Purpose |
| --- | --- |
| `-u, -target <url>` | Single target. |
| `-l, -list <file>` | Target list, one per line. |
| `-id, -template-id <id>` | Run one template by id, e.g. `http-missing-security-headers`. |
| `-t, -templates <path>` | Run a template file or directory. |
| `-tags <tags>` | Select by tag — this template carries `misconfig,headers,generic,vuln`. |
| `-H, -header <h:v>` | Add a header (or cookie) to every request. |
| `-silent` | Findings only, no banner. |
| `-nc, -no-color` | Strip ANSI colour — required for clean piping. |
| `-j, -jsonl` | JSONL output. |
| `-o, -output <file>` | Write findings to a file. |
| `-duc, -disable-update-check` | Skip the update check; keeps scripted runs deterministic. |
| `-ni, -no-interactsh` | Disable OAST — use when the target must not touch an external collaborator. |

`httpx` v1.10.0, flags from `httpx -h`:

| Flag | Purpose |
| --- | --- |
| `-l, -list <file>` | Input host list (or pipe on stdin). |
| `-j, -json` | JSONL output. |
| `-irh, -include-response-header` | Include response headers in the JSON output (requires `-json`). |
| `-irr, -include-response` | Include full request/response headers and body. |
| `-fr, -follow-redirects` | Follow redirects so you grade the final response. |
| `-rhsts, -respect-hsts` | Honour HSTS when deciding redirect scheme. |
| `-sc, -status-code` | Show status codes. |
| `-title`, `-server`, `-td` | Page title, `Server` header, technology detection. |
| `-H, -header <h:v>` | Custom request header. |
| `-silent` | Results only. |

`sslscan` 2.1.5 and `nikto` 2.6.0, flags from their own `--help` / `-Help`:

| Flag | Tool | Purpose |
| --- | --- | --- |
| `--targets=<file>` | sslscan | Scan a host list. |
| `--show-certificate` | sslscan | Full certificate detail. |
| `--show-ciphers` | sslscan | Supported client ciphers. |
| `-host <target>` | nikto | Target host or URL. |
| `-ssl` / `-nossl` | nikto | Force or disable TLS mode. |
| `-Tuning <n>` | nikto | Restrict the test classes run. |
| `-output <file>` / `-Format <fmt>` | nikto | Write a report in a chosen format. |
| `-maxtime <t>` | nikto | Cap scan duration per host. |

---

## Where It Fits

Header analysis sits in the **mapping and configuration-review** phase, immediately after you have a host list and before you start attacking anything:

1. **Discovery** — resolve hosts and probe them (httpx-Usage-Guide, Recon-Tools).
2. **Mapping** — enumerate routes and identify the authenticated surface ([[Identify-Application-Entry-Points]], [[Web-Application-Endpoints]]).
3. **Configuration review — this note.** Header set per route, plus TLS configuration, plus the broader checks in [[Misconfiguration-Vulnerabilities]].
4. **Targeted testing** — the results feed directly into the attack phases. A missing or permissive `script-src` raises the priority of [[Cross-Site-Scripting(XSS)]]; a policy that *is* present sends you to [[Content-Security-Policy-Bypass]]. Absent framing protection makes clickjacking worth demonstrating. A permissive `Referrer-Policy` combined with tokens in URLs becomes a real disclosure finding.
5. **Reporting** — every header finding is written as a pair: the missing control **and** the attack it would have mitigated in *this* application.

Because the check is non-invasive, it is also the right thing to re-run at retest time to confirm a fix actually shipped to every route rather than to the homepage.

---

## Security Considerations

> [!warning] Online checkers disclose your target
> `securityheaders.com` and similar hosted services submit the URL to a third party, which may log it and may publish results. Never use them for internal hostnames, staging environments, customer-identifying URLs, or anything under an NDA. Use `curl`, `nuclei`, or `shcheck` locally instead.

- Header enumeration is passive but not invisible — it appears in access logs and in WAF telemetry like any other request. Keep it inside the authorised window.
- Replaying a session cookie to test authenticated routes means handling a live credential. Use a test account, never a real user's session, and destroy the cookie afterwards.
- Automated scanners follow redirects to wherever the target points them. If a target redirects off-scope, your scan follows — bound targets explicitly and review `%{url_effective}`.
- The scripted loop above issues one request per route. Against a rate-limited or fragile target, add `-m` and a delay; see [[Rate-limiting]].
- Do not run framing or MIME-sniffing demonstrations against production. Build the proof-of-concept locally against a copy.

### Reporting the finding honestly

- A missing header on a static, unauthenticated page is informational. Say so — see [[Informational-Only-Issues]].
- A missing header on a page that performs a sensitive state-changing action is a real risk, because you can name the attack it enables.
- A present-but-permissive value (`unsafe-inline`, `max-age=10`, `COOP: unsafe-none`) should be reported as *ineffective*, not as *compliant*.
- Never report a scanner grade as the finding. The grade is the input; the finding is the enabled attack.

---

## Detection

What this activity looks like from the defensive side, and how a defender should monitor the same headers:

- **Access-log signature.** A burst of `HEAD` or `GET /` requests from one source across many hostnames, with no follow-on requests for page assets, is header enumeration. `nuclei` sends an identifiable default User-Agent unless overridden; `curl/8.x` in the User-Agent field is equally obvious.
- **Template-scanner fingerprint.** `nuclei` runs many templates in rapid succession against the same host; the missing-headers template is a single request, but it rarely runs alone.
- **This traffic is usually benign.** Blocking it wins nothing. The useful defensive response is to fix the coverage gap it will find.
- **Monitor your own headers continuously.** Run the same check from CI against a deployed build, asserting on header *values* across authenticated routes, API endpoints, error pages, and static assets — not just `/`. A regression should fail the pipeline.
- **Watch for edge/origin drift.** Diff the headers the application emits against the headers observed at the public edge. A CDN or WAF silently adding, rewriting, or stripping headers changes what users actually receive.
- **CSP violation reports** from a `report-to` endpoint are the highest-signal telemetry in this area — a spike naming an unfamiliar external script host is an XSS attempt, not a configuration issue.

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Scanner reports every header missing, browser shows them present | You graded a redirect or an error response. Add `-L` (curl) / `-fr` (httpx) and confirm with `-w '%{url_effective}'`. |
| Headers present on `/` but absent on `/api` or `/admin` | Per-route configuration, or the nginx `add_header` inheritance trap — a nested block with its own `add_header` discards the parent's. This inconsistency *is* the finding. |
| `httpx -irh` shows all header fields as `null` | Missing `-json` (the flag only applies to JSON output) or the response was a redirect — add `-fr`. |
| `nuclei` prints nothing | Templates not present or out of date (`nuclei -ut`), wrong template id, or the target genuinely has every header. Confirm reachability with `curl -sS -D - -o /dev/null <url>` first. |
| `shcheck` cannot reach the target | Wrong scheme, missing path, TLS verification failure, or a proxy in the way. Reproduce with `curl -I <exact url>` before debugging the tool. |
| CSP present but a payload still executes | The policy contains `unsafe-inline`/`unsafe-eval`, allows a bypassable host, or is the `-Report-Only` variant which never blocks. Read the header *name* as well as the value. |
| HSTS appears to have no effect in the lab | HSTS is only honoured over HTTPS and is ignored for hosts addressed by IP — `http://192.0.2.30` will never show it working. |
| Duplicate headers with conflicting values | The application and a proxy/CDN are both setting them. Identify which layer wins before recommending a change. |
| TLS handshake fails against a lab host | Self-signed certificate. Add `-k` to curl for the lab only — never normalise this against a real target. |
| `-I` returns different headers from a browser | Some servers handle `HEAD` on a separate path. Prefer `-D - -o /dev/null` with a real `GET`. |

---

## References

- [securityheaders.com — online header checker](https://securityheaders.com/)
- [shcheck — security header checker](https://github.com/santoru/shcheck)
- [OWASP Cheat Sheet Series — HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [OWASP Web Security Testing Guide — Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [nuclei-templates — `http/misconfiguration/http-missing-security-headers.yaml`](https://github.com/projectdiscovery/nuclei-templates)
- [httpx documentation](https://docs.projectdiscovery.io/tools/httpx)
- [curl manual](https://curl.se/docs/manpage.html)
- [Headers Security Advanced & HSTS WP — WordPress plugin for retrofitting these headers](https://wordpress.org/plugins/headers-security-advanced-hsts-wp/)

---

## Related

- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — the reference for what each header does and how it fails.
- [[HSTS]] — grading `max-age`, `includeSubDomains` and preload status rather than presence.
- [[Referrer-Policy]] — reading the policy value and proving the leak on a listener.
- [[Permissions-Policy]] — validating the value's syntax, which no scanner checks.
- [[Cross-Origin-Isolation-Headers]] — why `unsafe-none` and `cross-origin` are the permissive values.
- [[X-Content-Type-Options-and-Sniffing]] — the routes where `nosniff` actually matters.
- [[Fetch-Metadata-Headers]] — probing a server-side isolation policy with five request shapes.
- [[Cache-Control-for-Sensitive-Responses]] — grading cache headers on authenticated routes.
- [[Content-Security-Policy-Bypass]] — the next step once a policy is present but permissive.
- [[Cross-Site-Scripting(XSS)]] — the attack that makes a weak `script-src` matter.
- [[Misconfiguration-Vulnerabilities]] — the wider configuration checklist this check belongs to.
- [[Cryptographic-Vulnerabilities]] — the TLS side of the same configuration review.
- nuclei — the template scanner used above.
- httpx-Usage-Guide — bulk probing and JSON output.
- [[Burp-Suite]] — proxy-driven, route-by-route header inspection.
- [[Proxy]] — reading headers from Proxy history as the browser received them.
- [[Logger++-Filter]] — filtering headers across a whole Burp session.
- [[Cookie-Attributes]] — reading `Set-Cookie` flags from the same responses.
- [[Rate-limiting]] — pacing scripted loops against fragile targets.
- [[Informational-Only-Issues]] — how to grade a missing-header finding honestly.
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/Readme|Security Response Header Testing]] — sub-module hub.
