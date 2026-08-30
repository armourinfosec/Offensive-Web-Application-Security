# hostinject

`hostinject` is a small single-file Python scanner that sprays an attacker-controlled domain across a long list of request headers and reports back when that domain is reflected in the response — a fast first-pass triage tool for the host-header attack surface described in [[HTTP-Host-Header-Attacks]].

> [!warning] Authorized use only
> This tool sends attacker-controlled `Host` and host-override headers to a live target and, on a misconfigured cache, can poison a shared response for other users. Only run it against systems you own or have written authorization to test.

---

## Overview

Host-header testing is repetitive: for every candidate header (`Host`, `X-Forwarded-Host`, `X-Original-URL`, `X-Host`, and hundreds of vendor-specific variants) you send one request, swap in an attacker domain, and check whether that domain comes back in a `Location` header, an absolute URL in the body, or a cached response. `hostinject` automates exactly that loop and nothing more.

What it actually does, per the source:

- Builds a request whose `Host` is the target's own hostname, plus **one** extra header taken from the wordlist, set to the attacker domain.
- Sends the request with `requests`, then applies three independent checks to the response:
  - **Host header injection** — the attacker string appears in the response headers or the decoded body.
  - **Potential web cache poisoning** — a caching-related header is present (`Cache-Control` without `private`, `Pragma: public`, `Expires`, `ETag`, `Vary`, or `X-Cache`).
  - **Potential CORS misconfiguration** — `Access-Control-Allow-Origin` / `-Credentials` / `-Methods` / `-Headers` look permissive.
- Prints colourised findings and optionally appends them to a file.

> [!note] Detection quality
> Only the first check is real evidence of host-header injection. The cache-poisoning check fires on the mere *presence* of ordinary caching headers, so on any CDN-fronted site it will report "Potential Web Cache Poisoning" on the first header tested. Treat every hit as a lead to reproduce by hand in a proxy, never as a finding.

Repository state at the time of writing: last commit `999e91d`, dated **2023-06-29**. It is a research-quality script, not maintained tooling.

---

## Installation

Python 3 and two dependencies (`requests`, `colorama`) — pinned in `requirements.txt` as `requests==2.31.0` and `colorama==0.4.6`.

```bash
git clone https://github.com/pikpikcu/hostinject.git
cd hostinject
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 hostinject.py -h
```

> [!tip] Use a virtualenv
> The pinned `requests==2.31.0` is older than what most Kali installs ship system-wide. Installing it globally can downgrade a dependency other tooling relies on; a virtualenv keeps the blast radius to this directory.

The repository ships two data files you will want to know about:

| File | Contents |
| --- | --- |
| `wordlist.txt` | 1102 header names, alphabetically ordered, from `Accept` through vendor and framework-specific headers |
| `user-agents.txt` | 29 User-Agent strings, one per line, for use with `-U` |

---

## Usage

### Confirm the tool runs

Real output from `python3 hostinject.py -h`:

```text
usage: hostinject.py [-h] [-u URL] [-l LIST] [-w WORDLISTS] [-a ATTACKER]
                     [-o OUTPUT] [-r REDIRECT] [-rc] [-s] [-x METHOD]
                     [-b BODY] [-U USER_AGENT] [-p PROXY] [-v] [-d]

Hostinject (Host Header Injection Scanners)

options:
  -h, --help            show this help message and exit
  -u, --url URL         Target URL
  -l, --list LIST       List of target URLs
  -w, --wordlists WORDLISTS
                        Wordlist file containing header values
  -a, --attacker ATTACKER
                        Attacker domain
  -o, --output OUTPUT   Output file
  -r, --redirect REDIRECT
                        Maximum number of redirects
  -rc, --recursive      Enable recursive scanning through wordlists (default:
                        False)
  -s, --ssl             Enable SSL verification
  -x, --method METHOD   HTTP method
  -b, --body BODY       Body request as string or file
  -U, --user-agent USER_AGENT
                        User-Agent string or wordlist file
  -p, --proxy PROXY     Proxy server (e.g., http://proxy.example.com:8080 or
                        socks5://proxy.example.com:1080)
  -v, --verbose         Enable verbose mode
  -d, --debug           Enable debug mode
```

### Worked example against a local reflector

A three-line wordlist and a deliberately vulnerable local server that echoes the `Host` header into an absolute URL in the body:

```bash
printf 'Host\nX-Forwarded-Host\nX-Forwarded-For\n' > small.txt
python3 hostinject.py -u http://127.0.0.1:8099/ -a evil.example.com -w small.txt -v
```

Real output:

```text
[Vulnerability] [Header: Host] http://127.0.0.1:8099/
[No Vulnerability] [Header: X-Forwarded-Host] http://127.0.0.1:8099/
[No Vulnerability] [Header: X-Forwarded-For] http://127.0.0.1:8099/
```

The `Host` line is a true positive — the reflector wrote `https://evil.example.com/reset` into the body. The two `X-Forwarded-*` lines are true negatives because that reflector only reads `Host`. Without `-v`, only the hit is printed.

### Full-wordlist sweep, saved and proxied through Burp

```bash
python3 hostinject.py \
  -u https://target.example.com/forgot-password \
  -w wordlist.txt \
  -a your-collaborator-id.oastify.com \
  -x POST -b 'username=test' \
  -U user-agents.txt \
  -p http://127.0.0.1:8080 \
  -o hostinject-target.txt -v
```

Routing through `-p http://127.0.0.1:8080` puts every request in Burp's proxy history, which is the point: `hostinject` finds the *candidate header*, and you then reproduce and weaponise it in Repeater. Using an out-of-band collaborator domain as `-a` catches blind cases where the injected host is used server-side (an internal fetch, a mail template) but never reflected in the response body.

### Scanning many hosts

```bash
httpx -l subdomains.txt -silent > live.txt
python3 hostinject.py -l live.txt -w wordlist.txt -a your-collaborator-id.oastify.com -o sweep.txt
```

`-l` takes one URL per line. `-u` and `-l` are mutually exclusive — supplying both is rejected by the argument parser.

---

## Key Flags

Every flag below is taken from the tool's own `--help` output and its `argparse` definitions.

| Flag | Argument | Purpose | Default |
| --- | --- | --- | --- |
| `-u`, `--url` | URL | Single target URL | — (one of `-u`/`-l` required) |
| `-l`, `--list` | file | File of target URLs, one per line | — |
| `-w`, `--wordlists` | file | Header names to inject the attacker domain into | built-in list of 10 headers |
| `-a`, `--attacker` | domain | The value written into each injected header | `attacker.com` |
| `-o`, `--output` | file | Append findings to this file | — (stdout only) |
| `-r`, `--redirect` | int | Documented as maximum redirects | `10` |
| `-rc`, `--recursive` | — | Recursive scanning through the wordlist | off |
| `-s`, `--ssl` | — | **Enable** TLS certificate verification | off (verification disabled) |
| `-x`, `--method` | verb | HTTP method | `GET` |
| `-b`, `--body` | string/file | Request body, for `POST` and friends | — |
| `-U`, `--user-agent` | string/file | UA string, or a file to pick one at random from | hard-coded Chrome 58 UA |
| `-p`, `--proxy` | URL | Upstream proxy; `http://`, `https://`, `socks4://`, `socks5://` | — |
| `-v`, `--verbose` | — | Also print `[No Vulnerability]` lines | off |
| `-d`, `--debug` | — | Dump full request and response for every attempt | off |

Default header list when `-w` is omitted, per the source: `Host`, `Max-Forwards`, `Origin`, `Proxy-Authorization`, `Range`, `Referer`, `Upgrade`, `User-Agent`, `X-Forwarded-For`, `X-Forwarded-Host`.

> [!warning] Behaviours to know before you trust the output
> - **TLS verification is off by default.** `-s` turns it *on*, which is the opposite of the usual convention. Without it you will not notice a MITM or an interception proxy silently rewriting responses.
> - **`-r` does not cap redirects.** The value is passed straight into `requests`' `allow_redirects` parameter, which expects a boolean — any non-zero integer is simply truthy, so `-r 1` and `-r 10` behave identically (follow redirects). The `TooManyRedirects` handler still fires at `requests`' own internal limit.
> - **`-rc` is unreachable in practice.** Its branch sits after `elif verbose:` in the same chain, so it only runs when `-v` is off, and the branch body references an undefined variable — reaching it raises `NameError`.
> - **`-U` with a file picks one UA once**, at startup, and reuses it for the whole run; it is not rotated per request.

---

## Where It Fits

`hostinject` sits at the **triage** stage, after asset discovery and before manual exploitation:

1. **Enumerate** hosts and subdomains, then filter to live HTTP services (`httpx`, `gobuster vhost`).
2. **Triage** — run `hostinject` across the live list with the full 1102-entry wordlist and an out-of-band collaborator domain. Output: a shortlist of `(URL, header)` pairs worth a human's attention.
3. **Reproduce** each candidate by hand in Burp Repeater — this is where you learn whether the reflection is in a `Location` header, a password-reset email, or a cached body.
4. **Exploit** along whichever branch the reflection supports:
   - Reset link rewritten → [[Basic-Password-Reset-Poisoning]]
   - Proxy routes on the header → [[Routing-Based-SSRF]]
   - Front-end and back-end disagree on which host wins → [[SSRF-via-Flawed-Request-Parsing]]
   - Response is cached and keyed without the injected header → [[Web-Cache-Poisoning-via-Ambiguous-Requests]]
   - Internal path unlocked by a spoofed host → [[Host-Header-Authentication-Bypass]]

It does **not** replace Burp's Param Miner extension for header discovery, and it has no notion of cache keys, so it cannot distinguish an unkeyed input from a keyed one. It is a wide, shallow first pass.

---

## Security Considerations

- **You may poison a shared cache.** If the target sits behind a CDN and an injected header is unkeyed, the poisoned response can be served to real users. Append a unique cache-buster query parameter to the URL and prefer a staging environment.
- **Out-of-band domains leak target identity.** Anything you use as `-a` will receive DNS and HTTP callbacks that record the target's IP and, often, internal hostnames. Use a collaborator instance you control, not a public interaction service, on sensitive engagements.
- **`attacker.com` is a real registered domain.** Leaving `-a` at its default sends traffic to a third party. Always pass `-a` explicitly.
- **1102 headers × N hosts is a lot of requests.** There is no rate limiting or concurrency control in the script; it is a serial loop. On a fragile target this is still enough to trip a WAF or fill an error log. Scope the wordlist for production targets.
- **TLS verification defaults to off** — pass `-s` unless you have a specific reason not to.

---

## Detection

From the defender's side, a `hostinject` run is loud and has a distinctive shape:

- A **long serial burst from one source IP** to a single URL, each request differing only in one header name, walking an alphabetically ordered list (`Accept`, `Accept-Application`, `Accept-Charset`, …). The alphabetical ordering is the tell.
- The **same attacker-controlled domain value** appearing across many different header names.
- Requests carrying **implausible header combinations**, e.g. a `Proxy-Authorization` or `Max-Forwards` header on an ordinary browser-shaped `GET`.
- A **stale hard-coded User-Agent** (Chrome 58) when `-U` is not supplied.
- Where the tool succeeds, application logs show **absolute URLs built against an unexpected hostname** — the most valuable signal, because it proves the vulnerability rather than the scan.

Detection controls worth having in place regardless of this tool: reject requests whose `Host` is not on the allowlist at the edge, alert on any request where a host-override header disagrees with `Host`, and log the `Host` value alongside every generated absolute URL.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Please provide either a single URL or a list of URLs.` | Neither `-u` nor `-l` was given | Supply exactly one of them |
| `Please provide either a single URL or a list of URLs, not both.` | Both `-u` and `-l` given | Drop one |
| `Error: The provided list argument is a directory.` | `-l` pointed at a directory | Point `-l` at a file of URLs |
| `[Error] [SSLError] ...` | Certificate verification failed, with `-s` on | Confirm the chain is genuinely broken before dropping `-s` |
| `[Error] [Exceeded 10 redirects]` | `requests` hit its own redirect ceiling | Target a non-redirecting endpoint, or a path that already 200s |
| `ModuleNotFoundError: No module named 'colorama'` | Dependencies not installed in the active interpreter | `pip install -r requirements.txt` inside the virtualenv |
| Every host reports `[Potensial Web Cache Poisoning]` | Heuristic fires on ordinary caching headers | Ignore unless you can reproduce an unkeyed input by hand |
| `NameError: name 'new_header' is not defined` | The `-rc` recursive branch was reached | Do not use `-rc`; run the wordlist normally |
| Zero findings on a target you know is vulnerable | Reflection is blind (used server-side, never echoed) | Use an out-of-band collaborator domain as `-a` and watch for callbacks |
| Findings but no proxy history | `-p` not set | Add `-p http://127.0.0.1:8080` and re-run |

---

## References

- Project repository — [https://github.com/pikpikcu/hostinject](https://github.com/pikpikcu/hostinject)
- PortSwigger — HTTP Host header attacks: [https://portswigger.net/web-security/host-header](https://portswigger.net/web-security/host-header)
- PortSwigger — Exploiting the HTTP Host header: [https://portswigger.net/web-security/host-header/exploiting](https://portswigger.net/web-security/host-header/exploiting)
- All About Bug Bounty — Host Header Injection: [https://github.com/daffainfo/AllAboutBugBounty/blob/master/Host%20Header%20Injection.md](https://github.com/daffainfo/AllAboutBugBounty/blob/master/Host%20Header%20Injection.md)
- CWE-644 — Improper Neutralization of HTTP Headers for Scripting Syntax: [https://cwe.mitre.org/data/definitions/644.html](https://cwe.mitre.org/data/definitions/644.html)

---

## Related
- [[HTTP-Host-Header-Attacks]] — the vulnerability class this tool triages for.
- [[Host-Header-Authentication-Bypass]] — spoofing the host to reach internal-only paths.
- [[Basic-Password-Reset-Poisoning]] — the classic exploitation branch once a reflection is confirmed.
- [[Routing-Based-SSRF]] — when the edge routes on the header instead of merely reflecting it.
- [[SSRF-via-Flawed-Request-Parsing]] — front-end/back-end disagreement over the authoritative host.
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — turning a reflection into a stored, shared attack.
- [[Burp-Suite]] — where every `hostinject` hit should be reproduced by hand.
- Header-Injections — the wider header-injection family this sits inside.
