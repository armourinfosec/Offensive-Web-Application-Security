# Endpoint

An **endpoint** is any address the application will answer — a page, a form handler, an API route, a static file — and endpoint discovery is the step that turns "one URL" into the full list of things you are actually allowed to test.

> [!warning] Authorized use only
> Crawling and directory brute-forcing generate large volumes of traffic and touch paths the owner never linked publicly. Run the commands on this page only against systems you own or have written permission to test.

---

## Overview

[[Web-Application-Endpoints]] covers *what kinds* of endpoints exist (API, UI, static, auth, special-function). This note covers the practical question that follows: **how do you find them all?**

Three sources feed the endpoint list, and a thorough test uses all three:

| Source | Technique | Finds |
| --- | --- | --- |
| **Linked** | Crawling / spidering | Everything reachable by following `href`, `src`, `action` |
| **Referenced but unlinked** | JavaScript parsing, source maps, `robots.txt`, sitemaps | Routes the SPA calls but the HTML never links |
| **Unreferenced** | Wordlist brute force | Backups, admin panels, dev leftovers, `.git`, old versions |

A crawler alone systematically misses the third category — which is usually where the interesting findings are.

---

## Crawling with katana

`katana` is ProjectDiscovery's crawler and is the fastest way to get a baseline list.

```bash
katana -version
```

```text
[INF] Current version: v1.6.1
```

Baseline crawl — link-following only:

```bash
katana -u http://127.0.0.1:8123/ -silent
```

```text
http://127.0.0.1:8123/
http://127.0.0.1:8123/js/app.js
http://127.0.0.1:8123/search.php?q=test&lang=en
http://127.0.0.1:8123/profile.php?id=1
```

Now add `-jc` (parse endpoints out of JavaScript files) and raise the depth:

```bash
katana -u http://127.0.0.1:8123/ -jc -d 2 -silent
```

```text
http://127.0.0.1:8123/
http://127.0.0.1:8123/search.php
http://127.0.0.1:8123/search.php?q=test&lang=en
http://127.0.0.1:8123/login.php
http://127.0.0.1:8123/profile.php
http://127.0.0.1:8123/profile.php?id=1
http://127.0.0.1:8123/js/app.js
http://127.0.0.1:8123/api/v1/users?role=admin
```

Two endpoints appeared that the plain crawl missed: `/login.php` (a `<form action>` target, never an `<a href>`) and `/api/v1/users?role=admin` (a `fetch()` call inside `js/app.js`). This is the single highest-value flag on the tool — see [[Analyzing-JavaScript-Files]] for going deeper on JS.

Keep only URLs that actually carry a query string — the shortlist you hand to injection testing:

```bash
katana -u http://127.0.0.1:8123/ -jc -silent -f qurl
```

```text
http://127.0.0.1:8123/search.php?q=test&lang=en
http://127.0.0.1:8123/profile.php?id=1
http://127.0.0.1:8123/api/v1/users?role=admin
```

Filter to a file type, e.g. the recorded lab against a student-management app:

```bash
katana -u http://192.0.2.32/studentms/ -silent -em php
```

`-em php` is the built-in equivalent of the older `| grep '\.php$'` pipeline and is preferred, because it also keeps `.php` URLs that carry a query string.

### Key katana flags

All values below are from `katana -h` on v1.6.1.

| Flag | Meaning |
| --- | --- |
| `-u`, `-list` | Target URL or list to crawl |
| `-d`, `-depth` | Maximum crawl depth (default `3`) |
| `-jc`, `-js-crawl` | Parse and crawl endpoints found in JavaScript files |
| `-kf`, `-known-files` | Crawl `robots.txt` / `sitemap.xml` (`all,robotstxt,sitemapxml`); needs depth ≥ 3 |
| `-fx`, `-form-extraction` | Emit form, input, textarea and select elements in JSONL output |
| `-hl`, `-headless` / `-xhr` | Headless crawling for JS-rendered apps; record XHR URL and method |
| `-f`, `-field` | Display only one field: `url`, `qurl`, `path`, `dir`, `key`, `kv`, … |
| `-em` / `-ef` | Match / filter output by extension |
| `-H`, `-headers` | Custom header or cookie on every request — required for authenticated crawls |
| `-cs` / `-cos` | In-scope / out-of-scope URL regex |
| `-iqp`, `-ignore-query-params` | Collapse the same path with differing query values |
| `-proxy` / `-jsonl` | Route through Burp or ZAP; JSONL output for scripting |

> [!tip] Crawl through Burp
> `katana -u <target> -proxy http://127.0.0.1:8080` populates the Burp site map while you crawl, so everything katana touches becomes replayable in Repeater. See [[Target-Tab-in-Burp-Suite]].

---

## Content discovery (unreferenced endpoints)

Crawling cannot find what nothing links to. Wordlist brute force covers that gap.

### ffuf

```bash
ffuf -V
```

```text
ffuf version: 1.5.0-dev
```

Naive runs against a server that returns `200` for everything drown you in false positives. `-ac` (auto-calibration) learns the "not found" baseline first and filters it:

```bash
ffuf -u http://127.0.0.1:8123/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -e .php -ac -s
```

```text
admin.php
admin.php
login.php
profile.php
search.php
```

`admin.php` was never linked from anywhere in the application — only brute force found it.

| ffuf flag | Meaning |
| --- | --- |
| `-u` / `-w` / `-e` | Target URL with the `FUZZ` keyword / wordlist / extensions to append |
| `-ac` | Auto-calibrate filters against the target's baseline |
| `-mc` / `-fc` | Match / filter HTTP status codes |
| `-fs` / `-fw` / `-fl` | Filter by response size / words / lines |
| `-recursion`, `-recursion-depth` | Recurse into discovered directories |
| `-t` / `-rate` | Concurrent threads (default `40`) / requests-per-second cap |
| `-x` / `-s` | Proxy URL (HTTP or SOCKS5) / silent, pipeline-friendly output |

### dirsearch

```bash
dirsearch --version
```

```text
dirsearch v0.4.3
```

```bash
dirsearch -u http://192.0.2.32/studentms/admin/ \
  -w /usr/share/seclists/Discovery/Web-Content/Programming-Language-Specific/Common-PHP-Filenames.txt
```

Useful `dirsearch` options, from `dirsearch -h` on v0.4.3:

| Flag | Meaning |
| --- | --- |
| `-u` / `-l` / `--stdin` | Single URL / URL file / URLs from stdin |
| `-w` / `-e` | Comma-separated wordlists / extensions to substitute for `%EXT%` |
| `-f`, `--force-extensions` | Append extensions to *every* wordlist entry |
| `-r` / `-R` | Recurse into found directories / cap the recursion depth |
| `-i` / `--exclude-sizes` | Include status codes / exclude by response size |
| `-t` / `--raw` | Threads / replay a saved raw HTTP request (keeps auth headers) |

`--exclude-sizes` is the dirsearch answer to the same false-positive problem `-ac` solves in ffuf: measure the length of a known-bad path first, then exclude it.

Other tools in the vault's toolbox for this step: `gobuster`, `feroxbuster`, `wfuzz` — see Directory-Brute-Force.

---

## Wordlists

| Wordlist | Lines | Notes |
| --- | --- | --- |
| `/usr/share/seclists/Discovery/Web-Content/common.txt` | 4,749 | Fast first pass |
| `/usr/share/seclists/Discovery/Web-Content/quickhits.txt` | 2,565 | High-signal known-sensitive paths |
| `/usr/share/seclists/Discovery/Web-Content/raft-large-directories-lowercase.txt` | 56,162 | Deep directory sweep |
| `/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt` | 35,325 | Deep file sweep |
| `/usr/share/seclists/Discovery/Web-Content/Programming-Language-Specific/Common-PHP-Filenames.txt` | 5,163 | PHP targets — note the `Programming-Language-Specific/` subfolder |
| `/usr/share/seclists/Discovery/Web-Content/Programming-Language-Specific/CommonBackdoors-PHP.fuzz.txt` | 422 | Hunting web shells left by a previous compromise |

Externally hosted lists worth pulling in:

```bash
# Assetnote — wordlists derived from HTTP Archive crawl data
wget https://wordlists-cdn.assetnote.io/data/automated/httparchive_php_2023_05_28.txt

# leaky-paths — paths that commonly disclose secrets
wget https://raw.githubusercontent.com/ayoubfathi/leaky-paths/main/leaky-paths.txt

# OneListForAll (micro) — compact merged list, good default
wget https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallmicro.txt
```

The full Assetnote index lives at <https://wordlists.assetnote.io/> — the `httparchive_*` lists there are generated from real-world crawl frequency, so hit rate per request is much better than a generic list. Then point either tool at the downloaded copy:

```bash
dirsearch -u http://192.0.2.32/studentms/admin/ -w /opt/httparchive_php_2023_05_28.txt
```

---

## Where it fits

```text
scope  →  crawl (katana, Burp spider)
       →  JS / archive mining (Analyzing-JavaScript-Files, waybackurls)
       →  content discovery (ffuf, dirsearch)
       →  ENDPOINT LIST
       →  parameter discovery per endpoint  (see Parameter)
       →  entry-point inventory             (see Identify-Application-Entry-Points)
       →  vulnerability testing
```

Endpoint discovery is *not* a one-off. Every new endpoint you find can expose new links, new JS bundles, and new directories to recurse into — so loop back until the list stops growing.

---

## Security considerations

- **Rate limiting.** Brute force is thousands of requests per minute. Use `-rate` (ffuf) or `-t` (dirsearch) to stay inside the agreed limits and avoid a self-inflicted denial of service.
- **Destructive paths.** Wordlists contain entries such as `/delete`, `/logout`, `/reset`. Hitting them authenticated can log you out mid-test or destroy data — brute force unauthenticated first, then repeat with a session and a curated list.
- **Scope creep.** `-cs` / `-cos` in katana and careful `-u` targeting keep you off third-party hosts (CDNs, analytics, SSO providers) that are not in scope.
- **Log noise.** Everything here is loud and fully logged. If the engagement includes a detection-evasion objective, brute force is the wrong tool.

---

## Detection

To a defender, endpoint discovery is a single source IP producing hundreds of `404` responses per minute for paths that have never existed on the host (`.git/HEAD`, `.env`, `admin.php.bak`), often in alphabetical order — the signature of a wordlist walking top to bottom — under a default tool `User-Agent` that is trivially greppable in access logs.

Controls that matter: per-IP rate limiting at the edge, alerting on 404-rate anomalies, and — most importantly — making sure the unreferenced endpoints do not exist to be found (no backups in the web root, no `.git`, no dev panels on production).

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Every path returns `200` | Framework/dev server routes everything to a front controller | Use `ffuf -ac`, or `dirsearch --exclude-sizes=<size of a bogus path>` |
| Crawl returns only the seed URL | App renders routes client-side | Add `-jc`, or crawl headless with `-hl` |
| Crawl stops after a few URLs | Default depth or scope regex too tight | Raise `-d`, relax `-cs`, or add `-ns` |
| Authenticated pages missing | Crawler is anonymous | Pass the session cookie: `katana -H 'Cookie: PHPSESSID=…'` |
| `robots.txt` / `sitemap.xml` entries not crawled | Known-files parsing is off | `-kf all` and `-d 3` or greater |
| Results explode with near-identical URLs | Many IDs on the same route | `-iqp` or `-fsu` to collapse similar URLs |

---

## References

- katana — <https://github.com/projectdiscovery/katana>
- dirsearch — <https://github.com/maurosoria/dirsearch>
- ffuf — <https://github.com/ffuf/ffuf>
- SecLists — <https://github.com/danielmiessler/SecLists>
- Assetnote wordlists — <https://wordlists.assetnote.io/>
- leaky-paths — <https://github.com/ayoubfathi/leaky-paths>
- OneListForAll — <https://github.com/six2dez/OneListForAll>
- OWASP WSTG, WSTG-INFO-06: Identify Application Entry Points — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/06-Identify_Application_Entry_Points>

---

## Related

- [[Web-Application-Endpoints]] — what the different classes of endpoint are and why each matters.
- [[Identify-Application-Entry-Points]] — the WSTG methodology this discovery step feeds.
- [[Parameter]] — once you have an endpoint, find the parameters it accepts.
- Directory-Brute-Force — deeper coverage of wordlist-driven content discovery.
- [[Analyzing-JavaScript-Files]] — mining bundles and source maps for unlinked routes.
- [[Get-all-urls]] — pulling historical URLs from web archives.
- Finding-Endpoints-API-Fuzzing-Methodology — the API-specific version of this workflow.
- [[Target-Tab-in-Burp-Suite]] — recording the endpoint list in the Burp site map.
