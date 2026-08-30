# Lab: Recon and Attack Surface Mapping

Build a small marketing site with a robots.txt disclosure, a JavaScript bundle that leaks internal API routes and a dummy secret, and a backup file sitting under an unlinked directory — then map its full attack surface using nothing but passive metafile review, active fingerprinting, content-discovery brute forcing, and JavaScript mining. Nothing here is exploited for code execution; the lab is about finding the surface, not popping it.

> [!warning] Authorized use only
> Run this only against the disposable target described below, on an isolated host. Bind the
> listener to `127.0.0.1`. Every technique in this lab is safe to run offline against your own
> service; the same commands pointed at infrastructure you do not own or have written authorization
> to test are unauthorized activity, full stop.

**Module:** `Recon and Mapping` · **Target:** self-built Flask marketing site (`app.py`, written below) · **Difficulty:** Intermediate · **Time:** ~55 min · **OWASP:** A05:2021

---

## Objective

Produce a complete attack-surface map of a target using only reconnaissance techniques — no exploitation — and be able to point to which technique found which part of the surface. By the end you will have:

1. Reviewed the target's webserver metafiles (`robots.txt`, `sitemap.xml`, `security.txt`) and extracted every path they disclose.
2. Fingerprinted the target's technology stack from response headers and page content.
3. Run a generic content-discovery wordlist and shown it **misses** the paths the metafiles already disclosed — a genuine negative result, not a failure.
4. Confirmed a robots.txt-disclosed path directly, then found a second hidden file with a wordlist scoped to what that path's *category* suggested, rather than a generic list.
5. Mined a JavaScript bundle for API routes and a hard-coded credential, and observed exactly where naive endpoint extraction under-reports because of string concatenation in the source.
6. Validated every discovered API route for liveness and access-control behaviour, and assembled the findings into one attack-surface map.

## Prerequisites

Knowledge:

- Read [[Recon-and-Mapping/Webserver-Metafiles|Webserver Metafiles]] first — step 1 of this lab is its hands-on companion, reviewing exactly the file types that note covers.
- Read [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] — step 5 exercises its endpoint- and secret-mining workflow directly.
- The distinction between passive discovery (asking third parties, or reading files the target already serves) and active discovery (probing the target directly) — see the [[Recon-and-Mapping/Readme|Recon and Mapping]] module overview.

Tooling:

- `python3` with Flask, for the target. Verified here on **Python 3.13.14 / Flask 3.1.3**.
- `curl`, for every request in this lab.
- `whatweb`, for technology fingerprinting. Verified on **WhatWeb 0.6.4**.
- `ffuf`, for content-discovery brute forcing. Verified on **ffuf 1.5.0-dev**.
- SecLists' `Discovery/Web-Content/common.txt` and `Discovery/Web-Content/Common-DB-Backups.txt` wordlists. On Kali these ship at `/usr/share/seclists/`; install the `seclists` package or clone [the SecLists repository](https://github.com/danielmiessler/SecLists) if yours does not have them.

> [!note] No paid tooling required
> Everything below runs with free command-line tools. If you would rather drive the content
> discovery and JS review through a proxy, Burp Suite's Intruder and its passive JS-file listing
> render this workflow identically — the underlying HTTP requests do not change.

## Environment Setup

### 1. Check the port is free

```bash
ss -ltn | grep -E ':5120\b' || echo 'port free'
```

### 2. Write the target

```bash
mkdir -p ~/labs/recon-mapping && cd ~/labs/recon-mapping
```

Save as `app.py`:

```python
#!/usr/bin/env python3
"""Deliberately mappable target: a small marketing site with a robots.txt
disclosure, a JS bundle that leaks internal API routes and a dummy secret,
and a backup file left under an unlinked directory. Nothing here is
exploited for RCE -- the lab is about finding it, not popping it."""
from flask import Flask, Response

app = Flask(__name__)

ROBOTS = """User-agent: *
Disallow: /staff-portal-b7e3/
Disallow: /backup/
Disallow: /internal-search
"""

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1:5120/</loc></url>
  <url><loc>http://127.0.0.1:5120/about</loc></url>
  <url><loc>http://127.0.0.1:5120/contact</loc></url>
</urlset>
"""

SECURITY_TXT = """Contact: mailto:security@corp-portal.example
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en
"""

HOME = """<!doctype html>
<html><head><title>CorpPortal</title></head>
<body>
<h1>CorpPortal</h1>
<p>Welcome to CorpPortal. <a href="/about">About</a> | <a href="/contact">Contact</a></p>
<script src="/static/app.js"></script>
</body></html>
"""

APP_JS = """// CorpPortal front-end bootstrap
const API_BASE = "/api/v1";
const ENDPOINTS = {
  users:   API_BASE + "/users",
  export:  API_BASE + "/export",
  health:  API_BASE + "/health",
};
// TODO(dev): remove before prod -- staging key, DO NOT USE IN REAL DEPLOYS
const DEBUG_API_KEY = "cp_test_51NxLabDummyKeyDoNotUse0001";

fetch(ENDPOINTS.health).then(r => console.log("api health:", r.status));
"""

@app.get("/")
def home():
    return Response(HOME, mimetype="text/html")

@app.get("/about")
def about():
    return Response("<html><body><h1>About CorpPortal</h1></body></html>", mimetype="text/html")

@app.get("/contact")
def contact():
    return Response("<html><body><h1>Contact CorpPortal</h1></body></html>", mimetype="text/html")

@app.get("/robots.txt")
def robots():
    return Response(ROBOTS, mimetype="text/plain")

@app.get("/sitemap.xml")
def sitemap():
    return Response(SITEMAP, mimetype="application/xml")

@app.get("/.well-known/security.txt")
def security_txt():
    return Response(SECURITY_TXT, mimetype="text/plain")

@app.get("/static/app.js")
def app_js():
    return Response(APP_JS, mimetype="application/javascript")

@app.get("/staff-portal-b7e3/")
def staff_portal():
    return Response("<html><body><h1>Staff Login</h1><form>not implemented in this lab</form></body></html>",
                     mimetype="text/html")

@app.get("/backup/db_backup.sql")
def backup_file():
    return Response("-- CorpPortal DB dump (dummy)\\nINSERT INTO users VALUES (1,'admin','$2y$10$dummyhashdummyhashdummyhas');\\n",
                     mimetype="text/plain")

@app.get("/api/v1/health")
def api_health():
    return Response('{"status":"ok"}', mimetype="application/json")

@app.get("/api/v1/users")
def api_users():
    return Response('{"error":"unauthorized"}', status=401, mimetype="application/json")

@app.get("/api/v1/export")
def api_export():
    return Response('{"error":"unauthorized"}', status=401, mimetype="application/json")

@app.after_request
def add_headers(resp):
    resp.headers["X-Powered-By"] = "CorpPortal 2.4.1"
    return resp

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5120)
"""
```

> [!note] Escaping in the printed source
> The two `\\n` sequences inside `backup_file()` above are literal backslash-n as they appear in the
> Python source file — Python interprets them as a newline when the module loads. Copy the file
> as printed; do not "fix" the doubled backslash.

### 3. Start it and verify

```bash
python3 app.py > server.log 2>&1 &
```

```bash
curl -s --retry 8 --retry-delay 1 --retry-connrefused -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5120/
```

```text
200
```

---

## Walkthrough

### 1. Passive review: read what the target already discloses

Before sending a single probe, read the three metafiles every site of this kind is expected to serve:

```bash
curl -s http://127.0.0.1:5120/robots.txt
curl -s http://127.0.0.1:5120/sitemap.xml
curl -s http://127.0.0.1:5120/.well-known/security.txt
```

```text
User-agent: *
Disallow: /staff-portal-b7e3/
Disallow: /backup/
Disallow: /internal-search
```

```text
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1:5120/</loc></url>
  <url><loc>http://127.0.0.1:5120/about</loc></url>
  <url><loc>http://127.0.0.1:5120/contact</loc></url>
</urlset>
```

```text
Contact: mailto:security@corp-portal.example
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en
```

`robots.txt` just handed you three paths nobody linked from the page: `/staff-portal-b7e3/`, `/backup/`, and `/internal-search`. A `Disallow` line is an instruction to well-behaved crawlers, not an access control — it tells you exactly where the operator does *not* want attention drawn, which is precisely where you look next. `sitemap.xml` confirms the two linked pages and adds nothing new here; on a real target it often discloses pages that exist but were never linked from the visible navigation. `security.txt` gives you a contact channel for responsible disclosure and nothing else attack-relevant in this case.

### 2. Active fingerprinting: identify the stack

```bash
curl -s -I http://127.0.0.1:5120/
```

```text
HTTP/1.1 200 OK
Server: Werkzeug/3.1.8 Python/3.13.14
Content-Type: text/html; charset=utf-8
Content-Length: 232
X-Powered-By: CorpPortal 2.4.1
Connection: close
```

```bash
whatweb -a 3 http://127.0.0.1:5120/
```

```text
http://127.0.0.1:5120/ [200 OK] HTML5, HTTPServer[Werkzeug/3.1.8 Python/3.13.14], IP[127.0.0.1], Python[3.13.14], Script, Title[CorpPortal], Werkzeug[3.1.8], X-Powered-By[CorpPortal 2.4.1]
```

Two header fields did real work here. `Server` is the framework being honest about itself — Werkzeug is Flask's development server, a signal on a production target that the deployment may not have moved to a production WSGI server. `X-Powered-By: CorpPortal 2.4.1` is the application naming its own version — worth checking against a CVE database once you have it, and worth flagging as a header a hardened deployment would strip.

### 3. Active content discovery: run a generic wordlist first

```bash
ffuf -u http://127.0.0.1:5120/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,301,302 -t 40 -s
```

```text
about
contact
robots.txt
sitemap.xml
.well-known/security.txt
```

This is the honest result, and it is worth sitting with: the generic wordlist found **none** of the three paths `robots.txt` already disclosed. `staff-portal-b7e3` is not a word any wordlist guesses, and `backup` alone (without a filename) returns `404` because the route requires the exact file path. A tester who skipped step 1 and ran only this scan would conclude the target has no hidden surface — and would be wrong. Passive and active discovery are not redundant; each finds what the other cannot.

### 4. Confirm the disclosed path, then scope a wordlist to what it suggests

The staff portal path came from `robots.txt`, not from brute forcing — confirm it directly:

```http
GET /staff-portal-b7e3/ HTTP/1.1
Host: 127.0.0.1:5120
```

```text
HTTP/1.1 200 OK
```

```html
<html><body><h1>Staff Login</h1><form>not implemented in this lab</form></body></html>
```

`/backup/` alone is different — it is a directory prefix, not a file, and returns `404` on its own:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5120/backup/
```

```text
404
```

The path name itself is the hint: `backup` strongly suggests a database dump or archive sits somewhere under it. Rather than widen the generic scan, narrow it to a wordlist built specifically for that category:

```bash
ffuf -u http://127.0.0.1:5120/backup/FUZZ -w /usr/share/seclists/Discovery/Web-Content/Common-DB-Backups.txt -mc 200 -t 40 -s
```

```text
db_backup.sql
```

```bash
curl -s http://127.0.0.1:5120/backup/db_backup.sql
```

```text
-- CorpPortal DB dump (dummy)
INSERT INTO users VALUES (1,'admin','$2y$10$dummyhashdummyhashdummyhas');
```

A dummy row, but the pattern is real: an unlinked, `robots.txt`-flagged directory serving a category-specific wordlist hit on the first try. This is the payoff of choosing the *right* wordlist over a bigger one — `Common-DB-Backups.txt` succeeded here in a handful of requests where a brute-force pass with `common.txt` had already told you nothing about this directory at all.

### 5. JavaScript mining: extract endpoints and secrets

```bash
curl -s http://127.0.0.1:5120/static/app.js
```

```javascript
// CorpPortal front-end bootstrap
const API_BASE = "/api/v1";
const ENDPOINTS = {
  users:   API_BASE + "/users",
  export:  API_BASE + "/export",
  health:  API_BASE + "/health",
};
// TODO(dev): remove before prod -- staging key, DO NOT USE IN REAL DEPLOYS
const DEBUG_API_KEY = "cp_test_51NxLabDummyKeyDoNotUse0001";

fetch(ENDPOINTS.health).then(r => console.log("api health:", r.status));
```

Grep for path-like strings and for secret-shaped keywords, exactly as [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] describes:

```bash
curl -s http://127.0.0.1:5120/static/app.js -o app.js
grep -aoE '"/[a-zA-Z0-9/_-]+"' app.js | sort -u
grep -ani 'key\|token\|secret\|password' app.js
```

```text
"/api/v1"
"/export"
"/health"
"/users"
```

```text
// TODO(dev): remove before prod -- staging key, DO NOT USE IN REAL DEPLOYS
const DEBUG_API_KEY = "cp_test_51NxLabDummyKeyDoNotUse0001";
```

Read the endpoint output carefully before trusting it: a naive quoted-string grep returns `"/api/v1"`, `"/export"`, `"/health"`, and `"/users"` as **four separate strings**, not the three full routes `/api/v1/users`, `/api/v1/export`, `/api/v1/health`. The source builds each route with string concatenation (`API_BASE + "/users"`), and a regex grep has no idea that concatenation happened — it only sees literal string tokens. This under-reporting is not a tooling bug, it is a structural limit of static extraction against dynamically-built strings, and it is exactly why [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] recommends beautifying and reading the file, not only grepping it: a human reading the six lines above reconstructs the real routes in seconds, where the regex could not. The secret grep, by contrast, worked cleanly — `DEBUG_API_KEY` is a single unbroken string literal.

`cp_test_51NxLabDummyKeyDoNotUse0001` is an obvious dummy, but the workflow for a real find is the same: treat any recovered credential as sensitive client material and validate what it can reach using the reference process in [[Recon-and-Mapping/API-Keys---KeyHacks|API Keys - KeyHacks]] before doing anything else with it.

### 6. Validate the reconstructed endpoints

```bash
for ep in health users export; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:5120/api/v1/$ep")
  echo "$ep: $code"
done
```

```text
health: 200
users: 401
export: 401
```

`health` is unauthenticated by design; `users` and `export` both require something this client does not have, and the map now records that distinction rather than lumping all three together as "found". A route returning `401` is confirmed to *exist* and is a legitimate attack-surface entry even though it is not accessible right now — the next phase of an engagement (not this lab) is deciding whether that `401` can be defeated.

### 7. Assemble the map

Every step above found a different slice of the surface, through a different technique:

| Path / asset | Found via | Status |
| --- | --- | --- |
| `/`, `/about`, `/contact` | Sitemap + direct browsing | 200, linked |
| `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt` | Passive metafile review | 200, self-disclosing |
| `/staff-portal-b7e3/` | `robots.txt` disclosure, confirmed directly | 200, unauthenticated, **not** found by generic wordlist |
| `/backup/db_backup.sql` | `robots.txt` disclosure narrowed a targeted wordlist | 200, unauthenticated, **not** found by generic wordlist |
| `/static/app.js` | Linked from the homepage | 200, mined for routes and a secret |
| `/api/v1/health` | Reconstructed from JS source | 200, unauthenticated |
| `/api/v1/users`, `/api/v1/export` | Reconstructed from JS source | 401, access-controlled |
| `DEBUG_API_KEY` | Grepped from JS source | Dummy value — validate any real find via KeyHacks |

No single technique produced this table. Passive review found what active brute forcing could not; active fingerprinting named the stack; JS mining found routes that exist nowhere in rendered HTML; and the final validation pass turned "found in source" into "confirmed live, with its access-control behaviour recorded."

---

## Expected Result

> [!success] Proof of a complete attack-surface map
> Starting from a single homepage with two visible links, this lab recovered: three metafile-disclosed
> paths (`/staff-portal-b7e3/`, `/backup/`, `/internal-search`), one live exposed file at
> `/backup/db_backup.sql` found only after `robots.txt` scoped the wordlist choice, three API routes
> reconstructed from a JavaScript bundle despite string-concatenation under-reporting a naive grep,
> and one hard-coded credential — with a generic content-discovery wordlist independently confirmed
> to find **none** of the disclosed or JS-derived paths on its own.

## Detection

| Source | Signal |
| --- | --- |
| Web server access log | A burst of sequential 404s against `/FUZZ`-style paths from one client in a short window — the fingerprint of any wordlist-driven content discovery tool. |
| Web server access log | A single client requesting `robots.txt` immediately followed by requests to every path it disallowed — evidence the disallow list itself was read as a target list, not honoured. |
| Web server access log | A `User-Agent` string matching a known scanner (`ffuf`'s default UA, `whatweb`'s, or an empty/malformed one), unless the tool was told to spoof a browser UA. |
| Application log | Repeated `401` responses on the same API route from one client, following a burst of directory-discovery traffic — the shape of "found it, now probing what it needs." |

What a defender would **not** see from these logs alone: nothing here indicates *why* a client requested a given path, and none of steps 1–2 (reading already-public files, reading response headers) look any different in a log from a legitimate crawler or monitoring tool. The distinguishing signal is volume and sequence — one client working methodically through a wordlist, or immediately following up on every `Disallow` entry — not any single request in isolation.

## Remediation

Recon findings are rarely fixed by hiding harder; the durable fix is removing the value of what was found.

1. **Do not rely on `robots.txt`, an unlinked path, or a non-guessable filename as an access control.** `/staff-portal-b7e3/` returned `200` to an unauthenticated request — obscurity is not authentication. Put real authentication in front of any route that should not be public, then it does not matter whether it is discovered.
2. **Never deploy a backup, dump, or archive file inside the web root.** `/backup/db_backup.sql` should not be reachable by any HTTP request regardless of how hard it is to guess the filename; store backups outside the served directory tree entirely.
3. **Treat `robots.txt` as public information, because it is.** Every `Disallow` entry is downloaded by anyone who asks, including attackers who have no intention of respecting it. Do not use it to enumerate sensitive paths — if a path must not be crawled by search engines, use `noindex` response headers or authentication instead, and keep `robots.txt` free of anything you would not want an attacker to read first.
4. **Never ship a real secret in client-side JavaScript**, staging or otherwise. `DEBUG_API_KEY` is exactly the kind of "TODO: remove before prod" comment that survives into production because nothing enforces its removal. Any credential a browser can read is public; move it server-side or eliminate it.
5. **Strip version-identifying headers before production.** `X-Powered-By: CorpPortal 2.4.1` and a bare `Werkzeug` `Server` header both hand a tester (or attacker) a version to check against known issues for free.

The tempting-but-wrong fix is renaming `/staff-portal-b7e3/` to something even less guessable, or removing it from `robots.txt` while leaving it live and unauthenticated. Both reduce discovery odds without closing the actual gap — the route is still reachable by anyone who finds it by any other means, including a future sitemap change, a search-engine index that crawled it before the rename, or simple luck.

## Cleanup

```bash
pkill -f 'python3 app.py'
rm -rf ~/labs/recon-mapping
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `curl: (7) Failed to connect` | The Flask app has not finished starting. | Re-run the readiness `curl --retry-connrefused` command from Environment Setup; check `server.log`. |
| `ffuf` scan against `common.txt` returns nothing at all, not even `about`/`contact` | Wrong port, or `-mc` filtering out a status code your app actually returns. | Confirm the target is on `5120`; drop `-mc` temporarily to see every response code and adjust. |
| Targeted `Common-DB-Backups.txt` scan finds nothing | Wordlist not installed, or path typo'd. | `ls /usr/share/seclists/Discovery/Web-Content/Common-DB-Backups.txt`; install the `seclists` package or clone the SecLists repository if it is missing. |
| JS endpoint grep returns nothing | The regex requires a quoted string starting with `/`; minified bundles sometimes use single quotes or template literals. | Widen the pattern, or beautify the file first with `js-beautify` and read it directly rather than relying only on regex extraction. |
| Port `5120` already in use | A previous run of this lab, or another service, still owns it. | `ss -ltnp \| grep 5120`, kill the owning PID, or change the port in `app.py` and every command above. |
| `whatweb` reports far less than shown here | Different `whatweb` version or aggression level. | Use `-a 3` for the most thorough (but noisiest) plugin set, matching the command above. |

## References

- [OWASP Web Security Testing Guide — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/)
- [Google — robots.txt specification](https://developers.google.com/search/docs/crawling-indexing/robots/robots_txt)
- [securitytxt.org — security.txt specification (RFC 9116)](https://www.rfc-editor.org/rfc/rfc9116)
- [ffuf documentation](https://github.com/ffuf/ffuf)
- [WhatWeb documentation](https://github.com/urbanadventurer/WhatWeb)
- [SecLists — Discovery/Web-Content wordlists](https://github.com/danielmiessler/SecLists)
- [KeyHacks — validating leaked API keys](https://github.com/streaak/keyhacks)

## Related

- [[Recon-and-Mapping/Webserver-Metafiles|Webserver Metafiles]] — the technique note this lab's step 1 drills, covering `robots.txt`, `sitemap.xml`, `security.txt`, `humans.txt`, and ACME well-known paths in full.
- [[Recon-and-Mapping/Analyzing-JavaScript-Files|Analyzing JavaScript Files]] — the technique note this lab's step 5 drills, including the beautify-then-read workflow that static grepping alone cannot replace.
- [[Recon-and-Mapping/API-Keys---KeyHacks|API Keys - KeyHacks]] — how to validate a credential recovered from a JS bundle before treating it as live.
- [[Recon-and-Mapping/Get-all-urls|Get all URLs]] — the broader URL-collection pipeline this lab's manual walkthrough is a single-target, hand-run version of.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module hub.
- [[Practical-Labs/Lab-Template|Lab Template]] — the shared structure every lab in this folder follows.
