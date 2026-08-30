# Get all urls

Collecting every URL a target has ever exposed — from live crawling, from web archives, and from JavaScript — is the step that turns a list of hostnames into an actual map of the application's attack surface.

> [!warning] Authorized use only
> The archive sources here are passive and touch third-party indexes rather than the target. The
> crawling and liveness-checking steps are not passive: they send real requests. Run those only
> against hosts inside an authorized scope, at a rate the program permits.

---

## Overview

You start with a list of live hosts (the output of subdomain enumeration plus HTTP probing) and you
need the URLs underneath them. Four sources, each finding things the others miss:

| Source | Tool | Finds |
| --- | --- | --- |
| Web archives | `gau`, `waybackurls` | Historic URLs — endpoints removed from the UI but often still live on the server |
| Live crawl | `katana` | Current URLs, including ones only reachable through JavaScript |
| JS references | `subjs`, `katana -jc` | Script URLs, which then yield more endpoints when mined |
| Content discovery | brute-forcing | Paths nobody ever linked to (a separate technique, not covered here) |

Archives are the highest-value and lowest-cost of these. Old URLs are disproportionately
interesting: a `/api/v1/` route that the current frontend no longer calls is very often still
routed, still unauthenticated, and no longer maintained.

The pipeline is: **collect → merge → filter → verify → split by purpose.**

The filtering step is where this becomes usable. Raw archive output for a large target is hundreds
of thousands of URLs, most of them images, fonts, and near-identical paginated variants of the same
page. Reducing that to a few thousand distinct, parameterised, live endpoints is most of the work.

---

## Collect

### Archives — gau

`gau` (getallurls, installed v2.2.4) queries the Wayback Machine, Common Crawl, AlienVault OTX, and
URLScan.

```bash
gau --version
```

```text
gau version: 2.2.4
```

```bash
cat armourinfosec.com-http-port.txt | gau --o armourinfosec.com-gau.txt
```

Flags, from the installed binary's help:

| Flag | Purpose |
| --- | --- |
| `--o` | Filename to write results to |
| `--subs` | Include subdomains of the target domain |
| `--providers` | Which providers to use (`wayback`, `commoncrawl`, `otx`, `urlscan`) |
| `--blacklist` | Extensions to skip |
| `--mc` / `--fc` | Match / filter by status code |
| `--mt` / `--ft` | Match / filter by MIME type |
| `--from` / `--to` | Date range, `YYYYMM` |
| `--fp` | Remove different parameters of the same endpoint |
| `--threads` | Workers to spawn (default 1) |
| `--json` | JSON output |
| `--retries`, `--timeout`, `--proxy` | HTTP client behaviour |

A real run, against public archive data only:

```bash
echo "tesla.com" | gau --threads 5 --subs | head -8
```

```text
https://microscope.energy.tesla.com/auth/login
https://shop.tesla.com/product/model-y-tow-package
https://shop.tesla.com/product/model-x_y-hanging-hitch-rack
https://www.tesla.com/support/autopilot
https://www.tesla.com/tesla-electric/backup-lease
https://tesla.com/findus/location/store/arlington
https://tesla.com/zh_tw/modely/design
https://tesla.com/zh_tw/event/financial-program
```

Note the first line: an authentication endpoint on a subdomain that a hostname list alone would
never have told you about. That is the argument for archives in one line of output.

> [!tip] `--threads 1` is the default and it is slow
> Raise it for large targets. The providers are third-party services, so keep it reasonable.

### Archives — waybackurls

`waybackurls` is the narrower, Wayback-only tool. It takes **domains**, not URLs, which is why the
pipeline pushes the host list through `unfurl format %d` first:

```bash
cat armourinfosec.com-http-port.txt | unfurl format %d | waybackurls -no-subs > armourinfosec.com-waybackurls.txt
```

| Flag | Purpose |
| --- | --- |
| `-no-subs` | Don't include subdomains of the target domain |
| `-dates` | Show date of fetch in the first column |
| `-get-versions` | List URLs for crawled versions of the input URL |

`-get-versions` is the one people miss: it gives you every archived *version* of a single URL, which
is how you diff a JavaScript bundle across time (see [[Analyzing-JavaScript-Files]]).

### Live crawl — katana

```bash
katana -list armourinfosec.com-http-port.txt -js-crawl -o armourinfosec.com-katana.txt
```

`-js-crawl` (`-jc`) parses endpoints out of JavaScript as it crawls, which is the difference between
mapping the visible site and mapping the application. Fuller flag treatment lives in katana and
[[Analyzing-JavaScript-Files]].

### JS references — subjs

```bash
cat armourinfosec.com-http-port.txt | subjs > armourinfosec.com-subjs.txt
```

| Flag | Purpose |
| --- | --- |
| `-i` | Input file containing URLs |
| `-c` | Concurrent workers (default 10) |
| `-t` | HTTP client timeout in seconds (default 15) |
| `-ua` | User-Agent to send |

---

## Merge and Filter

Everything above writes its own file. Merge and then reduce with uro, which collapses
near-duplicate URLs (same endpoint, different parameter values or pagination) and can filter by
extension.

```bash
uro -h
```

| Flag | Purpose |
| --- | --- |
| `-i` | File containing URLs |
| `-o` | Output file |
| `-w`, `--whitelist` | Keep only these extensions, plus extensionless URLs |
| `-b`, `--blacklist` | Remove these extensions |
| `-f`, `--filters` | Additional filters |

### Split by purpose

The merged set is not one list — it is two, and they go to different places.

**JavaScript files**, which feed [[Analyzing-JavaScript-Files]]:

```bash
cat armourinfosec.com-gau.txt armourinfosec.com-katana.txt armourinfosec.com-waybackurls.txt \
  | uro -w .js | grep '\.js$'

cat armourinfosec.com-gau.txt armourinfosec.com-katana.txt armourinfosec.com-waybackurls.txt \
  | uro -w .js | grep '\.js$' > armourinfosec.com-js-file-urls.txt

wget -i armourinfosec.com-js-file-urls.txt -P js-files
```

**Everything else worth testing**, with static assets stripped out:

```bash
# see what survives before committing to a file
cat armourinfosec.com-gau.txt armourinfosec.com-katana.txt armourinfosec.com-waybackurls.txt \
  | uro -b jpg,jpeg,gif,css,tif,tiff,png,ttf,woff,woff2,ico,pdf,svg,txt

# same, plus dropping .js (already handled above), written out
cat armourinfosec.com-gau.txt armourinfosec.com-katana.txt armourinfosec.com-waybackurls.txt \
  | uro -b jpg,jpeg,gif,css,tif,tiff,png,ttf,woff,woff2,ico,pdf,svg,txt,js \
        -o armourinfosec.com-url.txt
```

> [!note] Why `.js` is excluded from the second list, not discarded
> The JS URLs are not junk — they are the *most* valuable part of the collection. They are split
> off into their own file because they get a completely different treatment: downloaded and mined
> rather than requested and fuzzed.

Two more reductions worth keeping in the toolkit:

```bash
# only URLs that take parameters — the testable surface
grep '?' armourinfosec.com-url.txt | uro | anew armourinfosec.com-params.txt

# every distinct host seen anywhere in the collection, including third parties
cat armourinfosec.com-*.txt | unfurl -u domains | anew armourinfosec.com-all-hosts.txt
```

---

## Verify Liveness

Archive URLs are historic by definition; most are gone. `hakcheckurl` checks a list and prints the
status code alongside each URL.

```bash
hakcheckurl -h
```

| Flag | Purpose |
| --- | --- |
| `-t` | Threads (default 8) |
| `-timeout` | Per-request timeout in seconds (default 8) |
| `-retry` | Retries for failed requests (default 3) |
| `-retry-sleep` | Sleep between retries in seconds (default 1) |

Its output format is `STATUS URL`, one per line. Verified:

```bash
printf 'https://example.com\nhttps://example.com/nope-404-xyz\n' | hakcheckurl
```

```text
404 https://example.com/nope-404-xyz
200 https://example.com
```

A request that fails outright — DNS failure, connection refused, TLS error — is reported with the
pseudo-status `999`, followed by the error text and then the URL:

```text
999 Get "https://this-host-does-not-exist-9f3a2c.example/": dial tcp: lookup this-host-does-not-exist-9f3a2c.example: no such host https://this-host-does-not-exist-9f3a2c.example/
```

Which is exactly why the pipeline drops `^999` before cutting the second field:

```bash
cat armourinfosec.com-url.txt | hakcheckurl | grep -v "^999" | grep -v 404 | cut -f2 -d " "

cat armourinfosec.com-url.txt | hakcheckurl | grep -v "^999" | grep -v 404 | cut -f2 -d " " \
  > armourinfosec.com-hakcheckurl.txt
```

> [!warning] Straight quotes only
> An earlier version of this pipeline had `grep -v “404”` with typographic quotes, pasted in from a
> document. The shell treats those as literal characters, so the filter silently matches nothing and
> every 404 stays in your "live" list. If a filter appears to do nothing, check the quotes first.

`httpx` is the alternative when you want more than a status code — title, content length, and
technology fingerprint make triage much faster:

```bash
httpx -list armourinfosec.com-url.txt -mc 200,301,302,401,403 -sc -cl -title -td -o live.txt
```

Keeping 401 and 403 is deliberate: an endpoint that exists and refuses you is more interesting than
one that returns 200.

---

## Beautify Collected JavaScript

Downloading and beautifying the JS files in one pass. This script fetches each `.js` URL from a
list, reformats it, and writes it out.

> [!note] Requires `jsbeautifier`, which is not installed here
> `pip install jsbeautifier`. The original version of this script called an undefined
> `ERROR_PRINT()` helper in its exception handlers, so any I/O or network error raised a
> `NameError` instead of printing a message. That is fixed below, along with a missing `return`
> after the input-file read fails.

```python
#!/usr/bin/env python3
"""jsbeautify.py — download every .js URL in a file and write a beautified copy."""

import os
import sys

import requests
from jsbeautifier import beautify


def beautify_js_files(input_file: str, output_directory: str) -> None:
    try:
        with open(input_file, "r") as file:
            urls = file.read().splitlines()
    except IOError as e:
        print(f"[!] Could not read {input_file}: {e}", file=sys.stderr)
        return

    os.makedirs(output_directory, exist_ok=True)

    for url in urls:
        if not url.endswith(".js"):
            print(f"[-] Skipping non-JavaScript file: {url}")
            continue

        try:
            response = requests.get(url, timeout=20)
            if 400 <= response.status_code <= 599:
                print(f"[-] Not available ({response.status_code}): {url}")
                continue
            response.raise_for_status()
            js_content = response.text
        except requests.exceptions.RequestException as e:
            print(f"[!] Request failed for {url}: {e}", file=sys.stderr)
            continue

        beautified_code = beautify(js_content)
        output_file = os.path.join(
            output_directory, f"{url.split('/')[-1]}.beautified.js"
        )

        try:
            with open(output_file, "w") as file:
                file.write(beautified_code)
            print(f'[+] Beautified "{url}" -> "{output_file}"')
        except IOError as e:
            print(f"[!] Could not write {output_file}: {e}", file=sys.stderr)


if __name__ == "__main__":
    beautify_js_files(
        "/tmp/armour/urls/armourinfosec.com-js.txt",
        "/tmp/armour/js-files",
    )
```

> [!tip] Collisions on basename
> Naming output by `url.split('/')[-1]` means two hosts serving `main.js` overwrite each other.
> For a multi-host collection, prefix the filename with the host — `unfurl format %d` on the URL
> list gives you that.

---

## Where This Fits

```text
subdomain enumeration  ->  httpx / httprobe  ->  live host list
                                                      |
                                                      v
                                  gau + waybackurls + katana + subjs
                                                      |
                                                 uro (merge/filter)
                                                      |
                              +-----------------------+-----------------------+
                              |                                               |
                        *.js URL list                                 everything else
                              |                                               |
                  Analyzing-JavaScript-Files                      hakcheckurl / httpx
                              |                                               |
                     endpoints + secrets  ------------------->  parameterised, live endpoints
                                                                              |
                                                                    fuzzing / vuln testing
```

---

## Detection

What URL collection looks like to the target:

- **Archive queries are invisible to the target.** `gau` and `waybackurls` talk to the Wayback
  Machine, Common Crawl, OTX, and URLScan — not to the target's servers. Nothing appears in their
  logs at all. This is the quietest recon there is.
- **Liveness checking is very loud.** `hakcheckurl` and `httpx` replay hundreds or thousands of
  historic URLs, most of which 404. A burst of 404s for paths that have not existed for years, all
  from one source, is unmistakable in access logs.
- **Requests for long-dead endpoints** are the specific tell: no current link, no referrer, no
  preceding page load.
- **Crawl signatures** — default user-agents, requests in file order, no asset requests
  accompanying HTML.

Defenders should alert on 404 rate per source IP rather than raw request rate, and treat a spike in
requests to retired paths as active reconnaissance.

## Remediation

1. **Decommission endpoints properly.** Removing a route from the frontend is not removing it.
   Return 404/410 at the server, or delete the handler. Most archive-derived findings are endpoints
   that were only removed from the UI.
2. **Version and retire APIs deliberately.** `/api/v1/` left routed after `/api/v2/` ships is the
   classic finding — old versions are usually the ones missing the newer authorization checks.
3. **Enforce authorization on every route regardless of how it was reached.** An endpoint being
   unlinked is not access control.
4. **Do not leak internal or pre-release hosts in public content**, since anything that reaches a
   crawler reaches an archive and cannot be recalled.
5. **Rate-limit and alert on 404 floods** so replaying an archive is detected rather than absorbed.
6. **Run this collection against yourself.** `gau` your own domains and check what the internet
   remembers about your estate — that inventory usually contains surprises.

---

## References

- [gau (getallurls)](https://github.com/lc/gau)
- [waybackurls](https://github.com/tomnomnom/waybackurls)
- [katana](https://github.com/projectdiscovery/katana)
- [subjs](https://github.com/lc/subjs)
- [uro](https://github.com/s0md3v/uro)
- [unfurl](https://github.com/tomnomnom/unfurl) · [anew](https://github.com/tomnomnom/anew)
- [hakcheckurl](https://github.com/hakluke/hakcheckurl)
- [js-beautify](https://github.com/beautifier/js-beautify)

## Related

- getallurls-(gau) — the archive-query tool used for the first collection pass.
- waybackurls — Wayback-only collection, with per-version retrieval.
- katana — live crawler, including JavaScript endpoint parsing.
- uro — collapses and filters the merged URL list.
- unfurl — extracts domains or paths from collected URLs.
- anew — merges new results into a master list without duplicates.
- hakcheckurl — liveness check for archive-derived URLs.
- httprobe — the earlier probing step that produces the live host list.
- [[Analyzing-JavaScript-Files]] — mines the JS half of this collection.
- [[Web-Application-Endpoints]] — the endpoint inventory this feeds.
- [[Identify-Application-Entry-Points]] — turning collected URLs into testable entry points.
- [[Endpoint]] — endpoint concept reference.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.
