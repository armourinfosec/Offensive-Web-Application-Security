# Logger++ Filter with Python

This note builds a small Python program, `filter-urls.py`, that reads a Logger++ JSON export and splits it into per-extension, per-keyword, and per-status-range URL lists — turning a browsing session into a set of targeting files you can feed straight into the rest of the course.

> [!warning] Authorized use only
> The export this script consumes is real captured traffic from a real application, and the lists it produces are targeting data. Run this only against systems you own or have explicit written authorisation to test.

---

## Overview

[[Logger++-Filter]] covers filtering inside the Burp GUI, and [[Logger++-Filter-with-jq-(JSON)]] covers ad-hoc shell pipelines over the exported JSON. Both are excellent for exploration and poor for repetition: a jq one-liner is fine the first time and tedious the fortieth, and neither leaves you with a reproducible artefact.

A script fixes three things at once:

1. **One pass, many outputs.** A jq pipeline re-reads the file for every question you ask. A script walks the export once and answers all the questions simultaneously.
2. **Reproducibility.** `filter-urls.py -j capture.json -o day2/` run on two different days produces two directories you can `diff`. That is evidence, not recollection.
3. **Set logic.** Removing static assets from the status buckets, or deduplicating URLs across categories, is awkward in a shell pipeline and trivial with Python sets.

The three things it classifies are the three things you actually want out of a capture:

| Output family | Question it answers | What you do with it |
| --- | --- | --- |
| `url-list<ext>.txt` | Which URLs are static assets? | Discard them — or check `.js`/`.json`/`.map` for endpoints and secrets. |
| `keyword-<kw>.txt` | Which responses leaked an interesting string? | Follow up manually: API keys, admin references, SQL error text. |
| `status-<range>.txt` | How did the server answer? | `4xx` shows access-controlled paths; `5xx` shows unhandled input; `3xx` shows redirect chains. |

---

## Input Format

Logger++ exports a JSON **array**; each element is one logged exchange with a `Request` and a `Response` object. A single element looks like this:

```json
{
  "Request": {
    "URL": "https://target.example/api/v1/users?id=3",
    "Host": "https://target.example",
    "Path": "/api/v1/users",
    "Method": "GET",
    "HasGetParam": true,
    "HasPostParam": false
  },
  "Response": {
    "Status": 200,
    "Reflections": 1,
    "Body": "{\"apiKey\":\"...\"}"
  }
}
```

> [!note] Confirm the field names against your own export
> Which keys are present depends on the Logger++ columns you have enabled and on the extension version. Before running anything, check:
>
> ```bash
> jq '.[0] | keys' LoggerPlusPlus.json
> jq '.[0].Request | keys' LoggerPlusPlus.json
> ```
>
> The script below reads `Request.URL`, `Response.Status`, and `Response.Body`. If those names differ in your export, change the three lookups and nothing else.

---

## The Classification Rules

Before the code, the grammar the script implements — three independent classifiers plus one subtraction rule:

- **Extension match.** A URL belongs to an extension bucket when its path (query string stripped) ends with that extension. Stripping the query matters: `/js/app.js?v=3` is a JavaScript file, and a naive `endswith(".js")` misses it.
- **Keyword match.** A URL is recorded under a keyword when that keyword appears anywhere in the response body. This is a substring match, deliberately: `api_key`, `apiKey`, and `X-Api-Key` should all be findable by adjusting the keyword list rather than the code.
- **Status bucket.** Every record with an integer `Status` between 100 and 599 lands in exactly one of five buckets, computed as `status // 100`.
- **Static subtraction.** A URL already claimed by an extension bucket is *not* also written to a status bucket. Without this rule the `200-299` list is 90% images and fonts and is useless as a target list. This is the one piece of set logic the whole script exists for.
- **Empty lists are not written.** A directory of forty zero-byte files hides the three that matter.

---

## The Script

```python
#!/usr/bin/env python3
"""Split a Logger++ JSON export into per-extension, per-keyword and per-status URL lists."""
import argparse
import json
import os
from pathlib import Path

EXTENSIONS = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".css", ".svg",
              ".woff", ".woff2", ".ttf", ".otf", ".eot", ".js", ".json",
              ".xml", ".pdf"]

KEYWORDS = ["api_key", "apiKey", "admin", "authorization", "bearer",
            "client_secret", "database", "password", "secret", "session_id",
            "sql", "token"]

STATUS_BUCKETS = ["100-199", "200-299", "300-399", "400-499", "500-599"]


def bucket_for(status):
    if not isinstance(status, int) or not 100 <= status <= 599:
        return None
    return STATUS_BUCKETS[status // 100 - 1]


def write_set(path, urls):
    if not urls:
        return
    with open(path, "w") as fh:
        for url in sorted(urls):
            fh.write(url + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Filter URLs out of a Logger++ JSON export")
    parser.add_argument("-j", "--json-file", default="LoggerPlusPlus.json",
                        help="Logger++ JSON export (default: LoggerPlusPlus.json)")
    parser.add_argument("-o", "--output-dir", default="filter-urls-output",
                        help="Directory for the generated lists")
    args = parser.parse_args()

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    with open(args.json_file) as fh:
        data = json.load(fh)

    ext_sets = {ext: set() for ext in EXTENSIONS}
    keyword_sets = {kw: set() for kw in KEYWORDS}
    status_sets = {bucket: set() for bucket in STATUS_BUCKETS}

    for item in data:
        request = item.get("Request") or {}
        response = item.get("Response") or {}
        url = request.get("URL")
        if not url:
            continue

        is_static = False
        for ext in EXTENSIONS:
            if url.split("?", 1)[0].endswith(ext):
                ext_sets[ext].add(url)
                is_static = True

        body = response.get("Body") or ""
        for kw in KEYWORDS:
            if kw in body:
                keyword_sets[kw].add(url)

        bucket = bucket_for(response.get("Status"))
        if bucket and not is_static:
            status_sets[bucket].add(url)

    for ext, urls in ext_sets.items():
        write_set(out / f"url-list{ext}.txt", urls)
    for kw, urls in keyword_sets.items():
        write_set(out / f"keyword-{kw}.txt", urls)
    for bucket, urls in status_sets.items():
        write_set(out / f"status-{bucket}.txt", urls)

    print(f"[+] wrote {len(os.listdir(out))} list(s) to {out}/")


if __name__ == "__main__":
    main()
```

Points worth noting in the code:

- `item.get("Request") or {}` survives a record with a missing or `null` `Request` — which happens for dropped and in-flight requests. A bare `item["Request"]` raises `KeyError` and kills the run on the last line of a 40,000-record file.
- `sets`, not lists: a browsing session hits the same asset dozens of times, and you want each URL once.
- `sorted(urls)` on write makes two runs diffable.
- `bucket_for` uses integer division rather than a five-branch `if/elif` chain, so adding a bucket does not mean editing five comparisons.

---

## Running It

Install once, then it is on `$PATH`:

```bash
chmod +x filter-urls.py
sudo cp -v filter-urls.py /usr/local/bin/
ls -lh /usr/local/bin/filter-urls.py
```

Check the interface:

```bash
filter-urls.py -h
```

```text
usage: filter-urls.py [-h] [-j JSON_FILE] [-o OUTPUT_DIR]

Filter URLs out of a Logger++ JSON export

options:
  -h, --help            show this help message and exit
  -j, --json-file JSON_FILE
                        Logger++ JSON export (default: LoggerPlusPlus.json)
  -o, --output-dir OUTPUT_DIR
                        Directory for the generated lists
```

Run it against an export:

```bash
filter-urls.py -j ~/Documents/LoggerPlusPlus.json -o /tmp/capture-day1
```

```text
[+] wrote 6 list(s) to /tmp/capture-day1/
```

Inspect the result:

```bash
ls -1 /tmp/capture-day1
```

```text
keyword-admin.txt
keyword-apiKey.txt
status-200-299.txt
status-300-399.txt
status-400-499.txt
url-list.png.txt
```

```bash
cat /tmp/capture-day1/status-400-499.txt
```

```text
https://target.example/admin/panel
```

> [!tip] Diff two captures
> Run the script over yesterday's and today's exports into two directories, then `diff -r day1/ day2/`. New endpoints, newly-appearing `5xx` responses, and newly-leaked keywords all fall out of that diff — this is how you spot what changed after a deploy.

---

## Key Options

| Option | Long form | Default | Purpose |
| --- | --- | --- | --- |
| `-j` | `--json-file` | `LoggerPlusPlus.json` | Path to the Logger++ JSON export to process. |
| `-o` | `--output-dir` | `filter-urls-output` | Directory to create and write the lists into; created if absent. |
| `-h` | `--help` | — | Print the usage text shown above. |

The two lists that shape behaviour are constants at the top of the file rather than flags — edit `EXTENSIONS` and `KEYWORDS` per engagement.

---

## Variations

### Minimal version — one extension at a time

The simplest possible form, useful when you want to understand the data model before adding structure:

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

for item in data:
    url = item["Request"]["URL"]
    if url.endswith(".png"):
        print(url)
```

### Loop over an extension list

Removes the copy-paste of one block per extension:

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

extensions = [".png", ".jpg", ".css", ".js"]

for ext in extensions:
    with open("url-list" + ext + ".txt", "w") as file:
        for item in data:
            url = item["Request"]["URL"]
            if url.endswith(ext):
                file.write(url + "\n")
```

This still reads the list once per extension. Collecting into a dict of sets in a single pass is both faster and deduplicating:

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

extensions = [".png", ".jpg", ".css", ".js"]
url_sets = {ext: set() for ext in extensions}

for item in data:
    url = item["Request"]["URL"]
    for ext in extensions:
        if url.endswith(ext):
            url_sets[ext].add(url)

for ext, url_set in url_sets.items():
    with open("url-list" + ext + ".txt", "w") as file:
        for url in url_set:
            file.write(url + "\n")
```

### Status-code bucketing

The explicit form of what `bucket_for()` compresses — worth reading once so the integer-division version is obviously equivalent:

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

urls_100_199 = set()
urls_200_299 = set()
urls_300_399 = set()
urls_400_499 = set()
urls_500_599 = set()

for item in data:
    url = item["Request"]["URL"]
    status = item["Response"]["Status"]
    if 100 <= status <= 199:
        urls_100_199.add(url)
    elif 200 <= status <= 299:
        urls_200_299.add(url)
    elif 300 <= status <= 399:
        urls_300_399.add(url)
    elif 400 <= status <= 499:
        urls_400_499.add(url)
    elif 500 <= status <= 599:
        urls_500_599.add(url)

for name, url_set in [("urls_100_199", urls_100_199),
                      ("urls_200_299", urls_200_299),
                      ("urls_300_399", urls_300_399),
                      ("urls_400_499", urls_400_499),
                      ("urls_500_599", urls_500_599)]:
    with open(name + ".txt", "w") as file:
        for url in url_set:
            file.write(url + "\n")
```

### Keyword search across response bodies

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

keywords = ["apiKey", "admin", "db", "sql"]
keywords_sets = {key: set() for key in keywords}

for item in data:
    url = item["Request"]["URL"]
    body = item["Response"]["Body"]
    for keyword in keywords:
        if keyword in body:
            keywords_sets[keyword].add(url)

for keyword, urls in keywords_sets.items():
    with open("keywords_" + keyword + ".txt", "w") as file:
        for url in urls:
            file.write(url + "\n")
```

### pandas variant

If pandas is already in your environment, `read_json` loads the array directly into a DataFrame and the nested objects stay as dicts in each cell:

```python
import pandas as pd

df = pd.read_json("LoggerPlusPlus.json")
df["URL"] = df["Request"].apply(lambda x: x["URL"])
df["Status"] = df["Response"].apply(lambda x: x["Status"])

extensions = [".png", ".jpg", ".css", ".js"]

for ext in extensions:
    url_set = set(df[df["URL"].str.endswith(ext)]["URL"])
    if not url_set:
        continue
    with open("url-list" + ext + ".txt", "w") as file:
        for url in sorted(url_set):
            file.write(url + "\n")

# a status histogram in one line
print(df["Status"].value_counts().sort_index())
```

> [!note] pandas is optional and not always a win
> `pd.read_json` loads the entire export into memory, including every response body — on a multi-hundred-megabyte capture that is far heavier than the plain `json` + `set` version above. Use pandas when you want grouping and histograms, not when you just want lists. Verify it is available with `python3 -c "import pandas; print(pandas.__version__)"` before relying on it.

### Extension-in-path as well as extension-at-end

Some routes carry an extension in the middle of the path (`/assets/app.js/v2`, `/download.pdf?inline=1`). Collect those separately, then subtract the exact-suffix matches so a URL is never in both lists:

```python
import json

with open("LoggerPlusPlus.json") as file:
    data = json.load(file)

extensions = [".png", ".jpg", ".gif", ".ico", ".css", ".svg",
              ".woff", ".woff2", ".js", ".json"]

exact = {ext: set() for ext in extensions}
contains = {ext: set() for ext in extensions}

for item in data:
    url = item["Request"]["URL"]
    for ext in extensions:
        if url.split("?", 1)[0].endswith(ext):
            exact[ext].add(url)
        elif ext in url:
            contains[ext].add(url)

for ext in extensions:
    contains[ext] -= exact[ext]
```

---

## Where It Fits

1. **Capture** — browse through the Burp proxy with Logger++ recording ([[Proxy]], [[Burp-Suite-Extensions]]).
2. **Narrow interactively** — [[Logger++-Filter]] in the GUI while you are still browsing.
3. **Export** — save the log as JSON.
4. **Explore ad hoc** — [[Logger++-Filter-with-jq-(JSON)]] for questions you will ask once.
5. **Process repeatably (this note)** — `filter-urls.py` for the questions you ask every engagement, producing diffable directories.
6. **Act on the lists** — `.js` files to [[Analyzing-JavaScript-Files]]; keyword hits to [[API-Keys---KeyHacks]]; `4xx` paths to [[Access-Control-Vulnerabilities-in-Web-Applications]]; parameterised endpoints to [[SQL-Injection(SQLi)]] and [[Cross-Site-Scripting(XSS)]]; the deduplicated URL set to [[Get-all-urls]] and the recon tooling in Recon-Tools.

For the broader Python-scripting context — argparse patterns, file handling, and building small security tools — the vault's dedicated Python course covers the language side; this note assumes only that you can read a `for` loop and a dict comprehension.

---

## Security Considerations

> [!warning] The export and everything derived from it are sensitive
> A Logger++ JSON export contains complete request and response bodies: session cookies, `Authorization` headers, bearer tokens, CSRF tokens, credentials you typed into login forms, and any PII the application returned. The `keyword-*.txt` files this script produces are, by design, an index of where the secrets are.

- Keep exports and output directories on an encrypted volume; never in a cloud-sync folder, a shared drive, or a git repository.
- Destroy both when the engagement report is delivered. `shred -u` the export, not just `rm`.
- Do not paste raw fragments into tickets, chat, or public write-ups. Strip bodies first: `jq 'map(del(.Response.Body))' capture.json > capture-redacted.json`.
- The script trusts its input file completely — it is `json.load` over attacker-influenced content. That is fine for a file *you* exported from *your* Burp instance; do not run it over a JSON file someone sent you.
- Keep out-of-scope hosts out of the capture in the first place using Logger++'s capture filter and Burp's TLS pass-through list (see [[Settings]]). Filtering after the fact still means the data existed on disk.
- Acting on the generated lists means sending live payloads at a live application. Confirm authorisation, and confirm the client accepts active testing, before you do.

---

## Detection

The script runs offline and is invisible to the target. What the defender sees is the traffic on either side of it:

- **Before:** an exhaustive walk of the application by a single client, fetching every asset and every route in a compressed time window — browser-shaped headers, non-human timing.
- **After:** a targeted burst that hits exactly the parameterised endpoints, exactly the `403` paths, or exactly the `.js` files, with no intervening asset requests and a broken or absent `Referer` chain. That "no page furniture, only endpoints" pattern is the tell.
- **Signals worth alerting on:** per-source request-rate anomalies; endpoint sequences that no navigational flow produces; the same `User-Agent` appearing first in an exhaustive crawl and then in a narrow high-value burst; repeated `403`s against admin paths from a client that never had a link to them.
- **Blue-team control:** log the full path and query string plus a stable client correlator so the crawl-then-replay pattern can be reconstructed after the fact, and rate-limit per identity rather than only per IP.

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `FileNotFoundError: 'LoggerPlusPlus.json'` | No `-j` given and the default file is not in the working directory. Pass an absolute path. |
| `json.decoder.JSONDecodeError` | The export is truncated — Burp was closed, or the disk filled, mid-write. Re-export from Logger++. |
| `KeyError: 'Request'` / `KeyError: 'Body'` | A record lacks that field, or your Logger++ column set names it differently. The script's `.get(...) or {}` guards handle missing records; for genuinely different names, check with `jq '.[0] \| keys'` and adjust the three lookups. |
| `TypeError: argument of type 'NoneType' is not iterable` | `Response.Body` is `null` on a request with no response. Guarded here by `response.get("Body") or ""`; add the same guard to any variant you adapt. |
| `TypeError: '<=' not supported between 'int' and 'str'` | `Status` came through as a string. Wrap with `int(...)`, or keep the `isinstance` check in `bucket_for()`. |
| Output directory is full of empty files | You are running one of the simpler variants above. The main script skips empty sets via `write_set()`; port that guard across. |
| `.js` files are missing from the extension lists | The URLs carry a cache-busting query (`app.js?v=9`). Strip the query before matching — `url.split("?", 1)[0]` — as the main script does. |
| The `200-299` list is almost entirely images | The static-subtraction rule is missing. Only add a URL to a status bucket when it was not claimed by an extension bucket. |
| Duplicate URLs in the output | You collected into a list rather than a set, or the query strings genuinely differ. Use `set()`; to collapse query variants, key on `Request.Path`. |
| `ModuleNotFoundError: No module named 'pandas'` | Only the pandas variants need it. Use the plain `json` version, or `sudo apt install python3-pandas` / `pip install pandas` in a virtualenv. |
| `MemoryError` on a large export | `pd.read_json` (or `json.load`) is holding every response body in RAM. Use the plain-`json` version, or stream the file with `ijson` and process record by record. |
| `filter-urls.py: command not found` after copying to `/usr/local/bin` | Missing execute bit or missing shebang. `chmod +x`, and confirm the first line is `#!/usr/bin/env python3`. |

---

## References

- [Logger++ source and documentation (nccgroup/LoggerPlusPlus)](https://github.com/nccgroup/LoggerPlusPlus)
- [Logger++ on the BApp Store](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81)
- [Python `json` module](https://docs.python.org/3/library/json.html)
- [Python `argparse` tutorial](https://docs.python.org/3/howto/argparse.html)
- [Python `pathlib`](https://docs.python.org/3/library/pathlib.html)
- [pandas `read_json`](https://pandas.pydata.org/docs/reference/api/pandas.read_json.html)
- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)

---

## Related

- [[Logger++-Filter]] — the in-GUI filter grammar this script reimplements offline.
- [[Logger++-Filter-with-jq-(JSON)]] — the shell-pipeline equivalent, better for one-off questions.
- [[Burp-Suite-Extensions]] — where Logger++ is installed from.
- [[Proxy]] — the capture stage that produces the traffic processed here.
- [[Settings]] — capture filters and TLS pass-through that keep the export clean.
- [[Analyzing-JavaScript-Files]] — what to do with the `.js` list this script extracts.
- [[API-Keys---KeyHacks]] — validating the secrets a keyword list turns up.
- [[Get-all-urls]] — complementary URL collection from passive sources.
- Recon-Tools — the wider tooling the generated lists feed into.
