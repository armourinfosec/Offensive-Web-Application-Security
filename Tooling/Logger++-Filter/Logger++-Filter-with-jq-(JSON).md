# Logger++ Filter with jq (JSON)

Once a Logger++ capture has been exported to JSON, `jq` turns that file into a scriptable, diffable dataset — letting you strip static assets, isolate API endpoints, bucket URLs by response status, and produce clean target lists without touching the Burp GUI again.

> [!warning] Authorized use only
> The traffic you are processing here was captured from a live application. Only run these workflows against systems you own or have explicit written authorisation to test, and treat the exported log as sensitive material — see **Security Considerations** below.

---

## Overview

Logger++ (a Burp Suite BApp) records every request/response pair that passes through Burp's tools into a single searchable grid. Its in-GUI filter language is fast for interactive triage, but it is ephemeral: the moment you close the project the filter is gone, and the result is a table you have to eyeball rather than a file you can feed into the next tool.

The **export-then-process** workflow fixes that. Logger++ can save the captured log as a JSON array; each element of that array is one logged exchange, and each exchange has (at minimum) a `Request` object and a `Response` object:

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

> [!note] Field names track the Logger++ column set
> The exact keys present in an export depend on which Logger++ columns are enabled and on the extension version. Before writing a long filter chain, dump one element (`jq '.[0]' LoggerPlusPlus.json`) and read the field names off the real file rather than assuming the ones shown above.

The same field names used here are the ones used by the in-GUI filter grammar documented in [[Logger++-Filter]] — `Request.URL`, `Response.Status`, `Response.Body` — so a filter you prototype in the GUI translates almost directly into a `jq` `select()`.

---

## Installation

`jq` ships in the Kali repositories and in essentially every distribution's package set.

```bash
sudo apt update && sudo apt install -y jq
jq --version
```

```text
jq-1.8.2
```

Export the log from Burp first: **Logger++ tab → the log grid's context/save control → export as JSON**. The examples below assume the resulting file is named `LoggerPlusPlus.json` in the current directory.

---

## Usage

All output below was produced against a small sample export with five logged exchanges (one HTML page, one PNG, one parameterised API `GET`, one API `POST` that redirects, and one `403` admin path). Substitute your own export.

### Orient yourself in the file

Pretty-print the whole document — useful only for small captures, but the fastest way to see the shape of the data:

```bash
jq . LoggerPlusPlus.json
cat LoggerPlusPlus.json | jq '.'
```

One line per record, which is what you want for `grep`, `wc`, and piping:

```bash
jq -c '.[]' LoggerPlusPlus.json
cat LoggerPlusPlus.json | jq -c '.[]'
```

Inspect a single record to learn the field names:

```bash
jq '.[0]' LoggerPlusPlus.json     # first element
jq '.[1]' LoggerPlusPlus.json
jq '.[2]' LoggerPlusPlus.json
```

Ask what keys an element has:

```bash
jq -r '.[0] | keys' LoggerPlusPlus.json
```

```text
[
  "Request",
  "Response"
]
```

> [!tip] `jq keys` on the file itself is rarely what you want
> `jq keys LoggerPlusPlus.json` operates on the *top-level array*, so it returns the numeric indices `0, 1, 2, …` rather than field names. Pipe into an element first — `jq '.[0] | keys'` — to get the field names.

### Extract every URL

```bash
jq .[].Request.URL LoggerPlusPlus.json      # quoted JSON strings
jq -r .[].Request.URL LoggerPlusPlus.json   # raw, unquoted — pipe-friendly
```

```text
https://target.example/index.php
https://target.example/static/logo.png
https://target.example/api/v1/users?id=3
https://target.example/api/v1/login
https://target.example/admin/panel
```

Count how much traffic you actually captured:

```bash
jq -r .[].Request.URL LoggerPlusPlus.json | wc -l
```

### Isolate static assets (so you can throw them away)

`test()` applies a regex to a string. Anchoring with `$` matches on extension:

```bash
jq -r '.[].Request.URL | select(test("\\.png$") or test("\\.jpg$") or test("\\.css$"))' LoggerPlusPlus.json
```

```text
https://target.example/static/logo.png
```

Extend the set as needed:

```bash
jq -r '.[].Request.URL | select(test("\\.png$") or test("\\.jpg$") or test("\\.css$") or test("\\.gif$"))' LoggerPlusPlus.json
```

In practice you invert this — the interesting list is everything that is *not* an image, font, or stylesheet:

```bash
jq -r '.[].Request.URL | select(test("\\.(png|jpe?g|gif|ico|css|svg|woff2?|ttf|map)(\\?|$)") | not)' LoggerPlusPlus.json
```

### Filter by scheme and by path keyword

```bash
jq '.[] | select(.Request.URL | test("^https.*"))' LoggerPlusPlus.json
jq '.[] | select(.Request.URL | test(".*api.*"))' LoggerPlusPlus.json
```

Reduce to a clean, deduplicated API endpoint list — the artefact you actually want to carry into API testing:

```bash
jq -r '.[] | select(.Request.URL | test(".*api.*")) | .Request.URL' LoggerPlusPlus.json | sort | uniq
```

```text
https://target.example/api/v1/login
https://target.example/api/v1/users?id=3
```

### Filter by response status

```bash
jq -r '.[] | select(.Response.Status >= 200 and .Response.Status <= 399) | .Request.URL' LoggerPlusPlus.json
```

```text
https://target.example/index.php
https://target.example/static/logo.png
https://target.example/api/v1/users?id=3
https://target.example/api/v1/login
```

> [!warning] Watch the parentheses
> A stray `.` or a missing `)` inside `select(...)` produces a `jq: error: syntax error` and no output at all. If a status-range filter silently returns nothing, count your brackets before concluding the traffic is absent.

A status histogram is a good first look at any capture:

```bash
jq -r 'group_by(.Response.Status)[] | "\(.[0].Response.Status)\t\(length)"' LoggerPlusPlus.json
```

```text
200	3
302	1
403	1
```

### Filter by parameter presence and by reflection

Parameterised requests are the injectable attack surface, so these two are the highest-value filters in the note:

```bash
jq -r '.[] | select(.Request.HasGetParam == true)  | .Request.URL' LoggerPlusPlus.json
jq -r '.[] | select(.Request.HasPostParam == true) | .Request.URL' LoggerPlusPlus.json
```

```text
https://target.example/api/v1/users?id=3
```

Logger++'s `Reflections` column counts how many request parameter values came back in the response body — a direct shortlist for XSS and reflected-input testing:

```bash
jq -r '.[] | select(.Response.Reflections > 0) | .Request.URL' LoggerPlusPlus.json
```

```text
https://target.example/api/v1/users?id=3
```

### Hunt for secrets in response bodies

```bash
jq -r '.[] | select(.Response.Body | test("api_?key|secret|authorization|bearer"; "i")) | .Request.URL' LoggerPlusPlus.json | sort -u
```

The `"i"` second argument to `test()` makes the match case-insensitive — necessary because `apiKey`, `API_KEY`, and `api_key` all occur in real applications.

---

## Key Flags

Taken from `jq --help` on jq 1.8.2 (the version installed on this workstation); only the options that matter to this workflow are listed.

| Flag | Long form | Effect in this workflow |
| --- | --- | --- |
| `-r` | `--raw-output` | Emit strings without JSON quotes/escapes — required whenever the output feeds `sort`, `wc`, or a wordlist file. |
| `-c` | `--compact-output` | One record per line instead of pretty-printed. Makes `grep` and `wc -l` meaningful. |
| `-S` | `--sort-keys` | Sorts object keys on output; makes two exports diffable. |
| `-s` | `--slurp` | Reads all inputs into a single array — use when merging several exports. |
| `-e` | `--exit-status` | Exit code reflects whether the filter produced a truthy result; lets you use `jq` in shell conditionals. |
| `-n` | `--null-input` | Runs the filter with `null` as input; used with `--slurpfile` to combine files. |
| `--slurpfile` | — | Binds a whole JSON file to a variable, e.g. for diffing this week's capture against last week's. |
| `--arg` | — | Injects a shell value as a jq string variable — the safe way to parameterise a filter instead of building it with string concatenation. |
| `--tab` / `--indent n` | — | Output formatting; `--indent 2` keeps saved evidence readable in a report appendix. |
| `-V` | `--version` | Prints the version — quote it when you record a methodology. |

---

## Where It Fits

This note sits at the **triage** step, between capture and targeted testing:

1. **Capture** — browse the application through the Burp proxy with Logger++ recording ([[Proxy]], [[Burp-Suite-Extensions]]).
2. **Interactive filter** — narrow down live in the Logger++ grid using the expression grammar in [[Logger++-Filter]].
3. **Export** — save the log as JSON at the end of a browsing session.
4. **Offline processing (this note)** — `jq` reduces the export to per-class URL lists: parameterised endpoints, API paths, reflected inputs, error responses.
5. **Targeted testing** — feed those lists to the technique modules: parameterised URLs to [[SQL-Injection(SQLi)]] and [[Cross-Site-Scripting(XSS)]], API paths to [[Web-Application-Endpoints]], `403` paths to [[Access-Control-Vulnerabilities-in-Web-Applications]].

For the same work done with a reusable, argument-driven program rather than one-off shell pipelines, see [[Logger++-Filter-with-Python]]. The equivalent pattern applied to other JSON-emitting tools is in HTTPX-json-Output--Filter-with-jq-(JSON) and Nuclei-json-Output--Filter-with-jq-(JSON).

---

## Security Considerations

> [!warning] An exported log is a credential dump
> A Logger++ JSON export contains full request and response bodies. That means session cookies, `Authorization` headers, bearer tokens, CSRF tokens, password fields you typed into login forms, and any PII the application returned. It is one of the most sensitive artefacts an engagement produces.

- Store exports on an encrypted volume, never in a shared folder or a cloud-sync directory, and destroy them when the engagement report is delivered.
- Do not paste raw export fragments into tickets, chat, or public write-ups. Redact with jq before sharing, e.g. `jq 'map(del(.Response.Body))'`.
- Only capture traffic for hosts inside the agreed scope. Configure Logger++'s capture filter to in-scope items and Burp's TLS pass-through list so unrelated third-party traffic never enters the file in the first place (see [[Settings]]).
- The URL lists you generate are targeting data. Handing a `keyword-password.txt` file to someone outside the engagement is a disclosure, not a convenience.
- Everything downstream of this note sends live payloads. Confirm authorisation before acting on what the filters surface.

---

## Detection

From the defender's side, the `jq` step itself is invisible — it runs entirely offline on the tester's machine. What *is* detectable is the traffic that produced the export, and the traffic that follows it:

- **Before the export:** a single client walking the entire application in a short window, requesting every static asset and every endpoint, with a browser fingerprint but non-human timing. Proxy CA interception is not visible server-side, but the crawl pattern is.
- **After the export:** the filtered lists get replayed. A burst of requests hitting exactly the parameterised endpoints, exactly the `403` paths, or exactly the API routes — with no intervening asset requests and no `Referer` chain — is the signature of a list-driven follow-up.
- **Useful server-side signals:** per-source-IP request-rate anomalies; requests for endpoints in an order that no navigational flow produces; identical `User-Agent` across both the exhaustive crawl and the later targeted burst.
- **Blue-team control:** ensure access logs record the full path and query string plus a stable client correlator, so the crawl-then-replay pattern is reconstructable after the fact.

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `jq: error: syntax error, unexpected ...` | Unbalanced parentheses or a stray `.` inside `select(...)`. Build the filter incrementally: get `.[]` working, then add `select()`, then add the output projection. |
| Filter runs but prints nothing | The field does not exist under that name in your export. Run `jq '.[0] \| keys'` and `jq '.[0].Request \| keys'` to read the real field names; Logger++ column names are case-sensitive. |
| `jq: error ... Cannot index array with "Request"` | You dropped the `.[]` — the top level of the export is an array, so you must iterate before indexing into an object. |
| `Cannot index string with "URL"` | The record has `Request` as a string, not an object — usually a truncated or partially written export. Re-export the log. |
| Output is full of `"` and `\/` escapes | Add `-r`. Without it, jq emits JSON-encoded strings. |
| `null` appears in the output list | A record has no response (e.g. a dropped or in-flight request). Guard with `select(.Response != null)` or `select(.Response.Status != null)`. |
| `test()` matches far too much | `test()` is a *substring* regex, not a full match. Anchor it: `test("^/api/")` or `test("\\.js$")`. |
| Regex with a literal dot matches everything | `.` is a regex metacharacter. Escape it as `\\.` inside a jq string (double backslash: one for JSON, one for the regex engine). |
| `jq` is very slow or the shell is killed | The export is large and being pretty-printed. Use `-c`, and prefer a single pass with several `select()` branches over re-reading the file for each query — or move to the pandas-based approach in [[Logger++-Filter-with-Python]]. |
| Piping into `sort \| uniq` still shows duplicates | Query strings differ. Normalise first, e.g. `.Request.Path` instead of `.Request.URL`, or strip the query with `sub("\\?.*$"; "")`. |

---

## References

- [jq manual](https://jqlang.github.io/jq/manual/)
- [jq — regular expression functions (`test`, `match`, `capture`)](https://jqlang.github.io/jq/manual/#regular-expressions)
- [Logger++ on the BApp Store](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81)
- [Logger++ source and documentation (nccgroup/LoggerPlusPlus)](https://github.com/nccgroup/LoggerPlusPlus)
- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

## Related

- [[Logger++-Filter]] — the in-GUI filter grammar these jq queries mirror.
- [[Logger++-Filter-with-Python]] — the same filtering as a reusable, argument-driven script.
- [[Burp-Suite-Extensions]] — where Logger++ is installed from, alongside the other BApps worth having.
- [[Proxy]] — the capture stage that produces the traffic exported here.
- [[Settings]] — capture filters, TLS pass-through, and history filters that keep the export clean.
- HTTPX-json-Output--Filter-with-jq-(JSON) — the same jq pattern applied to httpx output.
- Nuclei-json-Output--Filter-with-jq-(JSON) — the same jq pattern applied to nuclei findings.
- [[Analyzing-JavaScript-Files]] — what to do with the `.js` list this workflow extracts.
- [[API-Keys---KeyHacks]] — validating the secrets a keyword filter turns up.
