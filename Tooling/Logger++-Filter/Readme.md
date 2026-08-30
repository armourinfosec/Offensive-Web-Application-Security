# Logger++ Filtering

This sub-cluster covers the Logger++ Burp extension's filter expression language and the `jq` and Python workflows used to mine exported Logger++ JSON offline.

> [!info] Part of a module
> Belongs to **[[Tooling/Readme|Web Testing Tooling]]**.

## Overview

Logger++ is a Burp extension that records every request and response passing through the suite into a single searchable table, with far richer fields than the built-in HTTP history and a query language for filtering them. On a real application a few hours of browsing produces tens of thousands of entries; the value of Logger++ is that a one-line expression reduces that to the handful of requests that matter — the JSON endpoints, the responses that echo an input back, the bodies that contain something that looks like a credential.

[[Logger++-Filter]] is the reference note and the substantial one: an operator table followed by a large catalogue of filter expressions organised by intent — host and domain matching, body keyword searches, file-type detection by path and by inferred response type, endpoint and API-version paths, GraphQL queries versus mutations, HTTP methods, status-code ranges, parameter presence, reflection counts for XSS triage, secret and credential patterns (cloud keys, database credentials, OAuth tokens, PII markers), missing-CSRF and SSRF indicators, open-redirect detection, and negation forms for excluding static noise.

The other two notes take the same job offline, after exporting the log as JSON. [[Logger++-Filter-with-jq-(JSON)]] is a list of `jq` invocations building up from pretty-printing to selecting request URLs by regex, filtering by status range, and finding entries with GET/POST parameters or reflections. [[Logger++-Filter-with-Python]] contains a series of progressively more capable scripts — plain `json`, then `pandas`, then an `argparse` command-line tool — that split an exported log into per-extension, per-status-range and per-keyword URL files, deduplicate them, and delete the empty outputs.

> [!warning] Honest state of this cluster
> The filter reference is genuinely useful and broad. The two scripting notes are **raw captures rather than written walkthroughs**: the `jq` note is a tab-indented list of shell lines with no prose, no fenced code blocks, and at least one expression that will not parse as written; the Python note is a chain of near-duplicate scripts presented without narration, with two blocks tagged as `bash` when they contain Python, and mixed tab/space indentation. Read them as a recipe box to adapt, verify each command before trusting it, and expect a rewrite. Note also that the filter field names below reflect one Logger++ version's schema — confirm them against the field list in your own installation rather than assuming.

## Learning Objectives

By the end of this sub-cluster you will be able to:

- Read and write Logger++ filter expressions using the comparison, `CONTAINS`, `MATCHES`, `IN`, boolean and negation forms.
- Reduce a large traffic log to a working set by excluding static assets and restricting to a host, path prefix, or inferred content type.
- Build filters that surface specific vulnerability signals — reflected input, missing CSRF tokens on state-changing requests, URL-valued parameters suggesting SSRF or open redirect, and credential-shaped strings in response bodies.
- Export the Logger++ log as JSON and reproduce the same queries offline with `jq`.
- Use Python to split an exported log into deduplicated URL lists by file extension, response-status range, and keyword, and wrap that logic in a reusable command-line tool.
- Judge when a GUI filter is enough and when the analysis belongs in a script.

## Topics Covered

This sub-cluster contains **3 notes**.

| Note | Topic |
| --- | --- |
| [[Logger++-Filter]] | The filter expression reference — operator table plus a large catalogue of expressions for hosts, body keywords, file types, endpoints and API versions, GraphQL, methods, status ranges, parameters, reflections, secret patterns, CSRF/SSRF/open-redirect indicators, and negations. |
| [[Logger++-Filter-with-jq-(JSON)]] | Unformatted list of `jq` one-liners over an exported `LoggerPlusPlus.json`: pretty-printing, indexing, extracting request URLs, regex selection, status-range and parameter/reflection filtering, sorting and deduplicating. |
| [[Logger++-Filter-with-Python]] | A progression of Python scripts (plain `json`, then `pandas`, then an `argparse` CLI) that split an exported log into per-extension, per-status-range and per-keyword deduplicated URL files and prune empty outputs. |

## Practical Labs

> [!note] Hands-on labs
> Install Logger++ from the BApp Store, browse a vulnerable target you control until the log holds a few thousand entries, then practise narrowing it: exclude every static extension, keep only responses whose inferred type is JSON, and add a body keyword test for a token-like string. Confirm each filter's hit count is what you expect before trusting it. Then export the log to JSON and reproduce two of those filters with `jq`, and finally run the Python CLI script to produce per-extension and per-status URL lists in an output directory. Compare the three results — they should agree. No dedicated lab note exists yet; the course-wide `Practical-Labs/` collection is where it will live.

## Best Practices

- Build filters incrementally and watch the row count at each step; a filter that returns zero rows is usually a field-name or operator mistake, not an absence of traffic.
- Exclude static assets first. Every later filter runs against a smaller, more meaningful set.
- Prefer `MATCHES` with an anchored regex over a loose `CONTAINS` when testing file extensions — an unanchored substring match on `.js` also hits `.json` and any path containing those characters.
- Keyword hits on `password`, `token`, or `secret` are leads, not findings. Open the response and confirm a real value is present before reporting anything.
- Save the filters that prove useful on an engagement; they become a reusable triage checklist for the next one.
- Script anything you will run more than twice. The exported JSON plus a committed script is reproducible; a sequence of GUI clicks is not.
- Deduplicate and sort scripted output — raw URL lists from a browsing session are heavily repetitive.
- Verify each borrowed `jq` or Python snippet on a small sample before running it over a full export; several in these notes need correction.

## Security Considerations

> [!warning] An exported traffic log is a credential dump
> Logger++ records complete requests and responses, which means session cookies, bearer tokens, API keys, and any personal data the application handled are all sitting in that JSON file in plaintext. Filtering for secrets is a legitimate testing activity on an authorised target — but the artefact you produce is exactly what an attacker would want. Encrypt it at rest, never commit it to a repository, keep it inside the engagement's agreed data boundary, and destroy it when the engagement closes.

- The same applies to the derived files. Per-keyword URL lists and extracted parameter values inherit the sensitivity of the log they came from.
- Secrets you find belong in the report through the agreed channel, not in chat, tickets, or screenshots. Redact values; cite locations.
- Logging is passive and safe to leave running, but it grows without bound. On a long engagement the log will consume memory and disk — export and clear periodically rather than letting Burp fall over.
- Scripts that write one file per keyword and per status range will happily fill a directory. Point the output at a scratch path inside your encrypted engagement workspace, not at a shared or synced location.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| A filter returns no rows although the traffic is clearly present | Field name or type mismatch. Field names are case-sensitive; string fields need `CONTAINS`/`MATCHES` while numeric fields need comparison operators. Check the field list in your Logger++ version. |
| An extension filter over-matches | The regex is unanchored. Anchor it to the end of the path so `.js` does not also match `.json`. |
| A negation filter hides more than intended | Boolean precedence. Wrap the whole condition in parentheses before applying `!`, and test the positive form first. |
| `jq` reports a syntax error on a copied one-liner | Some expressions in the `jq` note are transcribed incorrectly. Rebuild the filter step by step from `jq '.'` and add one stage at a time. |
| `jq` returns `null` for a field | The exported schema nests fields under `Request`/`Response` objects and key names differ between versions. Run `jq 'keys' ` on a single element to see the real structure. |
| A Python script fails on import | The `pandas` variants need that package installed; the plain-`json` variants do not. Use the simpler script if you do not want the dependency. |
| The Python CLI writes nothing | Check the output directory exists and is writable, and that the input path points at the exported JSON rather than a Burp project file. |
| Output directory fills with empty files | That is expected mid-run; the final scripts prune zero-length files at the end. If you stopped early, delete them manually. |
| Logger++ slows Burp to a crawl | The in-memory log has grown too large. Export, clear the log, and if needed raise Burp's heap. |

## References

- [Logger++ on the BApp Store](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81)
- [Logger++ documentation](https://coreyarthur.com/logger-plus-plus/)
- [Logger++ filter reference](https://coreyarthur.com/logger-filters/)
- [jq manual](https://jqlang.github.io/jq/manual/)
- [pandas documentation](https://pandas.pydata.org/docs/)

## Related Notes

- [[Burp-Suite-Extensions]] — where Logger++ is installed from, alongside the other BApp Store extensions.
- [[Proxy]] — Logger++ records the same HTTP/S traffic the Proxy tab shows, with more fields and a query language.
- [[Tooling/Burp-Suite/Readme|Burp Suite]] — sibling sub-cluster covering the host toolset.
- [[Tooling/Readme|Web Testing Tooling]] — parent module hub.

## Navigation

- **Home:** [[Tooling/Readme|Web Testing Tooling]]
