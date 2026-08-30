# Parameter

A **parameter** is a named value the client hands to the server, and because it is attacker-controlled data crossing a trust boundary it is where nearly every web vulnerability is actually triggered.

> [!warning] Authorized use only
> The lists below are used to guess parameter names on a live target — that means thousands of requests carrying probe values. Use them only against systems you own or are contracted to test.

---

## Overview

This note is two things:

1. A short reference on **where parameters live** and **how to discover them**.
2. A **name wordlist grouped by vulnerability class** — the names historically most likely to be wired to a dangerous sink. The lists are adapted from the `top25-parameter` project.

The purpose of the grouping is prioritisation, not certainty. A parameter called `?cmd=` is not automatically command injection; it is simply the name a developer reaches for when they *are* about to shell out, so it belongs at the top of your queue. Conversely a parameter named `?id=` can absolutely be an LFI. Test the behaviour, not the name.

### Where parameters live

| Location | Example | Notes |
| --- | --- | --- |
| URL query string | `GET /search.php?q=test&lang=en` | Visible, logged, cached, shareable |
| URL path segment | `GET /users/123/profile` | REST-style; still fully attacker-controlled |
| Request body (form) | `username=admin&password=x` | `application/x-www-form-urlencoded` |
| Request body (JSON/XML) | `{"role":"admin"}` | Nested — each key is its own parameter |
| Cookies | `Cookie: PHPSESSID=…; theme=dark` | Frequently forgotten by developers *and* testers |
| HTTP headers | `X-Forwarded-For`, `Referer`, `User-Agent` | Reach SQL and log sinks surprisingly often |
| Multipart fields | `filename="a.php"` | Filename and content-type are parameters too |
| Hidden form fields | `<input type="hidden" name="price" value="10">` | Prime target — the developer assumed they were fixed |

See [[Methods-of-Giving-Input-in-Web-Applications]] for the fuller treatment of input vectors.

---

## How to use

### 1. Harvest the parameters that already exist

Before guessing, take everything the application hands you for free — crawling, JS files, and web archives.

```bash
# Query-carrying URLs from a crawl, JS included
katana -u https://target.tld/ -jc -silent -f qurl

# Just the parameter keys katana saw
katana -u https://target.tld/ -jc -silent -f key
```

```bash
# Historical parameterised URLs from web archives
paramspider -d target.tld
```

`paramspider` options, from `paramspider -h`:

| Flag | Meaning |
| --- | --- |
| `-d`, `--domain` | Domain to fetch archived URLs for |
| `-l`, `--list` | File of domains |
| `-s`, `--stream` | Stream URLs to the terminal |
| `-p`, `--placeholder` | Value to substitute into every parameter (default is a `FUZZ`-style marker) |
| `--proxy` | Send requests through a proxy |

See also [[Get-all-urls]] and waybackurls for the archive-mining side of this.

### 2. Guess the parameters that are hidden

`arjun` sends batches of candidate names and watches for a change in the response — length, status, word count, or reflected content.

```bash
arjun -u http://127.0.0.1:8123/vuln.php \
  -w /usr/lib/python3/dist-packages/arjun/db/small.txt -t 20
```

```text
    _
   /_| _ '
  (  |/ /(//) v2.2.7
      _/

[*] Scanning 0/1: http://127.0.0.1:8123/vuln.php
[*] Probing the target for stability
[*] Analysing HTTP response for anomalies
[*] Logicforcing the URL endpoint
[✓] parameter detected: debug, based on: body length
[✓] parameter detected: redirect, based on: body length
[+] Parameters found: debug, redirect
```

Neither `debug` nor `redirect` appeared anywhere in the HTML — this is exactly the class of finding the name lists below exist to produce.

`arjun` flags, from `arjun -h` (v2.2.7):

| Flag | Meaning |
| --- | --- |
| `-u` | Target URL |
| `-m` | Request method: `GET` / `POST` / `XML` / `JSON` |
| `-w` | Wordlist (default: the bundled `db/large.txt`) |
| `-c` | Chunk size — parameters sent per request |
| `-t` / `-d` | Threads / delay between requests |
| `--rate-limit` | Cap requests per second |
| `--stable` | Prefer stability over speed on flaky targets |
| `--passive` | Collect names from Wayback, CommonCrawl and OTX instead of brute force |
| `--headers` | Extra headers — how you authenticate the scan |
| `--include` | Data appended to every request |
| `-oB` | Send findings to a Burp proxy (default `127.0.0.1:8080`) |
| `-oJ` / `-oT` | JSON / text output |

The bundled wordlists ship at `/usr/lib/python3/dist-packages/arjun/db/` on Kali: `small.txt` (835 names), `medium.txt` (10,984) and `large.txt` (25,889). Start small, escalate only on endpoints that look interesting.

SecLists also carries good parameter lists:

```bash
wc -l /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt
wc -l /usr/share/seclists/Discovery/Web-Content/url-params_from-top-55-most-popular-apps.txt
```

```text
6453 /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt
 211 /usr/share/seclists/Discovery/Web-Content/url-params_from-top-55-most-popular-apps.txt
```

You can also brute-force names with `ffuf` directly, which is handy when you need full control of matching:

```bash
ffuf -u 'https://target.tld/page.php?FUZZ=probe' \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -ac -s
```

### 3. Triage with the lists below

Take the parameter names you now hold and sort them against the class lists. A name appearing in the RCE list on an endpoint that renders slowly deserves a time-based probe before you spend an hour on the boring `?page=` next to it.

> [!tip] Encoding and WAF context
> These are *names*, not payloads, so they rarely trip a WAF on their own — but the probe value you pair with them will. When a name looks promising and every payload is blocked, vary the encoding of the value (URL, double-URL, unicode, mixed case) rather than the name. Parameter pollution (`?id=1&id=2`) and casing changes (`arjun --casing likeThis`) are also worth trying, since some stacks parse the first occurrence and the WAF inspects the last.

---

## Remote Code Execution (RCE) parameters

Names that suggest the value is passed to a shell, an interpreter, or a dispatcher.

```text
?cmd=
?exec=
?command=
?execute=
?ping=
?query=
?jump=
?code=
?reg=
?do=
?func=
?arg=
?option=
?load=
?process=
?step=
?read=
?function=
?req=
?feature=
?exe=
?module=
?payload=
?run=
?print=
```

Pair with [[Command-Injection-Payload]] and test per [[OS-Command-Injection]].

---

## SQL Injection parameters

Names that usually carry a value going straight into a `WHERE`, `ORDER BY`, or `LIMIT` clause.

```text
?id=
?page=
?dir=
?search=
?category=
?file=
?class=
?url=
?news=
?item=
?menu=
?lang=
?name=
?ref=
?title=
?view=
?topic=
?thread=
?type=
?date=
?form=
?join=
?main=
?nav=
?region=
```

Pair with [[SQL-Injection-Payload-List]] and test per [[SQL-Injection(SQLi)]].

---

## Local File Inclusion (LFI) parameters

Names that suggest a filesystem path is being built from the value.

```text
?cat=
?dir=
?action=
?board=
?date=
?detail=
?file=
?download=
?path=
?folder=
?prefix=
?include=
?page=
?inc=
?locate=
?show=
?doc=
?site=
?type=
?view=
?content=
?document=
?layout=
?mod=
?conf=
```

Test per [[Local-File-Inclusion(LFI)]]; see [[PHP-Wrappers-for-Local-File-Inclusion-Exploitation]] for escalation.

---

## Open Redirect parameters

Names that carry a destination the application will send the browser to.

```text
?next=
?url=
?target=
?rurl=
?dest=
?destination=
?redir=
?redirect_uri=
?redirect_url=
?redirect=
/redirect/
/cgi-bin/redirect.cgi?
/out/
/out?
?view=
/login?to=
?image_url=
?go=
?return=
?returnTo=
?return_to=
?checkout_url=
?continue=
?return_path=
```

Note that a few entries here are **paths**, not parameter names — legacy redirect endpoints worth requesting directly. Pair with [[Open-Redirect-Payload]] and test per [[Unvalidated-Redirects]].

---

## Server-Side Request Forgery (SSRF) parameters

Names that carry a URL, host, or port the **server** will fetch on your behalf. Heavy overlap with the open-redirect list — the difference is *who* makes the request, so always check both behaviours on the same parameter.

```text
?dest=
?redirect=
?uri=
?path=
?continue=
?url=
?window=
?next=
?data=
?reference=
?site=
?html=
?val=
?validate=
?domain=
?callback=
?return=
?page=
?feed=
?host=
?port=
?to=
?out=
?view=
?dir=
```

Pair with [[Server-Side-Request-Forgery-(SSRF)-Payloads]].

---

## Cross-Site Scripting (XSS) parameters

Names whose values are typically echoed back into the page — search terms, display names, filters.

```text
?q=
?s=
?search=
?id=
?lang=
?keyword=
?query=
?page=
?keywords=
?year=
?view=
?email=
?type=
?name=
?p=
?month=
?image=
?list_type=
?url=
?terms=
?categoryid=
?key=
?login=
?begindate=
?enddate=
```

Pair with [[Generic-XSS-Payloads]] and test per [[Cross-Site-Scripting(XSS)]].

---

## Detection

Parameter discovery has a distinctive shape in server logs and WAF telemetry:

- **Bursts of requests to one URL with a different query key each time**, values identical. That is `arjun` or `ffuf` doing name brute force.
- **Very long query strings** containing dozens of unknown keys — chunked probing (`arjun -c`) packs many candidates into one request.
- **Unknown parameter names in a fixed alphabetical order** — a wordlist walking top to bottom.
- **Requests for parameters the application has never defined**, e.g. `debug`, `test`, `admin`, arriving from a single client.

Useful defensive signals: log the full query string, alert when a client submits parameters outside the route's declared schema, and treat a spike in unknown-parameter requests the same way you treat a 404 spike.

---

## Remediation

The control that makes this whole class fail is **schema-bound input handling**:

1. **Declare an allowlist of accepted parameters per route** and reject — or at minimum ignore and log — anything else. A hidden `debug` parameter cannot be found if unknown keys never reach application code.
2. **Bind by type, not by string.** Cast `id` to an integer at the edge; a parameter that can only ever be an integer cannot carry a payload.
3. **Never let a parameter select a sink.** Values that pick a file, a URL, a command, or a callback must be mapped through a server-side lookup table, never concatenated into the operation.
4. **Use parameterised queries** for every database call so that even a fully attacker-controlled value cannot change query structure.
5. **Encode on output** according to the context the value lands in (HTML body, attribute, JS, URL) to kill the reflected-XSS half.
6. **Remove debug parameters before release** and fail the build if any remain. Hidden debug flags are the single most common `arjun` finding.
7. **Rate-limit per client**, so name brute force is slow enough to be noticed and blocked.

---

## References

- top25-parameter (source of these grouped lists) — <https://github.com/lutfumertceylan/top25-parameter>
- Arjun — <https://github.com/s0md3v/Arjun>
- ParamSpider — <https://github.com/devanshbatham/ParamSpider>
- katana — <https://github.com/projectdiscovery/katana>
- SecLists — <https://github.com/danielmiessler/SecLists>
- OWASP WSTG, WSTG-INFO-06: Identify Application Entry Points — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/06-Identify_Application_Entry_Points>

---

## Related

- [[Methods-of-Giving-Input-in-Web-Applications]] — the full set of channels a parameter can arrive on.
- [[Identify-Application-Entry-Points]] — the methodology that turns this list into a tested inventory.
- [[Endpoint]] — endpoint discovery, the step that produces the URLs you fuzz parameters on.
- [[SQL-Injection(SQLi)]] — testing the SQL Injection parameter list.
- [[Cross-Site-Scripting(XSS)]] — testing the XSS parameter list.
- [[OS-Command-Injection]] — testing the RCE parameter list.
- [[Local-File-Inclusion(LFI)]] — testing the LFI parameter list.
- [[Unvalidated-Redirects]] — testing the open-redirect parameter list.
- [[Server-Side-Request-Forgery-(SSRF)-Payloads]] — payloads for the SSRF parameter list.
- [[Get-all-urls]] — archive-based harvesting of parameterised URLs.
