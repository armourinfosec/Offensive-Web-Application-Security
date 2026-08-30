# Lab: Template

The scaffold every guided lab in this course copies — duplicate this file, rename it `Lab-<Title>.md`, fill each section, and delete the guidance callouts.

> [!warning] Authorized use only
> Run this only against the disposable target described below, on an isolated host. Bind the
> container to 127.0.0.1 — these applications are deliberately vulnerable, and several ship with
> known-weak credentials.

**Module:** `<module folder>` · **Target:** `<app + version>` · **Difficulty:** Beginner|Intermediate|Advanced · **Time:** ~N min · **OWASP:** A`<N>`:2021

> [!note] How to use this template
> Copy the file, keep the section order, and keep the metadata line immediately under the warning
> callout — the labs index parses it. Delete every `> [!note] How to use…` block before you commit.
> Do not delete the **Authorized use only** callout; it is mandatory on every lab in this course.

## Objective

> [!note] Writing the objective
> One paragraph, second person, stating the *capability* the reader walks away with — not the steps.
> "Extract every username and password hash from the application database through a single URL
> parameter" is an objective. "Learn about SQL injection" is not. Name the concrete artefact that
> proves success, because `## Expected Result` has to assert exactly that artefact.

State what the reader will achieve and the proof that they achieved it.

## Prerequisites

> [!note] Writing prerequisites
> Two lists: **knowledge** the reader must already have (link to the module notes that teach it, so
> a reader who fails the lab has somewhere to go), and **tooling** that must be on the host. Name
> tools you actually used. If a tool the reader might expect is *not* required — Burp Suite, sqlmap
> — say so explicitly and give the reason, because its absence is otherwise read as an oversight.

Knowledge:

- Comfort with the HTTP request/response cycle and reading a raw request.
- `<technique-specific prerequisite>` — link the module note that teaches it, using a real wikilink.

Tooling:

- Docker, for the disposable target.
- `curl` and `python3` for request construction and decoding.

## Environment Setup

> [!note] Writing the setup
> The setup must be reproducible from a bare host with no prior state, and it must end in a
> **verification command whose output the reader can compare against**. A lab that starts with an
> unverified target produces false negatives that the reader blames on their own technique. Always
> bind to `127.0.0.1`, and always check the port first — port collisions are the single most common
> reason a lab appears broken.

Check the port before binding, then start the target:

```bash
# Confirm the port is free. 8080 is frequently taken by other tooling on a testing host.
ss -tlnp | grep -E ':(8080|8081)\b' || echo 'both free'

docker run -d --name <container> -p 127.0.0.1:<port>:<containerport> <image>
```

Verify the application is actually serving before going further:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<port>/
```

Seed any state (database creation, sample users, difficulty level) here, and state the credentials
the lab uses.

## Walkthrough

> [!note] Writing the walkthrough
> Numbered steps. **Every step shows a complete request, never a prose description of one.** A
> reader must be able to copy the block and run it. Show the response — or the load-bearing extract
> of it — immediately after. If an output was not captured on a real run, label it explicitly as
> illustrative and tell the reader to confirm against their own instance. Never present an
> uncaptured response as real output. Language-tag every fence: `bash`, `http`, `text`, `php`,
> `json`, `python`.

### 1. `<First step — usually establishing an authenticated session>`

```bash
curl -s -c jar.txt http://127.0.0.1:<port>/<path>
```

### 2. `<Establish the baseline>`

Send the benign request first, so the reader knows what "normal" looks like before it changes:

```http
GET /<path>?<param>=<benign> HTTP/1.1
Host: 127.0.0.1:<port>
Cookie: <session cookie>
```

```text
<benign response extract>
```

### 3. `<Prove the flaw>`

```http
GET /<path>?<param>=<payload> HTTP/1.1
Host: 127.0.0.1:<port>
Cookie: <session cookie>
```

```text
<the response that proves it>
```

### 4. `<Explain why it worked>`

Show the vulnerable source or the parsing behaviour that made the payload effective. A reader who
sees only the payload learns one payload; a reader who sees the sink learns the class.

## Expected Result

> [!note] Writing the expected result
> A single `> [!success]` callout naming the *concrete artefact*. "It works" is not a result. "Six
> rows containing usernames and 32-character MD5 hashes appear below the legitimate record" is.

> [!success] Proof of exploitation
> `<The specific, checkable observation that means the reader succeeded.>`

## Detection

> [!note] Writing detection
> Write this section from the defender's chair, in terms of artefacts that genuinely exist: web
> server access logs, application error logs, WAF events, database query logs, EDR process trees.
> Include a realistic log line and say honestly what is *not* visible — for example, that a payload
> in a POST body never reaches the access log at all. Over-claiming detection teaches a false sense
> of coverage.

What a defender sees, and where:

| Source | Signal |
| --- | --- |
| `<log source>` | `<what appears>` |

What a defender would **not** see, and why.

## Remediation

> [!note] Writing remediation
> Give the fix that removes the vulnerability class, not the filter that blocks the one payload.
> Show corrected code where the target's source is available. Rank controls: eliminate the
> dangerous construct first, then defence in depth. Explicitly call out the tempting-but-wrong fix,
> because that is what a developer will otherwise reach for.

```php
// Corrected implementation
```

Defence in depth, in priority order:

1. `<primary control that removes the class>`
2. `<secondary control>`

## Cleanup

```bash
docker rm -f <container>
```

Note any host-side artefacts the reader should also remove — cookie jars, downloaded payloads,
`/tmp` files, `~/.msf4` or proxy history — so the lab leaves nothing behind.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `docker: port is already allocated` | Another service holds the port | Pick a free port and re-run, or stop the conflicting service |
| Response is a redirect to the login page | Session cookie missing or expired | Re-run the authentication step and reuse the cookie jar |
| Payload returns the benign response unchanged | Difficulty/security level is not what the lab assumes | Re-set the level and confirm it took effect |

## References

- `<Vendor or project documentation — link to the source of truth, not to a blog summarising it.>`
- `<OWASP Testing Guide or Cheat Sheet section for the vulnerability class.>`
- `<CWE entry.>`

> [!note] Referencing rules
> Cite documentation you actually checked. Never state a CVE identifier, product version, or CVSS
> score that you have not verified against the NVD record. If a behaviour comes from a lab platform
> you did not run locally, say which platform and tell the reader to confirm it themselves.

## Related

- DVWA-Lab-Setup — build instructions for the classic PHP target with adjustable security levels.
- Vulnerable-Web-Applications-for-Penetration-Testing — catalogue of further practice targets when the local range does not cover a class.
- [[Methodology/Readme|Methodology]] — the assessment workflow these labs are meant to slot into.
- [[Web-Application-Fundamentals/Checklist|Web Application Testing Checklist]] — the coverage list a finished lab should let you tick an item off.
- [[Identify-Application-Entry-Points]] — how to find the parameters a lab like this attacks in a real application.
