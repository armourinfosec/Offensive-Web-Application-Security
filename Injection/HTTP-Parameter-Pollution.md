# HTTP Parameter Pollution

HTTP Parameter Pollution (HPP) is what happens when an application receives the same parameter name more than once and the components that touch it — web server, framework, WAF, downstream service — do not agree on which value counts. HTTP itself has no rule for this: [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) defines a query string only as a sequence of field-value pairs, with no guidance on duplicates. Every stack picked its own answer, and where two stacks in the same request path picked different answers, an attacker can exploit the gap.

## Overview

The vulnerability is not the duplication itself — it is the **impedance mismatch**: one component reads value A, another reads value B, from the same `key=A&key=B`. This lets an attacker bypass input validation performed against one value while the value that actually gets used is the other, trigger unexpected application logic, or — as one specific consequence — smuggle a payload past a filter that only inspects part of a split value. That last case is the angle covered in [[SQLi-WAF-Bypass-Payloads]]; this note is about the parsing discrepancy itself, which is the broader class WAF evasion is only one symptom of.

### How each stack resolves `?color=red&color=blue`

This table (credited to Carettoni & Di Paola, AppSec EU 2009, and reproduced in the WSTG) is the core reference for planning an HPP test — you need to know, or discover, what your target's stack does before a duplicate parameter tells you anything:

| Server / framework | Resolution | Result |
| --- | --- | --- |
| ASP.NET / IIS, classic ASP / IIS | Concatenate with comma | `red,blue` |
| PHP / Apache, PHP / Zeus | Last wins | `blue` |
| IBM Lotus Domino | Last wins | `blue` |
| JSP, Servlet / Tomcat, Oracle App Server 10g, Jetty | First wins | `red` |
| IBM HTTP Server | First wins | `red` |
| mod_perl / libapreq2, Perl CGI, mod_wsgi / Apache | First wins | `red` |
| Python / Zope | All values, as a list | `['red', 'blue']` |

Four distinct behaviours from a handful of common stacks — first, last, concatenate, or collect as an array — and every request that passes through two of them (say, an ASP.NET reverse proxy in front of a PHP application) is a candidate for disagreement.

### Two documented real-world cases

- **CUPS admin panel XSS.** `http://127.0.0.1:631/admin/?kerberos=onmouseover=alert(1)&kerberos` — server-side validation inspected the *second* `kerberos` occurrence (empty, harmless), but the value rendered into the page's HTML was the *first*, unsanitised one.
- **Blogger authorship hijack.** A POST to `add-authors.do` carrying `blogID=<attacker's blog>&blogID=<victim's blog>` let an attacker add themselves as an author of a blog they didn't own: the authorization check ran against the first `blogID`, the actual write operation used the second.

Both follow the same shape — validate one occurrence, act on the other — which is the pattern to look for wherever HPP shows up.

## How to test

### Server-side: the three-request comparison

Don't guess; establish the parsing rule with a controlled comparison, per parameter:

```text
1. GET /page?par1=val1                    (baseline)
2. GET /page?par1=HPP_TEST1                (single substituted value)
3. GET /page?par1=val1&par1=HPP_TEST1      (duplicated)
```

If response 3 matches response 1, the server discards the second occurrence (first wins). If it matches response 2, the server discards the first (last wins). If it matches **neither**, you have a concatenation, array, or error-path behaviour worth investigating further — that divergence is the finding.

```bash
curl -s "https://target.example/search?q=kittens" -o r1.html
curl -s "https://target.example/search?q=puppies" -o r2.html
curl -s "https://target.example/search?q=kittens&q=puppies" -o r3.html
diff r1.html r3.html; diff r2.html r3.html
```

A response containing both terms, a merged form (`kittens,puppies`, `kittens~puppies`), an error, or an empty result set are all signs of resolution behaviour that differs from a clean first/last split.

### Risk from the result

Per the WSTG: if a component takes only the first or last value, and single-value validation elsewhere in the chain is adequate for that value, duplication alone is not a vulnerability. It becomes one when values are concatenated, when two components in the same request path disagree, or when the server errors on duplicates — any of those raise the odds that pollution can be turned into a bypass.

### Client-side HPP

A different mechanism: if a page reflects a URL parameter back into `href`, `src`, `action`, or a runtime-constructed URL without encoding the query-string separator, injecting the URL-encoded ampersand lets you append your own parameter to a link the *page itself* generates:

```text
?redirect=%26HPP_TEST=1
```

Look for `&HPP_TEST=1` or its HTML-entity form `&amp;HPP_TEST=1` appearing unencoded in the emitted markup — inside an `href`, a `data-*` attribute, an XHR URL built at runtime, or legacy Flash `flashvars`. Where server-side HPP targets backend data or authorization, client-side HPP targets the client's own DOM and script logic.

## Tools

- **OWASP ZAP** — Passive and Active Scanner both flag duplicate-parameter behaviour; ZAP is the tool the WSTG itself points to for this case.
- **Manual comparison with `curl`/`ffuf`** — HPP is inherently a differential test (response 1 vs 2 vs 3), which automated scanners handle unreliably; expect to do the three-request comparison by hand for anything that matters.
- **Burp Suite Repeater** — send the baseline and polluted requests side by side and diff manually; not installed in this environment, described from documentation only.

## Impact

Impact tracks the impedance mismatch's location: an authorization check reading a different value than the one an operation acts on (Blogger), a filter inspecting a different value than the one rendered (CUPS), or a WAF inspecting a different value than the one the application reassembles (see [[SQLi-WAF-Bypass-Payloads]]). None of these require breaking cryptography or finding a memory bug — they require finding two components that read the same bytes differently.

## Detection

- Log and alert on requests containing repeated query-string or POST-body parameter names — this is rare in legitimate traffic and cheap to match: `(\?|&)([a-z_]+)=[^&]*&\2=`.
- Where a reverse proxy or WAF sits in front of the application, periodically diff what the edge inspected against what the origin received for the same request; any divergence on a duplicated parameter is exactly the bug class this note describes.
- Watch for the encoded ampersand `%26` inside parameter *values* (not as a separator) — a signature of client-side HPP probing.

## Remediation

- **Reject duplicate parameter names at the edge.** This removes the entire class with one rule and almost never breaks a legitimate client — most frameworks that need repeated keys use bracket notation (`item[]=1&item[]=2`) instead.
- **Standardise parsing behaviour across every component in the request path**, so a WAF, proxy, and application framework all agree on first/last/array before pollution can even be tested.
- **Never split trust and action across occurrences** — validate and act on the exact same value, not "the first for checking, whichever the framework returns for the operation."
- **Encode the `&` and `=` characters (`%26`, `%3D`) whenever building a URL or query string from user input that will be reflected**, to prevent client-side HPP.

## References

- OWASP Web Security Testing Guide v4.2 — [WSTG-INPV-04: Testing for HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution)
- Carettoni, L. & Di Paola, S. — "HTTP Parameter Pollution", AppSec EU 2009 (source of the per-stack resolution table, as cited in the WSTG).
- IETF RFC 3986 — [Uniform Resource Identifier (URI): Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986), defining the query component as field-value pairs with no duplicate-handling rule.
- OWASP ZAP documentation — Passive/Active Scanner, the tool named by the WSTG for this case.

## Related

- [[SQLi-WAF-Bypass-Payloads]] — parameter splitting as one transport-level technique for defeating pattern-matching filters; this note covers the parsing-discrepancy class that technique exploits.
- [[Parameter]] — foundational note on what an HTTP parameter is and how it's transmitted.
- [[Open-Redirect-Exploitation]] — another bug class that hinges on which of several possible input sources a redirect handler actually trusts.
- [[CRLF-injection]] — a different kind of parser disagreement, at the line-termination level rather than the parameter level.
- [[HTTP-Request-Smuggling]] — the request-framing analogue: front-end and back-end disagreeing about where one request ends and the next begins.
