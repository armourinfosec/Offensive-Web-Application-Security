# Generic Payloads

A context-free fuzzing set of the metacharacters that break parsers — sent one at a time, in raw, single URL-encoded, double URL-encoded and HTML-entity form — used to find *where* an application is injectable before you know *what* it is injectable into.

> [!warning] Authorized use only
> These strings are for systems you own or have written permission to test. Fuzzing a production endpoint with unescaped metacharacters can corrupt records, trigger mail, or take a service down. Use a lab or an in-scope engagement target.

---

## Overview

Every injection class — SQL, OS command, LDAP, XPath, XML, template, NoSQL, CRLF, path traversal — starts the same way: a character that the application treats as data escapes into a context where an interpreter treats it as syntax. Before you can craft a working exploit you have to find that boundary.

This collection is deliberately **payload-free**. Nothing here executes anything. Each entry is a single metacharacter (or a short composite probe) whose only job is to make the back end *react*: a 500, a stack trace, a SQL error string, a truncated response, a changed response length, a reflected copy in the HTML, or a delay. That reaction tells you which interpreter is downstream, and only then do you reach for the class-specific list — [[SQL-Injection-Payload-List]], [[Command-Injection-Payload]], [[Generic-XSS-Payloads]].

Reach for this note when:

- You have a parameter and no idea what it feeds — a search box, an ID, a filename, a header value.
- Class-specific payloads are being rejected and you need to find out *which* character the filter is eating.
- You are building a fuzzing wordlist for `ffuf`, Burp Intruder, or a custom script and want a minimal high-signal seed set.

---

## How to Use

### 1. One character per request

Send a single metacharacter, not the whole line. A composite string tells you *something* broke; a single character tells you *which* character broke it. Baseline the parameter with a benign value first so you can diff response code, length, and timing.

```bash
# Fuzz one parameter with the raw set, watching for size/status deviation.
ffuf -u 'http://target.lab/search.php?q=FUZZ' \
     -w generic-payloads.txt \
     -mc all -ac
```

`-mc all` keeps every status code so errors are visible, and `-ac` auto-calibrates the baseline so only deviating responses are reported. Both flags are from the `ffuf -h` output on this machine.

### 2. Work through the encoding layers in order

The four groups below are the *same* characters at four levels of encoding. Which layer lands depends on how many decoders sit between the wire and the sink:

| Layer | Looks like | Use when |
|---|---|---|
| Raw | `'` | Direct fuzzing of a form field or JSON body — no URL decoding in the path. |
| Single URL-encoded | `%27` | The value travels in a query string or `application/x-www-form-urlencoded` body. |
| Double URL-encoded | `%2527` | A proxy, WAF, or gateway decodes once before the app decodes again. Very common behind reverse proxies and API gateways. |
| HTML entity | `&#39;` | The value is rendered into HTML and you want to see whether the app decodes entities before using the value server-side. |

If raw `'` is blocked but `%2527` produces the same error, you have found a decode-order bug, not a real filter.

### 3. Read the reaction, not the payload

| Observation | Likely downstream interpreter |
|---|---|
| SQL syntax error, `unterminated quoted string`, ODBC/JDBC trace | SQL — go to [[SQL-Injection(SQLi)]] |
| Character reflected unescaped in the HTML body or an attribute | HTML/JS — go to [[Cross-Site-Scripting(XSS)]] |
| Response delay after `;`, `|`, `` ` `` , `$` | Shell — go to [[OS-Command-Injection]] |
| `7*7` rendered as `49` | Template engine — server-side template injection |
| XML parse error on `<`, `&` | XML parser — go to [[XML-eXternal-entity(XXE)-Injection]] |
| 403 / connection reset on one specific character | WAF signature, not application behaviour |

### 4. Note what the filter strips

Keep a per-parameter table of which characters survive round-trip. A parameter that returns everything *except* `'` and `"` is quote-filtered but may still be injectable numerically. A parameter that silently drops `<` but keeps `` ` `` is HTML-sanitised but not shell-safe.

---

## Composite Probe Strings

Three strings that carry every high-value character at once. Use these as a fast first pass when you have hundreds of parameters and want to triage; follow up with single characters on anything that reacts.

```text
'"&/;\!$%()*+,:=<>?@[]^_`{|}~#^.
%27%22%26%2F%3B%5C%21%24%25%28%29%2A%2B%2C%3A%3D%3C%3E%3F%40%5B%5D%5E%5F%60%7B%7C%7D%7E%23%5E%2E
--'`"><img src=x>test${{7*7}}
```

The third line is a **polyglot**: `--` and `'` probe SQL comments and string breakout, `` ` `` probes shell command substitution, `"><img src=x>` probes HTML attribute breakout (a broken-image icon in the rendered page is a positive), and `${{7*7}}` probes template evaluation (a literal `49` in the response is a positive). One request, five hypotheses.

---

## Raw Metacharacters

Send each on its own. Grouped by the interpreter that cares most about it, though most characters matter to more than one.

```text
'
"
&
/
;
\
!
$
%
(
)
*
+
,
:
=
<
>
?
@
[
]
^
_
`
{
|
}
~
#
^
.
```

Quick orientation for the highest-signal entries:

| Character | Primary meaning downstream |
|---|---|
| `'` `"` | String delimiters — SQL, shell, JS, XPath, LDAP filters. |
| `;` `\|` `&` `` ` `` `$` | Shell command separators and substitution. |
| `<` `>` `/` | HTML/XML tag syntax. |
| `%` `_` `*` | SQL `LIKE` and LDAP wildcards — useful for blind enumeration. |
| `(` `)` | LDAP filter grouping, XPath predicates, shell subshells. |
| `\` | Escape character — doubling it (`\\`) often defeats naive escaping. |
| `{` `}` `$` | Template expression delimiters. |
| `.` `/` | Path traversal building blocks. |
| `#` `--` | SQL and shell comment introducers. |

---

## Single URL-Encoded

Percent-encoded once. Use in query strings and form bodies, or when the raw character is stripped by front-end JavaScript before the request is built.

```text
%27
%22
%26
%2F
%3B
%5C
%21
%24
%25
%28
%29
%2A
%2B
%2C
%3A
%3D
%3C
%3E
%3F
%40
%5B
%5D
%5E
%5F
%60
%7B
%7C
%7D
%7E
%23
%5E
%2E
```

> [!tip]
> `%25` (an encoded `%`) is worth testing on its own. If it comes back as a literal `%` in an error message the value was decoded once; if it comes back as `%25` it was not. That single result tells you whether the double-encoded set below is worth sending.

---

## Double URL-Encoded

The `%` of each sequence above is itself encoded (`%` → `%25`). These survive one decoding pass and arrive at the application as the single-encoded forms.

```text
%2527
%2522
%2526
%252F
%253B
%255C
%2521
%2524
%2525
%2528
%2529
%252A
%252B
%252C
%253A
%253D
%253C
%253E
%253F
%2540
%255B
%255D
%255E
%255F
%2560
%257B
%257C
%257D
%257E
%2523
%255E
%252E
```

This layer is the classic WAF bypass: the inspecting device decodes once, sees `%27`, decides it is not a quote, and forwards it; the application framework decodes again and hands a real `'` to the query builder.

---

## HTML Entity-Encoded

Numeric and named character references. Useful in two directions — as input, to test whether the server decodes entities before using a value; and as a reading aid, to recognise these forms when they appear in a response.

```text
&#39;
&quot;
&amp;
&#47;
&#59;
&#92;
&#33;
&#36;
&#37;
&#40;
&#41;
&#42;
&#43;
&#44;
&#58;
&#61;
&lt;
&gt;
&#63;
&#64;
&#91;
&#93;
&#94;
&#95;
&#96;
&#123;
&#124;
&#125;
&#126;
&#35;
&#94;
&#46;
```

Seeing `&lt;` in a response where you sent `<` means the output encoder is doing its job — that sink is not XSS-injectable. Seeing your raw `<` means it is.

---

## Adapting to a Target

- **Numeric parameters.** If a value is used unquoted (`WHERE id = $id`), quotes will not break it. Probe with `+`, `-`, `*`, `(` and arithmetic (`2-1` returning the same page as `1`) instead.
- **JSON bodies.** Raw `"` and `\` break JSON parsing before reaching the app. Escape them for transport (`\"`) so the *decoded* value carries the metacharacter.
- **Headers.** `User-Agent`, `Referer`, `X-Forwarded-For` and `Cookie` are stored and later rendered or logged far more often than people expect. Send the raw set there too.
- **Multi-byte and Unicode.** Where a filter is byte-oriented, overlong UTF-8 and full-width equivalents (`＜` U+FF1C, `＇` U+FF07) sometimes survive normalisation into a dangerous character.
- **Stop at the boundary.** This set finds the boundary. Crossing it is the job of the class-specific note; do not escalate to a destructive payload without confirming scope.

---

## Detection

What this activity looks like from the defensive side:

- **Volume and shape.** Hundreds of requests to the same endpoint with a single-character difference in one parameter, arriving faster than a human types, usually from one source IP or one session.
- **Application error rate.** A spike in 500s and in database or parser exception traces on a single route is the strongest signal — far more reliable than matching payload strings.
- **Encoded-layer indicators.** `%25` followed by two hex digits (`%2527`, `%253C`) in a request has almost no legitimate use. Log the raw, pre-decode URI so this is visible at all; many access logs record the decoded form and destroy the evidence.
- **Entity references in non-HTML fields.** `&#39;` arriving in an API JSON field or a header is anomalous.
- **What to log.** Raw request line, all headers, response status, response length, and processing time per request. The length-and-timing pair is what makes a later "was this a successful blind injection?" question answerable.

---

## Remediation

The whole class fails when input never reaches an interpreter as syntax. Ranked by how much it actually buys you:

1. **Use context-aware parameterisation at every sink.** Prepared statements with bound parameters for SQL, `execve`-style argument arrays (never a shell string) for OS commands, parameterised LDAP and XPath APIs, and a sandboxed template engine with autoescaping. This is the only control that makes the metacharacter *structurally* inert, and it makes every payload in this note a harmless literal string.
2. **Encode on output, for the destination context.** HTML body, HTML attribute, JavaScript string, URL component and CSS each need a different encoder. Let the framework's templating layer do it; do not hand-roll.
3. **Validate positively, not negatively.** Allowlist by type, length, format and range (`id` is an integer 1–10^7; `sort` is one of four literal strings). Denylisting characters is what the double-encoded section above exists to defeat.
4. **Normalise exactly once, before validation.** Decide the canonical form (decode, then Unicode-normalise), do it in one place, validate the result, and never decode again downstream. Decode-after-validate is the bug the double-encoding layer exploits.
5. **Return generic errors.** A uniform 400 with no parser text removes the feedback channel this entire methodology depends on. Log the detail server-side; show the client nothing.
6. **Treat the WAF as telemetry, not as the control.** It is useful for alerting and rate-limiting on the patterns in the Detection section. It is not a substitute for items 1–4.

---

## References

- OWASP Web Security Testing Guide — <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Input Validation Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html>
- OWASP Injection Prevention Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html>
- PortSwigger Web Security Academy — <https://portswigger.net/web-security>
- CWE-20: Improper Input Validation — <https://cwe.mitre.org/data/definitions/20.html>

---

## Related
- [[Web-Applications-Attacks-and-Bypasses]] — the attack classes these probes are hunting for.
- [[Methods-of-Giving-Input-in-Web-Applications]] — every place a parameter can be injected.
- [[SQL-Injection(SQLi)]] — follow-up once a quote produces a database error.
- [[SQL-Injection-Payload-List]] — the class-specific SQL payload collection.
- [[Cross-Site-Scripting(XSS)]] — follow-up once a character reflects unescaped.
- [[Generic-XSS-Payloads]] — the class-specific XSS payload collection.
- [[OS-Command-Injection]] — follow-up once a shell separator produces a delay.
- [[Command-Injection-Payload]] — the class-specific command-injection collection.
