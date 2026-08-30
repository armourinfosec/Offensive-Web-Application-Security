# Error-Based and Union SQL Injection

This sub-area covers the widest SQL injection channel — using verbose database errors to fingerprint a query and `UNION ALL SELECT` to read data straight out of the page.

> [!info] Sub-area hub
> Part of the **[[Injection/SQL-Injection/Readme|SQL Injection]]** sub-area of the [[Injection/Readme|Injection Attacks]] module.

## Overview

This is where SQL injection is normally learned first, because the target tells you what it is doing. Submit a single quote, read the MySQL syntax error, and you know the database engine, the shape of the query, and exactly which characters you have to balance. Once the syntax is closed, `ORDER BY n` gives you the column count, `UNION ALL SELECT` gives you a second result set, and markers in each union column tell you which position the template actually renders. From there the whole `information_schema` crawl fits into ordinary page output.

[[Error-based-Basic-Injection]] is the anchor note: the concept, the four-step workflow (break the syntax, trigger the error, read the disclosure, escalate to union), a summary table of techniques, and then the `error-based-string.php` lab worked end to end — closing the quote, joining the query with a comment, counting columns with `ORDER BY`, and extracting metadata with `UNION ALL SELECT`. [[Database-Enumeration]] is the console-side companion (its H1 is "MySQL Basic Commands and Database Enumeration"): the same `SHOW DATABASES` / `information_schema` queries run directly in the MySQL client, so you can see what the injected payload is really asking for. [[Payloads-for-error-based-SQL-injection-to-extract-information]] is **reference material** — a bare list of ready-made `union all select ... from information_schema ...` URLs stepping through `LIMIT` offsets, with no explanation attached.

The remaining **ten notes are a progressive lab series**, and they are near-identical by design. Each holds the same vulnerable PHP page differing only in how the `id` parameter is embedded — or in what half-measure the developer applied — and the payload section changes only in the prefix and suffix required to close that context. Five are GET-based and five POST-based:

| Lab | What changes | Injection context |
| --- | --- | --- |
| `error-based-string2.php` | `id=$id` | numeric, nothing to close |
| `error-based-string3.php` | `id=('$id')` | single quote + parenthesis |
| `error-based-string4.php` | `id=($id)` | parenthesis only |
| `error-based-string5.php` | `id=("$id")` | double quote + parenthesis |
| `error-based-string6.php` | `id="$id"` | double quote |
| `error-based-string-post.php` | POST form, `id='$id'` | single quote, form body |
| `error-based-string-post2.php` | POST, built by string concatenation | single quote, form body |
| `error-based-string-post3.php` | POST, `addslashes()` applied | single quote — escaping that is not enough |
| `error-based-string-post4.php` | POST, `(int)` cast applied | the one lab that is genuinely not injectable |
| `error-based-string-post5.php` | POST, `sprintf("... id='%s' ...")` | single quote — formatting is not parameterisation |

The repetition is intentional drill material, but it does mean the ten notes share most of their text. **Consolidation into a single context-matrix note is pending** and has not been done. Until then, read `error-based-string2.php` and `error-based-string-post.php` in full and skim the rest for the changed line. The POST group is the more interesting half: notes 3, 4, and 5 of that group exist specifically to contrast three developer "fixes", only one of which (`(int)`) actually works — that comparison is the point of the series and is worth doing deliberately.

## Learning Objectives

By the end of this module you will be able to:

- Fingerprint a database and an injection context from a raw MySQL syntax error.
- Close any of the common quoting and bracketing contexts — numeric, `'`, `"`, `('`, `("` — and comment away the remainder of the query.
- Determine a query's column count with `ORDER BY` and locate the rendered column with position markers.
- Extract schema, table, column, and row data using `UNION ALL SELECT` against `information_schema`.
- Read a defensive measure in source and judge whether it actually stops injection — distinguishing `addslashes()` and `sprintf()` from a real integer cast or bound parameter.
- Carry the same technique from a GET query string to a POST form body without losing the payload to encoding.

## Topics Covered

This module contains **13 notes**: three core notes and a ten-part progressive lab series.

| Note | Topic |
| --- | --- |
| [[Error-based-Basic-Injection]] | Anchor note — what error-based SQLi is, the four-step workflow, technique summary table, and the `error-based-string.php` lab covering quote closing, comment joining, `ORDER BY` column counting, and `UNION ALL SELECT` metadata extraction. |
| [[Database-Enumeration]] | MySQL console companion — `SHOW DATABASES`/`SHOW TABLES` and `information_schema` queries for schema, table, and column metadata, run directly in the client. |
| [[Payloads-for-error-based-SQL-injection-to-extract-information]] | **Reference dump.** Ready-made `union all select` URLs stepping through `LIMIT` offsets for databases, tables, columns, and rows. No prose. |
| [[error-based-string2.php]] | Lab — numeric context (`id=$id`). The fullest payload set of the GET group: `%23` comment joining, `ORDER BY` column counting, and `UNION ALL` extraction. |
| [[error-based-string3.php]] | Lab — `id=('$id')`; closing a single quote and a parenthesis with `')`. |
| [[error-based-string4.php]] | Lab — `id=($id)`; parenthesised numeric context. |
| [[error-based-string5.php]] | Lab — `id=("$id")`; double-quoted value inside parentheses. |
| [[error-based-string6.php]] | Lab — `id="$id"`; double-quoted value, non-standard SQL string quoting. |
| [[error-based-string-post.php]] | Lab — the same flaw through a POST form, `id='$id'`, with a test-payload set and usage notes. |
| [[error-based-string-post2.php]] | Lab — POST, query assembled by explicit string concatenation; identical exposure, different-looking code. |
| [[error-based-string-post3.php]] | Lab — POST with `addslashes()` applied, and why that escaping is not a sufficient defence. |
| [[error-based-string-post4.php]] | Lab — POST with an `(int)` cast; the one variant in the series that removes the injection. |
| [[error-based-string-post5.php]] | Lab — POST built with `sprintf()`; shows that string formatting is not parameterisation. |

## Practical Labs

> [!note] Hands-on labs
> Create the database with [[Sql-Injection(sqli)-Lab-setup]], then copy the `error-based-string*.php` scripts (full source is in each note) into a local web root. Work `error-based-string2.php` end to end — probe, close, count columns, find the rendered column, extract — then treat 3 through 6 as timed drills where only the prefix and suffix change. Do the POST group as a comparison exercise: run the same payload against `-post2`, `-post3`, `-post4`, and `-post5` and record which defence held and why. Finish by re-running the same parameter through [[Sqlmap]] and checking that its findings match what you extracted by hand. A consolidated lab note under the course-wide `Practical-Labs/` collection is forthcoming.

## Best Practices

- Read the error before writing a payload — the quoted fragment MySQL echoes back usually shows you the exact context you need to close.
- Establish column count with `ORDER BY n` before building any union; guessing wastes requests and produces a misleading "not injectable" impression.
- Put a distinct marker in every union column (`1,2,3,...` or short strings) to find which one the page renders, and force the original row out of the way with a non-matching id such as `id=-1`.
- Use `--+`, `-- -`, or `%23` for comments on MySQL; a bare `--` without trailing whitespace is not a comment.
- Enumerate in a fixed order — schema, table, column, row — and track your `LIMIT n,1` offsets so an interrupted crawl can resume.
- When output is truncated or only one row renders, collapse the result with `group_concat()` or keep stepping offsets rather than fighting the template.
- When you meet a defensive measure in source, ask what it does to the *type* of the value, not to its characters — that distinction is what separates `(int)` from `addslashes()`.

## Security Considerations

> [!warning] Verbose errors turn a small flaw into full schema disclosure
> Error-based injection depends on the application relaying database error text to the client. That one setting is the difference between an attacker guessing blindly and reading your schema in a handful of requests. Only test systems you own or are explicitly authorised to test.

- Union extraction reads real records. On a live target, stop at the smallest sample that proves impact rather than dumping tables.
- Do not use stacked or data-modifying statements to make extraction faster; that is out of scope on any engagement.
- The `addslashes()` and `sprintf()` labs exist to be disproved — never carry them into a remediation recommendation.
- An `(int)` cast works for genuinely numeric parameters only. It is a narrow fix, not a general one, and it does nothing for string inputs.
- Disabling `display_errors` (see [[Disable-PHP-Error-Display]]) is sound production hygiene and removes this channel, but the injection remains fully exploitable blind — recommend it as hardening, never as the fix.
- The remediation is parameterised queries with bound variables plus a least-privilege database account, so that even a successful injection reaches nothing worth taking.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Single quote produces no error at all | The context is numeric or parenthesised, or errors are suppressed. Try `)`, `')`, and `")` in turn, and check `display_errors`. |
| `ORDER BY 1` works but every union fails | Column count is still wrong — increase `ORDER BY n` until it errors; the last working `n` is your count. |
| Union parses but nothing new appears on the page | The original row is being rendered. Use `id=-1` (or any non-matching value) so only your union row survives, and put markers in each column. |
| Only one field of your union is visible | The template renders a single column. Concatenate multiple values into that one column with `concat_ws()`. |
| Comment marker is ignored | MySQL needs whitespace after `--`. Use `--+`, `-- -`, or `%23`. |
| GET payload works, POST payload does not | Encoding. `+` means space in a form body and `#` is not stripped the same way — inspect the raw request and re-encode. |
| `error-based-string-post4.php` refuses every payload | Expected. The `(int)` cast removes the injection; that lab is the control case for the series. |
| Extraction stops after the first row | You are missing the `LIMIT n,1` offset, or hitting a single-row template. Step the offset explicitly or use `group_concat()`. |

## References

- [PortSwigger Web Security Academy — SQL injection UNION attacks](https://portswigger.net/web-security/sql-injection/union-attacks)
- [PortSwigger Web Security Academy — Examining the database](https://portswigger.net/web-security/sql-injection/examining-the-database)
- [OWASP — SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [MySQL Reference Manual — UNION clause](https://dev.mysql.com/doc/refman/8.0/en/union.html)
- [MySQL Reference Manual — INFORMATION_SCHEMA Tables](https://dev.mysql.com/doc/refman/8.0/en/information-schema.html)
- [PHP Manual — Prepared statements (mysqli)](https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php)
- [OWASP Cheat Sheet — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Related Notes

- [[Different-forms-of-building-SQL-queries]] — the quoting-style reference that explains what distinguishes each lab in this series.
- [[Using-information_schema-for-SQL-Injection]] — the metadata queries every union payload here wraps.
- [[Double-Query-Injection(DQI)]] — the error-based fallback when union extraction will not render.
- [[Blind-SQL-Injection]] — where to go once error display is switched off.
- [[Authentication-Bypass-SQL-Injection]] — the same quoting contexts applied to login forms.
- [[Sqlmap]] — automates error-based and union extraction; verify its output against your manual crawl.
- [[Injection/SQL-Injection/Readme|SQL Injection]] — parent sub-area hub

## Navigation

- **Home:** [[Injection/SQL-Injection/Readme|SQL Injection]]
