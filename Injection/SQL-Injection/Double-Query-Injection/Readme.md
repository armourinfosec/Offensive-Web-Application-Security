# Double Query Injection

This sub-area covers double query injection — nesting a subquery inside an aggregate expression so MySQL raises a duplicate-key error that carries your extracted data in its message.

> [!info] Sub-area hub
> Part of the **[[Injection/SQL-Injection/Readme|SQL Injection]]** sub-area of the [[Injection/Readme|Injection Attacks]] module.

## Overview

Double query injection (DQI) is an error-based technique for the awkward middle case: the application shows database errors, but you cannot get a `UNION SELECT` to render — the column count is wrong, the output column is not displayed, or only the first row is ever used. DQI sidesteps the display path entirely. You build an expression that concatenates the value you want with a random component, group by it, and let MySQL's group-key handling collapse into a `Duplicate entry '<your data>' for key 'group_key'` error. The data comes back inside the error text rather than inside the page body.

[[Double-Query-Injection(DQI)]] is the concept and the bulk of the material. It explains the two-layer query structure, the building blocks (subqueries, `COUNT()`, `FLOOR(RAND()*2)`, `CONCAT()`, `GROUP BY`), how DQI differs from standard SQLi, and prevention. It then works through exploitation against a Bee Box target and a full extraction sequence: database version, database name, current user, then each database, table, column, and row one offset at a time. Note that the technique is **version-dependent** — the note calls out that it was demonstrated against a specific MySQL 5.7 build, and the duplicate-key behaviour it relies on is not guaranteed across all MySQL and MariaDB versions. Treat a failed DQI attempt on a modern server as expected rather than as a mistake.

The other four notes — [[double-query-injection2.php]], [[double-query-injection3.php]], [[double-query-injection4.php]], and [[double-query-injection5.php]] — are a **progressive lab series**, and they are near-identical by design. Each contains the same vulnerable PHP page differing only in how the `id` parameter is embedded in the query, and the payload section changes only in the prefix and suffix needed to close that context:

| Lab | Query construction | What you have to close |
| --- | --- | --- |
| `double-query-injection2.php` | input wrapped in `"` then `id=$id` | a double quote |
| `double-query-injection3.php` | `id=('$id')` | a single quote and a parenthesis |
| `double-query-injection4.php` | `id=($id)` | a parenthesis only |
| `double-query-injection5.php` | `id=$id` | nothing — numeric context |

The repetition is deliberate as drill material, but it does mean roughly 80% of the four notes is duplicated text. **Consolidation into a single context-matrix note is pending** and has not been done yet; until then, read note 2 in full and skim 3–5 for the changed prefix/suffix. There is no `double-query-injection1.php` note — the base case is covered inside the concept note.

## Learning Objectives

By the end of this module you will be able to:

- Explain why a `GROUP BY` over a `CONCAT()`/`FLOOR(RAND())` expression produces a duplicate-key error, and why that error is a data channel.
- Construct a working DQI payload and adapt its prefix and suffix to a numeric, single-quoted, double-quoted, or parenthesised context.
- Extract version, current database, current user, and then schema, table, column, and row data one offset at a time.
- Recognise when DQI is the right tool — errors visible but union extraction unavailable — and when to fall back to blind techniques.
- Account for MySQL version differences that make the duplicate-key behaviour unreliable on newer servers.

## Topics Covered

This module contains **5 notes**: one concept note and a four-part progressive lab series.

| Note | Topic |
| --- | --- |
| [[Double-Query-Injection(DQI)]] | Concept and main walkthrough — query structure, building blocks (`COUNT`, `FLOOR(RAND()*2)`, `CONCAT`, `GROUP BY`), difference from standard SQLi, prevention, a Bee Box exploitation section, and the full version → database → user → schema → table → column → row extraction sequence. |
| [[double-query-injection2.php]] | Lab 2 — `id` wrapped in double quotes. The most complete of the four payload sets: basic tests plus full one-by-one enumeration of databases, tables, columns, and rows. |
| [[double-query-injection3.php]] | Lab 3 — `id=('$id')`; same payloads adapted to close a single quote and a parenthesis. |
| [[double-query-injection4.php]] | Lab 4 — `id=($id)`; parenthesised numeric context. |
| [[double-query-injection5.php]] | Lab 5 — `id=$id`; bare numeric context, no quoting to escape. |

## Practical Labs

> [!note] Hands-on labs
> Build the database from [[Sql-Injection(sqli)-Lab-setup]], then place `double-query-injection2.php` through `double-query-injection5.php` (full source is in each note) in your local web root. Work note 2 end to end, extracting real values rather than copying the expected output, then treat 3, 4, and 5 as timed drills: the only thing you should need to change is the prefix and suffix. If the duplicate-key error does not appear at all, check your MySQL version before assuming the payload is wrong — see the version caveat above. A consolidated lab note under the course-wide `Practical-Labs/` collection is forthcoming.

## Best Practices

- Prove the error channel first with the shortest possible payload — get `database()` back in a duplicate-entry message before attempting a full crawl.
- Derive the prefix and suffix from the source when you have it, and from the error text when you do not; the four labs exist precisely to make that reflex automatic.
- Keep `FLOOR(RAND()*2)` as written. The technique depends on the pseudo-random value being evaluated more than once per group; "simplifying" it breaks the duplicate.
- Wrap the extracted value so you can see its boundaries — a leading marker character makes truncated error messages obvious.
- Error messages are often truncated. Extract long values in slices with `SUBSTRING()` rather than assuming you received the whole string.
- Enumerate with explicit `LIMIT n,1` offsets and record where you are; the crawl is long and easy to lose track of.
- If DQI fails on a modern MySQL or MariaDB, do not keep tuning it — move to union, `EXTRACTVALUE`-style XML error functions, or a blind oracle.

## Security Considerations

> [!warning] Verbose database errors are the vulnerability's amplifier
> DQI only works because the application relays raw database error text to the client. That single configuration choice turns an injection that leaks nothing into one that leaks the whole schema. Use these techniques only against systems you own or are explicitly authorised to test.

- The extraction sequence reads schema and row data directly; on a real target that is a confirmed data breach, so stop at the minimum needed to prove impact.
- Forcing errors deliberately generates a large volume of database error log entries and will be visible to any monitoring worth the name.
- Do not chain DQI with data-modifying statements to shortcut extraction; stacked writes on a live system are out of scope.
- Defensively, suppressing error output is worth recommending but is not a fix — the same injection remains exploitable through blind techniques, as the [[Injection/SQL-Injection/Blind-Injection/Readme|Blind Injection]] sub-area shows.
- The actual remediation is parameterised queries with bound variables, a least-privilege database account, and generic application-level error pages that log detail server-side instead of returning it.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| No duplicate-entry error, just a normal page | The payload did not parse into the query. Re-check the prefix/suffix for this lab's quoting context — that is the only difference between labs 2 through 5. |
| Payload parses but never errors | The MySQL/MariaDB version does not exhibit the duplicate-key behaviour. Confirm the version and fall back to union or blind extraction. |
| Error appears but contains no data | The `CONCAT()` subquery returned NULL or empty. Test the subquery alone (for example `database()`) before nesting anything complex. |
| Extracted value looks cut off | The error message is length-limited. Retrieve it in slices with `SUBSTRING(value, start, len)`. |
| Enumeration keeps returning the same row | The `LIMIT` offset is not advancing, or `GROUP BY` is collapsing the set. Increment `LIMIT n,1` explicitly on each request. |
| Works in the browser, fails through a proxy | Encoding of `#`, `+`, and `&` differs. Check the raw request in Burp and re-encode for the transport. |
| Subquery errors with "Subquery returns more than 1 row" | Constrain it with `LIMIT 0,1` — that is why the enumeration payloads step through offsets rather than selecting everything at once. |

## References

- [PortSwigger Web Security Academy — SQL injection (error-based techniques)](https://portswigger.net/web-security/sql-injection)
- [OWASP — SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [MySQL Reference Manual — GROUP BY and aggregate functions](https://dev.mysql.com/doc/refman/8.0/en/group-by-functions.html)
- [MySQL Reference Manual — Mathematical functions (RAND, FLOOR)](https://dev.mysql.com/doc/refman/8.0/en/mathematical-functions.html)
- [MySQL Reference Manual — INFORMATION_SCHEMA Tables](https://dev.mysql.com/doc/refman/8.0/en/information-schema.html)
- [OWASP Cheat Sheet — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Related Notes

- [[Error-based-Basic-Injection]] — the simpler error-based technique to try before reaching for DQI.
- [[Blind-SQL-Injection]] — where to go when errors are suppressed and DQI is unavailable.
- [[Using-information_schema-for-SQL-Injection]] — the metadata queries the DQI payloads wrap.
- [[Different-forms-of-building-SQL-queries]] — explains the quoting contexts that distinguish labs 2 through 5.
- [[Sqlmap]] — automates error-based extraction, including the double-query variants.
- [[Injection/SQL-Injection/Readme|SQL Injection]] — parent sub-area hub

## Navigation

- **Home:** [[Injection/SQL-Injection/Readme|SQL Injection]]
