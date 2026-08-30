# SQL Injection

This sub-area covers SQL injection end to end — building the lab, fingerprinting the injection context, enumerating with `information_schema`, and exploiting through error-based, union, blind, out-of-band, and automated techniques.

> [!info] Sub-area of a module
> Part of the **[[Injection/Readme|Injection Attacks]]** module.

## Overview

SQL injection is the largest single topic in this course, and this folder is structured to be worked through rather than browsed. The concept notes come first — [[SQL-Injection(SQLi)]] for what the flaw is and why it keeps happening, [[Types-of--SQL-Injections(SQLi)]] for the taxonomy that names every technique you will meet later, and [[Different-forms-of-building-SQL-queries]] for the PHP quoting and bracketing styles that determine exactly what you have to close before your payload parses. That last note is the one that makes the rest of the folder make sense: almost every lab in this sub-area is the same vulnerability wearing a different pair of quotes.

Next comes the lab environment. [[Sql-Injection(sqli)-Lab-setup]] creates the MySQL database and `users` table that every `.php` lab in this tree queries, and [[User-Management-System]] builds a small registration/login application (`connection.php`, `register.php`, `login.php`, `protected_page.php`, `profile.php`, `logout.php`) used for authentication-bypass and second-order work. Build both before starting, because the technique notes assume they exist.

The exploitation notes then fan out. [[Using-information_schema-for-SQL-Injection]] is the enumeration backbone — databases, tables, columns, rows — and every technique in the three sub-folders ultimately drives those same queries through a different oracle. [[Injection/SQL-Injection/Error-based-Basic-Injection/Readme|Error-based Basic Injection]] covers verbose-error and union extraction across a ten-part lab series. [[Injection/SQL-Injection/Double-Query-Injection/Readme|Double Query Injection]] covers the subquery-and-aggregate trick that forces a duplicate-key error containing your data. [[Injection/SQL-Injection/Blind-Injection/Readme|Blind Injection]] covers the boolean and time oracles for when nothing at all is echoed. Around them sit [[Authentication-Bypass-SQL-Injection]] (four vulnerable login pages), [[Dumping-Data-Injection]] (`INTO OUTFILE` / `LOAD_FILE` file read and write, including the MySQL `secure_file_priv` configuration that enables it), [[Out-of-Band-SQL-Injection-(OOB-SQLi)]], [[PostgreSQL-Command-Execution]] (the PostgreSQL counterpart to Dumping-Data's MySQL escalation — `COPY FROM PROGRAM`, large objects, `pg_read_file`), and the short [[Second-Order-SQL-Injection]] note. Automation is covered by [[Sqlmap]] and [[Ghauri]].

The payload reference is now four technique notes behind a hub. [[SQL-Injection-Payload-List]] keeps the first-touch fuzz strings, the numeric probes, the authentication-bypass tautologies and the scanner inventory, and links out to [[SQLi-DBMS-Fingerprinting]] (read this first), [[SQLi-Union-Payloads]], [[SQLi-Blind-Payloads]] and [[SQLi-WAF-Bypass-Payloads]]. [[Authentication-Bypass-Payloads-SQL-Injection]] remains a short bare list of tautology strings, useful as fuzzing input rather than as a study note. Note also that the labs and payloads throughout this folder are **MySQL-specific** — the concepts transfer to PostgreSQL, MSSQL, and Oracle, but the syntax, comment markers, and metadata tables do not.

## Learning Objectives

By the end of this module you will be able to:

- Stand up the MySQL lab database and the vulnerable PHP applications the rest of the folder depends on.
- Determine an injection point's context — numeric, single-quoted, double-quoted, parenthesised — from its error behaviour, and craft the matching prefix and suffix.
- Enumerate a MySQL server through `information_schema`: schema names, table names, column names, and row data, one offset at a time.
- Choose the right extraction oracle for the target — verbose error, union, double-query error, boolean differential, timing delay, or out-of-band callback.
- Bypass authentication on a login form and recognise when stored input creates a second-order injection.
- Read and write server files through the database where privileges and `secure_file_priv` permit, and understand the web-shell escalation that follows.
- Drive `sqlmap` and `ghauri` with a manual proof of concept as the starting point, including POST bodies, cookies, CSRF tokens, and tamper scripts.

## Topics Covered

This module contains **42 notes**, of which 19 sit at this level and the rest in three sub-folders.

| Note | Topic |
| --- | --- |
| [[SQL-Injection(SQLi)]] | Concept note — what SQLi can achieve, why it happens, and the common misconceptions about it. |
| [[Types-of--SQL-Injections(SQLi)]] | Taxonomy — in-band (error-based, union-based), blind (boolean, time), and out-of-band SQLi. |
| [[Different-forms-of-building-SQL-queries]] | The PHP query-construction and quoting styles that define your injection context, and why each is vulnerable. |
| [[Sql-Injection(sqli)-Lab-setup]] | Lab build — create the `sqli_db` database and `users` table that the `.php` labs in this tree query. |
| [[User-Management-System]] | A small vulnerable registration/login application (`connection.php`, `register.php`, `login.php`, `protected_page.php`, `profile.php`, `logout.php`) used as a realistic target. |
| [[Using-information_schema-for-SQL-Injection]] | Enumeration backbone — MySQL console commands and union payloads for listing schemas, tables, columns, and user data. |
| [[Authentication-Bypass-SQL-Injection]] | Four vulnerable login pages (`login-1.php` … `login-4.php`) covering single-quote, double-quote, and parenthesised contexts, each with its own bypass payload set. |
| [[Authentication-Bypass-Payloads-SQL-Injection]] | **Reference dump.** Bare list of tautology and operator payloads for login forms. |
| [[Dumping-Data-Injection]] | MySQL `secure_file_priv` configuration, `INTO OUTFILE` / `LOAD_FILE` file write and read, and web-shell drop payloads. |
| [[PostgreSQL-Command-Execution]] | The PostgreSQL escalation path — `COPY … FROM PROGRAM` for direct command execution, large objects and `pg_read_file` for server file read/write, and untrusted PLs; framed around the database role's privilege, since that is what decides RCE-versus-data. |
| [[Second-Order-SQL-Injection]] | Short note on injection that fires when previously stored input is later concatenated into a query. |
| [[Out-of-Band-SQL-Injection-(OOB-SQLi)]] | Exfiltration over DNS/HTTP side channels, database-specific methods, example payloads, and an `oob-sqli.php` lab. |
| [[Sqlmap]] | `sqlmap` usage — risk and level tuning, enumeration, data extraction, shell access, cookie/POST/CSRF handling, and the tamper-script catalogue. |
| [[Ghauri]] | `ghauri` — installation (including `pipx`), basic usage, enumeration, extraction, session handling, and running saved Burp requests. |
| [[SQL-Injection-Payload-List]] | Payload hub — first-touch fuzz strings, numeric probes, authentication-bypass tautologies, scanner inventory, and the index to the four technique payload notes below. |
| [[SQLi-DBMS-Fingerprinting]] | Telling MySQL, PostgreSQL, MSSQL, Oracle and SQLite apart from error text, blind syntax differentials, and version and identity functions. Read before choosing payloads. |
| [[SQLi-Union-Payloads]] | `ORDER BY` and `NULL` column counting, type matching, reflected-position discovery, and per-DBMS aggregate extraction. |
| [[SQLi-Blind-Payloads]] | Boolean true/false pairs and the full time-based set, with the per-DBMS delay functions and a working binary-search extractor. |
| [[SQLi-WAF-Bypass-Payloads]] | Comment injection, case and encoding variation, whitespace alternatives, transport-level evasion — and why every one of them is brittle. |
| [[Injection/SQL-Injection/Error-based-Basic-Injection/Readme\|Error-based Basic Injection]] | Sub-folder hub — verbose-error fingerprinting, `ORDER BY` column counting, `UNION ALL` extraction, and a ten-part progressive lab series. |
| [[Injection/SQL-Injection/Double-Query-Injection/Readme\|Double Query Injection]] | Sub-folder hub — subquery plus aggregate/`FLOOR(RAND())` duplicate-key errors used to leak data, with a four-part lab series. |
| [[Injection/SQL-Injection/Blind-Injection/Readme\|Blind Injection]] | Sub-folder hub — boolean-differential and time-delay oracles for targets that echo neither data nor errors. |

## Practical Labs

> [!note] Hands-on labs
> Do the setup first: [[Sql-Injection(sqli)-Lab-setup]] for the database, then [[User-Management-System]] for the application. Every `.php` lab note in this tree assumes both exist and that the scripts sit in a local web root you control. A sensible order is error-based → union → double-query → boolean-blind → time-blind → out-of-band, because each technique needs a weaker oracle than the last. Practise the automated tools only after you have exploited the same parameter by hand, so you can verify what the tool reports. The course-wide `Practical-Labs/` collection adds disposable targets via DVWA-Lab-Setup and Vulnerable-Web-Applications-for-Penetration-Testing, and [[Lab-DVWA-SQL-Injection]] is the consolidated guided lab for this sub-area — a beginner-level run against a real `vulnerables/web-dvwa` container whose every response body is verbatim captured output, so a divergence from the note is real information about your setup.

## Best Practices

- Establish the context before the payload. Send `'`, `"`, `)`, `')`, and `")` one at a time and let the error tell you what to close; guessing costs more time than probing.
- Confirm with a differential (`AND 1=1` versus `AND 1=2`) before attempting extraction — it distinguishes a real injection from an application that simply errors on odd input.
- Count columns with `ORDER BY n` before writing a `UNION SELECT`; then find which column is actually rendered by placing markers in each position.
- Enumerate in order — schema, table, column, row — and keep a note of your `LIMIT` offsets so an interrupted crawl can be resumed.
- Prefer `--+`, `-- -`, or `%23` as comment markers on MySQL; a bare `--` without trailing whitespace is not a comment.
- Use `group_concat()` to collapse a per-offset crawl into a single response once you know the injection works, and fall back to offsets when output is truncated.
- Give automated tools everything you already know — technique, parameter, prefix, suffix, cookie, `--dbms=mysql` — rather than letting them rediscover it noisily.

## Security Considerations

> [!warning] SQL injection reaches data, files, and sometimes the operating system
> A successful injection can dump every record in the database, read arbitrary files the database user can reach, and — with `FILE` privilege and a permissive `secure_file_priv` — write a web shell into the document root. Test only systems you own or are explicitly authorised to test, and treat any confirmed finding as high or critical.

- Never inject anything that modifies data on a live target. `INSERT`, `UPDATE`, `DELETE`, and stacked queries belong in the lab only.
- The MySQL configuration changes in [[Dumping-Data-Injection]] (`secure-file-priv=""`, `bind-address=0.0.0.0`) deliberately weaken the server to make the technique demonstrable. Apply them only to a disposable lab instance and never to anything reachable from a network you do not control.
- `sqlmap --risk=3` and `--os-shell` can write data and files to the target; keep defaults unless you have explicit permission and a rebuildable target.
- Time-based blind extraction issues thousands of requests and holds database connections open — it is both loud and capable of degrading service. Scope it with the client.
- Out-of-band techniques send target data to an external host; get that agreed in writing before using DNS or HTTP callbacks.
- The remediation to recommend is always parameterised queries or prepared statements with bound variables, plus least-privilege database accounts. Escaping functions, blacklists, and WAF rules are secondary and repeatedly bypassed.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| No error and no behaviour change on `'` | The parameter may be numeric or the errors suppressed. Try context probes without quotes, and move to blind techniques — see the Blind Injection sub-folder. |
| Errors stopped appearing after a config change | `display_errors` is off. [[Disable-PHP-Error-Display]] documents the setting; re-enable it in the lab, or switch oracles on a real target. |
| `UNION SELECT` reports a column-count mismatch | Column count is wrong — establish it with `ORDER BY n` first, incrementing until the query errors. |
| Union works but no data appears on the page | Your data is in a column the template never renders, or the first row still wins. Use `id=-1` (or another non-matching value) and put markers in every column to find a visible one. |
| Comment marker appears to be ignored | MySQL needs whitespace after `--`. Use `--+`, `-- -`, or `%23`. |
| Payload works in the URL bar but not through Burp | Encoding differs — `+`, `#`, and `&` need URL-encoding in a query string but not always in a POST body. Check what actually left the client. |
| `INTO OUTFILE` denied | The database user lacks `FILE`, or `secure_file_priv` restricts the write directory. Check `SHOW VARIABLES LIKE 'secure_file_priv';`. |
| `sqlmap` says the parameter is not injectable | Supply the session cookie, raise `--level` for header and cookie parameters, set `--dbms`, and pass the `--prefix`/`--suffix` you proved manually. |

## References

- [PortSwigger Web Security Academy — SQL injection](https://portswigger.net/web-security/sql-injection)
- [OWASP — SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP Cheat Sheet — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [MySQL Reference Manual — INFORMATION_SCHEMA Tables](https://dev.mysql.com/doc/refman/8.0/en/information-schema.html)
- [MySQL Reference Manual — SELECT ... INTO OUTFILE](https://dev.mysql.com/doc/refman/8.0/en/select-into.html)
- [sqlmap project](https://github.com/sqlmapproject/sqlmap)
- [Ghauri project](https://github.com/r0oth3x49/ghauri)

## Related Notes

- [[XPath-Injection]] — the same tautology and blind-extraction mindset applied to XML queries.
- [[Code-Injection]] — where an escalated SQLi web-shell drop usually ends up.
- [[Generic-Payloads]] — metacharacter seed list for finding the injectable parameter.
- [[Injection/Readme|Injection Attacks]] — parent module hub

## Navigation

- **Home:** [[Injection/Readme|Injection Attacks]]
