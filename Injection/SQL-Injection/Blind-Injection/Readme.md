# Blind SQL Injection

This sub-area covers blind SQL injection — extracting data one true/false answer at a time when the application returns neither query results nor database errors.

> [!info] Sub-area hub
> Part of the **[[Injection/SQL-Injection/Readme|SQL Injection]]** sub-area of the [[Injection/Readme|Injection Attacks]] module.

## Overview

Blind SQL injection is what remains when the easy oracles are gone. The query is still injectable, but the page shows no data and no error, so you cannot read anything directly. Instead you turn the injection into a question the database can only answer yes or no, and ask it thousands of times. Two oracles do the work: a **boolean** oracle, where a true condition renders one page and a false condition renders another, and a **timing** oracle, where a true condition triggers `SLEEP()` and the response arrives measurably late. Timing is the fallback when even the page content is identical.

[[Blind-SQL-Injection]] is the concept note — the two types, how the true/false inference works, the exploitation sequence, and prevention. The two technique notes are lab-driven and follow the same shape as the rest of this course: [[Boolean-based-Blind-SQL-Injection]] walks through `blind-injection-boolean-type.php` and its POST counterpart with annotated source, then gives a payload progression from basic injection tests through always-true/always-false conditions to character-by-character extraction of the database name, tables, and columns. [[Time-based-Blind-SQL-Injection]] does the same for `blind-injection-time-based.php` and its POST variant, and adds a useful section on query terminators and comment syntax.

Two supporting notes round it out. [[SQL-Commands-Used-in-Blind-SQL-Injection]] is the console-side reference: the raw MySQL statements — `SUBSTRING()`, `ASCII()`, `LENGTH()`, `IF()`, `SLEEP()`, `BENCHMARK()` — run directly in the client so you can see what the injected condition actually evaluates, split into a boolean section and a time-based section. [[Disable-PHP-Error-Display]] is a very short configuration note (turning `display_errors` off in `php.ini` and restarting Apache); it exists here because switching errors off is exactly what turns an error-based lab into a blind one, so it is the bridge between the two techniques rather than a topic in its own right.

You should already be comfortable with error-based and union extraction before starting here — blind injection asks for the same `information_schema` data, just through a much narrower channel.

## Learning Objectives

By the end of this module you will be able to:

- Recognise when an injection point is exploitable but blind, and decide between a boolean and a timing oracle.
- Build a reliable true/false differential and validate it with control payloads before trusting any extracted character.
- Extract a value character by character using `SUBSTRING()` with `ASCII()` comparison, and determine its length first with `LENGTH()`.
- Use `IF()` with `SLEEP()` (or `BENCHMARK()`) to convert any boolean condition into a measurable delay.
- Apply the same technique through a POST body as well as a query string.
- Explain why blind injection is slower but not less severe, and why suppressing errors is a mitigation of the symptom, not of the flaw.

## Topics Covered

This module contains **5 notes**.

| Note | Topic |
| --- | --- |
| [[Blind-SQL-Injection]] | Concept note — boolean-based versus time-based, how inference works, exploitation steps, prevention, and references. |
| [[Boolean-based-Blind-SQL-Injection]] | Lab walkthrough of `blind-injection-boolean-type.php` and its POST variant, with basic tests, always-true/false conditions, and character-by-character database enumeration. |
| [[Time-based-Blind-SQL-Injection]] | Lab walkthrough of `blind-injection-time-based.php` and its POST variant, including payload probes and a section on query terminators and comment syntax. |
| [[SQL-Commands-Used-in-Blind-SQL-Injection]] | MySQL console reference — the boolean and time-based statements behind the payloads, run directly in the client so you can see what each condition evaluates to. |
| [[Disable-PHP-Error-Display]] | Short configuration note — setting `display_errors = Off` in `php.ini` and restarting Apache; the change that turns an error-based lab into a blind one. |

## Practical Labs

> [!note] Hands-on labs
> Build the database from [[Sql-Injection(sqli)-Lab-setup]] first, then drop `blind-injection-boolean-type.php`, `blind-injection-time-based.php`, and their `-post` variants (all listed in full in the notes above) into your local web root. A good exercise is to take an error-based lab you have already solved, apply [[Disable-PHP-Error-Display]], and re-solve it blind — it makes the cost of the narrower oracle concrete. Practise the manual character-by-character extraction by hand at least once before automating it with Burp Intruder or a short script; then compare your result against [[Sqlmap]] running `--technique=B` and `--technique=T` on the same parameter. A dedicated lab note under the course-wide `Practical-Labs/` collection is forthcoming.

## Best Practices

- Establish the differential before extracting anything: send a known-true and a known-false condition and confirm the two responses are reliably distinguishable (length, a specific string, or status code).
- Get the length of the target value first with `LENGTH()`; extracting characters without knowing where to stop wastes most of the requests.
- Compare with `ASCII(SUBSTRING(...,i,1))` and binary-search the character range rather than iterating all 128 values — it is roughly seven requests per character instead of dozens.
- For timing oracles, calibrate against the target's own baseline latency and use a delay comfortably above the noise; repeat any positive to rule out a slow request.
- Keep the delay short (a few seconds) and the concurrency low — long sleeps hold database connections and can take the application down.
- Automate, but verify: re-extract a handful of characters manually and confirm they match what the script produced.
- Record the exact working prefix and suffix; blind extraction is long enough that you do not want to re-derive the context halfway through.

## Security Considerations

> [!warning] Blind does not mean low impact — and it is noisy
> A blind injection yields the same data as any other SQL injection; it just takes thousands of requests to do it. That request volume is both an availability risk to the target and an unmistakable signal in logs. Only run it against systems you own or are explicitly authorised to test, and agree the volume and timing with the client first.

- Time-based payloads deliberately block a database connection for the duration of the sleep. Enough concurrent requests will exhaust the connection pool and cause an outage.
- Boolean extraction against a production system can generate tens of thousands of log lines; expect it to trigger alerting, and say so in the test plan.
- Never combine blind extraction with data-modifying statements to "speed things up" — stacked queries on a live target are out of bounds.
- Turning error display off (as in [[Disable-PHP-Error-Display]]) is good production hygiene and worth recommending, but do not let it be presented as a fix: the injection is still fully exploitable blind.
- The real remediation is unchanged — parameterised queries with bound variables, plus a least-privilege database account. Defensively, rate limiting and alerting on high-volume differential traffic will catch the extraction attempt.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| True and false conditions return identical pages | There is no boolean oracle on this response. Switch to a timing oracle, or look for a subtler differential such as response length, header, or redirect. |
| Extracted characters are garbage | Your prefix/suffix is wrong, or the comparison is case-insensitive because of the column collation. Verify with a known value first, and use `BINARY` or `ASCII()` for exact comparison. |
| `SLEEP()` payload never delays | The condition is false, the injection is not in an evaluated position, or the function is unavailable. Test with an unconditional `SLEEP(5)` first to prove the oracle. |
| Timing results are inconsistent | Network jitter is swamping the delay. Increase the sleep, reduce concurrency, and take the median of repeated requests. |
| POST variant fails where the GET one worked | Encoding — `+` and `#` behave differently in a form body. Re-encode the payload for the transport and check what Burp actually sent. |
| Extraction stalls partway through a long value | You have hit the real string length, or the row changed. Re-check with `LENGTH()` and pin the row with an explicit `LIMIT`. |
| Comment marker breaks the query | MySQL requires whitespace after `--`; use `--+`, `-- -`, or `%23`. The terminator section in [[Time-based-Blind-SQL-Injection]] covers the variants. |

## References

- [PortSwigger Web Security Academy — Blind SQL injection](https://portswigger.net/web-security/sql-injection/blind)
- [OWASP — Blind SQL Injection](https://owasp.org/www-community/attacks/Blind_SQL_Injection)
- [OWASP WSTG — Testing for SQL Injection](https://owasp.org/www-project-web-security-testing-guide/)
- [MySQL Reference Manual — String functions (SUBSTRING, ASCII, LENGTH)](https://dev.mysql.com/doc/refman/8.0/en/string-functions.html)
- [MySQL Reference Manual — SLEEP()](https://dev.mysql.com/doc/refman/8.0/en/miscellaneous-functions.html)
- [PHP Manual — display_errors](https://www.php.net/manual/en/errorfunc.configuration.php)

## Related Notes

- [[Error-based-Basic-Injection]] — the wide-channel technique this one falls back from.
- [[Double-Query-Injection(DQI)]] — another way to leak data when normal output is unavailable, using forced errors.
- [[Out-of-Band-SQL-Injection-(OOB-SQLi)]] — the third fallback oracle when neither content nor timing differs.
- [[Sqlmap]] — automates both blind oracles; use `--technique=B` and `--technique=T`.
- [[Using-information_schema-for-SQL-Injection]] — the metadata queries you are extracting one character at a time.
- [[Injection/SQL-Injection/Readme|SQL Injection]] — parent sub-area hub

## Navigation

- **Home:** [[Injection/SQL-Injection/Readme|SQL Injection]]
