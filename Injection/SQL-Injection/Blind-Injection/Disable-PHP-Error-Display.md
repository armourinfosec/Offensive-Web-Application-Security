# Disable PHP Error Display

Turning off PHP's `display_errors` is the configuration change that converts the SQL injection lab from an **error-based** target into a **blind** one, so this note is lab-environment setup rather than an attack technique.

---

## Overview

Blind SQL injection is defined by the absence of feedback: the query still executes, but the application never shows you the result or the error. Practising it against a lab that happily prints `You have an error in your SQL syntax` teaches the wrong reflex — you end up reading the error instead of inferring from behaviour.

Flipping one directive fixes that:

| `display_errors` | What the lab teaches | Notes |
| --- | --- | --- |
| `On` | Error-based injection — read the DBMS error, extract data through it | [[Error-based-Basic-Injection]] |
| `Off` | Blind injection — infer state from response differences or timing | [[Boolean-based-Blind-SQL-Injection]], [[Time-based-Blind-SQL-Injection]] |

Run the lab both ways. The same vulnerable parameter, exploited two completely different ways, is the point of the exercise.

> [!note] This is also the real-world default
> Production PHP ships with `display_errors = Off` precisely because verbose errors disclose file paths, SQL fragments, table names and library versions. Turning it off in the lab is not artificial difficulty — it is what you will face on a real engagement.

---

## Find the configuration file that is actually loaded

PHP has separate `php.ini` files per SAPI (CLI, Apache, FPM). Editing the wrong one is the most common reason "nothing changed". Ask PHP where its config lives instead of guessing:

```bash
php --ini
```

```text
Configuration File (php.ini) Path: /etc/php/8.4/cli
Loaded Configuration File:         /etc/php/8.4/cli/php.ini
Scan for additional .ini files in: /etc/php/8.4/cli/conf.d
```

That output is the **CLI** SAPI. The web application is served by Apache's `mod_php`, whose config sits in the sibling `apache2` directory:

```bash
ls -d /etc/php/*/apache2
```

```text
/etc/php/8.4/apache2
```

Substitute your own PHP version in every path below — `8.2`, `8.3` and `8.4` all appear across Kali releases.

To see what the *web* SAPI is actually using, drop a one-line probe into the web root and read it in a browser, then delete it:

```php
<?php phpinfo();
```

> [!warning] Remove the probe
> A `phpinfo()` page discloses the full configuration, loaded extensions, paths and environment. It is fine for sixty seconds in an isolated lab and never acceptable anywhere else.

---

## Change the directive

- Edit the Apache SAPI configuration file:

```bash
vim /etc/php/8.2/apache2/php.ini
```

- Set the `display_errors` directive to `Off`:

```ini
display_errors = Off
```

- Save and exit the editor.

- Restart Apache so the new configuration is loaded:

```bash
systemctl restart apache2.service
```

`mod_php` reads `php.ini` once at Apache start-up, so the restart is mandatory — reloading the page will not pick up the change.

---

## Verify

Confirm the value from the CLI (remember this reads the CLI ini, so use it as a syntax check rather than proof for the web SAPI):

```bash
php -r 'var_dump(ini_get("display_errors"));'
```

The authoritative check is behavioural: request the vulnerable parameter with a deliberately broken payload and compare.

```bash
curl -s 'http://192.0.2.32/sqli/index.php?id=1%27' | head -5
```

| Before | After |
| --- | --- |
| Page renders a `mysqli` / `PDO` error naming the query and the table | Page renders empty output, a generic message, or `HTTP 500` with no detail |

Once the error text is gone, the lab is ready for [[Blind-SQL-Injection]].

---

## Related directives

| Directive | Purpose | Lab value | Production value |
| --- | --- | --- | --- |
| `display_errors` | Send errors to the browser | `Off` for blind labs, `On` for error-based labs | `Off` |
| `display_startup_errors` | Show errors raised during PHP start-up | `Off` | `Off` |
| `error_reporting` | Which error levels are generated at all | `E_ALL` | `E_ALL` |
| `log_errors` | Write errors to a log instead of the response | `On` | `On` |
| `error_log` | Destination file for logged errors | e.g. `/var/log/php_errors.log` | A monitored path |

The important pairing is `display_errors = Off` **with** `log_errors = On`. Errors do not disappear; they move somewhere only the operator can read. That is what lets a real application stay debuggable without handing the attacker a free schema dump.

```ini
display_errors = Off
display_startup_errors = Off
error_reporting = E_ALL
log_errors = On
error_log = /var/log/php_errors.log
```

Watch the log while you test — it is an excellent way to see what your injection payloads are actually doing on the server side:

```bash
tail -f /var/log/php_errors.log
```

---

## Switching back for error-based practice

To restore the error-based lab, reverse the directive and restart:

```bash
sed -i 's/^display_errors = Off/display_errors = On/' /etc/php/8.2/apache2/php.ini
systemctl restart apache2.service
```

Keep both configurations handy — walking one vulnerable parameter through error-based, boolean-based and time-based extraction in a single session is the fastest way to internalise the differences.

---

## Security considerations

- **Never enable `display_errors` on an internet-facing host.** Verbose PHP errors leak absolute filesystem paths, database names, column names, framework versions and sometimes credentials embedded in connection strings — a complete head start for an attacker.
- **Suppressing errors is not a fix for the vulnerability.** Turning the display off makes exploitation slower, not impossible; blind extraction still works. The actual remediation for the underlying flaw is parameterised queries — see [[SQL-Injection(SQLi)]].
- **A generic error page is better than a blank one.** Return a stable, non-descriptive error for all failures so that error *presence* itself is not an oracle.
- **Keep the lab isolated.** The vulnerable applications this configuration supports ([[User-Management-System]], [[Sql-Injection(sqli)-Lab-setup]]) should live on a host with no route to anything you care about.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Errors still displayed after restart | Edited the CLI or FPM `php.ini`, not the Apache one | Confirm with `phpinfo()` in the web root; edit `/etc/php/<ver>/apache2/php.ini` |
| Errors still displayed, correct file edited | The application calls `ini_set('display_errors', 1)` at runtime | Grep the source: `grep -rn "ini_set" /var/www/html` |
| Blank white page instead of a generic message | `display_errors = Off` with no error handling in the app | Expected; check `error_log` for the real error |
| Change reverted after an update | Distribution package replaced `php.ini` | Put overrides in `/etc/php/<ver>/apache2/conf.d/99-lab.ini` instead |
| `systemctl restart apache2.service` fails | Syntax error introduced in `php.ini`, or Apache config error | `php -i > /dev/null` and `apachectl configtest`, then `journalctl -xeu apache2` |
| Version path does not exist | PHP version differs from the note | `ls -d /etc/php/*/apache2` and use what is there |

---

## References

- PHP manual, `display_errors` — <https://www.php.net/manual/en/errorfunc.configuration.php#ini.display-errors>
- PHP manual, error handling configuration — <https://www.php.net/manual/en/errorfunc.configuration.php>
- OWASP WSTG-ERRH-01: Testing for Improper Error Handling — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling>

---

## Related

- [[Blind-SQL-Injection]] — the technique this configuration change unlocks.
- [[Error-based-Basic-Injection]] — the technique that requires `display_errors = On`.
- [[Boolean-based-Blind-SQL-Injection]] — inferring data from response differences once errors are hidden.
- [[Time-based-Blind-SQL-Injection]] — inferring data from response delay when there is no visible difference at all.
- [[Sql-Injection(sqli)-Lab-setup]] — building the database this lab injects against.
- [[User-Management-System]] — the vulnerable PHP application served by this Apache instance.
- [[SQL-Injection(SQLi)]] — the underlying vulnerability and its real remediation.
