# OS Command Injection

This sub-area covers OS command injection — reaching the server's shell through an application that builds a system command from user input, including the blind variant where no output comes back.

> [!info] Sub-area of a module
> Part of the **[[Injection/Readme|Injection Attacks]]** module.

## Overview

OS command injection (shell injection) occurs when an application concatenates request data into a string that is then handed to a shell. Because the shell treats `;`, `&`, `&&`, `|`, `||`, newline, backticks, and `$( )` as syntax rather than data, a single unescaped metacharacter turns one intended command into two. The result is code execution as the web server user — typically enough to read configuration files, harvest database credentials, and pivot inward.

The seven notes here move from theory to labs to payloads. [[OS-Command-Injection]] is the concept note: how the flaw arises, the metacharacter set, a quick Linux/Windows testing-command table, vulnerable PHP and C examples, and an unusually detailed treatment of PHP's program-execution functions (`exec`, `passthru`, `system`, `shell_exec`, backticks, `proc_open`) together with the real limits of `escapeshellarg()` and `escapeshellcmd()` — including locale, chroot, and `--` option-separator caveats straight from the PHP manual. It also documents **WorstFit** (Orange Tsai and splitline, January 2025): Windows' ANSI best-fit charset conversion silently rewrites characters your escaping function never considered dangerous *after* it has already run, defeating `escapeshellarg()`-style escaping without touching a single ASCII metacharacter — the CVE-2024-4577 PHP-CGI bypass, filename smuggling, argument splitting, and environment-variable confusion this produces beyond command injection are covered in full.

[[OS-Command-Injection-Example]] is the lab spine and the largest note in the sub-area. It walks through **eight vulnerable PHP scripts** (`os-command-injection.php` … `os-command-injection-8.php`), each with the annotated source, an explanation of the specific weakness, and its own payload set. The series is progressive: it starts with a raw `passthru("ls -lh " . $_REQUEST['path'])` and then adds increasingly involved defences — a regex intended to validate an IP address, quoting, and escaping — with the notes showing where each one still lets a payload through. [[Blind-OS-Command-Injection-Example]] handles the case where output is discarded: it explains timing-based and out-of-band (OAST) detection, then covers three blind lab scripts with a large payload section.

[[Command-Injection-Payload]] is the **payload hub**. It explains how to choose a payload for the context you are in, then catalogues everything that comes *after* a working injection — SSI directives, Shellshock, terminal-escape log injection, Unix and Windows enumeration, Windows persistence, webshell drops, reverse shells, PHP `eval()` sinks and template-injection probes. It is a dense reference with a section index at the top; jump rather than read.

Three notes split out of it carry the material you need *before* that point. [[Command-Injection-Separators]] is the separator and substitution set — `;`, `&&`, `||`, `|`, newline, `` ` ``, `$( )` — with the quote-context probes, the argument-terminator prefixes, and the `cmd.exe` and PowerShell differences (including that `;` is not a command separator in `cmd.exe`, and that `&&`/`||` only exist from PowerShell 7). [[Command-Injection-Filter-Bypass]] is the blocklist-defeating set: quoting, `${IFS}`, `$@`, wildcards, `${PATH:0:1}`, base64/hex/`rev` encoding and case tricks, with a portability table showing which tricks are bash-only and fail on `dash`. [[Blind-Command-Injection-Payloads]] covers the no-output case — time-based ladders, out-of-band DNS and HTTP callbacks, and file-write confirmation.

## Learning Objectives

By the end of this module you will be able to:

- Spot the shell sink in application source — `system()`, `passthru()`, `exec()`, backticks, `Runtime.exec(String)` — and trace which request parameter reaches it.
- Break out of an intended command with the appropriate separator for the platform and the quoting context.
- Detect command injection with no visible output using timing delays and out-of-band DNS/HTTP callbacks.
- Retrieve output when the response is blank by redirecting to a file inside the web root and fetching it.
- Escalate from a single command to an interactive reverse shell, and recognise when a filter or regex is bypassable.
- Recommend the correct fix — avoid the shell entirely, use argument-array process APIs, validate against an allowlist — and explain why escaping is a weak second best.

## Topics Covered

This module contains **7 notes**.

| Note | Topic |
| --- | --- |
| [[OS-Command-Injection]] | Concept note — how the flaw works, shell metacharacters and separators, Linux/Windows probe commands, vulnerable PHP and C examples, PHP program-execution function reference, the practical limits of `escapeshellarg()` / `escapeshellcmd()`, and the WorstFit Windows ANSI best-fit conversion bypass that defeats escaping after the fact. |
| [[OS-Command-Injection-Example]] | Lab spine — eight annotated vulnerable PHP scripts with per-lab payload sets, progressing from unfiltered concatenation to regex and escaping defences and their bypasses. |
| [[Blind-OS-Command-Injection-Example]] | Blind exploitation — timing (`sleep`) and out-of-band detection, three blind lab scripts, a large payload collection, and mitigation notes. |
| [[Command-Injection-Payload]] | **Payload hub.** How to choose a payload for a context, then the post-execution catalogue: SSI, Shellshock, terminal-escape injection, Unix/Windows enumeration, Windows persistence, webshells, reverse shells, PHP `eval()` sinks and SSTI probes. |
| [[Command-Injection-Separators]] | The separator and substitution set across shells, quote-context probes, argument-terminator prefixes, and the `cmd.exe` / PowerShell differences. |
| [[Command-Injection-Filter-Bypass]] | Defeating blocklists — quoting, variable expansion, wildcards, encoding, `${IFS}` whitespace substitutes, case tricks, and the `commix` tamper set. |
| [[Blind-Command-Injection-Payloads]] | Time-based ladders, out-of-band DNS/HTTP callbacks, and file-write confirmation when there is no output. |

## Practical Labs

> [!note] Hands-on labs
> Copy the `os-command-injection*.php` scripts from [[OS-Command-Injection-Example]] and the `os-command-injection-blind*.php` scripts from [[Blind-OS-Command-Injection-Example]] into a local web root on a VM you own, then work the series in order — the point is to feel each added defence and find its gap. Probe with `id`, `whoami`, and `uname -a` before anything else; use `sleep`/`ping -c 10` for the blind labs and watch response time rather than response body. For out-of-band practice you need a collaborator-style listener you control (an authoritative DNS name or an HTTP endpoint on your own host) — [[Lab-Blind-SSRF-with-OOB]] builds exactly that as a fifty-line Node server, and the same listener works here. The consolidated guided lab for this sub-area is [[Lab-DVWA-Command-Injection]], run against a real DVWA container with verbatim captured output.

## Best Practices

- Enumerate the injection context before the payload: is your input inside quotes, inside an argument list, or appended to the end of the command? The separator you need follows from that.
- Try the full separator set — `;`, `&&`, `||`, `|`, `&`, newline, `` ` ` ``, `$( )` — because filters typically block a subset and platform behaviour differs between `sh` and `cmd.exe`.
- On Windows targets remember `&`, `&&`, `|`, and `||` work but `;` generally does not, and use `ver`, `ipconfig /all`, `tasklist` as probes instead of their Unix equivalents.
- Use a timing probe as your universal oracle — it works whether or not output is echoed, and it produces an unambiguous yes/no.
- When output is suppressed but the web root is writable, redirect to a file under the document root and retrieve it over HTTP; it is faster than character-by-character blind extraction.
- Keep OAST callbacks uniquely labelled per payload (a distinct subdomain per attempt) so you can tell which injection point actually fired.

## Security Considerations

> [!warning] This is remote code execution on the host, not just the app
> Command injection runs arbitrary commands as the web server user. Confirmed instances are critical: they lead to credential theft, lateral movement, and persistence. Only test systems you own or are explicitly authorised to test, and prefer the least destructive proof that establishes impact.

- Avoid destructive probes. `id`, `whoami`, and `uname -a` prove execution; `rm`, `mv`, and anything touching application data do not belong in a proof of concept.
- Long `sleep` payloads tie up worker processes and can cause a denial of service on a small target — keep delays short and the request count low.
- Out-of-band callbacks send target data to an external host; confirm this is in scope before using DNS or HTTP exfiltration.
- Files you write into the web root to capture output are attacker-reachable. Name them distinctly, record them, and delete them during cleanup.
- The remediation to recommend is to stop invoking a shell: use language APIs, or a process API that takes an argument array so the OS never re-parses the string. Escaping (`escapeshellarg()`) is a mitigation, not a fix — as the concept note explains, commands that interpret their own options can still be abused.
- Run the application as an unprivileged user with a read-only document root so a successful injection cannot become persistence.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Injected command produces no visible output | Either output is discarded or the response is buffered away. Switch to the blind workflow in [[Blind-OS-Command-Injection-Example]] — timing or OAST. |
| `;` separator has no effect | The target is Windows `cmd.exe`, or the app passes the string to a process API that does not spawn a shell. Try `&`, `&&`, `|`, or newline. |
| Payload breaks the page with a quoting error | Your input landed inside quotes. Close the quote first (`'` or `"`), then inject, then either comment or re-open the quote so the tail of the command still parses. |
| Timing payload never delays | `sleep` may not exist or the request has its own timeout. Try `ping -c 10 127.0.0.1` on Linux or `ping -n 10 127.0.0.1` on Windows. |
| DNS callback never arrives | Egress DNS is filtered, or the resolver cached the lookup. Use a fresh unique subdomain per attempt and try an HTTP callback as a fallback. |
| A validation regex blocks everything you send | Read the regex in the lab note — anchoring and character-class gaps are the usual weakness, and newline handling in particular is often wrong. |
| Reverse shell fails while `id` works | Outbound egress is blocked or the shell binary is missing. Test outbound connectivity first, and fall back to writing output to a retrievable file. |

## References

- [PortSwigger Web Security Academy — OS command injection](https://portswigger.net/web-security/os-command-injection)
- [OWASP — Command Injection](https://owasp.org/www-community/attacks/Command_Injection)
- [OWASP Cheat Sheet — OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [PHP Manual — Program execution functions](https://www.php.net/manual/en/ref.exec.php)
- [PHP Manual — escapeshellarg()](https://www.php.net/manual/en/function.escapeshellarg.php)
- [PHP Manual — proc_open()](https://www.php.net/manual/en/function.proc-open.php)

## Related Notes

- [[Command-Injection-Separators]] — the separator and substitution set, and the platform differences.
- [[Command-Injection-Filter-Bypass]] — techniques for getting past a metacharacter or keyword blocklist.
- [[Blind-Command-Injection-Payloads]] — timing, out-of-band and file-write confirmation channels.
- [[Code-Injection]] — the language-level sibling; PHP code injection usually ends in a shell command too.
- [[Code-Injection-Payloads]] — PHP payloads that reach the same shell through `eval()`.
- [[Generic-Payloads]] — metacharacter seed list for locating the injection point.
- [[SQL-Injection(SQLi)]] — same root cause against a different interpreter.
- [[Injection/Readme|Injection Attacks]] — parent module hub

## Navigation

- **Home:** [[Injection/Readme|Injection Attacks]]
