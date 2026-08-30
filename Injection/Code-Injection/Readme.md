# Server-Side Code Injection

This sub-area covers server-side code injection — getting an application to execute attacker-supplied source code in its own language, most commonly through PHP's `eval()`.

> [!info] Sub-area of a module
> Part of the **[[Injection/Readme|Injection Attacks]]** module.

## Overview

Code injection is the sharpest member of the injection family. Where SQL injection gets you the database and command injection gets you a shell, code injection gets you the application's own runtime: you are writing PHP that runs inside the request, with the web server's privileges, its file handles, and its network access. The classic sink is `eval()` on user input, but the same flaw appears through dynamic `include`/`require` of a user-controlled path, `call_user_func()` with a user-controlled callback, `preg_replace()` with the legacy `/e` modifier, and `create_function()`.

[[Code-Injection]] is the class overview and hub: what separates code injection from command injection, SQL injection, template injection and deserialization; the three shapes the flaw takes (direct evaluation, the identifier as the injection point, and the parser as the sink); the runtime-agnostic find-and-confirm workflow; and the impact, detection and remediation framing for a report. It routes to the runtime-specific notes rather than carrying their payloads.

[[PHP-Code-Injection]] carries the lab series: **ten deliberately vulnerable PHP scripts**, `code-injection.php` through `code-injection-10.php`. The series is progressive — the first scripts are a naked `eval($_REQUEST['fun'])`, later ones add a `preg_match()` blacklist on `exec|system|shell_exec` that grows filter by filter, and the note then works through the bypasses: string concatenation to rebuild a function name, `call_user_func()` with `base64_decode()`, `register_shutdown_function()`, `chr()` construction, callback dispatchers such as `array_reduce`, and URL- and hex-encoded forms of the same reverse-shell one-liner. Script 9 shows why a prefix "allowlist" over an `eval()` is not one, and script 10 shows the corrected version. It also records which PHP sinks are now dead: `create_function()` and string `assert()` were removed in PHP 8.0 and `/e` no longer works.

[[Server-Side-JavaScript-Injection]] and [[Python-Code-Injection]] cover the same class in the other two runtimes most commonly met on the web. The Node note carries the `vm` escape (Node's own documentation states the module "is not a security mechanism"), the `Function` constructor route to `require`, and the shared-process impact that has no PHP equivalent. The Python note carries the `object.__subclasses__()` escape from a stripped-`__builtins__` `eval` (verified on Python 3.13, selecting by class name rather than the version-fragile index used in older write-ups), plus `pickle`, unsafe YAML loaders, and `str.format` attribute traversal.

[[Code-Injection-Payloads]] is **reference material**, not a study note. It is a categorised list of PHP one-liners: command-execution functions, file reads of `/etc/passwd`, `pcntl_exec()`, `fopen()`/`fwrite()` payloads that drop a `phpinfo()` page, an unvalidated upload handler, or a base64-encoded reverse shell into the web root. Each block has a one-line purpose note and there is a summary risk table at the end, but it is organised for copy-paste during a test rather than for reading front to back.

## Learning Objectives

By the end of this module you will be able to:

- Identify the PHP sinks that turn request data into executed code — `eval()`, dynamic `include`/`require`, `call_user_func()`, `preg_replace()` with `/e`, `create_function()`.
- Confirm code execution non-destructively with a benign probe such as `phpinfo()` or a measurable `sleep()`.
- Escalate from code execution to an interactive reverse shell, and to persistence by writing a web shell to disk.
- Defeat naive blacklist filters using concatenation, callbacks, base64 decoding, shutdown handlers, and encoding tricks.
- Explain why blacklisting function names is not a fix, and state the real remediation: remove the dynamic-execution sink, or drive it from a fixed allowlist.

## Topics Covered

This module contains **5 notes**.

| Note | Topic |
| --- | --- |
| [[Code-Injection]] | **Class overview and hub.** How code injection differs from the neighbouring injection classes, the three shapes the flaw takes, the runtime-agnostic probe-and-confirm workflow, the escalation ladder, and the impact/detection/remediation framing. Routes to the runtime notes. |
| [[PHP-Code-Injection]] | Ten progressive vulnerable PHP labs (`code-injection.php` … `code-injection-10.php`) covering `eval()` execution, the growing `preg_match()` blacklist and its bypasses (concatenation, `chr()`, `call_user_func`, base64, shutdown functions, callback dispatchers), the prefix-allowlist failure, and the corrected `switch`-based version. |
| [[Server-Side-JavaScript-Injection]] | Node.js sinks — `eval`, `new Function`, the `vm` module, template compilers — with verified `vm` and `Function` escapes, the event-loop timing oracle, cross-request state tampering, and the `execFile`/`spawn` remediation quoted from the Node docs. |
| [[Python-Code-Injection]] | Python sinks — `eval`/`exec`, `pickle`, unsafe YAML loaders, `str.format` traversal — with a verified `__subclasses__` escape from a stripped-builtins sandbox, `ast.literal_eval` and audit-hook remediation, and the Bandit rule identifiers. |
| [[Code-Injection-Payloads]] | **Reference dump.** Categorised PHP payload one-liners — command execution, file read, file write, upload-handler drop, reverse shells, base64 obfuscation — with a summary risk table. |

## Practical Labs

> [!note] Hands-on labs
> The labs are the `code-injection*.php` scripts embedded in [[PHP-Code-Injection]]. Copy each one into your local web root, hit it with the URLs given in the note, and work through the series in order — the value is in seeing each added filter and then breaking it. Start with the harmless probes (`sleep(10)`, `phpinfo()`) before moving to `exec()`-based payloads, and only run reverse-shell payloads against a VM you control with a listener you started. The parallel exercise is [[OS-Command-Injection-Example]], which reaches the same shell through a different sink. In the course-wide `Practical-Labs/` collection the nearest guided labs are [[Lab-SSTI-Jinja2-to-RCE]] — the template engine as the code sink, ending in the same reverse shell — and [[Lab-DVWA-Command-Injection]] for the shell-side comparison. There is no standalone `eval()` lab: the ten scripts in [[PHP-Code-Injection]] already are that lab, and duplicating them into `Practical-Labs/` would add a file rather than a lesson.

## Best Practices

- Probe with something observable and harmless first — `sleep(10)` gives you a timing signal, `phpinfo()` gives you the PHP version, disabled functions, and `open_basedir` in one shot.
- Read `phpinfo()` output before choosing a payload: `disable_functions` tells you whether `exec`/`system`/`passthru` are even available, and `open_basedir` tells you where you can write.
- When a filter blocks a function name, attack the *name*, not the call — build it from concatenated fragments or hand it to `call_user_func()`, rather than hunting for an unfiltered alias.
- Prefer reading a file or listing a directory to spawning a shell when proving impact; it is quieter and usually enough for the report.
- If you do write a file to prove impact, use an obviously named marker file, record the exact path, and remove it during cleanup.
- In the finding, name the sink and the line, and recommend deleting the dynamic execution rather than "sanitising input" — reviewers act on the former.

## Security Considerations

> [!warning] Code injection is full application compromise
> A working `eval()` injection gives the attacker everything the web server process can do: read the database credentials, dump the database, write a persistent web shell, and pivot into the internal network. Treat any confirmed instance as critical severity. These payloads execute real code — use them only in a lab you own or an engagement you are explicitly authorised for.

- The reverse-shell and file-write payloads in [[PHP-Code-Injection]] and [[Code-Injection-Payloads]] create persistent backdoors. Anything you drop, you own — track it and delete it.
- Blacklisting function names (`preg_match('/exec|system|shell_exec/')`) is the anti-pattern the lab series exists to disprove; do not recommend it as a fix.
- `disable_functions` and `open_basedir` in `php.ini` are defence in depth that reduce blast radius; they do not remove the vulnerability.
- The real remediation is to eliminate the dynamic-execution sink. Where dynamic dispatch is genuinely required, map user input through a fixed allowlist of permitted operations and never let the input itself become code.
- Run PHP as a low-privilege user with a web root the process cannot write to, so a code-execution bug cannot become a persistent web shell.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `eval()` payload produces a blank page | PHP parse error in the injected fragment — the note's scripts append `;`, so do not add your own trailing semicolon, and check quoting. Turn error display on temporarily to see the parse error. |
| `system()`/`exec()` return nothing but other PHP works | The functions are listed in `disable_functions`. Check `phpinfo()` and fall back to `file_get_contents()`, `include`, or `pcntl_exec()`. |
| Payload works in the URL but not through a form | Encoding differs between GET and POST. The `_REQUEST`-based script accepts both; re-encode metacharacters (`&`, `+`, `#`) for the transport you are using. |
| Blacklist rejects your payload | The filter is matching a literal function name. Rebuild it via concatenation, a variable-variable, or `call_user_func('sys'.'tem', 'id')` as shown in the lab series. |
| Reverse shell connects then dies immediately | The web request finished and the process was reaped. Use a payload that daemonises, or one registered through `register_shutdown_function()`, and confirm your listener is reachable from the target. |
| File-write payload reports success but the file is not served | It landed outside the web root or the directory is not writable. Use an absolute path inside the document root and check `open_basedir`. |

## References

- [OWASP — Code Injection](https://owasp.org/www-community/attacks/Code_Injection)
- [OWASP — Server-Side Includes and dynamic code evaluation testing (WSTG)](https://owasp.org/www-project-web-security-testing-guide/)
- [PHP Manual — eval()](https://www.php.net/manual/en/function.eval.php)
- [PHP Manual — Program execution functions](https://www.php.net/manual/en/ref.exec.php)
- [PHP Manual — disable_functions](https://www.php.net/manual/en/ini.core.php)
- [OWASP Cheat Sheet — Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)

## Related Notes

- [[OS-Command-Injection]] — the neighbouring sink; code injection often ends in a shell command anyway.
- [[Command-Injection-Payload]] — shell-side payload reference that pairs with the PHP payloads here.
- [[PHP-Code-Injection]] — the PHP lab series and blacklist bypasses.
- [[Server-Side-JavaScript-Injection]] — the same class in a Node.js runtime.
- [[Python-Code-Injection]] — the same class in a Python runtime.
- [[XPath-Injection]] — same input-becomes-syntax pattern against an XML query engine.
- [[Generic-Payloads]] — metacharacter seed list for finding the injection point in the first place.
- [[Injection/Readme|Injection Attacks]] — parent module hub

## Navigation

- **Home:** [[Injection/Readme|Injection Attacks]]
