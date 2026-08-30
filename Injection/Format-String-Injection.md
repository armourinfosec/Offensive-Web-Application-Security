# Format String Injection

A format string is the template argument to a formatting function — the first argument to C's `printf`, the string a Python `str.format()` call is invoked on, the pattern passed to Java's `String.format`. It contains literal text plus **conversion specifiers** (`%s`, `%d`, `%n`, `{0}`) that the function replaces with data at runtime. Format string injection happens when that template itself, not just the data filling it, is built from untrusted input — so the attacker controls which specifiers appear, not merely what gets substituted into them.

> [!note] Not the buffer overflow case
> The OWASP WSTG v4.2 input-validation chapter numbers two different cases `13`: **Buffer Overflow** and **Format String Injection**. `WSTG-INPV-13` is Format String Injection — confirmed directly against the vault's `wstg-cases.tsv`. Buffer overflow is a separate (non-INPV) test case in the same version and is not covered here.

## Overview

The root pattern, per the WSTG, is *"a call to a string format function that contains unsanitized user input"* — most commonly a debug or logging call like `printf(userName)` instead of the safe `printf("%s", userName)`. The first form treats whatever the user supplied *as the template*; if that string contains its own conversion specifiers, the formatting function tries to satisfy them from the argument list — with no arguments actually supplied for them to consume.

### Three severity tiers, by language

The WSTG sorts affected functions by what a successful injection actually gets an attacker, and the tiers matter for prioritising a finding:

| Tier | Languages / functions | What the attacker gets |
| --- | --- | --- |
| **Memory write** | C/C++ `printf`, `fprintf`, `sprintf`, `snprintf`; Perl `printf`, `sprintf` | Information disclosure via stack/memory reads, **and** arbitrary memory writes via `%n` — the only tier that reaches code execution |
| **Information disclosure only** | Python 2.6/2.7 and Python 3 `str.format` | No memory write primitive, but specifiers can be pointed at other in-scope variables and objects |
| **Runtime error only** | Java `String.format`/`PrintStream.format`; PHP `printf`/`sprintf` | A thrown exception/error, not a data leak or write — useful as a detection oracle, not an exploitation primitive |

## How it works, per language

### C / C++ — the memory-write case

`printf`'s conversion specifiers consume arguments positionally off the call stack. When the format string is attacker-controlled and no real arguments were passed (`printf(user_supplied_string)`), each specifier the attacker adds still consumes "the next argument" — except there isn't one, so `printf` reads whatever happens to occupy that stack slot next:

- `%p%p%p%p%p` walks the stack, printing raw pointer-sized values in hex — an information leak of stack contents, potentially including saved return addresses or canaries.
- `%s` dereferences whatever it reads as a C string pointer — frequently a crash, sometimes a targeted read.
- `%n` is the write primitive. Per the Linux man-pages `printf(3)` reference: *"The number of characters written so far is stored into the integer pointed to by the corresponding argument"* — an `int *` taken from that same unfilled argument slot. Combined with width/precision tricks to control write value and target, `%n` is what turns disclosure into arbitrary memory corruption and, historically, code execution. The man page also notes *"the behavior is undefined if the conversion specification includes any flags, a field width, or a precision"* alongside `%n` — exploitation depends on specific compiler/libc behaviour, not a portable guarantee.

**Locally verified mitigation.** Modern glibc compiled with `_FORTIFY_SOURCE=2` detects `%n` inside a format string living in writable memory (the normal case for request-derived data) and aborts rather than performing the write. Confirmed on this system (Debian, glibc 2.42):

```text
$ gcc -O2 -D_FORTIFY_SOURCE=2 -o fmt_test fmt_test.c   # fmt_test.c: printf(argv[1])
$ ./fmt_test 'AAAA%n'
*** %n in writable segments detected ***
Aborted (exit code 134)
```

Without `_FORTIFY_SOURCE`, the identical binary performs the write silently — treat `%n` exploitability as build-configuration-dependent, not a given.

### Python — information disclosure, not a write primitive

Python 3's `str.format()` resolves attribute and index access *inside* the format string (`"{0.__class__}".format(x)`). If the format string is attacker-controlled, this is a traversal primitive into the interpreter's live object graph — walking from any reachable object to `__globals__`, module config, secret keys — with no call ever made, since `str.format` only reads attributes and items. The WSTG's own example: `{event.__init__.__globals__[CONFIG][SECRET_KEY]}`.

This vault already has a verified, worked treatment of this exact traversal — including why f-strings are **not** a sink (compiled from source at parse time, so a runtime string can never become one). See [[Python-Code-Injection]] for the full mechanism and payloads; this note only places it in the WSTG's cross-language taxonomy.

### Java and PHP — oracles, not leaks

`String.format`/`PrintStream.format` validate specifier-to-argument matching strictly. Confirmed against the Java SE API documentation: a specifier with no corresponding argument throws `java.util.MissingFormatArgumentException`, a direct subclass of the unchecked `IllegalFormatException`. So `String.format(userInput)` with an unmatched `%s` throws immediately — a **detection oracle** (an unhandled exception, an HTTP 500), not a path to disclosure or corruption.

PHP's failure mode is version-dependent. Confirmed against the PHP manual: as of **PHP 8.0.0**, `sprintf`/`printf` throw `ArgumentCountError` on too few arguments; before 8.0.0 the same condition instead emitted a quiet `E_WARNING` and returned `false`. Check the target's PHP version before concluding "no crash" means "not injectable" — on 7.x the same payload fails silently.

## How to test

Send format specifiers appropriate to the target's actual language — C-style specifiers against a pure-Java stack (or vice versa) produce a false negative, since the runtime encountering the wrong tier's specifiers has no code path that treats it specially:

```text
alice                  <- baseline, must return normally
%s%s%s%n               <- C-family: memory read + write attempt
%p%p%p%p%p             <- C-family: pointer/stack readout
{0.__class__}          <- Python: attribute traversal probe
%d                      <- Java/PHP: single unmatched specifier, cheapest oracle
```

`%` and `{` both need URL encoding to survive transport; automate the sweep with `wfuzz`'s built-in encoder:

```bash
wfuzz -c -z file,fuzz.txt,urlencode "https://vulnerable_host/userinfo?username=FUZZ"
```

### Interpreting the result

A vulnerable endpoint typically errors for the tester — HTTP 500, a timeout, or a language-specific exception in the response body, such as `java.util.MissingFormatArgumentException: Format specifier '%s'` for Java, or a segmentation fault for C (implementation-dependent; a FORTIFY-hardened target aborts with a distinct message instead). The baseline and the Python probe returning 200 while the C-style specifiers return 500 is itself confirmation: the application is reacting to conversion-specifier syntax specifically, not to unusual input length.

## Tools

- **Static analysis** — Flawfinder (C/C++), FindSecurityBugs rule `FORMAT_STRING_MANIPULATION` (Java), phpsa's string-formatter analyzer (PHP); the WSTG names all three for locating format-string calls where user input reaches the template argument.
- **Manual source review** — automated scanning "may miss more subtle cases including format strings generated by complex code" (WSTG); trace every call site backward to confirm whether untrusted input reaches it.
- **`wfuzz`** with the `urlencode` encoder, for sweeping a specifier wordlist against a URL parameter.

## Impact

| Language tier | Best case for the attacker |
| --- | --- |
| C/C++, Perl | Stack/memory disclosure via read specifiers; potential arbitrary memory write and code execution via `%n`, subject to compiler/libc hardening |
| Python | Disclosure of in-process objects, configuration, and secrets reachable via attribute/index traversal — no write primitive |
| Java, PHP | Denial of service / error-based fingerprinting only — an unhandled exception or (PHP < 8) a silently wrong result, not a data leak |

## Detection

- Alert on `%n`, `%p`, or long runs of repeated specifiers (`%s%s%s%s`) in any request parameter, header, or stored field that could reach a formatting call.
- Monitor application logs for `MissingFormatArgumentException` / `IllegalFormatException` (Java), `ArgumentCountError` (PHP 8+) or `E_WARNING` from `sprintf` (PHP < 8), and process crashes with `SIGSEGV` or the FORTIFY `%n` abort message (C) — any of these appearing correlated with request parameters is a strong signal of active probing.
- Treat a spike in HTTP 500s against a single endpoint, especially one accepting free-text input echoed into logs or notifications, as worth checking against this class before assuming generic instability.

## Remediation

- **Never pass user input as the format string.** The fix is the same shape regardless of language — a fixed, trusted template, with user data passed as an *argument*:

```c
/* Vulnerable */               /* Fixed */
printf(userName);              printf("DEBUG Current user: %s", userName);
```

- **Compile C/C++ with `-Wformat -Wformat-security -Werror=format-security`** so the compiler rejects a non-literal format string at build time, and with `_FORTIFY_SOURCE=2` so any that slip through are caught at runtime rather than silently exploited.
- **Run static analysis in CI** — Flawfinder, FindSecurityBugs, or phpsa, matched to the language in the pipeline — specifically because manual review alone misses format strings assembled indirectly.
- **On PHP, target 8.0+**, both for the `ArgumentCountError` hard-fail behaviour and because the pre-8.0 silent-`false`-return failure mode is easy to miss in testing.

## References

- OWASP Web Security Testing Guide v4.2 — [WSTG-INPV-13: Testing for Format String Injection](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/13-Testing_for_Format_String_Injection)
- Linux man-pages project — `printf(3)`, definition of the `%n` conversion specifier and its undefined-behaviour conditions when combined with flags/width/precision (consulted locally via `man 3 printf`).
- Oracle — [`java.util.MissingFormatArgumentException`](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/util/MissingFormatArgumentException.html), Java SE 17 API documentation, confirming the exception hierarchy and trigger condition.
- PHP Manual — [`sprintf`](https://www.php.net/manual/en/function.sprintf.php), confirming the PHP 8.0.0 `E_WARNING` → `ArgumentCountError` change for too-few-arguments.
- Local verification — `gcc -O2 -D_FORTIFY_SOURCE=2` on Debian/glibc 2.42 demonstrating the `%n`-in-writable-segment abort described above.

## Related

- [[Python-Code-Injection]] — the bystander note this case previously lived under; carries the full, separately-verified Python `str.format` attribute-traversal mechanism this note only summarises.
- [[Code-Injection]] — parent concept note for injection into a language interpreter generally, of which Python's format-string sink is one specific case.
- [[Server-Side-Template-Injection(SSTI)]] — a related but distinct class where the attacker controls a *template engine's* syntax rather than a formatting function's specifiers.
