# Code Injection

Code injection is the class of vulnerability in which request data reaches a construct that compiles or evaluates source code at runtime, so the attacker is no longer supplying input to the application but writing part of the application itself.

> [!warning] Authorised use only
> Confirming code injection means executing code on somebody else's server. Even the "harmless" probes on this page consume server time and appear in logs, and the escalation paths in the language notes create persistent backdoors. Test only against systems you own or have explicit written authorisation for.

---

## Overview

Every injection vulnerability has the same shape: data crosses a boundary and is parsed as syntax by something on the other side. What distinguishes the members of the family is *which parser*, and therefore what the attacker gets.

| Class | Parser reached | Attacker gains |
| --- | --- | --- |
| SQL-Injection | The database query planner | The database, and sometimes the database host |
| [[OS-Command-Injection]] | The system shell | Whatever the shell and its environment permit |
| **Code injection** | **The application's own interpreter** | **The application's runtime, credentials, and network position** |
| [[Server-Side-Template-Injection(SSTI)]] | A template compiler | Usually the interpreter, via the compiler |
| [[Insecure-Deserialization]] | An object-graph reconstructor | Arbitrary code, executed during parsing |
| [[Cross-Site-Scripting(XSS)]] | The *victim's* browser | The victim's session, in their origin |
| [[LDAP-Injection-in-Web-Applications]] | A directory query engine | Directory records, and sometimes authentication bypass |
| [[XPath-Injection]] | An XML query engine | The XML document's contents |

Code injection is the most severe of them, and the reason is worth being precise about in a report. Command injection is bounded by what the shell offers and by the environment it runs in. Code injection is bounded only by the features of the injected language: the attacker inherits the application's already-authenticated database handle, its configuration and secrets in memory, its filesystem permissions, and its position on the network — all without needing a shell to exist at all. On a hardened host where `disable_functions` or a seccomp profile has removed process spawning, code injection still works; command injection does not.

The historical shape of the flaw is a feature that was supposed to be flexible: plugin systems, formula and calculator fields, "advanced filter" query boxes, rule engines, user-editable report layouts, and admin debug consoles. Each of them started as a legitimate requirement to run something the developer had not written in advance.

### What this note is, and where the detail lives

This page is the class overview and the hub. The runtime-specific sinks, probes, payloads, and filter bypasses live in three notes, because the sink families and the escape techniques differ enough that a merged treatment helps nobody:

| Note | Runtime | What it carries |
| --- | --- | --- |
| [[PHP-Code-Injection]] | PHP | `eval`, variable functions, dynamic `include`, the removed `create_function` / `/e` / string `assert` sinks, and a ten-script progressive lab defeating blacklist after blacklist |
| [[Server-Side-JavaScript-Injection]] | Node.js | `eval`, the `Function` constructor, the `vm` module (which Node documents as *not* a security mechanism), template compilers, and the shared-process impact unique to Node |
| [[Python-Code-Injection]] | Python | `eval` / `exec`, the `__subclasses__` escape from a stripped-builtins sandbox, `pickle`, unsafe YAML loaders, and `str.format` attribute traversal |
| [[Code-Injection-Payloads]] | PHP, reference | Categorised copy-paste payload list for use during a test |

The white-box counterpart — finding these sinks by reading a codebase rather than reaching them over HTTP — is covered per language in [[PHP-Sink-Taxonomy]], [[Node-JS-Sink-Taxonomy]], [[Python-Sink-Taxonomy]], [[Java-Sink-Taxonomy]], and [[DotNet-Sink-Taxonomy]], with [[Source-to-Sink-Taint-Tracing]] as the method for proving reachability. Those notes enumerate the sinks; this one and its language siblings deal with reaching them from outside.

---

## How it works

The pattern is always the same three parts: a construct that evaluates source, a string handed to it, and a request that influences the string.

```text
request parameter  ──►  string concatenation  ──►  eval / exec / compile
                                                       │
                                                       ▼
                                              attacker's code runs
```

Whether the concatenation is obvious (`eval("result = " + input)`) or hidden behind a template compiler, a deserializer, or a "call the function the user named" dispatcher, the boundary crossed is identical.

### The three shapes it takes

**1. Direct evaluation.** The application evaluates a string that includes request data. This is the honest form and the easiest to find:

```php
$x = $_GET['arg'];
eval("$myvar = $x;");
```

```text
/index.php?arg=1; phpinfo()
```

**2. The identifier is the injection point.** The application evaluates nothing, but *chooses what to call* based on user input. The user's string never becomes code; it becomes a function name, which is worse, because it evades every filter looking for code syntax:

```python
handler = getattr(module, request.args["action"])   # "action=system" is now a call
handler(payload)
```

**3. The parser is the sink.** No evaluation appears anywhere in the source, because the execution happens inside a library. `pickle.loads` invokes a callable the serialized stream names. A YAML loader constructs whatever object the document asks for. A deserializer restores a function body. These are the hardest to spot in review and the most severe in practice, because they typically run **before** any authentication or authorisation check.

### What each runtime hands over

The impact ceiling is the same everywhere — full compromise — but the fastest route differs enough to plan around:

| Runtime | Fastest high-value target | Runtime-specific twist |
| --- | --- | --- |
| PHP | Write a web shell into the document root | One process per request; no cross-request state to steal |
| Node.js | `process.env`, then `.env` | One process serves *every* user: injected state and monkey-patched functions persist for everyone, and a synchronous payload stalls the whole service |
| Python | `os.environ`, then `settings.py` / `.env` | `pickle` and YAML sinks execute during parsing, so an unauthenticated endpoint that deserializes is pre-auth RCE |
| Java / .NET | Deserialization gadget chains | Rarely a literal `eval`; see [[Insecure-Deserialization-Chains]] |

---

## Finding it

The workflow is runtime-agnostic. The specific payloads for each step are in the language notes.

### 1. Locate candidate parameters

Anything that looks like it might be interpreted: a formula, a filter expression, a sort or callback name, a template, a serialized blob, a "function" or "action" selector. `arjun` is installed here and finds parameters that are not visible in the markup:

```bash
arjun -u https://target.example.com/report --stable
```

### 2. Distinguish evaluation from reflection

Send an expression whose evaluated value differs from its literal text. A response containing `49` is evaluation; a response containing `7*7` is reflection, which is a different and far less severe finding.

| Runtime | Differential probe |
| --- | --- |
| PHP | `print(7*7)` |
| Node.js | `7*7` |
| Python | `7*7` |
| Template engines | `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` — see [[Detecting-SSTI]] |

Where the parameter is concatenated into a larger expression, break out of the surrounding string first. The escape sequences are language-specific and listed in each note.

### 3. Confirm blind sinks out of band

Most real sinks return nothing useful. Two oracles work everywhere:

- **Timing.** A measurable sleep, with a control at zero. Measure it rather than eyeballing it:
  ```bash
  for d in 0 5 10; do
    printf '%2ss -> ' "$d"
    curl -s -o /dev/null -w '%{time_total}\n' "https://target.example.com/calc?x=<payload-with-$d>"
  done
  ```
- **Out-of-band callback.** A DNS lookup or an HTTP request to infrastructure you control. DNS usually escapes egress filters that block outbound HTTP, so try it first. See [[Burp-Collaborator]] and [[Blind-Command-Injection-Payloads]].

> [!caution] Timing probes have a cost
> On a single-process runtime such as Node, a synchronous delay blocks every concurrent user. On a threaded WSGI application it consumes a worker from a small pool. Use the shortest delay that gives a clear signal, keep repetitions low, and prefer the out-of-band probe on anything resembling production.

### 4. Fingerprint before escalating

Once evaluation is confirmed, read the environment before choosing a payload: the language version (which decides whether deprecated sinks are live), the disabled-function or sandbox configuration, the working directory, and the process user. This is one request and it saves an afternoon of payloads that could never have worked.

---

## Exploitation

> [!warning] Escalate only as far as the engagement requires
> A version string and a directory listing prove the vulnerability. A reverse shell adds no evidence to the report and creates a live connection you must account for and close. Anything you write to disk, you own — record the exact path and remove it during cleanup. Agree the escalation depth with the client before you take it.

The escalation ladder, in the order it should be climbed:

1. **Prove evaluation** — arithmetic differential or a timed delay.
2. **Read the environment** — version, user, working directory, configuration.
3. **Read one high-value file** — `.env`, `settings.py`, `config.php`, or the environment block. This is usually where the report should stop.
4. **Prove write capability** — only if the engagement needs it, and with an obviously named marker file at a recorded path.
5. **Interactive session** — only with explicit authorisation; see Remote-Code-Execution-to-Reverse-shell.

Two techniques recur across all runtimes and are worth understanding as concepts rather than as payload lists:

**Building the identifier at runtime.** Every filter that blocks a function *name* is defeated by constructing that name from fragments, character codes, Base64, or a reversed string, then invoking it dynamically. PHP does this with variable functions and `call_user_func`; JavaScript with bracket notation and `[]['constructor']['constructor']`; Python with `getattr` and `__import__` on a concatenated string. The blocked literal never appears in the input. This is why blacklisting is not a control — see [[Command-Injection-Filter-Bypass]] for the shell-side version of the same argument.

**Escaping a "sandbox" that is not one.** Both Node's `vm` module and Python's stripped-`__builtins__` idiom are widely believed to be isolation boundaries and are documented by their own projects as not being one. In each case the escape works by reaching an object's constructor or class hierarchy to obtain a reference from outside the restricted scope. The verified, runnable escapes are in [[Server-Side-JavaScript-Injection]] and [[Python-Code-Injection]].

---

## Impact

| Dimension | Effect |
| --- | --- |
| Confidentiality | Complete. Application source, configuration, environment variables, database credentials, signing keys, and any file the service account can read. |
| Integrity | Complete. Arbitrary file write, and arbitrary database writes through the application's own authenticated connection — bypassing every application-layer authorisation check. |
| Availability | High. Blocking loops, process termination, or simply deleting the application. On a single-process runtime one payload can stall the whole service. |
| Persistence | A single request can drop a web shell, an upload handler, or a poisoned cache entry that survives the session — and survives an input-validation fix. |
| Lateral movement | The application server's network position is inherited: internal services, cloud metadata endpoints, and database hosts become reachable. See [[SSRF-to-Cloud-Metadata]]. |
| Regulatory | A confirmed instance is normally a reportable breach of confidentiality, not merely a vulnerability, because the attacker's access was indistinguishable from the application's own. |
| Typical severity | Critical. |
| CWE | [CWE-94: Improper Control of Generation of Code](https://cwe.mitre.org/data/definitions/94.html); [CWE-95: Eval Injection](https://cwe.mitre.org/data/definitions/95.html); [CWE-502](https://cwe.mitre.org/data/definitions/502.html) for the deserialization sub-case. |

For the business framing: data theft of credentials and payment information, unauthorised access and privilege escalation, service disruption and downtime, and the financial and reputational loss that follows a disclosed compromise of a production application.

---

## Detection

Detection splits into finding the sink before deployment and catching exploitation at runtime. Both are needed; neither substitutes for the other.

**Static review.** Grep locates the sinks in minutes; the work is proving that request data reaches them, which is [[Source-to-Sink-Taint-Tracing]]. Language-specific patterns are in each note, and the enumerated sink lists are in [[PHP-Sink-Taxonomy]], [[Node-JS-Sink-Taxonomy]], and [[Python-Sink-Taxonomy]]. Note that `semgrep` and `codeql` are **not installed** on this machine; where a scanner is available, [[Static-Analysis-Rule-Authoring]] covers writing rules that survive the obfuscation above. The free per-language linters — ESLint's `no-eval` / `no-implied-eval` / `no-new-func`, and Bandit's `B102` / `B301` / `B307` / `B506` — catch the common cases at commit time and should be CI-blocking errors rather than warnings.

**Dynamic testing.** The probe sequence above, run against every parameter that could plausibly be interpreted, and against every endpoint that accepts a serialized value.

**Runtime instrumentation.** This is the control that survives obfuscation, because it observes the *call* rather than matching the *input*:

- Alert on process creation from the web tier. An application server that never legitimately spawns a process should treat any fork as an incident.
- Hook the evaluation sinks themselves. Python's audit-event system (`sys.addaudithook`, PEP 578) emits `exec`, `compile`, and `pickle.find_class` events natively; PHP has Snuffleupagus; JVM and .NET have equivalent agent hooks.
- Watch outbound connections. DNS lookups to unfamiliar domains and unexpected outbound TCP are how out-of-band probes and reverse shells appear on the network, and a payload cannot obfuscate its way out of a packet.
- Monitor file integrity on the application directory, which turns a persistent backdoor into an alert.
- Log parse errors from request handlers. A `SyntaxError` inside a handler is almost always someone tuning a payload, and it arrives *before* the working one does. Log them centrally and never render them to the response — see [[Debug-and-Error-Leakage]].

**Log analysis is a supporting signal only.** Most of these payloads arrive by POST or in a JSON body, which a default access-log format does not record at all. If access-log grep is your only detection, you will see the reconnaissance and none of the exploitation.

---

## Remediation

**The fix is to remove the sink.** Everything else is defence in depth, and a report should say so plainly — reviewers act on "delete this call", not on "sanitise input".

- **Delete the dynamic-evaluation construct.** If the feature is arithmetic or a filter expression, use a purpose-built expression parser with its own restricted grammar and no access to the host scope. Python has `ast.literal_eval` for literal values specifically.
- **Replace "call what the user named" with a lookup table.** Map a fixed set of tokens to statically written functions, and reject anything not in the table. The user's string selects a behaviour; it never becomes an identifier.
- **Never accept a template source from a user.** User-supplied *data* rendered by a fixed template is fine if it is escaped for its output context. A user-supplied *template* is code.
- **Never deserialize untrusted data with a format that can construct arbitrary objects.** Use JSON across trust boundaries. Where a richer format is required, sign it and verify the signature *before* parsing.
- **Where a genuine sandbox is required, isolate at the process or container level.** In-process sandboxes such as Node's `vm` and a restricted-globals `eval` are documented by their own projects as not being security boundaries.

**Anti-patterns — these appear in real remediation tickets and do not work:**

- **Blacklisting function names.** The lab series in [[PHP-Code-Injection]] exists specifically to disprove it: six successive filters, each bypassed by a payload in which the blocked string never appears.
- **Allowlisting a prefix of a string that is still evaluated.** `preg_match('/^phpinfo|^print_r/', $input)` followed by `eval($input)` allows arbitrary code, because everything after the permitted prefix runs too.
- **Shell-escaping functions applied to a code sink.** `escapeshellcmd` and `escapeshellarg` secure shell command construction and are irrelevant to `eval`.
- **A WAF rule.** It raises the cost of exploitation and is not a fix. Every encoding and construction technique in the language notes exists to defeat one.

**Defence in depth**, which reduces blast radius without removing the vulnerability:

- Run the application as an unprivileged user with a document root the process cannot write to. This is the single control that stops code execution becoming a persistent web shell.
- Narrow the runtime: `disable_functions` and `open_basedir` in PHP, an audit hook in Python, a seccomp or AppArmor profile at the OS level. Note that `disable_functions` cannot block PHP's `eval` — it is a language construct, not a function.
- Apply an egress network policy. A service that cannot open arbitrary outbound connections cannot host a reverse shell or exfiltrate over DNS.
- Keep secrets out of the process environment where the platform offers a mounted secret file with restrictive permissions; a one-line expression should not be able to read every credential.
- Enforce output encoding and a strict [[Content-Security-Policy]] separately — they are the fix for the *client-side* member of this family, not for this one.
- **Re-test the fix with the full payload set**, including obfuscated forms. A patch that blocks only the payload from the report is not a fix.

---

## References

- [OWASP — Code Injection](https://owasp.org/www-community/attacks/Code_Injection)
- [OWASP Web Security Testing Guide — Testing for Code Injection](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Cheat Sheet — Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [CWE-94: Improper Control of Generation of Code ('Code Injection')](https://cwe.mitre.org/data/definitions/94.html)
- [CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')](https://cwe.mitre.org/data/definitions/95.html)
- [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
- [PHP Manual — `eval()`](https://www.php.net/manual/en/function.eval.php)
- [Node.js documentation — `vm` module](https://nodejs.org/api/vm.html)
- [Python documentation — `eval()`](https://docs.python.org/3/library/functions.html#eval) and [`pickle`](https://docs.python.org/3/library/pickle.html)

---

## Related

- [[PHP-Code-Injection]] — the PHP sinks, the ten-script progressive lab, and the blacklist bypasses.
- [[Server-Side-JavaScript-Injection]] — Node.js sinks, the `vm` escape, and the shared-process impact.
- [[Python-Code-Injection]] — Python sinks, the stripped-builtins escape, pickle and YAML.
- [[Code-Injection-Payloads]] — categorised copy-paste payload reference for the PHP sinks.
- [[OS-Command-Injection]] — the neighbouring class bounded by the shell rather than the interpreter.
- [[Command-Injection-Filter-Bypass]] — the shell-side version of the "build the identifier at runtime" argument.
- [[Server-Side-Template-Injection(SSTI)]] — when the user controls the template rather than an expression.
- [[Insecure-Deserialization]] — the parser-as-sink form, which executes before authorisation runs.
- [[PHP-Sink-Taxonomy]] — the code-review enumeration of PHP sinks.
- [[Node-JS-Sink-Taxonomy]] — the code-review enumeration of Node.js sinks.
- [[Python-Sink-Taxonomy]] — the code-review enumeration of Python sinks.
- [[Source-to-Sink-Taint-Tracing]] — proving a request actually reaches the sink you found.
- Remote-Code-Execution-to-Reverse-shell — turning confirmed execution into an interactive session.
- [[Generic-Payloads]] — the metacharacter seed list for finding the injection point in the first place.
