# Source-to-Sink Taint Tracing

Taint tracing is the discipline of proving, expression by expression, that attacker-controlled data reaches a dangerous operation — the skill that converts a directory of source code into a confirmed, weaponisable finding.

> [!warning] Authorised use only
> Source code review gives you the application's complete logic, configuration and frequently its secrets. Read and exploit code only for systems you own or hold written authorisation to test, and only within the agreed scope and storage arrangements. Copying a client repository outside agreed storage, retaining it after the engagement, or pasting proprietary source into third-party analysis services are breaches independent of anything you find.

---

## Overview

Every exploitable web vulnerability has the same shape: untrusted data (a **source**) reaches a dangerous operation (a **sink**) along a path where nothing removed its ability to change that operation's meaning. Taint tracing is the systematic search for that path.

The vocabulary matters because the whole method hangs on it:

| Term | Meaning |
| --- | --- |
| **Source** | An expression that yields data an attacker can influence — a request parameter, header, cookie, uploaded filename, a database column that was once user input, or a response from a third-party service. |
| **Sink** | An argument position of an operation whose behaviour changes when that argument changes — the query string of `executeQuery`, argument 1 of `unserialize`, the path argument of `include`. |
| **Propagator** | Any construct that carries taint from one expression to another: assignment, concatenation, interpolation, a function's parameter-to-return relationship, a field store, a framework data binder. |
| **Sanitiser** | An operation that removes taint **for a specific sink context**. There is no such thing as a context-free sanitiser. |
| **Taint path** | The ordered list of file:line steps from a source to a sink, with the sanitisation status at each step. |

Two mistakes account for most wasted review time. The first is treating a sink inventory as a finding list — `rg 'system\('` gives you call sites, not vulnerabilities, and most of those arguments are literals. The second is treating sanitisation as binary. Taint is **context-relative**: a string perfectly safe in an HTML body can still be lethal in a SQL string, a shell word or a file path. The question is never "is this variable clean?" but "is this variable clean *for this sink*?"

[[Source-Code-Review-Methodology]] tells you to follow the user input; this note is how you actually do it, including what to do when the codebase is too large to read forwards.

---

## How It Works

### Sources: where taint originates

Sources are not just `$_GET`. They form tiers, and reviewers who only look at tier 1 miss the interesting bugs.

| Tier | Examples | Why it is missed |
| --- | --- | --- |
| **Direct request** | Query/body parameters, JSON bodies, path segments, cookies, `Host`/`Referer`/`X-Forwarded-*` headers, multipart filenames and `Content-Type` | Rarely missed, but header sources are under-reviewed. |
| **Framework-bound** | Spring `@RequestParam`/`@ModelAttribute`/`@RequestBody`, Laravel `$request->all()` into `fill()`, ASP.NET model binding, Express `req.body` after a body parser | The binder is the source; the controller parameter looks like a plain local variable. |
| **Stored / second-order** | Any database column, cache entry, queue message or session value previously written from a request | The read site looks like trusted internal data. |
| **Filesystem & archive** | Uploaded file contents, archive entry names, image metadata, imported CSV/XML | Filenames inside archives are attacker-chosen strings. |
| **Third-party response** | Webhook payloads, OAuth/OIDC/SAML assertions, upstream API JSON, DNS results | Treated as trusted because the peer is "ours". |
| **Environment** | Config read from an attacker-writable path, environment variables in multi-tenant runners | Rare, but decisive when present. |

Verified source-hunting pass for PHP (ripgrep 15.2.0):

```bash
rg -n --type php '\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b|php://input|getallheaders\(' .
```

The `--type` filters are worth knowing precisely, because `rg`'s `java` type also covers JSP and `.properties`, and `php` covers `.phtml` and `.php5`:

```bash
rg --type-list | grep -E '^(php|java|js|py|cs|xml):'
```

### Propagation: how taint moves

Taint travels through more constructs than most reviewers track. The ones that get missed:

- **By-reference and out-parameters.** `preg_match($re, $tainted, $m)` makes `$m` tainted; a method filling a caller-supplied collection propagates into it.
- **Collection membership and object fields.** Reviewers tracking scalars lose the trail at `$data['name'] = $_POST['name']`, and a constructor storing a parameter into a field moves taint between files months of commits apart.
- **Return values.** A helper returning a transformed copy propagates unless the transformation genuinely sanitises for the *destination* sink.
- **Serialisation round-trips.** Writing a tainted value to JSON, a cookie or a database and reading it back does not clean it; it only hides the connection. This is the second-order case.
- **Key positions.** Tainted data used as an *array key* or *object property name* is a distinct hazard — the mechanism behind [[Prototype-Pollution]] and [[Server-Side-Prototype-Pollution]], and it enables PHP variable-variable abuse.

### Sanitisers: which ones actually break the taint

Sort every candidate sanitiser into one of three buckets.

| Class | Behaviour | Examples |
| --- | --- | --- |
| **Taint-clearing** | The value can no longer influence the sink's structure, for any input | `(int)`/`intval()` before SQL; allow-list membership test returning a constant; parameter binding, which moves the value out of the query string entirely; mapping an ID to an internal reference |
| **Context-shifting** | Safe for one sink, useless or harmful for another | `htmlspecialchars()` (HTML body — not SQL, not shell, not a path); `urlencode()`; `json_encode()`; `basename()` (strips directories — does not stop a `.php` extension) |
| **Cosmetic** | Does not clear taint at all | `trim()`, `strtolower()`, `addslashes()` on a multi-byte connection, single-pass `str_replace('../','')`, unanchored regex validation, length checks |

The classic context-shift error, with both halves shown:

```php
<?php
// VULNERABLE — htmlspecialchars() is an HTML-context sanitiser.
// It leaves ' and " encoded as entities that MySQL still parses as themselves
// only in some configurations, and it does nothing at all about SQL keywords,
// comments, or the fact that $name is being concatenated into query structure.
$name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
$rows = $mysqli->query("SELECT * FROM users WHERE name = '$name'");
```

```php
<?php
// SECURE — the value never becomes part of the query string. Sanitise for
// the sink you are actually feeding, at the moment you feed it.
$stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
$stmt->execute([$_GET['name']]);
```

An allow-list mapping is the strongest general-purpose taint break because the tainted value only ever selects among constants:

```php
<?php
// SECURE — user input indexes a table of literals; the literal reaches the sink.
$allowed = ['name' => 'name', 'created' => 'created_at', 'email' => 'email'];
$key     = $_GET['sort'] ?? 'name';
if (!isset($allowed[$key])) {
    http_response_code(400);
    exit('bad sort key');
}
$column = $allowed[$key];                    // constant, not user data
$rows   = $pdo->query("SELECT * FROM users ORDER BY {$column} ASC");
```

### Framework binding hides the source

The single most common reason a reviewer declares a controller "clean" is that the source is invisible — the framework populated the object before the method body ran.

```java
// VULNERABLE — `filter` is populated by Spring's data binder from request
// parameters. Nothing in this method looks like a source, but every field of
// SearchFilter is attacker-controlled, including ones the HTML form never sends.
@GetMapping("/search")
public String search(@ModelAttribute SearchFilter filter, Model model) {
    String sql = "SELECT * FROM product WHERE category = '"
               + filter.getCategory() + "' ORDER BY " + filter.getSort();
    model.addAttribute("rows", jdbcTemplate.queryForList(sql));
    return "results";
}
```

The secure counterpart binds explicitly with `@RequestParam`, resolves `sort` through a map of constant column names, fails closed on a miss, and passes `category` as a bound parameter rather than concatenating it. When you meet a binder, open the framework's own source or documentation and establish exactly which fields it will populate and from where. [[Framework-Specific-Review]] covers the per-framework specifics.

---

## Finding It

### Three passes, in order

1. **Inventory sinks.** Language-appropriate grep, from [[PHP-Sink-Taxonomy]], [[Java-Sink-Taxonomy]], [[Python-Sink-Taxonomy]], [[Node-JS-Sink-Taxonomy]] and [[DotNet-Sink-Taxonomy]].
2. **Filter out literal arguments.** Most sink calls take a constant. Drop them mechanically before a human reads anything.
3. **Trace the survivors.** Backwards from the sink, one variable at a time.

The literal filter, written for a ripgrep build **without** PCRE2 (backreferences and lookarounds are unavailable in the Rust regex engine — see Troubleshooting):

```bash
rg -n --type php 'system\(|exec\(|shell_exec\(|passthru\(|proc_open\(|popen\(' . \
  | rg -v '\(\s*"[^"]*"\s*\)' \
  | rg -v "\(\s*'[^']*'\s*\)"
```

On a test corpus this correctly drops `system("id");` and `system('id');` while keeping `system($cmd);` and `exec("ls " . $id);` — the concatenation survives, which is exactly what you want.

Use `--stats` to size the job before committing to it:

```bash
rg -n --type java --stats 'ObjectInputStream|readObject\(' .
```

### Backward tracing: the algorithm

Forward tracing (start at a source, follow it) is natural but scales badly: one parameter can fan out into dozens of call paths. Backward tracing terminates much faster because assignment chains converge.

For each surviving sink call site:

1. **Identify the dangerous argument position.** Not the call — the argument. `unserialize($a, $b)`: argument 1 is the sink, argument 2 is the control. `mail($to,$subj,$msg,$hdrs,$params)`: argument 5 is a sink, and it is not the one people grep for.
2. **Name the expression in that position.** If it is a literal or a constant, stop — not a finding.
3. **Find where that variable was last assigned**, in this scope, walking upwards.
4. **Classify the right-hand side.**
   - A source → you have a path. Record it.
   - A literal/constant → dead end for this branch.
   - A call → recurse into that function's return expression.
   - A parameter of the enclosing function → find every caller, and recurse into each one's argument at that position.
   - A field read → find every write to that field.
   - A collection read → find every write to that key.
5. **Record every conditional and every transformation on the path**, with its sanitiser class.
6. **Stop** when you reach a source, exhaust the callers, or hit a taint-clearing sanitiser that no branch avoids.

Step 4's "find every caller" is where a plain grep beats an IDE on unfamiliar code, because it also finds callers in templates, config and reflection strings:

```bash
rg -n --type php -w 'renderReport' .
rg -n --type java -w 'buildQuery' .
```

### The taint ledger

Keep the trace in a table, not in your head. A row per hop, in the direction you walked it:

| # | File:line | Expression | Tainted | Sanitiser class | Note |
| --- | --- | --- | --- | --- | --- |
| 1 | `lib/Report.php:88` | `system($cmd)` | yes | — | sink, arg 1 |
| 2 | `lib/Report.php:84` | `$cmd = "convert " . $src . " out.pdf"` | yes | — | concatenation into shell word |
| 3 | `lib/Report.php:71` | `function render($src)` | — | — | parameter; 3 callers |
| 4 | `web/export.php:23` | `render($_POST['file'])` | **source** | none | direct request |
| 5 | `web/queue.php:41` | `render($row['filename'])` | source (2nd order) | none | column written at `upload.php:60` |

Row 5 is the value of the ledger: it records a *second* path you would otherwise have forgotten, and it names the write site so you can confirm the column is attacker-controlled. Maintain a companion **stored-taint register** — a list of every database column, cache key and session field written from a request — and treat reads of those as sources on the next pass. This is precisely the mechanism behind [[Second-Order-SQL-Injection]].

### A worked backward trace

Given this three-file PHP application:

```php
<?php
// web/export.php  — entry point
$report = new Report($_POST['template'] ?? 'default');
echo $report->render();

// lib/Report.php
class Report
{
    private $template;

    public function __construct($template)
    {
        // Looks like validation. It is not: the pattern is unanchored, so
        // "default/../../../../etc/passwd" matches on the substring "default".
        if (!preg_match('/[a-z]+/', $template)) {
            throw new InvalidArgumentException('bad template');
        }
        $this->template = $template;
    }

    public function render()
    {
        return TemplateLoader::load($this->template);   // field read -> sink
    }
}

// lib/TemplateLoader.php
class TemplateLoader
{
    public static function load($name)
    {
        // VULNERABLE — include() with a tainted path argument.
        ob_start();
        include __DIR__ . '/../templates/' . $name . '.tpl.php';
        return ob_get_clean();
    }
}
```

Walked backwards: sink is `include`, argument is the concatenation containing `$name`; `$name` is a parameter of `load()`; the only caller is `Report::render()` passing `$this->template`; the only write to `$this->template` is in the constructor; the constructor's `$template` is a parameter; the only caller is `web/export.php` passing `$_POST['template']`. Five hops, one source, and the sanitiser on the path is **cosmetic** — `preg_match('/[a-z]+/', ...)` is unanchored and therefore satisfied by any string containing a lowercase letter. The fix is `preg_match('/\A[a-z]+\z/', $template)` plus, better, an allow-list of known template names. See [[Local-File-Inclusion(LFI)]] and [[PHP-Wrappers-for-Local-File-Inclusion-Exploitation]] for what to do with the resulting primitive.

### When the trace dies

Some constructs sever a static trace. Each has a specific recovery move.

| Construct | Recovery |
| --- | --- |
| Dynamic dispatch, interfaces | Grep the method name across the tree; enumerate implementers and trace each |
| DI container wiring | Read the container config and grep the service id string |
| Reflection, variable functions | Grep for the callee string literal; if it is built at runtime, trace *that* |
| Event, hook and filter systems | Grep the event name string in both directions — emit and subscribe |
| String-keyed routers, templating | Dump the route table from the framework's CLI; grep the template directory for the variable name |

When static reading stalls entirely, instrument. Add a one-line stack dump at the sink in a local copy and drive the app:

```php
<?php
// Temporary instrumentation in a LOCAL copy only — never on a client system.
error_log('SINK HIT: ' . var_export($name, true));
error_log(print_r(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), true));
// Java equivalent:
// new Throwable("SINK HIT: " + userSuppliedPath).printStackTrace();
```

The backtrace hands you the caller chain grep could not reconstruct; verify it statically afterwards.

> [!note] Tooling available in this environment
> `rg` (ripgrep 15.2.0) is installed; `semgrep` and `codeql` are **not**. Where this note refers to their taint-mode and dataflow capabilities, consult the vendor documentation linked in **References** rather than the flags shown in any blog post. [[Static-Analysis-Rule-Authoring]] covers writing taint rules once you have a working install.

---

## Exploitation

A confirmed taint path is not yet an exploit. Between the source and the sink there is a list of conditions your payload must satisfy simultaneously, and the order in which encoding and decoding happen relative to the filters usually decides whether the bug is real.

### Build the constraint list

Re-walk the ledger forwards and write down, for each hop, what it does to your bytes:

| Hop | Constraint | Consequence for the payload |
| --- | --- | --- |
| Web server / framework | URL-decodes once | Any `%` you need at the sink must be double-encoded at the wire |
| Route guard | Requires an authenticated session | Chain a foothold first — see [[Authentication-Bypass-Chain-Discovery]] |
| Validator | `strlen() <= 32` | Payload must fit, or find a second parameter without the limit |
| Validator | Rejects `../` (single pass) | Use `....//` — the replacement re-forms the sequence |
| Transformation | `strtolower()` | Payload must be case-insensitive |
| Transformation | `base64_decode()` | Encode the payload; the filter above ran on the encoded form |
| Sink context | Inside single quotes in SQL | Need a quote, or exploit a numeric context instead |

The decode-order question is the one that decides most engagements. If a filter runs **before** a decode, you encode past it; if it runs **after**, you cannot. Write the order down explicitly rather than assuming it.

```php
<?php
// VULNERABLE — the blacklist runs BEFORE the decode, so it inspects the
// encoded form. "Li4vLi4vZXRjL3Bhc3N3ZA==" contains no "../" and passes,
// then decodes to "../../etc/passwd" at the sink.
$raw = $_GET['p'];
if (str_contains($raw, '../')) {
    exit('nope');
}
readfile('/var/data/' . base64_decode($raw));
```

```php
<?php
// SECURE — decode first, then validate the decoded value against an
// allow-list, then resolve and confirm containment before touching the disk.
$base = '/var/data';
$name = basename(base64_decode($_GET['p'], true) ?: '');
$path = realpath($base . '/' . $name);
if ($path === false || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) {
    http_response_code(400);
    exit('bad path');
}
readfile($path);
```

### From minimal proof to script

Prove the path with the smallest possible observable, then weaponise. For a command-execution sink, a timing probe is a safer first proof than a reverse shell, and it works blind:

```bash
# Minimal proof: does the sink execute? Compare the two response times.
time curl -s -o /dev/null -d 'file=x' http://target.example/export.php
time curl -s -o /dev/null -d 'file=x;sleep 5' http://target.example/export.php
```

Then encode the full chain as one idempotent, parameterised script, so it can be re-run against a freshly reset instance:

```python
#!/usr/bin/env python3
"""Auth bypass -> privileged sink -> RCE. Authorised testing only."""
import sys
import requests

def main(target: str) -> int:
    s = requests.Session()

    # 1. Foothold: satisfy the constraint list established during the trace.
    s.post(f"{target}/login", data={"user": "admin", "token": "0e123456"},
           allow_redirects=False, timeout=10)
    if "session" not in s.cookies:
        print("[-] foothold failed", file=sys.stderr)
        return 1

    # 2. Reach the privileged sink found by the backward trace, then
    # 3. verify execution non-destructively before anything else.
    s.post(f"{target}/admin/export", data={"template": PAYLOAD}, timeout=10)
    r = s.get(f"{target}/uploads/probe.php", params={"c": "id"}, timeout=10)
    print("[+] execution proof:", r.text.strip()[:120])
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1].rstrip("/")))
```

Record, alongside the script, the exact ledger rows that justify each step. A reviewer who cannot reconstruct *why* step 1 works cannot fix it.

---

## Impact

A taint path's value is set entirely by the sink it terminates at.

| Sink family | Outcome when reachable | Engagement significance |
| --- | --- | --- |
| Command execution, code or template evaluation | Arbitrary commands, or in-process code execution | Terminal — the review is over, write it up |
| Deserialization | Code execution via a gadget chain, or object injection | Terminal where a chain exists in the dependency set |
| File write into a served path, file include | Webshell, then command execution | Terminal in one further step |
| SQL query construction | Data disclosure, auth bypass, sometimes file write | Usually the foothold that unlocks everything else |
| SSRF-capable fetcher | Internal network reach, cloud metadata | Pivot; severity depends on the internal surface |
| Path construction (read) | Arbitrary file read, including config and keys | Frequently a foothold via recovered secrets |
| HTML rendering, redirect | Cross-site scripting, token leakage via `Referer` | Depends on session handling and CSP posture |

---

## Detection

- **Static analysis in CI with real taint mode.** Pattern matching reports every sink call site; taint mode reports only those reachable from a declared source. Both Semgrep and CodeQL support interprocedural dataflow, and neither is installed in this environment — validate whichever you adopt against a known-vulnerable branch, because an unmodelled framework source produces a silent false negative rather than an error.
- **Model the framework's sources explicitly.** The default rule packs know `$_GET` and `req.query`; they frequently do not know your framework's binder, your custom request wrapper, or your ORM's raw-query helper. Every undeclared source is a whole class of missed findings.
- **Gate the sink inventory.** Maintain an allow-list file of every permitted raw-sink call site and fail CI when it grows, forcing a human decision on each new one. A diff of that file is the highest-signal security review artefact a team can produce.
- **Runtime signals of exploitation.** Shell metacharacters or traversal sequences in parameters a legitimate client never varies; a serialized-object magic prefix (`O:` for PHP, `rO0AB` for base64 Java) in a cookie or form field; outbound connections from an app server to link-local or RFC 1918 addresses; template metacharacters (`{{`, `${`, `#{`) in server-rendered fields. Log the *parameter values* at the sink, or none of this is visible after the fact.
- **Supporting inventories.** A gadget-capable library in the lockfile changes the severity of every deserialization sink ([[Dependency-and-SCA-Review]]); secrets committed and later removed remain live access ([[Git-History-Secret-Mining]]); and a vendor patch names the sink and the missing sanitiser directly ([[Patch-Diffing]]).

---

## Remediation

- **Break the taint at the sink, not only at the source.** Edge validation is worth having, but it cannot know which sink a value reaches three files later. The authoritative fix is at the point of use.
- **Prefer structured APIs to string building** — parameter binding for SQL, argument-vector process APIs instead of shell strings, a path-join plus a containment check instead of concatenation, a real serialisation format instead of native object serialization. Each removes the *category*, not the instance.
- **Use indirect reference maps** where the value must influence structure — a sort column, a template name, a redirect target. Map the tainted key to a constant and fail closed on a miss. This is the only reliable answer for sinks that cannot be parameterised.
- **Anchor every validating regex** and test it against the bypass, not the happy path: `/[a-z]+/` and `/\A[a-z]+\z/` look alike and differ completely.
- **Make sanitisation context-explicit in the type system** where the language allows it; wrapper types only a vetted escaper can construct turn "did someone escape this?" into a compile error. [[Trusted-Types]] does exactly this for DOM sinks, with [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] as the backstop.
- **Centralise sinks behind reviewed wrappers** and ban the raw call in lint. One audited `runCommand(String[] argv)` is reviewable; two hundred scattered `exec()` calls are not.
- **Re-validate stored data on read, or store only the safe form**, and **validate after decoding, never before**, decoding exactly once at a known place.
- **Fail closed.** A validator that logs and continues, or a guard clause without a `return`/`exit` after it, is not a control.

---

## References

- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/) and [Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) — OWASP
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CWE-78](https://cwe.mitre.org/data/definitions/78.html) and [CWE-89](https://cwe.mitre.org/data/definitions/89.html) — MITRE
- [Semgrep documentation — taint mode](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode) — Semgrep (not installed in this environment)
- [CodeQL — about data flow analysis](https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/) — GitHub (not installed in this environment)
- [ripgrep user guide](https://github.com/BurntSushi/ripgrep/blob/master/GUIDE.md) — ripgrep project
- [Trusted Types](https://www.w3.org/TR/trusted-types/) and [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) — W3C
- [OffSec WEB-300 / OSWE syllabus](https://www.offsec.com/courses/web-300/) — OffSec

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `rg: PCRE2 is not available`, or `error: backreferences are not supported` | The installed build (ripgrep 15.2.0 here) lacks PCRE2, so `-P`, lookarounds and backreferences all fail. Rewrite in Rust-regex syntax, or split one pattern into piped `rg` / `rg -v` stages as shown above. |
| Grep pass returns thousands of hits | You are seeing sink call sites, not findings. Apply the literal-argument filter first, then triage only the survivors. |
| Trace stalls at a function parameter with no callers | The call is dynamic — reflection, a DI container, an event name or a route table. Grep the *method name string* rather than the symbol, or instrument at the sink. |
| Sink is provably reachable but the payload never lands | Re-derive the constraint list and check decode order; a filter that ran before a decode is bypassable, one that ran after is not. |
| SAST reports nothing on code you have proven vulnerable | The framework's source is unmodelled. Declare the binder, request wrapper or raw-query helper as a source and re-run. |
| A helper "sanitises" but the bug still fires | Classify it: almost certainly context-shifting or cosmetic. Check it against the sink you are actually feeding. |
| Behaviour differs between your local run and the target | Language and library versions change sink semantics materially. Pin the target's exact runtime version before concluding anything. |
| Chain works once then fails | It mutated state — a consumed token, an uploaded file, a changed role. Make the script idempotent and re-test against a reset instance. |

---

## Related

- [[Source-Code-Review-Methodology]] — the end-to-end white-box workflow this technique sits inside.
- [[PHP-Sink-Taxonomy]] — PHP sinks grouped by outcome, with the dangerous argument positions.
- [[Java-Sink-Taxonomy]] — Java sinks, unsafe parser defaults and gadget-reachable APIs.
- [[Python-Sink-Taxonomy]] — Python sinks and the deserialization and templating hazards.
- [[Node-JS-Sink-Taxonomy]] — Node.js sinks, dynamic `require` and prototype-level hazards.
- [[DotNet-Sink-Taxonomy]] — .NET sinks and formatter-based deserialization.
- [[Framework-Specific-Review]] — where each major framework hides its sources and binders.
- [[Authentication-Bypass-Chain-Discovery]] — turning a foothold into reach for a privileged sink.
- [[Static-Analysis-Rule-Authoring]] — encoding a confirmed taint path as a reusable rule.
- [[Dependency-and-SCA-Review]] — establishing whether a gadget chain exists in the tree.
- [[Git-History-Secret-Mining]] — history as a source of credentials and removed code paths.
- [[Patch-Diffing]] — reading a vendor fix to locate the sink it protects.
- [[Second-Order-SQL-Injection]] — the canonical stored-taint path.
- [[Identify-Application-Entry-Points]] — the black-box counterpart to source enumeration.
