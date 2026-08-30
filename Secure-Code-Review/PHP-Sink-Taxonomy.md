# PHP Sink Taxonomy

PHP's dangerous operations grouped by the outcome they produce, naming the exact argument position that must stay untainted and the safe alternative to recommend in its place.

> [!warning] Authorised use only
> These are the sinks you will drive to prove a finding. Read, modify and exploit application source only for systems you own or hold written authorisation to test. Running any of this against a system outside an agreed scope is unlawful regardless of intent.

---

## Overview

PHP has an unusually large sink surface for three reasons: a very wide standard library in the global namespace, first-class support for calling functions and including files by *name at runtime*, and stream wrappers that let a single "read a file" call reach the network or decode base64. A reviewer arriving from Java expecting a dozen dangerous APIs will badly under-count.

The unit of analysis is not the function — it is the **argument position**. `unserialize($a, $b)` has a sink in argument 1 and a *control* in argument 2. `mail($to, $subject, $message, $headers, $params)` has a sink in argument 5, which is not the argument anybody greps for.

Version is the second axis: PHP 8 removed several sinks outright and changed comparison semantics in ways that break long-circulated payloads. Everything asserted below was verified on the local build, `PHP 8.4.22 (cli)`. Behaviour on PHP 5.x and 7.x differs materially, so pin the target's version before concluding a sink is or is not live. Use this note alongside [[Source-to-Sink-Taint-Tracing]], which supplies the tracing method these sinks terminate.

---

## How It Works

### Stream wrappers turn one sink into many

Any function taking a path may also take a wrapper URL, converting a plain file read into a source-disclosure primitive or a network fetch.

| Wrapper | Effect | Gate |
| --- | --- | --- |
| `php://filter/...` | Applies filter chains (e.g. `convert.base64-encode`), disclosing PHP source that `include` would have executed | Always available |
| `php://input` | Raw request body | Always available |
| `data://text/plain;base64,...` | Inline content as a "file" | `allow_url_include` for `include`, `allow_url_fopen` for reads |
| `http://`, `ftp://` | Remote fetch — the mechanism behind SSRF and remote file inclusion | `allow_url_fopen` / `allow_url_include` |
| `phar://` | Reads inside a PHAR archive; historically deserialised archive metadata | See the deserialization family |
| `zip://`, `compress.zlib://` | Reads inside archives | Extension-dependent |

Verified defaults on this build — `allow_url_fopen` on, `allow_url_include` off, the common distribution posture. That pair alone decides whether a tainted `include` is a local or a remote file inclusion, so read it from the target's `phpinfo()` before theorising.

```bash
php -r 'echo "allow_url_fopen=".ini_get("allow_url_fopen")."\n";
        echo "allow_url_include=[".ini_get("allow_url_include")."]\n";'
# allow_url_fopen=1
# allow_url_include=[]

# Verified disclosure primitive:
php -r 'echo substr(file_get_contents(
  "php://filter/convert.base64-encode/resource=/etc/hostname"), 0, 24), "\n";'
```

### Variable functions make the identifier a sink

PHP calls a function whose name is a runtime string, and creates a variable whose name is a runtime string.

```php
<?php
// VULNERABLE — the callee is attacker-chosen, so every callable in the
// process, including 'system' and 'assert', is now reachable.
$fn = $_GET['action'];
$fn($_GET['arg']);

// SECURE — dispatch through a map of literals; the tainted value only selects.
$actions = ['list' => 'listOrders', 'view' => 'viewOrder'];
$key = $_GET['action'] ?? '';
if (!isset($actions[$key])) { http_response_code(404); exit; }
$actions[$key]((int)($_GET['id'] ?? 0));
```

### Type juggling reaches comparison "sinks"

PHP 8 tightened string-to-number comparison, but the exponent-notation collision that breaks hash comparisons is unchanged. Verified locally:

```php
<?php
var_dump("0e111" == "0e222");   // true  — both parse as numeric strings, 0 == 0
var_dump("abc"   == 0);         // false — changed in PHP 8 (was true in PHP 7)
var_dump("1abc"  == 1);         // false — changed in PHP 8
var_dump(" 1"    == 1);         // true  — leading whitespace still accepted
echo md5("240610708");          // 0e462097431906509019562988736854
echo sha1("10932435112");       // 0e07766915004133176347055865026311692244
```

So a loose comparison of two `md5()` outputs is still bypassable on PHP 8.4, while the older `"admin" == 0` tricks are dead. Also verified: an array where a string is expected now throws rather than returning `null`, killing the classic `strcmp($_GET['p'], $real) == 0` array bypass.

```text
strcmp([], "x") -> TypeError: strcmp(): Argument #1 ($string1) must be of type string, array given
md5([])         -> TypeError: md5(): Argument #1 ($string) must be of type string, array given
```

Treat every `==`, `in_array()` and `switch` on a secret as a sink until proven strict. See [[Weak-Randomness-and-Token-Prediction]] and [[Cryptographic-Vulnerabilities]].

### Magic methods make object creation a sink

`__destruct`, `__wakeup`, `__toString`, `__call` and `__get` run automatically, so anything instantiating an attacker-chosen class with attacker-chosen properties is an execution sink even when no method is called explicitly — the basis of every PHP POP chain. Verified:

```php
<?php
class Logger {
    public $file = '/tmp/harmless.log';
    public function __destruct() { echo "__destruct: {$this->file}\n"; }
}
// Attacker-supplied string, no method ever called by the application:
unserialize('O:6:"Logger":2:{s:4:"file";s:14:"/tmp/pwned.txt";s:4:"data";s:5:"X";}');
// __destruct: /tmp/pwned.txt
```

---

## Finding It

Run the families as separate passes; a single mega-pattern is impossible to triage. Every command was verified against a test corpus with ripgrep 15.2.0.

```bash
rg -n --type php 'system\(|shell_exec\(|passthru\(|proc_open\(|popen\(|\bexec\(|pcntl_exec\('
rg -n --type php '\beval\(|\bassert\(|create_function\(|preg_replace\([^,]*/[a-z]*e'
rg -n --type php '\b(include|include_once|require|require_once)\b\s*[\("$]'
rg -n --type php 'unserialize\(|getMetadata\(|yaml_parse'
rg -n --type php 'mysqli_query\(|->query\(|->exec\(|multi_query\(|pg_query\('
rg -n --type php 'file_get_contents\(|fopen\(|curl_exec\(|get_headers\(|fsockopen\(|SoapClient'
rg -n --type php 'extract\(|parse_str\(|call_user_func|\$\$[a-zA-Z_]'
```

Then drop call sites whose argument is a literal. This ripgrep build has **no PCRE2**, so backreferences are unavailable — use two filter stages rather than one quote-matching pattern:

```bash
rg -n --type php 'system\(|exec\(|shell_exec\(' . \
  | rg -v '\(\s*"[^"]*"\s*\)' \
  | rg -v "\(\s*'[^']*'\s*\)"
```

Verified: `system("id");` and `system('id');` are dropped, `system($cmd);` and `exec("ls " . $id);` survive.

---

## Exploitation

### Command execution

The process is spawned through `/bin/sh`, so shell metacharacters are live in all of these.

| Function | Dangerous argument | Notes |
| --- | --- | --- |
| `system($cmd)`, `passthru($cmd)`, `shell_exec($cmd)` | 1 | Backtick operator `` `$cmd` `` is identical to `shell_exec` |
| `exec($cmd, $out, $rc)` | 1 | Arguments 2 and 3 are outputs, and argument 2 becomes tainted |
| `proc_open($cmd, ...)` | 1 when a string | Safe(r) when argument 1 is an **array** of arguments |
| `popen($cmd, $mode)` | 1 | |
| `pcntl_exec($path, $args)` | 1 and 2 | No shell, but argument 1 chooses the binary |
| `mail($to,$s,$m,$h,$params)` | **5** | Passed to `sendmail`; see below |

`mail()`'s fifth argument is the sink everyone forgets. The PHP manual states it is escaped with `escapeshellcmd()` internally, which stops command *chaining* but explicitly permits additional *arguments*:

> "This parameter is escaped by `escapeshellcmd()` internally to prevent command execution. `escapeshellcmd()` prevents command execution, but allows to add additional parameters. For security reasons, it is recommended for the user to sanitize this parameter to avoid adding unwanted parameters to the shell command."

That distinction is the whole vulnerability class, and it is directly verifiable:

```php
<?php
echo escapeshellarg("a b; id"), "\n";       // 'a b; id'     -> one inert argument
echo escapeshellcmd("a b; id"), "\n";       // a b\; id      -> still three words
echo escapeshellcmd("-oG /tmp/x '"), "\n";  // -oG /tmp/x \' -> flags survive
```

So `escapeshellarg()` on the whole argument is a taint break; `escapeshellcmd()` on a command line is not. Historically, `mail()`'s `-X` sendmail option has been used to write a log file containing attacker-controlled headers into the web root — argument injection to a webshell, with no shell metacharacter involved.

> [!warning] Windows exception to the `escapeshellarg()` taint break
> This holds for POSIX targets. On Windows, best-fit ANSI-to-Unicode charset conversion can transform bytes `escapeshellarg()` already quoted/escaped back into shell metacharacters before `cmd.exe` parses them, bypassing the escaping (CVE-2024-4577 and related). See [[Injection/OS-Command-Injection/OS-Command-Injection|OS Command Injection]] for the mechanism.

```php
<?php
// VULNERABLE — user data becomes shell words, and the second call injects
// sendmail arguments even though escapeshellcmd() is applied internally.
system("ping -c 1 " . $_POST['host']);
mail($to, $subject, $body, '', "-f" . $_POST['sender']);

// SECURE — the array form of proc_open() bypasses the shell entirely, so
// metacharacters are just bytes in argv. Validate the value too, and never
// build mail()'s fifth argument from input — use a mail library instead.
if (!filter_var($_POST['host'], FILTER_VALIDATE_IP)) {
    http_response_code(400);
    exit('bad host');
}
$proc = proc_open(['ping', '-c', '1', '--', $_POST['host']],
                  [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$out = stream_get_contents($pipes[1]);
proc_close($proc);
```

Detail in [[OS-Command-Injection]] and [[Blind-OS-Command-Injection-Example]].

### Code evaluation

| Construct | Dangerous argument | Version notes |
| --- | --- | --- |
| `eval($code)` | 1 | Language construct, always present |
| `assert($assertion)` | 1 | String evaluation **removed in PHP 8.0** |
| `create_function($args, $body)` | 1 and 2 | **Removed in PHP 8.0** |
| `preg_replace($pat, $rep, $subj)` with `/e` | the modifier in 1 | **Removed in PHP 7.0** |
| `preg_replace_callback($pat, $cb, ...)` | 2 when the callback is a tainted string | Live on all versions |
| `call_user_func`, `call_user_func_array` | 1 | Live |
| `usort`, `array_map`, `array_filter`, `array_walk` | the callback position | Live |
| `$fn(...)`, `$$var` | the identifier | Live |

The three removals are why old PHP write-ups mislead on modern targets. Verified on 8.4.22:

```text
assert('1 == 2')                   -> bool(true)   (string not evaluated)
function_exists('create_function') -> false
preg_replace('/a/e', ..., 'abc')   -> NULL + warning
```

On PHP 5.x and 7.x all three are live and are frequently the shortest path to execution. See [[Code-Injection]].

### File inclusion

`include`, `include_once`, `require`, `require_once` — argument 1. These execute PHP in the included file, so a tainted path is code execution whenever you can point it at content you control.

```php
<?php
// VULNERABLE — path traversal, and remote inclusion if allow_url_include is on.
include '/var/www/pages/' . $_GET['page'] . '.php';

// SECURE — allow-list of literal filenames; the tainted value only selects.
$pages = ['home' => 'home.php', 'about' => 'about.php', 'faq' => 'faq.php'];
$key   = $_GET['page'] ?? 'home';
if (!isset($pages[$key])) { http_response_code(404); exit; }
include '/var/www/pages/' . $pages[$key];
```

Reachability depends on the two INI settings verified above and on the version's null-byte handling. See [[File-Inclusion-Vulnerability]], [[Local-File-Inclusion(LFI)]], [[PHP-Wrappers-for-Local-File-Inclusion-Exploitation]], [[Null-Byte-Injection]] and [[Local-File-Inclusion-to-Remote-Code-Execution-Techniques]].

### File read and write

Read sinks take a path in argument 1 and all accept stream wrappers: `file_get_contents`, `readfile`, `fopen`, `fpassthru`, `file`, `parse_ini_file`, `highlight_file`, `show_source`, `md5_file`, `getimagesize`, `SplFileObject::__construct`, `imagecreatefromjpeg` and siblings.

Write sinks are worse when the **path** is tainted rather than the content: `file_put_contents($path, $data)` (arguments 1 and 2), `fwrite`, `move_uploaded_file($tmp, $dest)` (argument 2), `copy` (both, so arbitrary read *and* write), `rename`, `unlink`, `mkdir`, `touch`, `chmod`, `tempnam($dir, $prefix)`. Content-only control still yields a webshell if the destination extension is `.php`; path control yields one regardless of content by targeting a `.php` name or `.htaccess`.

The classic false sense of safety is `basename()`, which strips directories but not extensions or wrapper prefixes:

```php
<?php
// VULNERABLE — basename() defeats traversal but not "config.php", and does
// not stop php://filter from disclosing source when used as a URL.
readfile('/var/www/data/' . basename($_GET['f']));

// SECURE — allow-list the extension, resolve, and prove containment.
$base = '/var/www/data';
$name = basename($_GET['f'] ?? '');
if (!preg_match('/\A[A-Za-z0-9_-]+\.(txt|csv)\z/', $name)) {
    http_response_code(400);
    exit('bad file');
}
$path = realpath($base . '/' . $name);
if ($path === false || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) {
    http_response_code(400);
    exit('bad path');
}
readfile($path);
```

Note the `\A`/`\z` anchors: an unanchored `/[a-z]+\.txt/` is a cosmetic sanitiser, satisfied by any string merely containing the pattern. Upload-specific bypasses are in [[Upload-Filter-Bypass]], [[Polyglot-Files]], [[File-Upload-Vulnerabilities]] and [[Archive-Extraction-Attacks]].

### Deserialization

| Sink | Dangerous argument | Control |
| --- | --- | --- |
| `unserialize($data, $options)` | 1 | Argument 2 accepts `['allowed_classes' => false]` or a class list |
| `Phar::getMetadata($unserializeOptions)` | the archive's metadata | `unserializeOptions` parameter added in PHP 8.0.0 |
| `yaml_parse($input)` | 1 | Instantiates objects when the `yaml` extension is configured to |
| `json_decode($json, ...)` | — | **Not** an object-injection sink; it never instantiates application classes |

That last row matters: reviewers frequently flag `json_decode` and waste time. It produces `stdClass` or arrays, so no magic method of an application class runs.

The PHAR story has changed and most published material is out of date. **PHP 8.0 stopped unserialising PHAR metadata automatically**; the PHP 8.0 `UPGRADING` notes state:

> "Phar: Metadata associated with a phar will no longer be automatically unserialized, to fix potential security vulnerabilities due to object instantiation, autoloading, etc."

Verified on 8.4.22 against a PHAR whose metadata is an object with a destructor: `file_exists()`, `file_get_contents()`, `filesize()`, `is_dir()`, `md5_file()` and `stat()` over `phar://` all ran **without** deserialising the metadata; only an explicit `Phar::getMetadata()` call did. On PHP 7.x the file-function path *does* deserialise, which is why the technique still matters on legacy targets — establish the version first.

```php
<?php
// VULNERABLE — attacker-controlled cookie reaches unserialize() with no class
// restriction, so any declared class with a magic method is instantiable.
$prefs = unserialize($_COOKIE['prefs']);

// SECURE — use a data-only format. If native serialization is unavoidable,
// restrict the class list (verified: yields __PHP_Incomplete_Class, so no
// destructor runs) and sign the blob.
$prefs = json_decode($_COOKIE['prefs'] ?? '{}', true, 8, JSON_THROW_ON_ERROR);
$prefs = unserialize($blob, ['allowed_classes' => [UserPrefs::class]]);
```

Gadget construction is in [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] and [[Insecure-Deserialization-Chains]].

### SQL

Sinks: `mysqli_query($link, $sql)` (argument 2) and `mysqli::query`; `mysqli::multi_query`, which enables stacked queries and sharply raises impact; `PDO::query`, `PDO::exec` and `PDO::prepare` (argument 1 in each); `pg_query`; `SQLite3::query`; and ORM raw helpers such as `DB::raw`, `whereRaw` and `selectRaw`.

Two traps. `prepare()` does not sanitise — it is only safe when the *values* are placeholders. And **identifiers cannot be bound**: table names, column names and sort direction must come from an allow-list.

```php
<?php
// VULNERABLE — prepare() present, concatenation still there. This is the
// single most common false-clean in PHP review.
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = " . $_GET['id']);
$stmt->execute();

// SECURE — values bound, identifier resolved through a literal map.
$dirs = ['asc' => 'ASC', 'desc' => 'DESC'];
$dir  = $dirs[strtolower($_GET['dir'] ?? 'asc')] ?? 'ASC';
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id ORDER BY name {$dir}");
$stmt->execute(['id' => (int)$_GET['id']]);
```

Set `PDO::ATTR_EMULATE_PREPARES => false` so binding happens server-side; with emulation on, PDO interpolates client-side and multi-byte charset edge cases become reachable. See [[SQL-Injection(SQLi)]], [[Authentication-Bypass-SQL-Injection]] and [[Second-Order-SQL-Injection]].

### SSRF-capable fetchers

Any read function reachable by a URL is an SSRF sink when the URL is tainted: `file_get_contents`, `fopen`, `file` and `readfile` (argument 1, live whenever `allow_url_fopen=1`, verified on by default here); `curl_setopt($ch, CURLOPT_URL, $url)` followed by `curl_exec`, where `CURLOPT_FOLLOWLOCATION` turns one fetch into an unbounded redirect chase; `get_headers`; `fsockopen($host, $port)` and `stream_socket_client`, which give raw protocol reach ([[Protocol-Smuggling-via-SSRF]]); `new SoapClient($wsdl)`; `DOMDocument::load` and `simplexml_load_file`, which are also XXE sinks; and `imagecreatefrompng` and siblings.

Restrict protocols on the cURL handle and re-validate **after each redirect**, not only on the first URL. Prefer `CURLOPT_PROTOCOLS_STR` where the target build defines it, falling back to the integer-bitmask `CURLOPT_PROTOCOLS`; check with `defined('CURLOPT_PROTOCOLS_STR')` rather than assuming, since neither constant exists in builds without the cURL extension (this PHP has none). Filter design and its bypasses are in [[SSRF-Filter-Bypass]] and [[Server-Side-Request-Forgery]].

### Template evaluation and scope pollution

Passing a **template string** built from input is the sink; passing input as a template *variable* is not.

| Engine | Sink | Safe form |
| --- | --- | --- |
| Twig | `$twig->createTemplate($userString)`, then `->render()` | `$twig->render('page.twig', ['name' => $user])` |
| Smarty | `$smarty->display("string:{$user}")`, `eval:` resource | Assign variables, render a file template |
| Blade | `Blade::render($userString)` | Render a compiled view with data |

```php
<?php
// VULNERABLE — the user's string becomes template *source*, so Twig's
// expression language executes with whatever the sandbox permits.
echo $twig->createTemplate('Hello ' . $_GET['name'])->render();

// SECURE — the template is a fixed file; input is data passed into it.
echo $twig->render('greeting.twig', ['name' => $_GET['name']]);
```

`extract()` writes attacker-named variables into the current scope, silently overwriting locals. Verified:

```php
<?php
$auth = false;
extract(['auth' => true]);                  // no flags
var_dump($auth);                            // true  -- authorisation overwritten

$auth2 = false;
extract(['auth2' => true], EXTR_SKIP);
var_dump($auth2);                           // false -- existing vars preserved
```

Never call `extract($_POST)`, `extract($_GET)` or `extract($_REQUEST)`; if the pattern cannot be removed, use `EXTR_SKIP` at minimum. `parse_str()` had the same effect in its one-argument form, which is **gone in PHP 8** — verified: `parse_str("injected=1")` raises `ArgumentCountError: parse_str() expects exactly 2 arguments, 1 given`. On PHP 7 and earlier it is a live scope-pollution sink, as is `import_request_variables()` in code predating PHP 5.4. See [[Server-Side-Template-Injection(SSTI)]], [[Detecting-SSTI]] and [[SSTI-in-Twig]].

### Other injection sinks worth a pass

The **options** argument of `DOMDocument::loadXML($xml, $options)`, `simplexml_load_string` and `XMLReader::XML` is the real XML sink: `LIBXML_NOENT` (value `2`) re-enables entity substitution, which libxml has disabled by default since 2.9.0. `libxml_disable_entity_loader()` is deprecated as of PHP 8.0.0; PHP 8.4 with libxml >= 2.13.0 exposes `LIBXML_NO_XXE` instead — see [[XML-eXternal-entity(XXE)-Injection]]. Argument 3 of `ldap_search()` needs `ldap_escape($v, '', LDAP_ESCAPE_FILTER)` ([[LDAP-Injection-in-Web-Applications]]); `DOMXPath::query()` has no binding API in core, so allow-list it ([[XPath-Injection]]); `echo` and heredoc into HTML are [[Cross-Site-Scripting(XSS)]] and [[XSS-Vulnerable-Code-Analysis]]. Finally, `header("Location: $url")` does not stop execution — the missing `exit;` after a failed guard is one of the most productive authorisation bypasses in PHP review ([[Unvalidated-Redirects-and-Forwards]]).

---

## Impact

| Sink family | Direct outcome | Chain position |
| --- | --- | --- |
| Command execution | OS commands as the web user | Terminal |
| Code evaluation, template evaluation | In-process PHP or engine execution | Terminal |
| File inclusion | PHP execution from a chosen file or wrapper | Terminal with a write or an upload |
| File write | Webshell, `.htaccess` control | One step from terminal |
| Deserialization | Object injection, POP chain to write or exec | Terminal where a gadget exists |
| SQL | Data disclosure, auth bypass, sometimes `INTO OUTFILE` | Foothold |
| SSRF fetcher | Internal reach, cloud metadata credentials | Pivot |
| File read | Source, config, keys, session files | Foothold via recovered secrets |
| Scope pollution, loose comparison | Authorisation-state overwrite, token check bypass | Foothold |

---

## Detection

- **Inventory, then gate.** Keep a checked-in allow-list of every permitted raw-sink call site and fail CI when it grows. That forces a human decision on each new `system()`, `unserialize()` or `include $var`, and the diff of that file is the highest-signal artefact a PHP team can review.
- **Ban the never-safe.** `disable_functions` for exec-family functions the application does not need, plus lint rules for `extract()`, `create_function()` and `preg_replace` with `/e`. Note `disable_functions` cannot cover `eval` or `include`, which are language constructs rather than functions.
- **Declare your framework's sources in static analysis.** Generic rule packs know `$_GET` but usually not a custom `Request::input()` wrapper, and every undeclared source is a silent false negative — see [[Static-Analysis-Rule-Authoring]]. Neither `semgrep` nor `codeql` is installed here; consult their own documentation for current rule syntax.
- **Watch the runtime indicators**, logging parameter *values* at the sink rather than the request line alone: a serialized-object prefix (`O:` followed by a digit and a colon, or its base64 form) in a cookie or POST field; `php://filter`, `data://` or `phar://` in any parameter; shell metacharacters in fields a legitimate client never varies; `..%2f` and `....//`.
- **Watch the filesystem.** New or modified `.php` files and any change to `.htaccess` under the document root are high-fidelity webshell signals, because a healthy deployment writes neither at runtime.
- **Track version posture.** Because PHP 8 removed `create_function()`, string `assert()` and automatic PHAR metadata deserialization, an accurate runtime inventory tells you which historical sinks are even live.

---

## Remediation

| Instead of | Use |
| --- | --- |
| `system($cmd)` with concatenation; `mail(..., $userParams)` | `proc_open([...argv], ...)`, or `escapeshellarg()` on every interpolated value; a mail library, never a user-built fifth argument |
| `eval`, string `assert`, `create_function`, `$fn()`, `call_user_func($tainted, ...)` | A dispatch map of keys to literal callables |
| `include $path`; `readfile($base . $input)` | An allow-list of literal filenames; `realpath()` plus a `str_starts_with()` containment check and an extension allow-list |
| `unserialize($input)` | `json_decode()`, or `unserialize($x, ['allowed_classes' => [...]])` plus an HMAC over the blob |
| `$pdo->query("... $id")`; tainted `ORDER BY` or table name | `prepare()` with placeholders and `ATTR_EMULATE_PREPARES => false`; an allow-list map to constant identifiers |
| `file_get_contents($userUrl)` | A cURL handle with an explicit protocol restriction, a resolved-address allow-list, and re-validation after every redirect |
| `$twig->createTemplate($input)`; `extract($_POST)` | `$twig->render('file.twig', ['x' => $input])`; explicit assignment, or `EXTR_SKIP` at minimum |
| `md5($a) == md5($b)`; `header('Location: ...')` as a guard | `hash_equals($expected, $given)`; `header(...); exit;` — always terminate |

Two cross-cutting rules. Sanitise **at the sink**, because edge validation cannot know which sink a value reaches three files later. And **fail closed**: a guard clause with no `exit`, a validator that logs and continues, or a `preg_match` without `\A`/`\z` anchors is not a control.

---

## References

- [PHP manual — `mail()`](https://www.php.net/manual/en/function.mail.php) — PHP Group (source of the `escapeshellcmd()` quotation)
- [PHP manual — `unserialize()`](https://www.php.net/manual/en/function.unserialize.php) and [`Phar::getMetadata()`](https://www.php.net/manual/en/phar.getmetadata.php) — PHP Group (`unserializeOptions` added in 8.0.0)
- [PHP RFC: Stop automatically unserializing phar metadata](https://wiki.php.net/rfc/phar_stop_autoloading_metadata) and the [PHP 8.0 `UPGRADING` notes](https://github.com/php/php-src/blob/PHP-8.0/UPGRADING) — PHP Group
- [PHP manual — `escapeshellarg()`](https://www.php.net/manual/en/function.escapeshellarg.php) and [`libxml_disable_entity_loader()`](https://www.php.net/manual/en/function.libxml-disable-entity-loader.php) — PHP Group (the latter deprecated as of 8.0.0)
- [PHP manual — comparison operators and type juggling](https://www.php.net/manual/en/language.operators.comparison.php) — PHP Group
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html), [CWE-98](https://cwe.mitre.org/data/definitions/98.html) and [CWE-502](https://cwe.mitre.org/data/definitions/502.html) — MITRE
- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/) — OWASP

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload works on a PHP 7 lab and fails on the target | PHP 8 removed string `assert()`, `create_function()` and automatic PHAR metadata deserialization, and changed `"abc" == 0` to `false`. Confirm the version before choosing a technique. |
| `strcmp()`/`md5()` array bypass returns an error, not `null` | PHP 8 throws `TypeError` on array arguments. Fall back to the `0e` numeric-string collision, which still works. |
| PHAR technique does nothing | On PHP 8.0+, stream-wrapper file functions no longer deserialise metadata; only `Phar::getMetadata()` does. Verify the version or find another deserialization sink. |
| Remote file inclusion fails but local works | `allow_url_include` is off (the default, and off on this build) while `allow_url_fopen` is on. Use `php://filter` or `data://` where permitted, or pivot to an upload. |
| `prepare()` is used and injection still works | The SQL string was concatenated before `prepare()` saw it, or an identifier is interpolated. Values bind; identifiers never do. Multi-byte oddities usually mean `ATTR_EMULATE_PREPARES` is still on. |
| `curl_*` or `simplexml_*` functions are undefined locally | The extension is not built into this PHP (`php -m` lists no `curl`, `dom` or `simplexml`). Test those sinks in a container matching the target's extension set. |
| An allow-list regex passes a traversal payload | It is unanchored. Add `\A` and `\z`; `/[a-z]+/` matches any string containing a lowercase letter. |
| Redirect appears in the response but privileged code also ran | `header()` does not stop execution. The missing `exit` is the vulnerability. |
| `rg: PCRE2 is not available` | This ripgrep build has no PCRE2. Avoid `-P`, lookarounds and backreferences; split one pattern into piped `rg` / `rg -v` stages. |

---

## Related

- [[Source-to-Sink-Taint-Tracing]] — the tracing method these sinks terminate.
- [[Source-Code-Review-Methodology]] — the end-to-end white-box review workflow.
- [[Java-Sink-Taxonomy]] — the same treatment for Java, including unsafe parser defaults.
- [[Python-Sink-Taxonomy]] — Python sinks and its deserialization hazards.
- [[Node-JS-Sink-Taxonomy]] — Node.js sinks and dynamic `require`.
- [[DotNet-Sink-Taxonomy]] — .NET sinks and formatter-based deserialization.
- [[Framework-Specific-Review]] — where Laravel, Symfony and CodeIgniter hide their sources.
- [[Static-Analysis-Rule-Authoring]] — encoding these sinks as reusable taint rules.
- [[OS-Command-Injection]] — exploitation detail for the command-execution family.
- [[Code-Injection]] — exploitation detail for the evaluation family.
- [[Local-File-Inclusion(LFI)]] — exploitation detail for the inclusion family.
- [[Insecure-Deserialization-Chains]] — building the POP chain a deserialization sink needs.
- [[SQL-Injection(SQLi)]] — exploitation detail for the query family.
- [[Server-Side-Request-Forgery]] — exploitation detail for the fetcher family.
- [[Server-Side-Template-Injection(SSTI)]] — exploitation detail for the template family.
