# Source Code Review Methodology

White-box source code review is the **core OSWE skill**: you get the application source and must read it to discover vulnerabilities, then chain them into a working exploit. This note is the methodology — how to think, what to grep for, and how to go from a single bug to **auth bypass -> RCE**.

## White-Box vs Black-Box Mindset

| Black-box | White-box (OSWE) |
|---|---|
| Probe from outside, guess internals | Read the actual logic, no guessing |
| Fuzz inputs, watch responses | Trace input through the code path |
| Coverage limited by what you can reach | See every route, including hidden/forgotten ones |
| "Does this payload work?" | "Why does this payload work, and what else does?" |

The white-box advantage: you can see **exactly** how input is validated, where it lands, and which checks you must satisfy. Stop treating the app as a black box once you have the code — open it in an IDE and read.

Golden rule: **follow the user input**. Every exploitable bug is untrusted data (a *source*) reaching a dangerous operation (a *sink*) without adequate sanitization in between.

## Step 1 — Map the Application

Before hunting bugs, build a mental (and written) model of the app.

1. **Identify the stack**: language, framework, ORM, templating engine, dependencies.
   ```bash
   # quick fingerprint
   ls -la                         # composer.json, pom.xml, package.json, *.csproj, requirements.txt
   cat composer.json package.json requirements.txt pom.xml 2>/dev/null
   find . -name "*.config" -o -name "web.xml" -o -name "*.properties"
   ```
2. **Find the entry points / routes -> controllers**. Map every URL to the code that handles it.
   - PHP: `index.php` front controller, routing tables, `$_GET`/`$_POST` usage, `.htaccess`.
   - Java: `@RequestMapping`/`@GetMapping`/`@PostMapping`, `web.xml` servlet mappings.
   - Python: Flask `@app.route`, Django `urls.py`, FastAPI `@app.get/post`.
   - Node: `app.get/post`, Express routers, Nest `@Controller`.
   - .NET: `[Route]`, `[HttpGet/Post]`, `Startup.cs` / `Program.cs` endpoint maps.
3. **Map sources** — where untrusted data enters: request params, headers, cookies, JSON bodies, file uploads, deserialized blobs, DB-stored values that were once user input (second-order).
4. **Map sinks** — dangerous operations: SQL queries, command exec, file ops, deserialization, template rendering, redirects, LDAP/XML parsers.
5. **Identify trust boundaries** — where does data cross from "untrusted" to "trusted"? Auth middleware, input validators, ORM parameter binding. Bugs live where a boundary is **missing or bypassable**.

```bash
# enumerate routes fast
rg -n "@(Get|Post|Put|Delete|Request)Mapping|@app\.route|app\.(get|post|put|delete)|\[Http(Get|Post)\]|Route::" .
```

## Step 2 — Follow User Input: Source to Sink

The methodology loop:

1. Pick a **source** (e.g. a request parameter `id`).
2. Trace it through the call graph: where is it assigned, passed, transformed?
3. Identify every **sink** it reaches.
4. Inspect the path for sanitization. Is validation present? Can it be bypassed (encoding, type juggling, regex flaws, allow-list gaps)?
5. If untrusted data reaches a dangerous sink unsanitized -> **candidate vulnerability**. Confirm by reading, then PoC.

Use IDE navigation aggressively: *Go to Definition*, *Find All References*, *Call Hierarchy*. Trace both directions — forward from source, backward from sink.

```bash
# backward: find every place a sink is called, then trace inputs upward
rg -n "exec\(|system\(|unserialize\(" --type php
# forward: track a tainted variable
rg -n "\$_GET\['id'\]|request\.args\.get|req\.query" .
```

## Step 3 — Dangerous-Sink Grep Patterns by Language

Start here on any new codebase. These find the *sinks*; then trace whether user input reaches them.

### PHP
```bash
rg -n "eval\(|assert\(|create_function\(|preg_replace\(.*/e" --type php          # code exec
rg -n "system\(|exec\(|shell_exec\(|passthru\(|popen\(|proc_open\(|`" --type php  # command exec
rg -n "unserialize\(" --type php                                                  # object injection / POP chains
rg -n "include|require|include_once|require_once" --type php                      # LFI/RFI
rg -n "file_get_contents\(|fopen\(|readfile\(|file_put_contents\(" --type php     # file ops / SSRF
rg -n "extract\(|\\\$\\\$" --type php                                             # variable injection
rg -n "mysqli_query\(|->query\(|PDO.*->query\(" --type php                        # SQLi
```
PHP-specific: watch for **type juggling** (`==` vs `===`, `strcmp` returning `0`/`null`), `unserialize` + magic methods (`__wakeup`, `__destruct`) for POP chains.

### Java
```bash
rg -n "Runtime\.getRuntime\(\)\.exec|ProcessBuilder"                  # command exec
rg -n "readObject\(|ObjectInputStream|XMLDecoder|readUnshared"        # deserialization (ysoserial gadgets)
rg -n "Statement|createQuery|createNativeQuery|prepareStatement"      # SQLi (string-concatenated SQL)
rg -n "ScriptEngine|getEngineByName|\.eval\("                         # script eval (Nashorn etc.)
rg -n "DocumentBuilderFactory|SAXParser|XMLReader|Unmarshaller"       # XXE
rg -n "new File\(|FileInputStream|Paths\.get|getResourceAsStream"     # path traversal
```

### Python
```bash
rg -n "pickle\.loads|cPickle\.loads|yaml\.load\(|marshal\.loads"      # deserialization RCE
rg -n "\beval\(|\bexec\(|compile\(|__import__"                        # code exec
rg -n "subprocess\.|os\.system|os\.popen|commands\."                  # command exec (shell=True is key)
rg -n "\.format\(|f\"|%.*%|Template\(|render_template_string"         # SSTI / format string
rg -n "cursor\.execute\(.*%|cursor\.execute\(.*\+|\.raw\("            # SQLi
```
Python-specific: `subprocess.call(..., shell=True)` with concatenated input; `yaml.load` without `SafeLoader`; Jinja2 `render_template_string` -> SSTI.

### Node.js
```bash
rg -n "child_process|exec\(|execSync\(|spawn\(|\.fork\("              # command exec
rg -n "\beval\(|new Function\(|vm\.runIn\w+|vm\.compileFunction"      # code exec
rg -n "require\(.*req\.|require\(.*\+"                                # dynamic require
rg -n "\.query\(.*\+|\.query\(.*\$\{|sequelize\.query"               # SQLi (template-literal concat)
rg -n "JSON\.parse|node-serialize|serialize-javascript|deserialize"  # deserialization
rg -n "res\.redirect\(.*req\.|location\s*=\s*req\."                   # open redirect
```

### .NET / C#
```bash
rg -n "BinaryFormatter|LosFormatter|ObjectStateFormatter|NetDataContractSerializer|SoapFormatter"  # deserialization
rg -n "Process\.Start|ProcessStartInfo"                              # command exec
rg -n "SqlCommand\(.*\+|string\.Format.*SELECT|ExecuteReader"        # SQLi
rg -n "Server\.MapPath|File\.ReadAllText|Path\.Combine.*Request"     # path traversal
rg -n "XmlDocument|XmlReader|DataContractSerializer"                 # XXE / deserialization
```

## Step 4 — Auth & Authz Logic Review

Auth flaws are the entry of most OSWE chains. Read these flows line by line:

- **Authentication**: login handler, password comparison (timing-safe? `==` type juggling in PHP?), password reset (predictable tokens, token reuse, host-header poisoning), "remember me" cookies, JWT verification (`alg:none`, weak secret, missing signature check).
- **Session management**: how is the session/identity established and trusted on each request? Can you forge or fixate it?
- **Authorization**: is every sensitive route guarded? Look for **IDOR** (object IDs taken from user without ownership check) and **missing role checks** on admin endpoints.
- **Registration / account flows**: mass assignment (binding `isAdmin` from request body), email verification bypass.

```bash
rg -n "password|login|authenticate|verify|isAdmin|role|is_admin|hasRole|authorize|@PreAuthorize" .
rg -n "==|strcmp|loose|md5\(|sha1\(" --type php          # weak/loose password comparison
rg -n "jwt|verify\(|decode\(|alg" .                       # JWT handling
```

Common wins:
- PHP loose comparison: `if ($hash == $userInput)` with magic hashes (`0e...`).
- Missing `return`/`exit` after a redirect on failed auth (code keeps executing).
- Token generated with `rand()`/`mt_rand()`/timestamp -> predictable.

## Step 5 — Build the Exploit Chain (Auth Bypass -> RCE)

A single bug rarely is the exam answer. Chain them:

1. **Foothold**: auth bypass (SQLi in login, type juggling, predictable reset token, JWT forgery) -> authenticated context.
2. **Privilege / reach**: now-accessible authenticated functionality (file upload, import, settings) exposes a stronger sink.
3. **RCE**: drive a dangerous sink — deserialization POP chain, command injection, file upload to webroot + LFI, SSTI, or write-a-webshell via arbitrary file write.

Example pattern: bypass login via `==` type juggling -> reach an admin "import config" endpoint that calls `unserialize()` -> deliver a PHP POP chain (`__destruct` -> `file_put_contents`) -> drop a webshell -> RCE.

Validate each link in isolation, then stitch them into one script.

## Step 6 — Tooling

- **ripgrep (`rg`) / grep**: first pass, the sink-pattern hunt above. Fast, language-agnostic.
- **Semgrep**: pattern-based static analysis with taint tracking.
  ```bash
  semgrep --config auto .                          # broad community rules
  semgrep --config p/security-audit --config p/php .
  semgrep --config p/owasp-top-ten .
  # custom taint rule: source -> sink
  semgrep -e 'system($X)' --lang php .
  ```
  Minimal taint rule (YAML):
  ```yaml
  rules:
    - id: tainted-system
      mode: taint
      pattern-sources:
        - pattern: $_GET[...]
      pattern-sinks:
        - pattern: system(...)
      message: User input reaches system()
      languages: [php]
      severity: ERROR
  ```
- **CodeQL**: deep semantic dataflow queries; best for large Java/C#/JS codebases.
  ```bash
  codeql database create db --language=java
  codeql database analyze db codeql/java-queries --format=sarifv2 --output=results.sarif
  ```
- **IDE navigation** (VS Code, IntelliJ, PhpStorm): Go to Definition, Find References, Call Hierarchy — the real engine of manual review. SAST finds candidates; the IDE confirms reachability.

Workflow: SAST/grep to surface candidates -> manually trace each in the IDE -> discard false positives -> confirm reachable bugs.

## Step 7 — Note-Taking & PoC Scripting

- Keep a running log: route map, sources, sinks, each candidate (file:line + why), confirmed bugs, and the chain plan.
- Track the **exact path satisfied** for each check you bypass — you'll need it in the final script.
- Build a single, repeatable **exploit script** (Python `requests`) that runs the full chain end-to-end against a fresh target. Make it idempotent and parameterized (target URL, listener IP/port).
- Save every request/response that proves a step (Burp, or log from your script).

```python3
import requests, sys

target = sys.argv[1]                      # e.g. http://10.10.10.10
s = requests.Session()

# 1) auth bypass
s.post(f"{target}/login", data={"user": "admin", "pass[]": ""})   # type-juggle example
# 2) reach privileged sink + 3) trigger RCE
s.post(f"{target}/admin/import", data={"data": serialized_pop_chain})
# 4) verify webshell
print(s.get(f"{target}/uploads/shell.php?cmd=id").text)
```

## References

- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP WSTG — 4. Web Application Security Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/)
- [MITRE CWE — Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)
- [Semgrep — documentation](https://semgrep.dev/docs/)
- [CodeQL — documentation](https://codeql.github.com/docs/)
- [NIST SP 800-218 — Secure Software Development Framework (SSDF)](https://csrc.nist.gov/pubs/sp/800/218/final)

---

## Related

- [[Insecure-Deserialization-Chains]]
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]]
- SQL-Injection
- [[Server-Side-Template-Injection(SSTI)|Server Side Template Injection]]
- [[JSON-Web-Tokens(JWT)]]
- [[File-Upload-Vulnerabilities]]
