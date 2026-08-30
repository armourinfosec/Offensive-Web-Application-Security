# Debug and Error Leakage

Debug and error leakage is the class of finding where the application's failure path tells you more than its success path — a stack trace naming files and versions, a framework debug page rendering local variables and configuration, or an interactive console that skips disclosure entirely and hands you code execution.

> [!warning] Authorized use only
> Finding these issues means deliberately breaking things: malformed input, oversized values, wrong content types, unsupported methods. That produces genuine `5xx` errors in the target's production monitoring, can fill error-tracking quotas, and in rare cases corrupts state on a half-completed request. Agree the technique and the window in writing first. If you locate an interactive debug console, **stop and confirm scope before executing anything through it** — that is remote code execution, not information disclosure, and it usually warrants an immediate call to the client rather than another hour of testing.

---

## Overview

It is worth separating this class into three tiers, because they are graded very differently and testers routinely collapse them into one "information disclosure — low" line.

**Tier 1 — Verbose error text.** A message that names the database engine, a column, a class, or an absolute path. Low severity on its own. Its real value is as an **oracle**: an error that changes shape based on your input is the feedback channel that makes [[Error-based-Basic-Injection]], [[Detecting-SSTI]] and [[Insecure-Deserialization]] discovery fast instead of blind.

**Tier 2 — Full debug pages.** A framework's development error handler: complete stack trace, source excerpts around the failing line, local variable values, request headers and cookies, environment and settings. This is white-box access to a black-box target. Medium to high, and frequently discloses credentials outright.

**Tier 3 — Interactive consoles and management endpoints.** Werkzeug's `/console`, `better_errors`' REPL, Spring Boot's `/actuator/heapdump`. These are not disclosure at all. They are unauthenticated code execution or credential retrieval, and they are critical.

The cause is almost always the same: a single boolean that is correct in development and was never flipped for production — or was flipped, and then flipped back during an incident and never restored. That makes this a configuration finding rather than a code defect, which is why it lives alongside [[Misconfiguration-Vulnerabilities]] (item 5 in that checklist) rather than in the injection modules.

---

## How It Works

### The switch, per stack

| Stack | The switch | What appears | Worst case |
| --- | --- | --- | --- |
| PHP | `display_errors=On`, `expose_php=On` | Warnings and fatals with absolute paths and line numbers; `X-Powered-By: PHP/8.3.6` | Path and version disclosure; an injection oracle |
| Laravel | `APP_DEBUG=true` in `.env` | Ignition / Whoops error page: frames, source excerpts, request data, and environment values | Credential disclosure; historically RCE — see **CVE-2021-3129** below |
| Symfony | `APP_ENV=dev` | `/_profiler` web profiler plus `X-Debug-Token` and `X-Debug-Token-Link` response headers | Full replay of every request: routing, DB queries, config, session |
| Flask / Werkzeug | `debug=True`, `FLASK_DEBUG=1` | Interactive traceback page and a Python console at `/console` | Arbitrary Python execution as the app user |
| Django | `DEBUG=True` | Technical 500 page: traceback, local variables, settings, SQL, installed apps | Broad configuration disclosure |
| Django Debug Toolbar | Installed with `DEBUG=True` | `/__debug__/` panels including SQL and settings | As above, plus query replay |
| Rails | `config.consider_all_requests_local = true` | Full trace, source extract, request/session dump; `/rails/info/routes` | With `better_errors` + `binding_of_caller`, an in-page Ruby REPL |
| ASP.NET Framework | `<customErrors mode="Off">`, `<compilation debug="true">` | Yellow Screen of Death: stack, physical path, .NET version; `X-AspNet-Version` | Path and version disclosure; `trace.axd` if tracing is on |
| ASP.NET Core | `UseDeveloperExceptionPage()` outside Development | Developer exception page: stack, query, cookies, headers | Disclosure |
| Spring Boot | `management.endpoints.web.exposure.include=*` | `/actuator/env`, `/configprops`, `/mappings`, `/threaddump`, `/heapdump` | Heap dump contains live secrets and session tokens |
| Node / Express | `NODE_ENV` not set to `production` | Express's default error handler includes `err.stack` in the response body | Path and dependency-version disclosure |
| Any SPA build | Source maps published | `.js.map` with `sourcesContent` | Complete original front-end source |
| Apache httpd | `mod_status`, `mod_info` reachable | `/server-status`, `/server-info` | Live request URLs including query strings and session identifiers |

Two entries deserve expanding because they cross from disclosure into execution.

### Werkzeug's interactive debugger

Flask's development server with `debug=True` renders a traceback where every frame has a console icon. Clicking it opens a Python prompt **executing inside that frame**, with the application's objects, database connections and secrets in scope. Werkzeug protects this with a PIN printed to the server's own stdout at startup. The PIN is derived from host-specific values — the running user, the Werkzeug module path, a machine identifier, and a network interface address — with the exact derivation varying between releases; consult the Werkzeug source for the current one.

That derivation is why the standard chain is *file read first, console second*: with an [[Local-File-Inclusion(LFI)]] or path-traversal primitive on the same host, you read those inputs and compute the PIN offline. The debug page itself helpfully discloses the absolute paths you need. The Werkzeug documentation is explicit that the debugger must never be used on a production or publicly reachable server.

### Laravel Ignition — a verified RCE

The Laravel debug page is not merely disclosure. NVD records **CVE-2021-3129**, published **12 January 2021**, with a CVSS v3.1 base score of **9.8 (Critical)**, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, described as:

> "Ignition before 2.5.2, as used in Laravel and other products, allows unauthenticated remote attackers to execute arbitrary code because of insecure usage of file_get_contents() and file_put_contents()."

Affected: Ignition before 2.5.2, exploitable in Laravel before 8.4.2 **when debug mode is enabled**. That last condition is the point — `APP_DEBUG=true` was the precondition that turned a library bug into unauthenticated RCE. Do not assume a target is vulnerable from the presence of a Laravel debug page alone; confirm the Ignition version before asserting it, and never assert a version you have not observed.

### Where Spring Boot actually stands

Current Spring Boot documentation states: *"By default, only the health endpoint is exposed over HTTP and JMX."* `env`, `configprops`, `beans`, `mappings`, `threaddump` and `heapdump` are all opt-in. So an exposed `/actuator/env` is never a framework default — someone wrote `management.endpoints.web.exposure.include=*`, usually to get metrics working, and did not scope it back. `/actuator/heapdump` is the one to prioritise: a heap dump is a snapshot of live process memory containing decrypted configuration, database passwords, and active session tokens.

---

## Finding It

### Provoke errors systematically

Do not wait for an error. Fire a fixed matrix at every parameter and watch for shape changes. Each row targets a different layer:

| Input | Layer it breaks | Typical leak |
| --- | --- | --- |
| `'` and `"` | Database / query builder | Engine name, query fragment, table names |
| `[]` or `{}` where a scalar is expected | Deserializer / type coercion | Class names, framework version, trace |
| `abc` where an integer is expected | Type cast | Cast error with file and line |
| `2147483648`, `1e309` | Numeric bounds | Overflow trace |
| `A` × 100000 | Buffer / body limits | Proxy or server error page with backend detail |
| Omit a required parameter | Validation | Trace naming the validator and the model |
| `Content-Type: text/plain` on a JSON endpoint | Body parser | Parser class and version |
| `{"a":` (truncated JSON) | Body parser | Parser trace with absolute path |
| `%00`, `%0a`, `../` in a path parameter | Filesystem layer | Absolute path disclosure |
| `Accept: application/xml` on a JSON API | Content negotiation | Serialiser trace |
| An unsupported method (`PATCH`, `TRACE`) | Routing | Route table, allowed methods |

A compact runner that fires the matrix and reports which inputs changed the response shape:

```bash
#!/usr/bin/env bash
# errmatrix.sh — probe one parameter and report status/size divergence
# usage: ./errmatrix.sh 'https://target.example/item?id=FUZZ'
set -uo pipefail
url="${1:?usage: errmatrix.sh <url-with-FUZZ>}"

payloads=( "1" "'" '"' "[]" "{}" "abc" "2147483648" "1e309" "%00" "../../etc/passwd"
           "$(python3 -c 'print("A"*100000)')" )

for p in "${payloads[@]}"; do
  target="${url//FUZZ/$p}"
  read -r code size < <(curl -sS -o /tmp/errbody -w '%{http_code} %{size_download}' "$target")
  hint=$(grep -oiE 'traceback|stack trace|at [A-Za-z._]+\(|on line [0-9]+|\.php on line|Werkzeug|Whoops|Symfony|Ignition|SQLSTATE|ORA-[0-9]+' /tmp/errbody | head -1)
  printf '%-24s %s %8s  %s\n' "${p:0:24}" "$code" "$size" "${hint:-}"
done
```

The `hint` column is what you read — a status code tells you nothing, but `SQLSTATE` or `Traceback` in the body tells you exactly which module to open next.

**Test the API surface separately.** Error handling is configured per content type far more often than teams realise: an application may render a polished generic page for HTML requests and return a raw JSON stack trace for `Accept: application/json`. Always run the matrix twice.

```http
POST /api/v1/orders HTTP/1.1
Host: target.example
Content-Type: application/json
Accept: application/json
Content-Length: 11

{"qty":"[]"
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json
X-Debug-Token: 8f2a91
X-Debug-Token-Link: /_profiler/8f2a91

{"error":"Unexpected end of JSON input","stack":"SyntaxError: Unexpected end of JSON input\n    at JSON.parse (<anonymous>)\n    at /srv/app/releases/20260814/src/middleware/body.js:42:20\n    at /srv/app/node_modules/express/lib/router/layer.js:95:5"}
```

That single response gives the deploy path, the release directory naming scheme (useful for guessing sibling releases), the framework, and a `_profiler` link.

### Header tells

```bash
curl -sS -D - -o /dev/null https://target.example/ \
  | grep -iE '^(server|x-powered-by|x-aspnet|x-aspnetmvc|x-debug-token|x-runtime|x-generator|x-drupal|via):'
```

`X-Debug-Token` and `X-Debug-Token-Link` are the loudest: they only appear when the Symfony profiler is enabled, and the link goes straight to it.

### Known debug and management paths

```bash
cat > debugpaths.txt <<'EOF'
_profiler
_profiler/latest
console
__debug__/
_debugbar/open
telescope
actuator
actuator/env
actuator/health
actuator/mappings
actuator/heapdump
actuator/threaddump
actuator/configprops
rails/info/properties
rails/info/routes
trace.axd
elmah.axd
server-status
server-info
phpinfo.php
info.php
test.php
debug
debug/default/view
EOF

ffuf -u https://target.example/FUZZ -w debugpaths.txt -mc 200,401,403 -ac -s
```

Then confirm by hand. `/actuator` returning a JSON `_links` document tells you immediately which endpoints are exposed:

```bash
curl -sS https://target.example/actuator | jq -r '._links | keys[]'
```

### Source maps

Covered fully in [[Directory-Listing-and-Exposed-Files]], but it belongs on the debug checklist too — shipping maps is a build-configuration leak of exactly the same character as `DEBUG=True`:

```bash
curl -sS https://target.example/assets/app.js | tail -c 200 | grep -o 'sourceMappingURL=.*'
curl -sS https://target.example/assets/app.js.map | jq -r '.sources[]' | head -30
```

### Diff the error pages

The highest-value observation is usually not one error page but the *difference* between two. An application that returns a generic page for `/api/users/999999` and a stack trace for `/api/users/abc` has a partial fix — someone handled the not-found path and not the cast path. Record which routes leak and which do not; that pattern tells the client where their error middleware is missing.

---

## Exploitation

### Errors as an oracle

Most of the value is indirect. A distinguishable error is the feedback channel that other attacks need:

- **Injection.** A `SQLSTATE[42000]` or `ORA-00933` confirms the engine and often echoes the query — the difference between hours of blind boolean extraction and a direct read. See [[Error-based-Basic-Injection]] and [[Payloads-for-error-based-SQL-injection-to-extract-information]]. If the target has *suppressed* errors, that is what pushes you to [[Blind-SQL-Injection]].
- **Template injection.** Framework-specific exception text is the primary way to fingerprint which engine you are in — see [[Detecting-SSTI]], and [[SSTI-Sandbox-Escapes]] once identified.
- **Deserialization.** A trace naming `ObjectInputStream`, `unserialize()`, `pickle`, or a gadget class confirms the sink and the class path — see [[Insecure-Deserialization]] and [[Insecure-Deserialization-Chains]].
- **Path disclosure enables file attacks.** `/srv/app/releases/20260814/src/...` is the absolute path an [[Local-File-Inclusion(LFI)]] needs, the log path for log poisoning, and an input to the Werkzeug PIN computation.
- **Version disclosure enables targeting.** An exact framework version turns "maybe there is a CVE" into a specific lookup — always verify the advisory against NVD before writing it up, and confirm behaviourally rather than trusting a banner. See Common-Vulnerabilities-and-Exposures-(CVE) and [[Patch-Diffing]].

### Debug pages as credential disclosure

Once you have a Tier 2 page, read it methodically rather than screenshotting the top of it:

- **Environment and settings blocks.** Django masks settings whose names match `API|TOKEN|KEY|SECRET|PASS|SIGNATURE`, so `SECRET_KEY` shows as asterisks — but that is a name-based filter, and a value held under a name like `STRIPE_LIVE`, `DSN`, or `SMTP_URL` passes straight through. Laravel's Ignition page has historically rendered environment values with far less filtering. Read every row.
- **Local variables in each frame.** These are unfiltered. A frame inside an authentication function frequently holds the plaintext password, the session identifier, or the signing key as a local.
- **Request dump.** Cookies and headers of *your own* request, which is harmless — unless the page is reachable from an error triggered by another user's traffic, in which case it is not your request being displayed.
- **SQL panel.** Full queries with bound parameters: schema, table names, and the exact query construction to attack.

### Spring Boot heap dump

```bash
curl -sS -o heap.hprof https://target.example/actuator/heapdump
ls -lh heap.hprof
strings heap.hprof | grep -iE 'password|secret|Bearer |AKIA|-----BEGIN' | sort -u | head -40
```

A heap dump is process memory. Even where `/actuator/env` sanitises values, the heap holds them decrypted, along with live session tokens belonging to other users. Treat the file as the most sensitive artefact of the engagement — and note that `/actuator/env` sanitisation means an unsanitised heap dump is often the *only* way to prove the credential is real.

### Interactive consoles

> [!caution] This is RCE, not disclosure
> A reachable Werkzeug `/console`, a `better_errors` REPL, or `/actuator` with a writable endpoint is unauthenticated code execution on the application host. Verify reachability with the most benign possible expression, capture the evidence, and stop. Escalating further — reading files, listing the environment, opening a shell — needs explicit authorisation for post-exploitation, and often a separate rules-of-engagement clause. Report it immediately rather than continuing to test.

Evidence that proves the finding without doing anything: the console prompt rendering, and a single arithmetic expression returning a result. That is sufficient for a critical finding.

---

## Impact

| Finding | Severity | Reasoning |
| --- | --- | --- |
| Reachable interactive debug console (Werkzeug `/console`, `better_errors` REPL) | Critical | Unauthenticated code execution as the application user. |
| `/actuator/heapdump` reachable | Critical | Live process memory: decrypted credentials and other users' session tokens. |
| Laravel debug page with a confirmed vulnerable Ignition version | Critical | CVE-2021-3129 — verified CVSS v3.1 9.8; unauthenticated RCE. |
| Debug page exposing unmasked credentials or signing keys | Critical | Direct authentication material; forge sessions and tokens. |
| `/actuator/env`, `/configprops`, `/_profiler` reachable | High | Full configuration, routing, and query visibility; a white-box view of a black-box target. |
| Full stack trace with source excerpts and local variables | Medium to high | Substantially accelerates every other attack; often leaks secrets in locals. |
| Absolute filesystem path disclosure | Low to medium | Enabler for LFI, log poisoning, and PIN computation. |
| Exact framework or language version disclosed | Low | Targeting aid; no direct access. |
| Database error text echoing query fragments | Low to medium as disclosure, **high as an enabler** | Grade it where it leads — usually inside the injection finding, not as a separate line. |
| Generic `500` with a correlation identifier and nothing else | Informational | The intended behaviour. |

Report the *chain*, not the tier. "Verbose errors — low" understates a trace that handed you the deploy path that made LFI-to-RCE possible; write it as one finding with the chain spelled out. See [[Informational-Only-Issues]].

---

## Detection

Error leakage is unusually amenable to positive assertion, because you can define exactly what a production error response should look like and test that it always looks like that.

- **Alert on response bodies leaving the edge on a `5xx`.** A generic error page has a stable, small size. Alert on any `5xx` whose body exceeds a threshold — a stack trace is an order of magnitude larger. This catches leakage regardless of which framework or which route regressed, which a per-framework rule never will.
- **Content-match at the edge.** A reverse-proxy or WAF rule that inspects outbound `5xx` bodies for `Traceback (most recent call last)`, `Stack trace:`, `Whoops`, `Werkzeug`, `SQLSTATE`, `System.Web.HttpException`, ` on line `, or `at /` — and either blocks or alerts. Blocking is a stop-gap, not the fix, but it buys time between the regression and the deploy that corrects it.
- **Alert on debug-path requests.** `/console`, `/_profiler`, `/__debug__/`, `/actuator/heapdump`, `/trace.axd`, `/server-status`, `/telescope` have no legitimate external caller in production. First request, alert — the same class of signal as `/.git/HEAD`.
- **Alert on error-rate spikes with unusual parameter shapes.** A burst of `500`s driven by quotes, brackets, oversized values and truncated JSON from a single source is somebody running the matrix above. This is also the opening move of injection testing, so the alert is doubly useful.
- **Refuse to start in an unsafe configuration.** The strongest control is a boot-time assertion rather than a monitor:

```python
# settings.py — fail closed rather than warn
import os
if os.environ.get("ENVIRONMENT") == "production" and DEBUG:
    raise RuntimeError("DEBUG must be False in production")
```

```php
// Laravel — bootstrap guard
if (app()->environment('production') && config('app.debug')) {
    throw new RuntimeException('APP_DEBUG must be false in production');
}
```

- **Contract-test the error path in CI.** Assert the response, not the config file, so a middleware ordering change is caught too:

```bash
#!/usr/bin/env bash
# ci-error-contract.sh — every error response must be generic
set -uo pipefail
base="${1:?usage: ci-error-contract.sh https://staging.target.example}"
fail=0
bad='Traceback|Stack trace|Whoops|Werkzeug|SQLSTATE|System\.Web|on line [0-9]+|at /'

probe() {   # probe <url> <curl-args...>
  body=$(curl -sS "$@" "$1" 2>/dev/null)
  if grep -qE "$bad" <<<"$body"; then echo "FAIL leak at $1"; fail=1; fi
}

probe "${base}/item?id='"
probe "${base}/item?id=abc"
probe "${base}/api/item" -X POST -H 'Content-Type: application/json' -d '{"id":'
probe "${base}/api/item" -H 'Accept: application/json' -X PATCH
probe "${base}/definitely-not-a-route"

for p in _profiler console __debug__/ actuator/env actuator/heapdump trace.axd server-status; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "${base}/${p}")
  [ "$code" = "200" ] && { echo "FAIL ${p} reachable"; fail=1; }
done

exit "$fail"
```

- **Watch the error tracker, not just the logs.** Ironically, a well-configured Sentry/Rollbar integration is the best detector: if the trace is reaching your tracker, you can assert it is *not* reaching the user, and you get the correlation identifier to prove it.

---

## Remediation

1. **Fail closed at boot.** Production must refuse to start with debug enabled, rather than logging a warning nobody reads. The guards above are three lines and they permanently remove the most common cause.
2. **Ship one generic error response with a correlation identifier.** The user sees an opaque reference; the full trace goes to the log and the error tracker keyed by the same reference. Support keeps its diagnostics, the attacker gets nothing.

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json
Cache-Control: no-store

{"error":"internal_error","reference":"5f1c2e94-3b7a-4c0e-9f11-6d2a8c4b7e10"}
```

3. **Configure the error path per content type.** The generic handler must cover HTML, JSON, XML, and whatever else the API negotiates. This is the single most common partial fix — a polished HTML error page and a raw JSON trace.
4. **Move management endpoints off the public interface.** Bind actuator, metrics, profiler and status endpoints to a separate port on an internal interface, and put authentication in front of them regardless. Never rely on "nobody knows the path". For Spring Boot specifically, keep the default (`health` only) and add endpoints deliberately:

```properties
management.endpoints.web.exposure.include=health
management.server.port=9090
management.server.address=127.0.0.1
```

5. **Remove development-only dependencies from the production build.** `better_errors`, `binding_of_caller`, `django-debug-toolbar`, Laravel Debugbar and Telescope belong in a development dependency group, not merely disabled by configuration. A dependency that is not installed cannot be re-enabled by a stray environment variable.
6. **Scrub secrets in the serialiser, not by convention.** Configure the log and error-tracking integration with an explicit denylist of parameter and header names — `password`, `authorization`, `cookie`, `token`, `secret`, `card` — and prefer an allowlist for request-body capture. Django's name-based masking shows both that this is standard practice and that name-matching alone is insufficient.
7. **Suppress version tokens.** `expose_php=Off`, remove `Server` detail, drop `X-Powered-By`, `X-AspNet-Version` and `X-AspNetMvc-Version` at the reverse proxy so a new backend inherits the policy automatically.
8. **Handle source maps deliberately.** Upload them to the error tracker; do not publish them on the origin.
9. **Patch the framework, not just the flag.** For Laravel specifically, upgrade Ignition to 2.5.2 or later (Laravel 8.4.2 or later) *and* disable debug mode — the flag was the precondition for CVE-2021-3129, but the library bug is the vulnerability.
10. **Test the failure path.** Most test suites only assert the happy path. Add the contract test above so that error handling is a verified property of every build, and re-test after remediation — configuration fixes are habitually applied to the one route named in the report rather than to the class.

---

## References

- [OWASP Top 10 — A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Web Security Testing Guide — Testing for Improper Error Handling](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/) — WSTG-ERRH.
- [OWASP Cheat Sheet Series — Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [NVD — CVE-2021-3129](https://nvd.nist.gov/vuln/detail/CVE-2021-3129) — Ignition before 2.5.2; CVSS v3.1 9.8 Critical; published 12 January 2021.
- [Spring Boot — Actuator Endpoints](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html) — "By default, only the health endpoint is exposed over HTTP and JMX."
- [Werkzeug — Debugging Applications](https://werkzeug.palletsprojects.com/en/stable/debug/) — the interactive debugger, its PIN, and the warning against production use.
- [Django — How to manage error reporting](https://docs.djangoproject.com/en/stable/howto/error-reporting/) — filtering sensitive information from error reports.
- [Django — Deployment checklist](https://docs.djangoproject.com/en/stable/howto/deployment/checklist/) — `DEBUG` and `ALLOWED_HOSTS` in production.
- [Express — Error handling](https://expressjs.com/en/guide/error-handling.html) — the default handler's behaviour with and without `NODE_ENV=production`.
- [Symfony — The Web Profiler](https://symfony.com/doc/current/profiler.html) — `X-Debug-Token` and the `dev` environment.
- [Apache httpd — `mod_status`](https://httpd.apache.org/docs/2.4/mod/mod_status.html) and [`mod_info`](https://httpd.apache.org/docs/2.4/mod/mod_info.html)
- [PHP Manual — `display_errors`](https://www.php.net/manual/en/errorfunc.configuration.php#ini.display-errors) and [`expose_php`](https://www.php.net/manual/en/ini.core.php#ini.expose-php)

---

## Related

- [[Misconfiguration-Vulnerabilities]] — the parent checklist; this note is item 5 in depth.
- [[Directory-Listing-and-Exposed-Files]] — the file-based half of information disclosure.
- [[Cross-Domain-Policy-Files]] — another artefact of an unrestored configuration.
- [[HTML5-Storage-Risks]] — client-side disclosure, where debug pages are the server-side counterpart.
- [[Error-based-Basic-Injection]] — errors as an extraction channel for SQL injection.
- [[Payloads-for-error-based-SQL-injection-to-extract-information]] — the payloads that turn an error into data.
- [[Blind-SQL-Injection]] — what you fall back to when errors are correctly suppressed.
- [[Detecting-SSTI]] — fingerprinting a template engine from its exception text.
- [[SSTI-Sandbox-Escapes]] — where an identified engine leads next.
- [[Insecure-Deserialization]] — traces that name the deserializer and gadget classes.
- [[Insecure-Deserialization-Chains]] — building on a disclosed class path.
- [[Local-File-Inclusion(LFI)]] — what an absolute path disclosure enables.
- Common-Vulnerabilities-and-Exposures-(CVE) — verifying a version-based finding before reporting it.
- [[Patch-Diffing]] — confirming a disclosed version is genuinely affected.
- [[Framework-Specific-Review]] — the code-review view of these debug switches.
- [[Informational-Only-Issues]] — grading the low tier of this class honestly.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub.
