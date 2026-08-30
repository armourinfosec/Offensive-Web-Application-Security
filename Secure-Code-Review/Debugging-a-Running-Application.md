# Debugging a Running Application

Reading code tells you what it was meant to do. Attaching a debugger tells you what it actually does — which branch ran, what the variable held, whether your payload reached the sink. It is the technique that closes the gap between a suspicion and a finding.

> [!warning] Authorised use only
> This note has two halves and they carry different risk. Attaching a debugger to **your own local copy** of an application is harmless. Connecting to an **exposed debug port on someone else's host** is unauthenticated remote code execution — a debugger is a code-execution tool by design. Treat the second half as an exploitation technique requiring explicit scope, and never attach to a production process without written authorisation, because a breakpoint halts the process and denies service.

---

## Overview

Two distinct things share the name, and separating them is the point of this note:

| | Debugging **as a technique** | Debugging **as a vulnerability** |
| --- | --- | --- |
| What it is | You run the target locally and step through it | The target exposes a debug port to the network |
| Why it matters | Turns static reading into confirmed behaviour | Unauthenticated RCE, no memory corruption required |
| Where it applies | White-box review, source-available assessments | Any engagement — it is a port-scan finding |
| Section below | *Debugging as a review technique* | *Debugging as an attack surface* |

The first is the workflow that separates people who can *find* bugs by reading from people who can *prove* them. The second is a recurring critical finding that testers miss because a debug port does not look like an application.

Classification for the vulnerability half: [CWE-489](https://cwe.mitre.org/data/definitions/489.html) *Active Debug Code*, [CWE-215](https://cwe.mitre.org/data/definitions/215.html) *Insertion of Sensitive Information Into Debugging Code*, [CWE-306](https://cwe.mitre.org/data/definitions/306.html) *Missing Authentication for Critical Function*. **A05:2021 — Security Misconfiguration**.

---

## Debugging as a Review Technique

### Why it changes what you can find

Static reading answers *"could this be exploitable?"*. A debugger answers *"is it, and with what input?"*. Concretely, it settles the questions that stall a review:

- **Which branch actually ran.** A sink guarded by three conditions — you can read all three, or set a breakpoint and see the guard evaluate `false`.
- **What the value was at the sink.** Not what you think the sanitiser returns; what it returned for *your* input.
- **Where the transformation happened.** A payload that arrives intact and dies somewhere in the middle — the debugger shows you where, which is usually where the bypass lives.
- **What the framework did behind your back.** Middleware, model binding, auto-escaping, filters. The magic is where the bugs are, and it is invisible in application source.

This is the discipline behind [[Source-to-Sink-Taint-Tracing]]: the taint path you trace by reading is a hypothesis, and the debugger is the experiment.

### PHP — Xdebug

The most common target stack in source-available assessments.

```ini
; php.ini — Xdebug 3 syntax. Xdebug 2 used different directive names.
zend_extension=xdebug
xdebug.mode=debug
xdebug.start_with_request=yes
xdebug.client_host=127.0.0.1
xdebug.client_port=9003
```

Xdebug 3 defaults to port **9003**; Xdebug 2 used **9000**, which still appears in older guides and in a great deal of deployed configuration. Your IDE listens and PHP connects out to it — the direction matters when a container or firewall sits between them.

Verify the extension is actually loaded before hunting for IDE problems:

```bash
php -v                      # should mention Xdebug
php -i | grep -i xdebug     # or: php --ri xdebug
```

### Node.js — the Inspector protocol

```bash
node --inspect app.js              # listens on 127.0.0.1:9229
node --inspect-brk app.js          # break before the first line
```

Attach with Chrome DevTools at `chrome://inspect`, or with VS Code. `--inspect-brk` is the one you want when the interesting code runs at startup.

### Java — JDWP

```bash
java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:8000 -jar app.jar
```

`suspend=y` waits for a debugger before running. Note `address=127.0.0.1:8000` rather than a bare port — on JDK 9 and later a bare port binds only to localhost by default, but older builds bound to all interfaces, which is how a great many JDWP ports ended up exposed.

### Python — debugpy

```bash
python -m debugpy --listen 127.0.0.1:5678 --wait-for-client app.py
```

Flask's built-in debugger is a separate thing entirely — see the attack-surface section below.

### .NET

Attach the IDE to `w3wp.exe` or `dotnet.exe`, or decompile to source with **dnSpy** or **ILSpy** and debug the decompiled assembly. This is the workflow [[DotNet-Sink-Taxonomy]] assumes when it names dnSpy, and it is how you step through an application you have no source for.

### Working method

1. **Run the target locally.** Docker Compose, a VM, whatever is fastest — you need a copy you can halt.
2. **Breakpoint the sink first, not the source.** Set it on the dangerous call, send a normal request, and read the stack. The stack trace *is* the taint path, derived rather than guessed.
3. **Then breakpoint the source** and step forward to see what transforms your input.
4. **Use conditional breakpoints** so you halt only on your payload rather than on every request: `strpos($input, 'CANARY') !== false`.
5. **Watch the sanitiser's return value**, not its source. Regexes and escaping functions rarely do exactly what reading them suggests.
6. **Change values at the breakpoint** to test reachability without crafting a request — if forcing a variable reaches the sink, you know what to aim the input at.

---

## Debugging as an Attack Surface

A debugger is, by construction, a remote-code-execution facility. Any debug interface reachable from the network is therefore critical, and none of them authenticate by default.

| Interface | Default port | What exposure means |
| --- | --- | --- |
| **Xdebug** (`xdebug.remote_connect_back` / `discover_client_host`) | 9000 / 9003 | The target connects out to *any* host that asked; historically abusable for RCE via `eval` |
| **Node Inspector** | 9229 | Full V8 debugging — evaluate arbitrary JavaScript in-process |
| **JDWP** | 8000, 5005 | Unauthenticated by design; invoke arbitrary methods, `Runtime.exec` |
| **debugpy / ptvsd** | 5678 | Execute arbitrary Python in the process |
| **Werkzeug / Flask debugger** | on the app port | An interactive Python console in the browser on any traceback |
| **Rails `web-console`** | on the app port | An IRB console rendered into the error page |

### The Werkzeug case is the one to remember

Flask's development server, run with `debug=True`, renders an interactive Python console on any unhandled exception. Modern Werkzeug protects it with a **PIN**, printed to the server console — but the PIN is derived from host attributes (username, module path, MAC address, machine ID) that a file-read or SSRF primitive can often recover. So a Flask debug page plus a local-file-read is a documented chain to RCE, and the PIN is a speed bump rather than a control. The correct finding is *"the debugger is enabled in production"*, not *"the PIN can be brute-forced"*.

### JDWP authenticates nothing

The Java Debug Wire Protocol has no authentication in its design — the assumption was that it would only ever be reachable on a trusted network. An exposed JDWP port is remote code execution with public tooling, full stop.

### Finding them

```bash
# The debug ports, on a host you are authorised to scan.
nmap -Pn -sV -p 9000,9003,9229,5678,8000,5005,4444 target.example.com

# Node Inspector announces itself over HTTP.
curl -sS http://target.example.com:9229/json/version

# JDWP answers a handshake with the literal string "JDWP-Handshake".
printf 'JDWP-Handshake' | timeout 3 nc target.example.com 8000 | xxd | head -2
```

Also worth checking without any port scan: whether the application returns a framework debug page on error. Force a `500` — a malformed parameter, a bad type, an oversized value — and read what comes back. See [[Debug-and-Error-Leakage]] for the wider information-disclosure surface, of which an interactive console is the extreme case.

---

## Impact

**As a technique:** no impact — it is a method. Its value is converting unproven reads into demonstrated findings, which is the difference between a report that gets fixed and one that gets disputed.

**As a vulnerability:**

- **Unauthenticated remote code execution** in the application's process, with its privileges, its network position and its secrets in memory.
- **No exploit development required.** These are documented protocols with public clients; the "exploit" is attaching.
- **Full memory disclosure** — credentials, session material, keys, decrypted data, all readable at a breakpoint.
- **Denial of service** as a side effect: a breakpoint suspends the process.
- **Frequently missed.** A debug port is not a web application, so an application-focused test scoped to `443` never looks. This is a strong argument for including a service scan in web engagements.

---

## Detection

The two halves detect differently: the technique leaves nothing on the target, the exposure is both scannable by you and visible in your own telemetry.

- **Inventory-based detection is the decisive control.** Scan your own estate for debug ports — 9000, 9003, 9229, 5678, 8000, 5005 — on a schedule, and fail a build or raise a ticket on any hit. An attacker will find these with a commodity scan, so finding them first is a matter of doing the same scan.
- **Process command lines carrying debug flags.** `--inspect`, `--inspect-brk`, `-agentlib:jdwp`, `debugpy --listen`, and `FLASK_DEBUG=1` in a production environment. This is an EDR or configuration-management query, it needs no network visibility, and it catches the misconfiguration before anything reaches the port.
- **Debug extensions loaded in production.** Xdebug present in a production `php -m`, `web-console` in a Rails production bundle, `werkzeug` debug middleware active. Assert their absence in deployment checks.
- **Connections to debug ports from outside the expected set.** Where a debug port must exist — a staging box, a container in development — alert on any source outside the developer network. There is no volume threshold needed; the legitimate population is tiny.
- **Framework debug pages in responses.** Grep your own responses for `Werkzeug`, `Traceback (most recent call last)`, `Whoops`, `web-console`, `Symfony Exception`. Any hit in production is both an information leak and, in the Werkzeug and Rails cases, a console.
- **Unhandled-exception rate as a proxy.** An attacker probing for a debug page must first cause errors. A spike in `500`s from one source, with malformed parameters, precedes the discovery.

> [!note]
> **What normal traffic looks like.** Development and CI environments legitimately run with debuggers attached, so scope every rule to production or to network zones rather than applying it globally — otherwise it fires constantly and gets disabled. The inventory scan is the exception: run that everywhere, and classify the hits rather than suppressing them.

---

## Remediation

### 1. Never ship a debugger to production

Xdebug not installed, `--inspect` absent, JDWP not enabled, `debug=False`, `web-console` in the development bundle group only. Enforce it in the build rather than in the runtime configuration, so it cannot be re-enabled by an environment variable.

### 2. Bind to localhost where a debugger is genuinely needed

`127.0.0.1` only, reached over an SSH tunnel. Never `0.0.0.0`. Check the default for your runtime version — several bound to all interfaces historically.

### 3. Treat a debug port as a critical service

If one must exist, put it behind network controls: a management VLAN, a VPN, an IP allow-list. It authenticates nothing itself, so the network is the only control available.

### 4. Disable framework debug pages in production

`debug=False` in Flask, `config.consider_all_requests_local = false` in Rails, `APP_DEBUG=false` in Laravel, `customErrors` on in ASP.NET. Return a generic error page and log the detail server-side.

### 5. Fail the build on debug artefacts

A CI check that greps for `--inspect`, `xdebug`, `jdwp`, `debug=True` and `FLASK_DEBUG` in production configuration and container images. This is what stops the regression six months from now.

### 6. Scan your own estate

Run the port scan from the Detection section as a recurring job. The finding is cheap to make and cheap to fix; the only reason it persists is that nobody looks.

---

## References

- [Xdebug documentation — Step debugging](https://xdebug.org/docs/step_debug)
- [Node.js — Debugging guide and the Inspector protocol](https://nodejs.org/en/learn/getting-started/debugging)
- [Oracle — Java Debug Wire Protocol (JDWP) specification](https://docs.oracle.com/en/java/javase/17/docs/specs/jdwp/jdwp-spec.html)
- [debugpy — Microsoft's Python debug adapter](https://github.com/microsoft/debugpy)
- [Werkzeug documentation — the interactive debugger and its PIN](https://werkzeug.palletsprojects.com/en/latest/debug/)
- [OWASP WSTG — 4.2.6 Testing for Application Configuration and Debug Interfaces](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)
- [OWASP Top 10 2021 — A05 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [CWE-489 — Active Debug Code](https://cwe.mitre.org/data/definitions/489.html)
- [CWE-215 — Insertion of Sensitive Information Into Debugging Code](https://cwe.mitre.org/data/definitions/215.html)

---

## Related

- [[Source-to-Sink-Taint-Tracing]] — the reading discipline this technique confirms; the stack trace at a sink *is* the taint path.
- [[Source-Code-Review-Methodology]] — where debugging fits in the wider review workflow.
- [[PHP-Sink-Taxonomy]] — the sinks worth breakpointing first in a PHP target.
- [[DotNet-Sink-Taxonomy]] — dnSpy and debugging a decompiled assembly.
- [[Node-JS-Sink-Taxonomy]] — the Inspector protocol against a Node target.
- [[Java-Sink-Taxonomy]] — JDWP against a JVM target.
- [[Python-Sink-Taxonomy]] — debugpy, and the Werkzeug console as a sink in its own right.
- [[Authentication-Bypass-Chain-Discovery]] — chains that are far easier to prove with a breakpoint than by reading.
- [[Debug-and-Error-Leakage]] — the information-disclosure surface an exposed debugger sits at the extreme end of.
- [[Patch-Diffing]] — the other technique for understanding code you did not write.
