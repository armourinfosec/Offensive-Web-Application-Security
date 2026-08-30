# Server-Side Template Injection (SSTI)

This sub-area covers detecting, fingerprinting, and exploiting server-side template injection — where user input is rendered as template source rather than bound as data, frequently reaching remote code execution.

> [!info] Sub-area of Serialization & Templating
> Part of the **[[Serialization-and-Templating/Readme|Serialization & Templating]]** module.

## Overview

SSTI occurs when an application concatenates user input into a template string that the engine then compiles and executes, instead of passing that input as a bound context variable. The engine treats attacker input as template *source code*, granting access to engine internals and, on most engines, the underlying host language — Python, PHP, Java, Ruby, or Node — and from there to arbitrary command execution. The canonical tell is that an expression like `{{7*7}}` is **evaluated** to `49` rather than reflected literally, which also distinguishes SSTI from XSS: XSS runs in the victim's browser, SSTI runs on the server.

The folder is organised around the order you actually work in. [[Detecting-SSTI]] comes first: it separates plaintext context from code context, runs the polyglot probe and the per-delimiter math probes, uses the string-multiplication trick to split Jinja2 from Twig, and closes with an identification decision flow and a table of engine-specific error signatures. Once the engine is named, you move to its own note — [[SSTI-in-Jinja2]], [[SSTI-in-Twig]], [[SSTI-in-Freemarker]], [[SSTI-in-Velocity]], [[SSTI-in-Thymeleaf]], [[SSTI-in-Smarty]], [[SSTI-in-ERB]], or [[SSTI-in-Handlebars]] — each of which carries a worked example, the specific traversal or built-in that reaches command execution on that engine, the version and configuration differences that decide whether it lands, and its own Detection and Remediation sections.

Two cross-cutting notes sit alongside them. [[SSTI-Sandbox-Escapes]] extracts the pattern shared by every engine sandbox bypass — traverse from a reachable object to a reflective primitive (a class loader on the JVM, a `globals`/`builtins` map in Python, a callable-taking filter in PHP, the prototype chain in JavaScript) — and explains why these sandboxes keep failing. [[SSTI-Tooling]] covers the archived `tplmap` and its maintained successor `SSTImap`, plus a per-engine payload quick reference for when the scanner returns nothing.

[[Server-Side-Template-Injection(SSTI)]] remains as the consolidated single-page reference: SSTI versus XSS, the detection methodology, all engines in one place including Nunjucks, blind SSTI, and remediation. Read it end to end for an overview, or use the per-engine notes when you have a live target.

> [!note] Where to start
> New to the class: read [[Server-Side-Template-Injection(SSTI)]] for the whole picture, then [[Detecting-SSTI]]. On a live target: start at [[Detecting-SSTI]], jump to the matching per-engine note, and reach for [[SSTI-Sandbox-Escapes]] only when a payload is refused by a sandbox rather than by a filter.

You should be comfortable intercepting and editing requests in Burp Suite and reading errors/stack traces, since engine-specific error messages are the fastest fingerprint.

## Learning Objectives

By the end of this sub-area you will be able to:

- Distinguish SSTI from reflected XSS by whether an expression is evaluated (`{{7*7}}` → `49`) or reflected verbatim.
- Detect a template engine with polyglot and per-syntax math probes across `{{ }}`, `${ }`, `<%= %>`, `#{ }`, and `{ }` delimiters.
- Fingerprint the specific engine using the string-multiplication probe and engine-specific error signatures.
- Escalate to code execution against the identified engine using the appropriate object-walk or filter-abuse payload.
- Confirm and exploit blind SSTI out-of-band and automate the workflow with tplmap / SSTImap.
- Recognise a sandbox refusal as distinct from a WAF block, and escape the sandbox by reaching a reflective primitive appropriate to the host language.

## Topics Covered

This sub-area contains **12 notes**.

| Note | Topic |
| --- | --- |
| [[Server-Side-Template-Injection(SSTI)]] | End-to-end SSTI reference: detection probes, engine-fingerprinting decision flow, per-engine RCE payloads (Jinja2, Twig, Freemarker, Velocity, Thymeleaf, Smarty, ERB, Handlebars, Nunjucks), blind SSTI, tplmap/SSTImap automation, and remediation |
| [[Detecting-SSTI]] | Proving evaluation and naming the engine: plaintext vs code context, the polyglot probe, math probes across `{{ }}` / `${ }` / `<%= %>` / `#{ }` / `{ }`, string-multiplication disambiguation, an identification decision flow, error-message fingerprints, blind or deferred detection, and "Successful Errors" — Vladislav Korchagin's error-based and boolean error-based blind detection technique (SSTImap v1.3.0), which reads a true/false or byte-at-a-time signal purely from whether a crafted expression makes the template engine throw, with per-engine error-triggering expressions and three real-world CVE case studies (expr-eval CVE-2025-13204, JSONPath Plus CVE-2025-1302, Twig CVE-2022-23614) |
| [[SSTI-in-Jinja2]] | Python/Flask: syntax that proves evaluation, a worked plaintext-context example, the object-graph walk from an expression to `os.popen`, filter and character bypasses, and version/platform differences |
| [[SSTI-in-Twig]] | PHP/Symfony: distinguishing Twig from Jinja2, a worked plaintext-context example, object traversal to OS execution, filter bypasses, and how the gadget changes by major version |
| [[SSTI-in-Freemarker]] | JVM: `${...}` interpolation and `<#...>` directives, command execution through the `?new` built-in, which classes the data model exposes, a Struts-style template-preview example, and filter/WAF bypasses |
| [[SSTI-in-Velocity]] | JVM without a class-loading built-in: reflection off any reachable object via `getClass().forName(...)`, a Confluence-style macro-preview example, and the effect of a secure introspector |
| [[SSTI-in-Thymeleaf]] | Spring: the two real sinks — view/fragment-name injection and expression preprocessing (`__${...}__`) — plus how expression restrictions vary by version and context, with a worked implicit-view-name example |
| [[SSTI-in-Smarty]] | PHP: templates that call PHP functions directly, why the path to execution depends on the major version, the gaps in the `enableSecurity()` policy, and a worked Smarty 3 example |
| [[SSTI-in-ERB]] | Ruby: ERB compiles to Ruby source and `eval`s it, so there is no expression sandbox — detection, exploitation, and the Erubi/Rails specifics |
| [[SSTI-in-Handlebars]] | JavaScript: a logic-less engine with no evaluator, exploited by walking the prototype chain to `Function`; what modern versions block by default, and blind/stored injection |
| [[SSTI-Sandbox-Escapes]] | The cross-engine anatomy of an escape and four language patterns — Python `globals`/`builtins`, Java class loaders, PHP callable-taking filters, the JavaScript `Function` constructor — with the recurring reasons sandboxes fail |
| [[SSTI-Tooling]] | `tplmap` and the maintained `SSTImap`: installation, flags, and workflow, plus a per-engine payload quick reference and the manual tooling to fall back on |

## Practical Labs

> [!note] Hands-on labs
> [[Lab-SSTI-Jinja2-to-RCE]] in the course-wide collection is this folder's guided lab — Flask 3.1.3 / Jinja2 3.1.6 in a `python:3.12-slim` container, taken from detection through the object-hierarchy walk to command execution. To practise beyond it, stand up a deliberately vulnerable Flask/Jinja2 app (`render_template_string("Hello " + name)`) or a Twig sandbox, work [[Detecting-SSTI]] against it without looking at your own source, then reproduce the object-hierarchy walk to `os.popen('id')` from [[SSTI-in-Jinja2]] or [[SSTI-in-Twig]]. Repeat with a sandboxed environment configured and try the matching pattern from [[SSTI-Sandbox-Escapes]], then run [[SSTI-Tooling]]'s scanners over the same endpoint to see what automation does and does not find. PortSwigger's Web Security Academy SSTI labs are an excellent external target.

## Best Practices

- Fingerprint before firing: identify the engine with [[Detecting-SSTI]] (math probe → string-multiplication probe → error signature) before selecting a payload, since a Jinja2 payload is inert against Freemarker and vice versa.
- Start non-destructive — confirm evaluation with arithmetic, dump config (`{{config}}` in Flask) — before reaching for command execution.
- When output is not reflected (email templates, PDFs, async jobs), pivot to blind confirmation via timing or an out-of-band DNS/HTTP callback rather than assuming the injection failed.
- Prefer the built-in globals chains (`cycler`, `lipsum`, `request.application`) on Jinja2 when attribute filtering blocks the `__mro__` subclass walk.

## Security Considerations

> [!warning] SSTI commonly means full server compromise
> On most engines SSTI reaches RCE, arbitrary file read, and internal SSRF — not just client-side impact. Only test authorised targets, and prefer out-of-band proof over dropping a shell on a production or graded host.

- The fix is architectural: never concatenate user input into template source; pass it only as bound context data. Prefer logic-less templates (Mustache) where user-supplied templates are a requirement.
- Sandboxes (Jinja2 `SandboxedEnvironment`, Twig `SandboxExtension`, Freemarker restrictive `TemplateClassResolver`, Velocity `SecureUberspector`) reduce risk but are not bulletproof — many documented escapes exist; combine with input validation and least-privilege rendering.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `{{7*7}}` reflected literally as `{{7*7}}` | Not this engine's delimiter (or not SSTI at all) — try `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `{7*7}`. |
| `{{7*'7'}}` returns `7777777` vs `49` | Disambiguates engines: `7777777` = Jinja2 (Python), `49` = Twig (PHP). |
| Payload blocked when `_`, `.`, or `[]` are filtered | Use `|attr()` filters with hex-escaped names or string concatenation (`request['__cl'+'ass__']`) to dodge keyword/character filters. |
| Evaluation works but no output returned | Blind context — confirm via timing or an OOB callback (`curl`/`nslookup` to your OAST domain) instead of expecting reflected output. |

## References

- [PortSwigger: Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)
- [PayloadsAllTheThings: Server Side Template Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection)
- [tplmap](https://github.com/epinna/tplmap)
- [SSTImap](https://github.com/vladko312/SSTImap)

## Related Notes

- [[Server-Side-Template-Injection(SSTI)]] — the consolidated reference note for this sub-area.
- [[Detecting-SSTI]] — the entry point on a live target: prove evaluation, then name the engine.
- [[SSTI-in-Jinja2]] — Python object traversal to `os.popen`.
- [[SSTI-in-Twig]] — the PHP engine most often mistaken for Jinja2.
- [[SSTI-in-Freemarker]] — JVM execution through the `?new` built-in.
- [[SSTI-in-Velocity]] — JVM execution through reflection on a reachable object.
- [[SSTI-in-Thymeleaf]] — Spring view-name and expression-preprocessing sinks.
- [[SSTI-in-Smarty]] — PHP templates that call PHP functions directly.
- [[SSTI-in-ERB]] — Ruby templates compiled and `eval`ed with no sandbox.
- [[SSTI-in-Handlebars]] — prototype-chain walk to `Function` in JavaScript.
- [[SSTI-Sandbox-Escapes]] — the shared pattern behind every engine-sandbox bypass.
- [[SSTI-Tooling]] — tplmap, SSTImap, and the per-engine payload quick reference.
- [[Serialization-and-Templating/Readme|Serialization & Templating]] — parent module hub.

## Navigation

- **Home:** [[Serialization-and-Templating/Readme|12. Serialization & Templating]]
