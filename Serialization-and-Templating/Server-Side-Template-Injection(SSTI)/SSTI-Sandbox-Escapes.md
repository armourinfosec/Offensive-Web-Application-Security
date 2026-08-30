# SSTI Sandbox Escapes

Template engines ship sandboxes because letting users author templates is a product feature, and every one of those sandboxes is defeated the same way: traverse from a reachable object to a reflective primitive — a class loader in Java, a globals or builtins map in Python, a callable-taking filter in PHP, the prototype chain in JavaScript — and call it.

> [!warning] Authorised use only
> A sandbox escape is remote code execution against a system whose owner explicitly tried to prevent it. Demonstrate these only on targets you own or have written authorisation to test, and prefer a benign proof (an arithmetic result, a DNS callback) over dropping a shell.

---

## Overview

### Why sandboxes exist at all

Nobody sandboxes a template engine for fun. Sandboxes appear wherever **the template itself is user data**: customisable transactional email (Handlebars, Twig, Freemarker), CMS themes and page builders (Twig, Smarty, Velocity), report and invoice designers (Freemarker, Velocity, Jinja2), wiki macro and notification templates (Velocity), and "formula" or expression fields (SpEL, OGNL).

In every case the vendor wants a template language that can format data but cannot open a socket. That is a hard problem: the template DSL sits directly on top of a general-purpose runtime, and the runtime's reflection facilities are only ever a few property lookups away.

PortSwigger's Web Security Academy states the position bluntly in its prevention guidance: *"Unfortunately, sandboxing untrusted code is inherently difficult and prone to bypasses,"* recommending a locked-down container as a complementary layer because *"arbitrary code execution is all but inevitable."*

### The two situations you will be in

Distinguish them early, because the effort is completely different. **No sandbox**: the engine was never meant to render hostile input and the app fed it hostile input anyway ([[SSTI-in-ERB]] is the purest case — ERB compiles to plain Ruby), so there is nothing to escape and `<%= \`id\` %>` is the whole exploit. **Sandbox present**: the app *intends* to render untrusted templates and has switched on the engine's protections, so you need an escape — a search problem over the object graph the sandbox left reachable.

---

## Anatomy of an escape

Every published escape, in every language, is the same five-step assembly. Naming the steps makes an unfamiliar engine tractable.

| Step | What you need | Typical realisation |
|---|---|---|
| 1. **Seed object** | Anything the sandbox lets you name | A string literal, a context variable, a built-in global (`cycler`, `lipsum`, `_self`, `$class`) |
| 2. **Traversal** | A way to move from object to object | Attribute access, `[]`/`lookup`, a `map`/`attr` filter, `getClass()` |
| 3. **Reflective primitive** | The thing that turns names into objects | Class loader, `__globals__`/`__builtins__`, `Function` constructor, `?new` |
| 4. **Call primitive** | A way to invoke with attacker arguments | Direct call, `apply`, a filter that takes a callback, `Method.invoke` |
| 5. **Output or side channel** | Getting the result back | Reflected render, file write, DNS/HTTP callback, timing |

The sandbox only ever blocks steps 2–4, and only ever by **name**. That is the structural weakness: an allow-list or deny-list of identifiers is a statement about vocabulary, not about capability, and the vocabulary grows every time a dependency is added to the classpath or the site-packages directory.

---

## Pattern 1 — Python: reach a `globals` or `builtins` map

Jinja2's `SandboxedEnvironment` implements a single rule, visible in `jinja2/sandbox.py`:

```python
def is_safe_attribute(self, obj, attr, value):
    """The sandboxed environment will call this method to check if the
    attribute of an object is safe to access. Per default all attributes
    starting with an underscore are considered private as well as the
    special attributes of internal python objects as returned by the
    :func:`is_internal_attribute` function.
    """
    return not (attr.startswith("_") or is_internal_attribute(obj, attr))
```

*(Quoted from Jinja2 3.1.6, `/usr/lib/python3/dist-packages/jinja2/sandbox.py`.)*

Because Python's entire reflection surface is dunder-named — `__class__`, `__mro__`, `__subclasses__`, `__globals__`, `__builtins__`, `__init__` — the leading-underscore rule kills the classic chains outright. Verified behaviour on Jinja2 3.1.6:

```text
{{ ''.__class__ }}                -> ''            (silently Undefined)
{{ ''.__class__.__mro__ }}        -> SecurityError: access to attribute '__class__' of 'str' object is unsafe.
{{ cycler.__init__ }}             -> ''
{{ cycler.__init__.__globals__ }} -> SecurityError: access to attribute '__init__' of 'type' object is unsafe.
{{ lipsum.__globals__ }}          -> ''
{{ ''|attr('__class__') }}        -> ''
{{ range(200000)|list|length }}   -> OverflowError: Range too big. The sandbox blocks ranges larger than MAX_RANGE (100000).
```

Two details worth internalising, both of which trip up testers:

- **A blocked access renders as empty, not as an error.** `getattr` returns an `Undefined` built by `unsafe_undefined()` that carries `exc=SecurityError`. Printing it yields `''`; only a *further* access on it raises. So an empty response is evidence of a **sandbox**, not evidence of "no SSTI".
- **`str.format` is specially wrapped.** The historic escape `{{ "{0.__class__}".format(x) }}` worked because `str.format` performed its own attribute traversal outside the sandbox's `getattr`. Modern Jinja2 intercepts `format`/`format_map` at attribute-access time and routes them through a `SandboxedFormatter`, so the verified result on 3.1.6 is `''`. This is the shape of most sandbox history: a *re-entry* path is found, then plugged individually.

`ImmutableSandboxedEnvironment` adds `modifies_known_mutable`, blocking mutation helpers — verified: `{{ d.clear() }}` renders `None` under `SandboxedEnvironment` but raises `SecurityError: access to attribute 'clear' of 'dict' object is unsafe.` under the immutable variant.

**Where escapes still come from.** Not from defeating the underscore rule directly, but from *non-underscore* names that lead somewhere reflective: a context object the application itself injected (a Django/Flask model, a settings object, a `request`), a custom filter or global registered by the app, or a `__getattr__` implementation that resolves arbitrary names. In a sandboxed environment, **audit what the application put in the context** — that is the real attack surface, not the Python object model. See [[SSTI-in-Jinja2]] for the unsandboxed chains this rule exists to stop.

---

## Pattern 2 — Java: reach a class loader

Java engines expose reflection through two doors: `?new` (Freemarker's dynamic instantiation built-in) and `getClass()` on any object in scope. Both terminate in `Class.forName`, which is a class loader — step 3 of the anatomy, handed to you.

**Freemarker** guards the first door with `Configurable.setNewBuiltinClassResolver()`. The three shipped resolvers, quoted from the `TemplateClassResolver` API documentation:

| Constant | Documented behaviour |
|---|---|
| `UNRESTRICTED_RESOLVER` | *"Simply calls `ClassUtil.forName(String)`."* |
| `SAFER_RESOLVER` | *"Same as `UNRESTRICTED_RESOLVER`, except that it doesn't allow resolving `ObjectConstructor` and `Execute` and `freemarker.template.utility.JythonRuntime`."* |
| `ALLOWS_NOTHING_RESOLVER` | *"Doesn't allow resolving any classes."* |

`SAFER_RESOLVER` is a three-name deny-list. It is a textbook illustration of the structural problem: it blocks the *known* gadgets shipped by Freemarker itself and says nothing about the thousands of classes an application's own classpath contributes. Only `ALLOWS_NOTHING_RESOLVER` is a capability statement rather than a vocabulary statement, and it is the one to require in a report.

The second door — `getClass()` on a data object — is not covered by the class resolver at all, which is why Freemarker hardening also requires an object wrapper that does not expose bean methods on arbitrary POJOs. See [[SSTI-in-Freemarker]].

**Velocity** guards introspection with `SecureUberspector`, selected through the `runtime.introspector.uberspect` property, which takes a list of uberspector class names forming the introspection chain. The Velocity developer guide describes it as an uberspector that *"prevents classloader related method calls,"* recommended *"for situations in which template writers are numerous or untrusted,"* explicitly preventing *"creation of arbitrary objects or reflection on objects."*

That it is necessary — and insufficient by default — is recorded in **CVE-2020-13936**: *"An attacker that is able to modify Velocity templates may execute arbitrary Java code or run arbitrary system commands with the same privileges as the account running the Servlet container."* NVD published it on 10 March 2021 with CVSS v3.1 base score **8.8 (High)**, vector `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, affecting Apache Velocity Engine up to (excluding) 2.3; NVD assigns it no CWE. Note the CVSS vector requires privileges (`PR:L`) — the threat model is precisely "an authenticated user who is allowed to author templates", i.e. the sandbox's entire reason for existing. See [[SSTI-in-Velocity]].

**Expression languages** (SpEL, OGNL, MVEL, Thymeleaf preprocessing) are the same pattern with the traversal step made trivial: `T(java.lang.Runtime)` *is* a class-loader primitive expressed as one token. Hardening there means disabling the type reference operator or the expression feature entirely, not filtering strings. See [[SSTI-in-Thymeleaf]].

---

## Pattern 3 — PHP: reach a callable-taking filter

Twig's sandbox is a positive allow-list rather than a deny-list, which is architecturally the better choice. `\Twig\Sandbox\SecurityPolicy` is constructed with explicit lists and violations raise `\Twig\Sandbox\SecurityError`:

```php
$tags = ['if'];
$filters = ['upper'];
$methods = [
    'Article' => ['getTitle', 'getBody'],
];
$properties = [
    'Article' => ['title', 'body'],
];
$functions = ['range'];
$tests = ['my_test'];
$policy = new \Twig\Sandbox\SecurityPolicy($tags, $filters, $methods, $properties, $functions, $tests);
```

*(Quoted from the Twig 3.x sandbox documentation. Registration was historically `$twig->addExtension(new \Twig\Extension\SandboxExtension($policy));`; the `sandbox` **tag** is deprecated as of Twig 3.15 in favour of the `Twig\Sandbox\Sandbox` class.)*

Escapes in PHP rarely need a class loader because PHP treats **strings as callables**. Any allow-listed filter that accepts a callback is a complete call primitive, and there are several in the Twig core: `filter`, `map`, `sort`, `reduce`. The gadget is therefore not `Class.forName` but `'system'`:

```twig
{{ ['id']|filter('system') }}
{{ ['id',1]|sort('system') }}
{{ ['id']|map('system')|join }}
```

The lesson generalises: **in a language with string-callables, "allowed filter" and "arbitrary function call" are the same permission** unless the policy also constrains the filter's arguments. A Twig `SecurityPolicy` that allow-lists `map` is not a sandbox. Legacy Twig additionally exposed the environment object itself via `{{_self.env}}`, giving `registerUndefinedFilterCallback` — a documented API for turning any string into a callable. See [[SSTI-in-Twig]] and, for Smarty's static-method surface, [[SSTI-in-Smarty]].

---

## Pattern 4 — JavaScript: reach the `Function` constructor

JavaScript hands out `eval` through the prototype chain: from *any* value, `constructor.constructor` is `Function`, and `Function(body)()` compiles and runs arbitrary source. Handlebars — a logic-less engine with no expression evaluator whatsoever — is still reachable this way, which is the clearest possible demonstration that "logic-less" is a style choice and not a security boundary.

The mitigation the Handlebars maintainers landed is a *structural* one rather than a name filter: since 4.6.0 the engine refuses to resolve any property that is not an own property of its parent, i.e. it cuts the traversal step (2) rather than blocklisting the primitive (3). `constructor`, `__defineGetter__`, `__defineSetter__`, `__lookupGetter__` and `__lookupSetter__` are then additionally forbidden even when an application re-enables prototype access. Verified live: the classic chain succeeds on handlebars 4.0.12 and is refused on 4.7.9 with `Access has been denied to resolve the property "split" because it is not an "own property" of its parent.`

Cutting traversal is the strongest of the four designs described here, and it is the one to hold other engines to. Full detail in [[SSTI-in-Handlebars]].

---

## Why sandboxes keep failing — the recurring failure modes

| Failure mode | Example |
|---|---|
| **Deny-list of known gadget names** | Freemarker `SAFER_RESOLVER` blocks three classes; the application's own classpath supplies more |
| **Allow-list of names, not capabilities** | Twig permits the `map` filter; `map` accepts a string callable; `'system'` is a string |
| **Reflection re-entry through a "safe" API** | `str.format` performed traversal outside Jinja2's `getattr` until it was specially wrapped |
| **Application-injected context** | The engine is sandboxed; the app then puts `request`, `config`, or an ORM model into scope |
| **Sandbox disabled for convenience** | `allowProtoPropertiesByDefault: true` added so Mongoose documents render |
| **Sandbox applied to the wrong layer** | Twig's `sandbox` tag could only sandbox an `include`, never a section of a template |
| **Version drift** | 4.6.0 fixed it; the deployment pins 4.0.12 |
| **Errors deferred, not raised** | Jinja2 returns a poisoned `Undefined` that renders `''` — teams read the blank output as "no bug" and stop hardening |

The unifying observation: a sandbox that enumerates *names* is trying to solve a problem that grows with the application's dependency graph. A sandbox that removes a *capability* — no traversal off own-properties, no class resolution at all, no callable arguments — does not.

---

## Impact

| Consequence | Detail |
|---|---|
| Remote code execution | The escape's purpose; on all four runtimes it ends at OS command execution |
| Defeat of the vendor's stated control | The feature was advertised as safe for untrusted templates; the escape invalidates that contract |
| Multi-tenant compromise | Sandboxes exist mostly in SaaS template features; one tenant's template runs in a worker holding every tenant's credentials |
| Privilege escalation from a low-privilege user | CVE-2020-13936's `PR:L` vector is the model: an ordinary authenticated "template author" reaches the servlet container's account |
| Credential disclosure and internal pivot | `process.env`, `ENV`, Java system properties, mounted service-account tokens; sockets from inside the trust boundary — see [[Blind-SSRF]] and [[SSRF-to-Cloud-Metadata]] |
| Denial of service without full escape | Unbounded ranges, recursive includes, and pathological templates crash the renderer even when code execution is blocked |

---

## Detection

**For defenders — the sandbox's own refusals are your best signal.** Every engine emits a distinctive error when it blocks an escape, and legitimate templates essentially never produce them. Ship these to the SIEM as high-severity, low-volume alerts:

| Engine | String to alert on |
|---|---|
| Jinja2 | `SecurityError` / `access to attribute '...' of '...' object is unsafe` |
| Twig | `Twig\Sandbox\SecurityError` |
| Freemarker | `Instantiating ... is not allowed in the template` / `TemplateClassResolver` |
| Velocity | `Invocation of method ... not allowed` / `SecureUberspector` |
| Handlebars | `Access has been denied to resolve the property` |

```bash
# Grep an existing log corpus for prior attempts before you conclude "no incidents"
grep -rniE "SecurityError|not allowed in the template|Access has been denied to resolve" /var/log/app/
```

**Configuration audit — verify the sandbox is actually on, and actually strict.**

```bash
# Python
grep -rn "SandboxedEnvironment\|ImmutableSandboxedEnvironment\|render_template_string" .
# Java / Freemarker
grep -rn "setNewBuiltinClassResolver\|SAFER_RESOLVER\|ALLOWS_NOTHING_RESOLVER\|TemplateClassResolver" .
# Java / Velocity
grep -rn "runtime.introspector.uberspect\|SecureUberspector" .
# PHP / Twig
grep -rn "SecurityPolicy\|SandboxExtension\|registerUndefinedFilterCallback" .
# JavaScript
grep -rn "allowProtoPropertiesByDefault\|allowProtoMethodsByDefault\|allow-prototype-access" .
```

Findings to raise: `SAFER_RESOLVER` where `ALLOWS_NOTHING_RESOLVER` is possible; a Twig `SecurityPolicy` that allow-lists `map`/`filter`/`sort`/`reduce`; `allowProtoPropertiesByDefault: true`; a sandboxed Jinja2 environment whose context includes `config`, `request`, or ORM objects.

**Runtime behaviour.** A rendering worker has an unusually static profile — alert on any process creation, any new outbound destination, and any file write outside a temp directory. This catches the escape you did not have a signature for.

**For testers.** Fire one traversal probe and read the *shape* of the failure. A silent empty render means a sandbox is present and deferring the error (Python-style); an explicit security exception names the engine for you; a stack trace means no sandbox. Then enumerate what the *application* put in scope, not what the language offers. [[Detecting-SSTI]] covers the probe matrix; [[SSTI-Tooling]] covers automation and its limits against sandboxed targets.

---

## Remediation

1. **Prefer not to have the problem.** Most "users must write templates" requirements are satisfied by a constrained placeholder syntax (`{{first_name}}` substituted by your own code against a fixed key list) with no engine involved.

2. **If a template language is genuinely needed, choose one with no host-language escape hatch** rather than sandboxing a general-purpose engine: Liquid (Ruby), Mustache implementations without lambdas, or a purpose-built expression evaluator with an explicit function table. These are safe by construction rather than by enumeration.

3. **Configure the strictest available setting, not the "safer" one.**
   - Freemarker: `ALLOWS_NOTHING_RESOLVER`, not `SAFER_RESOLVER`; plus an object wrapper that does not expose arbitrary bean methods.
   - Velocity: `SecureUberspector` in `runtime.introspector.uberspect`, on ≥ 2.3 (CVE-2020-13936).
   - Twig: a `SecurityPolicy` whose filter list excludes every callback-taking filter (`map`, `filter`, `sort`, `reduce`); use the `Twig\Sandbox\Sandbox` class on 3.15+.
   - Jinja2: `ImmutableSandboxedEnvironment`, never `Environment`, for any non-static template.
   - Handlebars: ≥ 4.7.7, prototype guard at its default, no `allow-prototype-access`.

4. **Audit the context, not just the engine.** A perfectly configured sandbox is undone by `render(template, request=request, config=app.config)`. Pass a flat dictionary of primitives and pre-formatted strings. Never pass framework objects, ORM models, or anything with a `__getattr__`.

5. **Assume the sandbox will be escaped and contain the consequence.** This is PortSwigger's own recommendation and it is the control that actually holds: render untrusted templates in a **separate process or container** with no ambient credentials, no cloud-metadata reachability, egress denied by default, a read-only filesystem, an unprivileged user, a seccomp/AppArmor profile forbidding `execve`, and CPU/wall-clock limits so a hostile template cannot hang the worker.

6. **Patch and pin deliberately.** Sandbox escapes are fixed continuously and silently; treat the template engine as a security-critical dependency with an SLA, not as a formatting library.

7. **Log and alert on sandbox refusals** rather than swallowing them. A blocked escape attempt is the single highest-quality intrusion signal this class of bug produces, and the default behaviour of several engines is to render empty and move on.

---

## References

- [PortSwigger Web Security Academy — Server-side template injection](https://portswigger.net/web-security/server-side-template-injection) — the detect/identify/exploit methodology and the prevention guidance that sandboxing is "inherently difficult and prone to bypasses".
- [Jinja2 — Sandbox](https://jinja.palletsprojects.com/en/stable/sandbox/) — `SandboxedEnvironment`, `ImmutableSandboxedEnvironment`, and the `is_safe_attribute` hook. Behaviour above verified against Jinja2 3.1.6.
- [Twig — Sandbox](https://twig.symfony.com/doc/3.x/sandbox.html) — `SecurityPolicy` construction, `SecurityError`, and the 3.15 deprecation of the `sandbox` tag.
- [Apache Freemarker — `TemplateClassResolver`](https://freemarker.apache.org/docs/api/freemarker/core/TemplateClassResolver.html) — `UNRESTRICTED_RESOLVER`, `SAFER_RESOLVER`, `ALLOWS_NOTHING_RESOLVER`.
- [Apache Velocity — Developer Guide](https://velocity.apache.org/engine/2.3/developer-guide.html) — `SecureUberspector` and `runtime.introspector.uberspect`.
- [NVD — CVE-2020-13936](https://nvd.nist.gov/vuln/detail/CVE-2020-13936) — Velocity template authors reaching arbitrary Java execution; CVSS v3.1 8.8, published 10 March 2021.
- [Handlebars — Runtime options: controlling prototype access](https://handlebarsjs.com/api-reference/runtime-options.html#options-to-control-prototype-access) — the 4.6.0 own-property rule and the permanent accessor blocklist.
- [OWASP — Server Side Template Injection testing guide](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection)

---

## Related

- [[Server-Side-Template-Injection(SSTI)]] — the hub note for the class; start there for engine selection.
- [[Detecting-SSTI]] — probes, and how to read a silent empty render as a sandbox signal.
- [[SSTI-in-Jinja2]] — the Python object-graph chains the `is_safe_attribute` rule exists to block.
- [[SSTI-in-Twig]] — PHP string-callables and the `_self.env` legacy surface.
- [[SSTI-in-Freemarker]] — `?new`, `Execute`, and the class-resolver settings in practice.
- [[SSTI-in-Velocity]] — `SecureUberspector` and CVE-2020-13936 in context.
- [[SSTI-in-Handlebars]] — the prototype-chain escape and the strongest of the four sandbox designs.
- [[SSTI-in-ERB]] — the control case: an engine with no sandbox at all.
- [[SSTI-Tooling]] — automation, and why sandboxed targets remain a manual exercise.
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — the other major "reach a gadget through the object graph" class, with the same allow-list failure mode.
- [[JNDI-Injection-and-Log4Shell]] — a class-loader primitive reached through a logging string rather than a template.
