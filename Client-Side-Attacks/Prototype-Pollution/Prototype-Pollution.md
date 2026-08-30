# Prototype Pollution

Prototype pollution is a JavaScript-specific vulnerability in which an attacker injects properties into a shared prototype object — usually `Object.prototype` — so that every ordinary object in the runtime silently inherits attacker-controlled data.

> [!warning] Authorized use only
> The techniques below modify application state at runtime and, on the server side, can persist for the lifetime of the process and affect every user. Only exercise them against systems you own or have explicit written authorization to test.

---

## Overview

JavaScript has no classes at the object model level — it has **prototypes**. Every object holds a hidden internal slot pointing at another object, its prototype. When you read `obj.foo` and `obj` has no own property `foo`, the engine walks up that chain until it finds one or reaches `null`.

```javascript
const user = { name: 'alice' };
console.log(user.name);        // 'alice'      — own property
console.log(user.toString);    // [Function]   — inherited from Object.prototype
console.log(Object.getPrototypeOf(user) === Object.prototype);  // true
```

Almost every object literal in a program shares **one single** `Object.prototype`. That shared object is the blast radius: write one property onto it and every `{}` in the process inherits it.

```javascript
Object.prototype.isAdmin = true;
const freshObject = {};
console.log(freshObject.isAdmin);   // true  — never assigned, still inherited
```

That is the entire vulnerability class. The interesting question is how an attacker reaches `Object.prototype` when they can only supply data, never code.

---

## The three dangerous keys

Three property names give a data-only attacker a path from an ordinary object to a shared prototype.

| Key | What it resolves to | Why it is reachable |
| --- | --- | --- |
| `__proto__` | An accessor on `Object.prototype` returning the object's own prototype | Legacy but still standardised for web compatibility; reading it from any object hands you `Object.prototype` |
| `constructor` | The function that built the object (`Object`) | Inherited by every object |
| `prototype` | On a *function*, the object that its instances inherit from | `Object.prototype` is exactly `Object.prototype` |

So both of these expressions denote the same shared object:

```javascript
({}).__proto__                        // === Object.prototype
({}).constructor.prototype            // === Object.prototype
```

Which means an attacker who can steer a nested property write has two spellings to choose from — important, because naive defences block only the first:

```text
__proto__[isAdmin]=true
constructor[prototype][isAdmin]=true
```

> [!note] `__proto__` is a setter, not a normal key
> Assigning `obj.__proto__ = {x: 1}` does **not** pollute anything — it re-points `obj`'s own prototype, and `({}).x` stays `undefined` (verified on Node v24.18.0). Pollution requires the vulnerable code to *descend into* `__proto__` and then assign a child key on the object it yields. The bug is always in the traversal, never in the single assignment.

---

## The vulnerable operation: recursive descent

Prototype pollution needs code that walks a path of attacker-controlled keys and creates intermediate objects as it goes. Three everyday utilities do exactly this: **recursive merge**, **deep clone**, and **path-based set** (`set(obj, 'a.b.c', v)`).

Here is the canonical vulnerable merge — this is a complete, runnable reproduction:

```javascript
// vuln-merge.js  — run with:  node vuln-merge.js
function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);   // <-- descends into __proto__
    } else {
      target[key] = source[key];         // <-- writes onto Object.prototype
    }
  }
  return target;
}

const userInput = JSON.parse('{"__proto__": {"polluted": "yes"}}');
merge({}, userInput);

console.log(({}).polluted);   // "yes"  <-- every object is now poisoned
```

Trace it once, because the mechanism matters more than the payload:

1. `for (const key in source)` yields `"__proto__"`. `JSON.parse` creates a genuine **own** property with that name — unlike an object literal, where `{"__proto__": {...}}` is consumed by the setter and produces no own key at all. This asymmetry is why `JSON.parse` output is such a reliable carrier.
2. The value is an object, so the code recurses into `merge(target["__proto__"], ...)`.
3. `target["__proto__"]` **reads** the accessor and returns `Object.prototype`.
4. The recursive call then executes `Object.prototype["polluted"] = "yes"`.

The following two behaviours are verified on Node v24.18.0 and explain the trace above:

```javascript
Object.keys(JSON.parse('{"__proto__":{"a":1}}'));   // [ '__proto__' ]  — real own key
Object.keys({ "__proto__": { "a": 1 } });           // []               — consumed by setter
```

### Pollution is enumerable, and that spreads it

A polluted property added by plain assignment is **enumerable**, so it leaks into every `for...in` loop in the program — including other merge calls, template loops, and serialisers:

```javascript
Object.prototype.polluted = 'yes';
const clean = { a: 1 };

Object.keys(clean);                                 // [ 'a' ]            — unaffected
const seen = []; for (const k in clean) seen.push(k);
console.log(seen);                                  // [ 'a', 'polluted' ] — leaked
Object.prototype.hasOwnProperty.call(clean, 'polluted');  // false
```

An attacker who instead uses a gadget reaching `Object.defineProperty` can set `enumerable: false`, producing pollution that is invisible to `for...in` but still returned by property reads — a useful stealth property when evading detection.

---

## Client-side versus server-side

The mechanism is identical; the operational picture is not. This distinction drives everything about how you test.

| | Client-side | Server-side |
| --- | --- | --- |
| Runtime | The victim's browser tab | The Node.js process |
| Lifetime of pollution | Until page reload — self-healing | Until process restart — persists |
| Blast radius | One user, one tab | **Every user** on that worker |
| Observability | Full: DevTools console, source maps, breakpoints | None: no console, responses are the only channel |
| Typical source | URL query / hash parsed into an object, `postMessage`, `JSON.parse` of stored data | JSON request body merged into config or options |
| Typical impact | DOM XSS via a gadget | RCE, authorization bypass, DoS |
| Testing risk | Negligible | **High** — a careless probe can hang or crash the worker |

That last row is the one to internalise. On the client you can pollute freely and press F5. On the server, polluting a property that framework code reads on every request can break the application for all users until an operator restarts it — which is why safe server-side detection is a discipline of its own, covered in [[Server-Side-Prototype-Pollution]].

---

## Source, sink, gadget

PortSwigger's Web Security Academy frames exploitation as three requirements, and the vocabulary is worth adopting because it tells you where to look when an attack stalls:

- **Source** — any input that lets you inject properties into a prototype (a query string, a JSON body, a `postMessage` payload).
- **Sink** — the vulnerable operation that performs the recursive write (the merge, clone, or path-set).
- **Gadget** — an existing property that some *other* code reads and passes into a dangerous operation, converting inherited data into impact.

Pollution on its own is inert. `Object.prototype.foo = 'bar'` proves a bug exists but does nothing. The gadget is what turns it into XSS or RCE, and finding one is usually the hard part — see [[Prototype-Pollution-Gadgets]].

---

## Impact

| Impact | Where | Mechanism |
| --- | --- | --- |
| DOM XSS | Client | A gadget feeds the polluted property into an HTML or script sink |
| Authorization bypass | Both | Code tests `if (user.isAdmin)` on an object lacking that own property |
| Remote code execution | Server | A gadget passes polluted options into process spawning or module loading |
| Denial of service | Server | Polluting a property framework code reads per request throws or hangs the worker |
| Business-logic tampering | Both | Polluted defaults alter prices, quantities, feature flags, or roles |
| Security-control bypass | Client | Polluted config disables sanitiser options or relaxes a policy |

---

## Detection

Start by proving pollution is *possible*, then look for a gadget. Do not conflate the two.

**Client-side, in the browser console** — this is safe and immediate:

```javascript
// 1. Baseline: confirm the property does not already exist
({}).ppTest;                       // undefined

// 2. Navigate to a candidate source, then re-check
//    https://target/page?__proto__[ppTest]=polluted
({}).ppTest;                       // "polluted"  -> pollution confirmed

// 3. Confirm it is on the prototype, not an own property
Object.prototype.ppTest;           // "polluted"
Object.getOwnPropertyDescriptor(Object.prototype, 'ppTest');
```

Always test both spellings, because a denylist that blocks only `__proto__` is common:

```text
?__proto__[ppTest]=polluted
?constructor[prototype][ppTest]=polluted
```

**Static review** — grep the codebase for the operations that perform recursive descent:

```bash
grep -rnE '\b(merge|mergeDeep|deepMerge|extend|deepExtend|defaultsDeep|clone|cloneDeep|set|setWith|assignIn|zipObjectDeep)\s*\(' \
  --include='*.js' --include='*.ts' --include='*.jsx' --include='*.mjs' . \
  | grep -v node_modules
```

Then, for each hit, ask the only question that matters: *can attacker input reach the key path?* A `deepMerge` over two hard-coded config objects is fine; the same call over `JSON.parse(req.body)` is not.

**Dependency review** — prototype pollution is classified as **CWE-1321** (Improperly Controlled Modification of Object Prototype Attributes). Audit installed packages and read the advisories rather than trusting version numbers alone:

```bash
npm audit
npm ls lodash            # resolve transitive copies, which are the usual culprits
```

Historic advisories in `lodash` illustrate how ordinary the vulnerable functions are — each of the following is verified against NVD:

| CVE | Affected | Function(s) | CVSS v3.1 |
| --- | --- | --- | --- |
| CVE-2018-3721 | lodash before 4.17.5 | `defaultsDeep`, `merge`, `mergeWith` | 6.5 MEDIUM |
| CVE-2019-10744 | lodash before 4.17.12 | `defaultsDeep` (via a `constructor` payload) | 9.1 CRITICAL |
| CVE-2020-8203 | lodash before 4.17.20 | `zipObjectDeep` | 7.4 HIGH |

**Tooling** — PortSwigger's **DOM Invader**, shipped with [[Burp-Suite]]'s embedded browser, automates both halves: it fuzzes candidate sources to find pollution and then scans for gadgets that reach a sink.

---

## Remediation

Ordered roughly by strength. The first two are structural fixes; the rest are defence in depth.

**1. Use a data structure that has no prototype.** This removes the vulnerability rather than filtering it. `Map` has no prototype-key confusion at all, and `Object.create(null)` produces an object whose `__proto__` is an ordinary, harmless key:

```javascript
const m = new Map();
m.set('__proto__', 'harmless');
m.get('__proto__');        // 'harmless'
({}).harmless;             // undefined  — Object.prototype untouched

const bag = Object.create(null);
bag.__proto__ = 'also harmless';   // a plain own property, no accessor
```

**2. Reject the dangerous keys in any recursive write.** Guard the traversal itself, and cover all three spellings:

```javascript
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);

function safeMerge(target, source) {
  for (const key of Object.keys(source)) {          // own keys only
    if (BLOCKED.has(key)) continue;                 // block the descent
    const value = source[key];
    if (value && typeof value === 'object') {
      if (!Object.hasOwn(target, key)) target[key] = {};
      safeMerge(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
```

Two details do real work here. `Object.keys()` iterates **own** enumerable properties, so already-polluted prototype entries cannot ride along the way they do with `for...in`. And `Object.hasOwn()` avoids the `if (!target[key])` trap, which reads through the prototype chain.

**3. Freeze the prototype at process start.** A blunt but effective backstop — verified to block both the `__proto__` and the `constructor.prototype` routes:

```javascript
// Load first, before any application code
Object.freeze(Object.prototype);
Object.freeze(Object);
```

Test it thoroughly: libraries that legitimately extend prototypes will break, and in non-strict mode the blocked write fails *silently* rather than throwing.

**4. Validate input against a schema.** Use a validator (Ajv, Zod, Joi) with `additionalProperties: false` so unexpected keys — including `__proto__` — are rejected before they reach any merge. This is the most maintainable control for JSON APIs.

**5. Harden the Node runtime.** Node ships a flag that disables the `__proto__` accessor outright, confirmed working on v24.18.0:

```bash
node --disable-proto=throw app.js    # accessing Object.prototype.__proto__ throws
node --disable-proto=delete app.js   # removes the accessor entirely
```

Note that this closes only the `__proto__` spelling — `constructor.prototype` payloads are unaffected, so treat it as one layer, not a fix.

**6. Use `null`-prototype objects for option bags.** This is the pattern Node itself adopted in `child_process`, where every entry point now normalises with `{ __proto__: null, ...options }` so inherited properties are dropped before use. Apply the same idea to your own option objects.

---

## References

- Olivier Arteau — *Prototype pollution attack in NodeJS application*, NorthSec 2018 (the original public research; paper and slides at `github.com/HoLyVieR/prototype-pollution-nsec18`)
- Gareth Heyes, PortSwigger Research — *Widespread prototype pollution gadgets*, 22 June 2022
- Gareth Heyes, PortSwigger Research — *Server-side prototype pollution: Black-box detection without the DoS*, 15 February 2023
- Mikhail Shcherbakov, Musard Balliu, Cristian-Alexandru Staicu — *Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js*, USENIX Security 2023
- PortSwigger Web Security Academy — Prototype pollution
- MDN Web Docs — *Inheritance and the prototype chain*; `Object.prototype.__proto__`
- MITRE — CWE-1321: Improperly Controlled Modification of Object Prototype Attributes
- NVD — CVE-2018-3721, CVE-2019-10744, CVE-2020-8203
- Node.js — `--disable-proto` CLI option; PR #48726 and PR #53781 (`child_process` prototype-pollution hardening)

---

## Related
- [[Client-Side-Prototype-Pollution]] — finding sources and gadgets in the browser and escalating to DOM XSS.
- [[Server-Side-Prototype-Pollution]] — safe black-box detection in Node.js and escalation to RCE.
- [[Prototype-Pollution-Gadgets]] — what a gadget is and how to hunt one.
- [[DOM-Based-Cross-Site-Scripting]] — the sink catalogue that client-side gadgets terminate in.
- [[DOM-Clobbering]] — a sibling technique that also injects properties an application did not expect.
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — the same "untrusted data becomes program state" failure in other languages.
- [[Analyzing-JavaScript-Files]] — locating merge and clone utilities in shipped bundles.
- [[Burp-Suite]] — DOM Invader automates source and gadget discovery.
