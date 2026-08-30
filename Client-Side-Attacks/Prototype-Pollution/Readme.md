# Prototype Pollution

This sub-area covers the JavaScript-specific flaw in which attacker-supplied keys reach a recursive write and land on a shared prototype, the browser and Node.js variants of exploitation, and the gadget hunt that turns an inert prototype write into XSS or remote code execution.

> [!info] Sub-area of a module
> Part of **[[Client-Side-Attacks/Readme|Client-Side Attacks]]** in the Advanced Web Application Security Testing course.

## Overview

JavaScript has no classes at the object-model level — it has prototypes, and nearly every object literal in a program shares one single `Object.prototype`. That shared object is the blast radius. If an attacker who can only supply *data* manages to write one property onto it, every ordinary object in the runtime silently inherits that property, including objects created long before and long after the write.

The vulnerability is never the assignment; it is the **traversal**. Code that walks a path of attacker-controlled keys and creates intermediate objects as it goes — a recursive merge, a deep clone, a path-based `set(obj, 'a.b.c', v)` — will happily descend into `__proto__` or `constructor.prototype` and then assign a child key on the shared object it finds there. [[Prototype-Pollution]] is the hub note and carries this mechanism: the three dangerous keys and why both spellings must be tested, a complete runnable vulnerable merge with a step-by-step trace, why `JSON.parse` output carries a genuine own `__proto__` key while an object literal does not, why pollution is enumerable and therefore spreads through `for...in`, and the source–sink–gadget model that the rest of the sub-area is organised around.

From there the material splits by runtime, because the two variants have almost nothing in common operationally. [[Client-Side-Prototype-Pollution]] treats the browser case as a three-stage hunt — find the source (almost always the URL query string or fragment, sometimes `postMessage` or `localStorage`), locate the exact sink in DevTools, then escalate through a gadget to DOM XSS. Pollution dies at page reload and you have the console, breakpoints and the full call stack, so iteration is fast and the risk of collateral damage is near zero. [[Server-Side-Prototype-Pollution]] is the opposite in every respect: pollution persists until the worker process restarts, affects every subsequent request from every user, and is observable only through HTTP responses. That is why the note leads with **property shadowing** — Gareth Heyes's non-destructive detection techniques from PortSwigger Research — rather than with the obvious probes, and why escalation to RCE via `child_process` option bags is discussed alongside the Node hardening that closed specific spellings of it.

[[Prototype-Pollution-Gadgets]] is the note that supplies impact. Pollution on its own proves a bug and does nothing else; plenty of real applications are pollutable with no reachable gadget at all, and that is a valid lower-severity finding rather than a failed test. Every gadget shares one shape — an optional property read from an object that does not define it — which is why **any options bag passed to any API is gadget surface**: `fetch`, `child_process`, template engines, sanitiser configuration, ORM query builders. The note catalogues the documented classes (browser and platform APIs, third-party scripts, Node core, library gadgets), the denial-of-service gadgets that are easy to trigger by accident, and how to hunt for new ones by hand and with DOM Invader.

Read this sub-area after [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Readme|Cross-Site Scripting]], because the client-side payoff is DOM XSS and the sink catalogue in [[DOM-Based-Cross-Site-Scripting]] is assumed knowledge. It pairs naturally with [[DOM-Clobbering]] — the sibling technique that also injects properties an application never expected, but from markup rather than from a merge.

## Learning Objectives

By the end of this sub-area you will be able to:

- Explain why `obj.__proto__ = {...}` does *not* pollute anything, and why the bug is always in the recursive descent rather than in a single assignment.
- Test both dangerous spellings — `__proto__[x]=1` and `constructor[prototype][x]=1` — and recognise a denylist that blocks only the first.
- Confirm client-side pollution safely from the browser console, and distinguish a prototype property from an own property with `Object.getOwnPropertyDescriptor()`.
- Detect server-side prototype pollution **without** taking the application down, using property-shadowing probes that change a response in a visible but harmless way.
- Separate the three ingredients cleanly — source, sink, gadget — and report a pollutable-but-ungadgeted application accurately rather than overstating or discarding it.
- Find a gadget by enumerating the properties a page reads but never sets, and by reading published advisories for the libraries in use.
- Escalate a client-side gadget to DOM XSS through a script `src` or `innerHTML` sink, and explain the Node.js `child_process` escalation path without asserting version claims you have not verified.
- Recommend structural remediation — `Map`, `Object.create(null)`, own-key-only traversal guarded against all three keys, schema validation with `additionalProperties: false` — rather than a filter on `__proto__`.

## Topics Covered

This sub-area contains **4 notes**.

| Note | Topic |
| --- | --- |
| [[Prototype-Pollution]] | The hub note: prototype-chain mechanics, the three dangerous keys (`__proto__`, `constructor`, `prototype`) and why both spellings matter, the canonical vulnerable recursive merge traced line by line, the `JSON.parse` versus object-literal asymmetry, enumerable pollution leaking through `for...in`, the client/server comparison, the source–sink–gadget model, console and `grep`-based detection, the historic lodash advisories, and six ranked remediations from `Map` and `Object.create(null)` through `Object.freeze(Object.prototype)` and `--disable-proto` |
| [[Client-Side-Prototype-Pollution]] | The browser variant as a three-stage hunt: locating URL, fragment, `postMessage` and storage sources; confirming pollution and pinpointing the sink in DevTools with breakpoints; DOM Invader; then escalating through worked script-`src` and `innerHTML` gadget examples, with the common client-side gadget shapes summarised |
| [[Server-Side-Prototype-Pollution]] | The Node.js variant: why persistence across requests makes detection hard and careless probing dangerous, five non-destructive property-shadowing techniques (`json spaces`, CORS `exposedHeaders`, error-path `status`, the OPTIONS response, and out-of-band `NODE_OPTIONS`), the general method behind them, escalation to RCE through `child_process` option bags with an explicit warning about version-dependent claims, and denial-of-service effects |
| [[Prototype-Pollution-Gadgets]] | What a gadget is and why it is the hard part: the "optional property read from an object that does not define it" shape, why omitted options fall through to the prototype, four hunting methods, documented gadget classes across browser and platform APIs, third-party scripts, Node core `child_process` and beyond, library gadgets, plus denial-of-service gadgets |

## Practical Labs

> [!note] Hands-on labs
> The client-side work needs nothing but a browser; the server-side work needs a Node process you are willing to restart.
>
> - **Trace the mechanism.** Save the `vuln-merge.js` reproduction from [[Prototype-Pollution]] and run it under `node --inspect`, stepping through the recursion until you watch `Object.prototype["polluted"] = "yes"` execute. Doing this once removes the need to memorise any payload.
> - **Prove the asymmetry.** In a REPL, compare `Object.keys(JSON.parse('{"__proto__":{"a":1}}'))` with `Object.keys({ "__proto__": { "a": 1 } })`. Understanding why one yields a real own key and the other yields nothing explains why JSON bodies are such reliable carriers.
> - **Client-side source hunt.** Build a small page that parses `location.search` into an object with a recursive merge, then work the three stages from [[Client-Side-Prototype-Pollution]] — confirm pollution in the console, break on the sink, then plant a gadget and reach DOM XSS.
> - **Safe server-side detection.** Stand up the vulnerable Express endpoint from [[Server-Side-Prototype-Pollution]] and reproduce the `json spaces` property-shadowing probe. Watch the response formatting change without the process falling over — that contrast is the whole point of the technique.
> - **Gadget enumeration.** On any page in your lab, use the enumeration method from [[Prototype-Pollution-Gadgets]] to list properties the page reads but never sets, then check each against a dangerous operation.
> - **Remediation testing.** Apply each fix from the hub note in turn — the own-keys guard, `Object.freeze(Object.prototype)`, schema validation, `--disable-proto=throw` — and re-run both payload spellings against each. Note which fixes stop only `__proto__` and which stop `constructor[prototype]` too.
>
> Two guided labs in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection cover this folder: [[Lab-Prototype-Pollution-to-XSS]] takes a polluted property through to a DOM sink, and [[Lab-Prototype-Pollution-Server-Side]] detects the Node-side variant non-destructively before exploiting it.

## Best Practices

- Prove pollution first, then hunt the gadget, and never conflate the two in a report. "The application is pollutable but no gadget was reachable" is an honest, useful finding.
- Always test both `__proto__[x]=1` and `constructor[prototype][x]=1`. A denylist covering only the first is one of the most common half-fixes in the wild.
- Use a distinctive probe key (`ppTest`, not `x`) and baseline it before the probe — confirm `({}).ppTest` is `undefined` first, so a positive result cannot be an existing application property.
- Check that the property really landed on the prototype with `Object.prototype.ppTest` and `Object.getOwnPropertyDescriptor(Object.prototype, 'ppTest')`, not just that a read returned a value.
- On the client, work in DevTools rather than in the proxy. The fragment (`#`) is never sent to the server, so a proxy-only workflow misses an entire class of source.
- On the server, choose the least invasive probe available and agree a restart procedure with the operations team **before** you send it. Property shadowing exists precisely because the obvious probes cause outages.
- Treat every options object as gadget surface. Read the callee's documentation for the properties it consults when they are not supplied — those are the candidates.
- Grep the codebase for the traversal utilities (`merge`, `deepMerge`, `defaultsDeep`, `cloneDeep`, `set`, `setWith`, `zipObjectDeep`) and, for each hit, ask the only question that matters: can attacker input reach the key path?
- Resolve transitive dependency copies with `npm ls <package>` rather than trusting the top-level version. Vulnerable transitive copies are the usual culprit.
- When you recommend a fix, name a structural one. `Map` and `Object.create(null)` remove the class; filtering `__proto__` merely narrows it.

## Security Considerations

> [!warning] Server-side probing can take the application down for everyone
> Client-side pollution dies at page reload and affects only your own tab. Server-side pollution persists for the lifetime of the worker process and applies to **every user's** subsequent requests — a careless probe can break authentication, corrupt responses, or hang the process until an operator restarts it. Test only with explicit written authorisation, prefer a staging environment, and agree a rollback and restart procedure in advance.

- Never send a server-side probe you cannot describe the blast radius of. If you cannot say what the polluted property will do to the next user's request, do not send it.
- Denial-of-service gadgets are trivially reachable by accident. Know which property names crash the framework you are testing before you start fuzzing key names.
- On the client, prove execution with `alert(document.domain)` or a same-origin canary rather than exfiltrating session material. The origin is the finding; the data is not needed to demonstrate it.
- Pollution reached through a gadget that calls `Object.defineProperty` can be set `enumerable: false`, which makes it invisible to `for...in` while still returning from a property read. Defenders should not treat an enumeration sweep as proof of a clean prototype.
- Record every property you pollute and, on any long-lived process, ensure it is restarted afterwards. A prototype you left dirty is a bug you introduced.
- Verify version-specific claims before writing them down. Node's `child_process` hardening landed in specific releases and was subsequently found incomplete; cite the advisory or the pull request you actually read, not a remembered version number.
- The defensive stack, in order: prototype-less structures for untrusted key–value data; own-keys-only traversal that blocks all three dangerous keys; schema validation with `additionalProperties: false` at the API boundary; `Object.freeze(Object.prototype)` as a backstop; `--disable-proto` as one extra layer that closes only the `__proto__` spelling.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `?__proto__[ppTest]=x` does nothing but the code clearly merges input | The framework or a router may strip or normalise `__proto__` before the merge. Try `constructor[prototype][ppTest]=x`, and try the fragment as well as the query string. |
| Setting `obj.__proto__ = {a:1}` in the console does not pollute anything | Expected — that invokes the setter and re-points one object's prototype. Pollution requires vulnerable code to *descend into* `__proto__` and then assign a child key. |
| Pollution confirmed in the console but disappears immediately | You reloaded the page. Client-side pollution lives only for the life of the document; re-issue the source URL and check within the same page load. |
| `({}).ppTest` returns a value before you sent anything | The application already defines that property, or a previous probe is still live. Pick a new, distinctive key and re-baseline. |
| Pollution works but no gadget can be found | A legitimate outcome. Enumerate what the page reads but never sets, check every options bag on the page, and review the advisories for the third-party scripts in use before concluding. |
| Gadget writes to a sink but nothing executes | A [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] may be blocking the injected script source, or [[Trusted-Types]] may be rejecting the string at the sink. Read the response headers before assuming the gadget failed. |
| Server-side probe returns identical responses either way | The property you shadowed is not consulted on that code path, or the endpoint is handled by a different worker. Try another shadowing technique from [[Server-Side-Prototype-Pollution]] and repeat the request several times to cover all workers. |
| Server-side pollution appeared to work once, then stopped | The worker restarted, or a load balancer routed you to a different process. Note that this also means your earlier probe may have crashed a worker — check before continuing. |
| The application starts erroring for other users after a probe | You have polluted a property the framework depends on. Stop immediately, notify the client, and get the process restarted; document exactly which key you set. |
| `Object.freeze(Object.prototype)` was applied and the payload still works | The freeze must run before any application code, and in non-strict mode the blocked write fails silently rather than throwing. Also confirm the payload is not writing to a different prototype, such as `Array.prototype`. |
| A fix stops `__proto__` but the finding still reproduces | The guard covers one spelling only. All three keys — `__proto__`, `constructor`, `prototype` — must be blocked in the traversal. |
| `npm audit` reports clean but a known-vulnerable function is in use | Audit output is advisory-driven and version-driven. Resolve transitive copies with `npm ls`, and remember that a safe library version does not fix the application's own hand-rolled merge. |

## References

- [PortSwigger Web Security Academy — Prototype pollution](https://portswigger.net/web-security/prototype-pollution)
- [Gareth Heyes, PortSwigger Research — Widespread prototype pollution gadgets (22 June 2022)](https://portswigger.net/research/widespread-prototype-pollution-gadgets)
- [Gareth Heyes, PortSwigger Research — Server-side prototype pollution: Black-box detection without the DoS (15 February 2023)](https://portswigger.net/research/server-side-prototype-pollution)
- [Olivier Arteau — Prototype pollution attack in NodeJS application, NorthSec 2018](https://github.com/HoLyVieR/prototype-pollution-nsec18)
- [Shcherbakov, Balliu, Staicu — Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js, USENIX Security 2023](https://arxiv.org/abs/2207.11171)
- [MITRE — CWE-1321: Improperly Controlled Modification of Object Prototype Attributes](https://cwe.mitre.org/data/definitions/1321.html)
- [MDN Web Docs — Inheritance and the prototype chain](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Inheritance_and_the_prototype_chain)
- [MDN Web Docs — Object.prototype.__proto__](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto)
- [Node.js — `--disable-proto` CLI option](https://nodejs.org/api/cli.html#--disable-protomode)
- [PortSwigger — DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)

## Related Notes

- [[DOM-Based-Cross-Site-Scripting]] — the sink catalogue that every client-side prototype-pollution gadget terminates in.
- [[DOM-Clobbering]] — the sibling technique that also injects properties an application never expected, using markup instead of a merge.
- [[postMessage-Vulnerabilities]] — a non-URL source that frequently feeds the same recursive merges.
- [[Trusted-Types]] — severs the string-to-sink link that DOM gadgets depend on.
- [[Client-Side-Attacks/Cross-Site-Scripting(XSS)/Content-Security-Policy|Content Security Policy]] — limits what a successful gadget can load or execute.
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — the same "untrusted data becomes program state" failure in other ecosystems.
- [[Server-Side-Template-Injection(SSTI)]] — a frequent escalation target once template options are polluted.
- [[Analyzing-JavaScript-Files]] — locating merge, clone and gadget reads in shipped and minified bundles.
- [[Burp-Suite]] — hosts DOM Invader and the server-side prototype pollution scanner extension.
- [[Client-Side-Attacks/Readme|Client-Side Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Client-Side-Attacks/Readme|Client-Side Attacks]]
