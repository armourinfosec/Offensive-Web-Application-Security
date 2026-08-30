# 11. Serialization & Templating

This module covers the server-side injection classes where the application hands attacker-controlled input to a machine that reconstructs objects or renders templates — insecure deserialization, server-side template injection (SSTI), and XML external entity (XXE) injection — each of which can escalate to remote code execution.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

The three attack families in this module share a root cause: **the application feeds untrusted input to an interpreter that does more than parse data.** A deserializer rebuilds live objects (and fires their lifecycle callbacks); a template engine compiles and executes its input as source; an XML parser resolves external entities and fetches remote resources. In each case the boundary between *data* and *code* has collapsed, and the tester's job is to prove that attacker input crosses it.

**Insecure deserialization** turns an opaque token — a Java `rO0…` blob, a PHP `O:8:…` string, a Python pickle, a .NET ViewState — into arbitrary object instantiation, and, via a **gadget chain** of library classes already on the classpath, into a dangerous sink such as command execution. **SSTI** arises when user input is concatenated into a template string rather than bound as context data, letting `{{7*7}}` evaluate to `49` and, from there, walk the host language's object hierarchy to RCE. **XXE** abuses an XML parser configured to resolve external entities, yielding local-file read, SSRF into cloud metadata services, blind out-of-band exfiltration, and denial of service.

The notes here are organised into three sub-areas — one folder each for [[Serialization-and-Templating/Insecure-Deserialization/Readme|Insecure Deserialization]], [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Readme|SSTI]], and [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XXE Injection]]. SSTI is now the deepest of the three: a dedicated detection note, eight per-engine exploitation notes (Jinja2, Twig, Freemarker, Velocity, Thymeleaf, Smarty, ERB, Handlebars), a cross-engine sandbox-escape note, and a tooling note. XXE is built around a complete PortSwigger lab series backed by a payload reference folder. Deserialization has a detailed gadget-chain note plus JNDI/Log4Shell coverage, but its folder hub and the `ysoserial` note are still short stubs flagged for expansion.

You should already be comfortable with HTTP request interception in Burp Suite, base64 decoding of opaque tokens, and the basics of at least one of the host languages involved (Java, PHP, Python, Ruby, Node, .NET). Familiarity with SSRF and OS command injection helps, since both are common escalation targets from this module.

## Learning Objectives

By the end of this module you will be able to:

- Recognise serialized data across languages by its magic bytes and base64 signatures, and confirm that a token is actually deserialized using a zero-impact probe (e.g. a DNS callback).
- Explain the source → gadget → sink model of a deserialization chain and generate working payloads with the appropriate tool (ysoserial, phpggc, ysoserial.net).
- Detect SSTI with math and polyglot probes, fingerprint the template engine, and escalate to code execution against the identified engine.
- Select the right per-engine escalation path — Python object traversal, Java `?new` or reflection, PHP function calls, Ruby `eval`, JavaScript prototype walking — and escape the engine's sandbox where one is configured.
- Exploit XXE to read local files, pivot into SSRF against internal and cloud-metadata endpoints, and exfiltrate data blind via external DTDs and error messages.
- Articulate the defensive fixes for each class — the recurring theme being "do not deserialize / render / parse untrusted input," not "validate the blob."

## Topics Covered

This module is organised into **3 sub-areas** holding **25 notes**.

| Note | Topic |
| --- | --- |
| [[Serialization-and-Templating/Insecure-Deserialization/Readme\|Insecure Deserialization]] | **Sub-area hub** — recognising serialized formats, gadget-chain theory, and per-language exploitation (Java, PHP, .NET, Python, Node, Ruby) |
| [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] | Folder hub note — currently a short stub (Java cheat-sheet link and backlinks); pending expansion |
| [[Insecure-Deserialization-Chains]] | The substantive reference: cross-language magic-byte table, source → gadget → sink model, and per-language exploitation with a detection workflow and remediation |
| [[JNDI-Injection-and-Log4Shell]] | JNDI lookup abuse and the Log4Shell message-lookup RCE, with rogue-LDAP setup, filter-bypass syntax, and patching guidance |
| [[ysoserial]] | Java gadget-chain payload generator — currently a short stub (download URLs and one example invocation); pending expansion |
| [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Readme\|Server-Side Template Injection (SSTI)]] | **Sub-area hub** — detection, engine fingerprinting, per-engine exploitation, sandbox escapes, and tooling |
| [[Server-Side-Template-Injection(SSTI)]] | Consolidated SSTI reference covering every engine in one place, including Nunjucks and blind SSTI |
| [[Detecting-SSTI]] | Proving evaluation and identifying the engine: polyglot probe, per-delimiter math probes, string-multiplication disambiguation, an identification decision flow, and error-message fingerprints |
| [[SSTI-in-Jinja2]] | Python/Flask object-graph traversal from an evaluated expression to `os.popen`, plus filter and character bypasses |
| [[SSTI-in-Twig]] | The PHP engine behind most `{{7*7}}` → `49` findings; telling it apart from Jinja2 and picking a version-appropriate gadget |
| [[SSTI-in-Freemarker]] | JVM exploitation via the `?new` built-in, which classes the data model exposes, and a Struts-style template-preview worked example |
| [[SSTI-in-Velocity]] | Java reflection off any reachable object (`getClass().forName(...)`) and why the secure introspector decides whether it lands |
| [[SSTI-in-Thymeleaf]] | Spring MVC view/fragment-name injection and Thymeleaf expression preprocessing (`__${...}__`) as the two real sinks |
| [[SSTI-in-Smarty]] | PHP engine whose templates call PHP functions directly; version differences and the gaps in the `enableSecurity()` policy |
| [[SSTI-in-ERB]] | Embedded RuBy compiles to Ruby source and `eval`s it — no expression sandbox, plus Erubi and Rails specifics |
| [[SSTI-in-Handlebars]] | Logic-less engine with no evaluator: walking the JavaScript prototype chain to `Function`, and what modern versions block |
| [[SSTI-Sandbox-Escapes]] | The cross-engine pattern — reach a reflective primitive (class loader, globals map, callable-taking filter, prototype chain) — and why sandboxes keep failing |
| [[SSTI-Tooling]] | `tplmap` and its maintained successor `SSTImap`, plus the per-engine payload quick reference for when the scanner finds nothing |
| [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme\|XML External Entity (XXE) Injection]] | **Sub-area hub** — file retrieval, SSRF, and blind out-of-band / error-based exfiltration through a PortSwigger lab series |
| [[XML-eXternal-entity(XXE)-Injection]] | Concept foundation: XML, DTDs, internal vs external entities, and the taxonomy of XXE attacks with prevention measures |
| [[Lab-Exploiting-XXE-using-External-entities]] | In-band file retrieval — inject a `DOCTYPE` with `file:///etc/passwd` and reflect it via `&xxe;` |
| [[Lab-Exploiting-XXE-to-perform-SSRF-attacks]] | XXE → SSRF against the EC2 metadata service to retrieve the IAM `SecretAccessKey` |
| [[Lab-Blind-XXE-with-out-of-band-interaction]] | Blind XXE confirmed via a Burp Collaborator DNS/HTTP callback when no content is reflected |
| [[Lab-Blind-XXE-with-out-of-band-interaction-via-XML-parameter-entities]] | Parameter-entity (`%`) OOB variant that bypasses filtering on regular external entities |
| [[Lab-Exploiting-blind-XXE-to-exfiltrate-data-using-a-malicious-external-DTD]] | Hosting a malicious external DTD to read a local file and exfiltrate it via a callback URL |
| [[Lab-Exploiting-blind-XXE-to-retrieve-data-via-error-messages]] | Error-based blind exfiltration — leak file contents inside a parser error path |
| [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Payloads\|Payloads]] | Prose-free reference collecting raw XXE payload templates |
| [[Billion-Laughs-Attack]] | The entity-expansion denial-of-service payload and why parsers cap expansion depth |

## Practical Labs

> [!note] Hands-on labs
> The XXE sub-area contains a complete, worked PortSwigger Web Security Academy lab series — file retrieval, SSRF against EC2 metadata, blind OOB via parameter entities, malicious external DTD exfiltration, and error-based exfiltration. Practise those against your own PortSwigger account. For deserialization, build a local vulnerable endpoint and confirm with `URLDNS` before escalating; for SSTI, spin up a Flask/Jinja2 or Twig sandbox, work [[Detecting-SSTI]] to identify it blind, then reproduce the `{{7*7}}` → RCE walk from the matching per-engine note. Four guided labs in the course-wide [[Practical-Labs/Readme|Practical Labs]] collection cover the module: [[Lab-XXE-File-Disclosure]], [[Lab-SSTI-Jinja2-to-RCE]], [[Lab-Insecure-Deserialization-PHP]] and [[Lab-WebGoat-Deserialization]].

## Best Practices

- Always confirm the bug out-of-band (a DNS or HTTP callback) **before** firing a destructive RCE payload — this proves exploitation without risking the host, which matters especially on graded or exam targets.
- Fingerprint before you fire: match the deserialization chain to a library actually present on the target, and identify the template engine before choosing an SSTI payload — a mismatched gadget just errors and burns your probe.
- Decode every opaque token you see. Base64-decode cookies, hidden fields, and view-state blobs and check the first bytes against the magic-byte table before assuming they are inert.
- Escalate gradually: non-destructive probe → out-of-band exec → interactive shell. Avoid `file:///dev/random` and billion-laughs style DoS payloads on live targets unless DoS is explicitly in scope.

## Security Considerations

> [!warning] These techniques reach full server compromise
> Deserialization, SSTI, and XXE all commonly yield remote code execution, arbitrary file read, and pivoting into internal networks. Only run them against systems you are explicitly authorised to test. A single careless gadget-chain or entity-expansion payload can crash a production parser or exfiltrate real credentials.

- The defensive fix is architectural, not a filter: do not deserialize untrusted input, do not concatenate user data into template source, and disable DTD/external-entity processing in XML parsers.
- Cloud-metadata SSRF via XXE can expose live IAM credentials — treat any retrieved `SecretAccessKey` as sensitive material and handle it under engagement rules of evidence.
- Out-of-band exfiltration leaves your Collaborator/interactsh domain in the target's logs; note this in your report and use engagement-scoped infrastructure.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Deserialization payload returns a type error but no code exec | Chosen gadget library is not on the classpath — fingerprint the target and pick a matching chain, or probe first with `URLDNS`. |
| `{{7*7}}` is reflected literally, not evaluated | Either not SSTI (possibly just XSS), or a different delimiter syntax — try `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `{7*7}`. |
| XXE `&xxe;` returns nothing in the response | The endpoint does not reflect entity content, or external entities are filtered — switch to blind OOB with parameter entities or error-based exfiltration via a malicious external DTD. |
| Blind XXE OOB callback never fires against `127.0.0.1` | Local addresses may not generate observable traffic and Academy labs block arbitrary domains — use Burp Collaborator / an OAST domain. |
| Log4Shell `${jndi:…}` blocked by a WAF | Use Log4j's own lookup-nesting obfuscation (`${${lower:j}ndi:…}`) or confirm blind via a `dns://` callback first. |

## References

- [OWASP: Deserialization of Untrusted Data](https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data)
- [PortSwigger: Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)
- [PortSwigger: XML external entity (XXE) injection](https://portswigger.net/web-security/xxe)
- [OWASP: XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

## Related Notes

- [[Serialization-and-Templating/Insecure-Deserialization/Readme|Insecure Deserialization]] — object-graph gadget chains and per-language payload generation.
- [[Serialization-and-Templating/Server-Side-Template-Injection(SSTI)/Readme|Server-Side Template Injection (SSTI)]] — template-engine code execution, per engine.
- [[Detecting-SSTI]] — the entry point for the SSTI sub-area: prove evaluation, then identify the engine.
- [[SSTI-Sandbox-Escapes]] — why an engine sandbox rarely survives contact with a reflective primitive.
- [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XML External Entity (XXE) Injection]] — XML parser abuse for file read, SSRF, and exfiltration.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[File-Handling/Readme|11. File Handling]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[HTTP-Desync-and-Caching/Readme|13. HTTP Desync & Caching]]
