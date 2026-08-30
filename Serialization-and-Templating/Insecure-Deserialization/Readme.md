# Insecure Deserialization

This sub-area covers how deserializing attacker-controlled data leads to remote code execution through language-specific object-graph gadget chains, plus the JNDI/Log4Shell variant and the ysoserial payload generator.

> [!info] Sub-area of Serialization & Templating
> Part of the **[[Serialization-and-Templating/Readme|Serialization & Templating]]** module.

## Overview

Serialization flattens an in-memory object into a byte or text stream; **deserialization** rebuilds it. The danger is that a deserializer does not merely read data — it instantiates objects and runs their lifecycle callbacks (`readObject`, `__wakeup`/`__destruct`, `__reduce__`, and so on). When attacker-controlled bytes are deserialized, an attacker can steer control through a **gadget chain** of classes already present on the target's classpath/include path and reach a dangerous sink: command execution, file write, or SSRF. The attacker never needs the target's own source classes — only that the gadget classes exist.

These notes span both the concept and the tooling. The gadget-chain note is the substantive reference — a magic-byte recognition table across Java, PHP, .NET, Python, Node, and Ruby, the source → gadget → sink model, and worked payload generation with ysoserial, phpggc, and ysoserial.net. The JNDI/Log4Shell note treats the closely related remote-class-load primitive where `${jndi:…}` inside a logged string yields unauthenticated RCE.

> [!warning] Two notes here are stubs
> **`Insecure-Deserialization.md`** — the nominal folder hub — is a 336-byte stub containing only a cheat-sheet link and backlinks; the real depth lives in `Insecure-Deserialization-Chains.md`. **`ysoserial.md`** is a 593-byte stub with only the tool's download URLs and one example invocation. Both are flagged for expansion; treat the chains note as the working reference until they are built out.

Before working here, be comfortable base64-decoding opaque tokens and identifying magic bytes, and have at least a reading familiarity with the host language whose serializer you are attacking.

## Learning Objectives

By the end of this sub-area you will be able to:

- Identify a serialized blob's format from its magic bytes / base64 prefix (`rO0` = Java, `O:` = PHP, `\x80\x04` = pickle, `AAEAAAD/////` = .NET, and so on).
- Explain the source → gadget → sink model and why `readObject`/`__wakeup`/`__reduce__` are dangerous entrypoints.
- Confirm a blind deserialization endpoint with a zero-impact `URLDNS` probe before escalating.
- Generate working chains with ysoserial (Java/.NET) and phpggc (PHP), and match a chain to a library present on the target.
- Recognise and exploit the JNDI/Log4Shell remote-class-load variant, including filter-bypass obfuscation.

## Topics Covered

This sub-area contains **4 notes**.

| Note | Topic |
| --- | --- |
| [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] | Folder hub — **currently a 336-byte stub** (Java cheat-sheet link + backlinks only); pending expansion |
| [[Insecure-Deserialization-Chains]] | The substantive reference: cross-language magic-byte table, gadget-chain theory, and per-language exploitation for Java, PHP, .NET, Python, Node, and Ruby, with a detection workflow and remediation. The .NET section additionally covers bypassing hardened `SerializationBinder` block-lists (Bazydlo's four-round SolarWinds Orion bypass) and SOAPwn — the `HttpWebClientProtocol` invalid-cast file-write/NTLM-relay primitive escalated to pre-auth RCE via attacker-controlled WSDL import. |
| [[JNDI-Injection-and-Log4Shell]] | JNDI lookup abuse and the Log4Shell (CVE-2021-44228) message-lookup RCE, with rogue-LDAP setup, filter-bypass syntax, and patching guidance |
| [[ysoserial]] | Java gadget-chain payload generator — **currently a 593-byte stub** (download URLs + one example); pending expansion |

## Practical Labs

> [!note] Hands-on labs
> Two guided labs in the course-wide collection cover this folder: [[Lab-Insecure-Deserialization-PHP]] (a self-built PHP 8.2.33 application, magic-method chain to command execution) and [[Lab-WebGoat-Deserialization]] (the Java side, against OWASP WebGoat). To practise beyond them, stand up a local vulnerable endpoint (a Java servlet accepting `application/x-java-serialized-object`, or a PHP page calling `unserialize()` on user input) and confirm exploitation out-of-band with `URLDNS` (Java) or a DNS-observable gadget before attempting RCE.

## Best Practices

- Probe blind before you exploit: `java -jar ysoserial.jar URLDNS "http://x.oastify.com"` has no library dependency and no RCE — a DNS hit proves the input is deserialized with zero impact.
- Fingerprint the target's libraries (error messages, `composer.json`, JS bundles, JAR names, HTTP headers) and pick a gadget chain that matches — an unmatched chain simply throws.
- Prefer out-of-band confirmation (DNS/HTTP callback) over a destructive shell, especially on graded or production targets.
- Decode every opaque token first; many "encrypted-looking" cookies are just base64-wrapped serialized objects.

## Security Considerations

> [!warning] Deserializing untrusted data equals potential RCE
> The correct fix is never "validate the blob" — a gadget chain is valid, well-formed serialized data. The fix is architectural: **do not deserialize untrusted input.** Use data-only formats (JSON, MessagePack) with plain parsers, or a strict allow-list (`ObjectInputFilter`/JEP 290, `unserialize($data, ['allowed_classes' => false])`, `TypeNameHandling = None`, `yaml.safe_load`).

- Removing or patching known gadget libraries (Apache Commons Collections, etc.) reduces but does not eliminate the risk — new chains are found regularly.
- Sign and MAC serialized blobs with a server-side key, run the deserializing process least-privileged, and monitor for unexpected gadget-class loads.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload throws a class/type error, no exec | Gadget library not on the classpath — fingerprint and switch chains, or fall back to `URLDNS` to confirm the sink exists. |
| PHP `__wakeup` runs a length check that blocks the payload | The historic property-count mismatch bypass may apply on very old PHP; otherwise pivot to a `__destruct`-based POP chain. |
| No callback from a blind Java target | Try `URLDNS` specifically (dependency-free); verify egress is allowed and your OAST domain resolves. |
| Log4Shell `${jndi:…}` filtered | Use lookup-nesting obfuscation (`${${lower:j}ndi:…}`) or confirm blind via `dns://` first. |

## References

- [OWASP: Deserialization of Untrusted Data](https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data)
- [ysoserial (frohoff)](https://github.com/frohoff/ysoserial)
- [phpggc — PHP Generic Gadget Chains](https://github.com/ambionics/phpggc)
- [Java Deserialization Cheat Sheet (GrrrDog)](https://github.com/GrrrDog/Java-Deserialization-Cheat-Sheet)

## Related Notes

- [[Insecure-Deserialization-Chains]] — the working reference for this sub-area.
- [[JNDI-Injection-and-Log4Shell]] — the same remote-class-load sink reached through JNDI/logging.
- [[Serialization-and-Templating/Readme|Serialization & Templating]] — parent module hub.

## Navigation

- **Home:** [[Serialization-and-Templating/Readme|12. Serialization & Templating]]
