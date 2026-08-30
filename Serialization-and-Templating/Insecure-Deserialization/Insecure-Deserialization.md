# Insecure Deserialization

Insecure deserialization is the vulnerability class in which an application rebuilds an object from attacker-controlled bytes, letting the runtime instantiate arbitrary types and fire their lifecycle callbacks — a path that regularly ends in remote code execution.

> [!warning] Authorized use only
> The techniques below are for authorized penetration tests, CTFs, and lab
> environments you own or have written permission to attack. Deserializing
> attacker payloads against systems you do not control is a crime in most
> jurisdictions.

---

## Overview

Serialization converts an in-memory object — its type and field values — into a byte or text stream so it can be stored, cached, or sent across the network. **Deserialization** reverses that: the runtime reads the stream and reconstructs the object graph. The security problem is simple to state and hard to contain: **if the stream is attacker-controlled, the attacker chooses which classes get instantiated and which callbacks run**, before any application-level validation happens.

The attacker rarely needs the target's own source classes. They only need suitable **gadget classes** already present on the classpath / include path (framework and library code). Wiring those gadgets together so one callback drives the next until a dangerous **sink** (command execution, file write, SSRF, JNDI lookup) is reached is called a **gadget chain**. Pre-built chains ship in tools like [[ysoserial]] (Java) and phpggc (PHP), so exploitation usually means *picking* a chain rather than reversing libraries by hand.

> Core rule: **deserializing untrusted data == potential RCE.** The fix is never
> "validate the blob" — it is "do not deserialize untrusted input."

This note is the conceptual overview of the class. For per-language gadget mechanics, tool commands, and a payload cheat table, see [[Insecure-Deserialization-Chains]].

---

## The auto-invoked callbacks (per language)

Every vulnerable runtime has one or more methods that fire *automatically* during reconstruction — these are the **SOURCE** an attacker aims at.

| Language / API | Auto-invoked "magic" callback | Typical dangerous sink |
|---|---|---|
| **Java** `ObjectInputStream.readObject()` | `readObject()`, `readResolve()`, `readExternal()` | `Runtime.exec`, `ProcessBuilder`, `Method.invoke`, JNDI lookup |
| **PHP** `unserialize()` | `__wakeup()`, `__destruct()`, `__toString()`, `__call()` | `system()`/`exec()`, `eval`, file write, SQL |
| **Python** `pickle.loads()` | `__reduce__()` (returns `(callable, args)`) | `os.system`, `subprocess`, any callable |
| **.NET** `BinaryFormatter`/`LosFormatter` | `[OnDeserialized]`, `IDeserializationCallback` | `Process.Start`, delegate invocation |
| **Ruby** `Marshal.load` / `YAML.load` | `!ruby/object:` tag handlers | `Gem::Installer`/`Requirement` chains |
| **Node.js** `node-serialize.unserialize()` | `_$$ND_FUNC$$_` self-invoking function | `child_process.exec` |

A working exploit is a serialized object graph where the SOURCE fires and the field values steer control through **gadgets** into the **sink**:

```text
SOURCE  (auto-fires on deserialize)
   → GADGET → GADGET → ...   (library methods that pass control/data along)
      → SINK  (exec / eval / file write / JNDI / SSRF)
```

---

## Recognizing serialized data

Most opaque tokens (cookies, hidden fields, ViewState, message-queue bodies) are base64. Decode them and check the first bytes.

| Format | Magic bytes (hex) | Base64 prefix |
|---|---|---|
| Java native | `AC ED 00 05` | `rO0AB…` |
| PHP | `O:8:"ClassName":…` (text) | — |
| .NET `BinaryFormatter` | `00 01 00 00 00 FF FF FF FF` | `AAEAAAD/////` |
| Python `pickle` | `80 04 … 2E` (`.` STOP) | `gAS…` / `gA…` |
| Ruby `Marshal` | `04 08` | `BAh…` |

```bash
# Triage: decode any suspicious token and look at the head
echo "rO0ABXNyAB..." | base64 -d | xxd | head   # AC ED 00 05 -> Java
echo "gASVwA..."     | base64 -d | xxd | head   # 80 04       -> Python pickle
```

`__PHP_Incomplete_Class` errors, `ObjectInputStream` stack traces, and `Content-Type: application/x-java-serialized-object` are strong tells that untrusted data is being deserialized.

---

## Exploitation at a glance

1. **Find the sink** — spot a serialized blob you can influence (cookie, param, upload, cache, queue).
2. **Confirm it deserializes** — flip a byte and watch for a type/parse error, or fire a **blind out-of-band probe** (Java's `URLDNS` gadget triggers a DNS lookup with no library dependency and no RCE — a zero-impact confirmation).
3. **Fingerprint libraries** — error messages, `composer.json`, JS bundles, JAR names reveal which gadget chain is viable.
4. **Pick and deliver a chain** — start non-destructive (DNS/HTTP callback), then escalate to OOB command exec, then an interactive shell.

> [!tip]
> On graded/exam or production targets, always prove the bug with an
> out-of-band callback (DNS or HTTP) before firing a destructive RCE payload.

Full per-language commands (ysoserial, phpggc, pickle `__reduce__`, node-serialize) live in [[Insecure-Deserialization-Chains]].

---

## Impact

| Dimension | Effect |
|---|---|
| Confidentiality | File read, SSRF to internal services, secret exfiltration |
| Integrity | Arbitrary file write, object/state tampering, privilege escalation |
| Availability | Denial of service via resource-exhausting object graphs |
| Typical worst case | **Unauthenticated remote code execution** on the app server |

Insecure deserialization sits in the OWASP Top 10 under **A08:2021 – Software and Data Integrity Failures** (previously its own A08:2017 category).

---

## Remediation

1. **Do not deserialize untrusted input.** Prefer data-only formats (JSON, MessagePack) with plain parsers that carry no type information on the wire.
2. **Java** — avoid native serialization; if unavoidable, enforce an allow-list with `ObjectInputFilter` (JEP 290) or a library such as SerialKiller, and keep Commons-Collections / other gadget libraries patched or removed.
3. **PHP** — replace `unserialize()` with `json_decode()`; if you must, pass `unserialize($data, ['allowed_classes' => false])`.
4. **.NET** — do not use `BinaryFormatter`/`LosFormatter`/`SoapFormatter` (deprecated and banned by Microsoft). For Json.NET keep `TypeNameHandling = None`. Protect ViewState with a secret `machineKey` and `enableViewStateMac`.
5. **Python / Ruby / Node** — never call `pickle.loads`, `Marshal.load`, `yaml.load`, or `node-serialize.unserialize` on user data; use `yaml.safe_load`, `JSON.parse`, and equivalents.
6. **Defense in depth** — sign and MAC any serialized blob with a server-side key, run with least privilege, and monitor for unexpected gadget-class loads.

---

## Detection & Blue-Team

- **Integrity, not just parsing** — a MAC/signature over the blob means tampered bytes never reach the deserializer.
- **Log and alert** on `readObject` from network sources, `unserialize()` on request data, and pickle/Marshal on user input via SAST/DAST (CodeQL, Semgrep, Snyk).
- **Egress monitoring** catches the OOB confirmation step: unexpected DNS lookups or HTTP callbacks from the app server during request handling.
- **Runtime allow-listing** (Java `ObjectInputFilter`) turns an exploit attempt into a rejected-class log line instead of code execution.

---

## References

- OWASP – Deserialization Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>
- OWASP Top 10 A08:2021 – Software and Data Integrity Failures: <https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/>
- Java Deserialization Cheat Sheet (GrrrDog): <https://github.com/GrrrDog/Java-Deserialization-Cheat-Sheet>
- PortSwigger – Insecure deserialization: <https://portswigger.net/web-security/deserialization>

---

## Related

- [[Insecure-Deserialization-Chains]] — per-language gadget mechanics, tooling, and payload cheat table.
- [[ysoserial]] — Java gadget-chain payload generator for this class.
- [[JNDI-Injection-and-Log4Shell]] — a JNDI-lookup sink frequently reached from a Java deserialization gadget.
- [[Server-Side-Request-Forgery]] — a common non-RCE sink reached through gadget chains.
- [[OS-Command-Injection]] — the command-execution sink most chains ultimately target.
- Secure PHP Development — the defensive counterpart: PHP object injection and how to prevent it.
- [[Secure-PHP-Development/Security/Insecure-Deserialization|Insecure Deserialization (Secure PHP)]] — the defensive twin of this note: why `unserialize()` on attacker-controlled input is unsafe, and the JSON/allowlist patterns that replace it.
- PHP Object Injection — the PHP magic-method gadget mechanics (`__wakeup`, `__destruct`, `__toString`) written from the developer's side, with the fixes.
