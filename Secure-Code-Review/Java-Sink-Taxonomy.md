# Java Sink Taxonomy

Java's dangerous operations grouped by outcome — process execution, reflection, JNDI, deserialization, XML parsing, expression evaluation and JDBC string building — with the argument that must stay untainted and the unsafe defaults that make several of them dangerous with no attacker input at all.

> [!warning] Authorised use only
> Read, modify and exploit application source only for systems you own or hold written authorisation to test. Gadget-chain payloads execute code the moment they are parsed — never fire one at a system you are not contracted to assess.

---

## Overview

Java's sink surface is smaller than PHP's but harder to review, because the dangerous behaviour is often a **library default** rather than the call the developer wrote. So Java review asks two questions at every candidate:

1. Does attacker-controlled data reach a dangerous argument? (The [[Source-to-Sink-Taint-Tracing]] question.)
2. Is this API's **default configuration** unsafe, so that feeding it attacker data in any argument is enough?

Question 2 covers the XML parsers, the serialization APIs before a filter is installed, and every JNDI lookup on an older JVM. Everything below was verified on the local toolchain (`openjdk 25.0.4-ea`) rather than recalled; behaviour differs sharply on Java 8 and 11, where most enterprise code you review actually runs, so the version notes are load-bearing.

---

## How It Works

### The shell boundary decides the bug class

```java
// Runtime.exec(String) splits on whitespace with StringTokenizer. No shell.
Process p = Runtime.getRuntime().exec("echo hello; id");
// stdout == "hello; id"      <- "id" was an ARGUMENT to echo, not a command

// ProcessBuilder with an explicit shell. Metacharacters are live.
Process q = new ProcessBuilder("/bin/sh", "-c", "echo hello; id -u").start();
// stdout == "hello\n1002"    <- two commands ran
```

`Runtime.exec(String)` is **deprecated as of Java 18** (it warns on JDK 25); the Javadoc says it "is error-prone and should not be used" and that "the command string is broken into tokens using only whitespace characters". So a tainted string there usually yields **argument injection**, not command injection — you cannot chain with `;` or `|`, but you can add flags to whatever binary runs first (`tar --to-command=`, `curl -o`, `git --upload-pack=`), which is frequently enough. Classify every hit as one or the other before writing it up.

### Unsafe defaults are the second sink

Verified with a default `DocumentBuilderFactory` parsing a document whose external entity points at a local file:

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
System.out.println(dbf.getFeature(XMLConstants.FEATURE_SECURE_PROCESSING)); // true
Document d = dbf.newDocumentBuilder().parse(xmlWithFileSystemEntity);
System.out.println(d.getDocumentElement().getTextContent());                // "Kali"
```

The factory **reports** secure processing as enabled and **still** disclosed the file, so that getter is not a valid way to establish a parser is hardened. The same run established which switches work:

| Configuration | Result on JDK 25 |
| --- | --- |
| Factory defaults | **Parsed, file contents disclosed** |
| `setFeature(FEATURE_SECURE_PROCESSING, true)` explicitly | `SAXParseException` — `file` access blocked by the `accessExternalDTD` restriction |
| `setAttribute(ACCESS_EXTERNAL_DTD, "")` | `SAXParseException` — same restriction |
| `setFeature(".../external-general-entities", false)` | Parsed, entity expanded to empty — **fails silently** |
| `setExpandEntityReferences(false)` | Parsed, entity expanded to empty — fails silently |
| `setFeature(".../disallow-doctype-decl", true)` | `SAXParseException` — "DOCTYPE is disallowed" |

`disallow-doctype-decl` is the recommendation: it fails loudly and also stops entity-expansion denial of service. The silent rows are not vulnerable but never report a DOCTYPE arriving — a detection gap worth reporting.

For deserialization and JNDI the sink alone does not set severity; the **classpath** does. `readObject()` on untrusted bytes is exploitable when a gadget chain exists among the dependencies and inert when one does not, so pair such a finding with [[Dependency-and-SCA-Review]].

---

## Finding It

Every pattern was verified against a test corpus with ripgrep 15.2.0. `rg`'s `java` type covers `.java`, `.jsp`, `.jspx` and `.properties` — JSP scriptlets hold some of the worst code in any estate.

```bash
rg -n --type java 'Runtime\.getRuntime\(\)\.exec|new ProcessBuilder|ProcessBuilder\('
rg -n --type java 'Class\.forName|\.newInstance\(|URLClassLoader|loadClass\(|MethodHandles'
rg -n --type java 'InitialContext|InitialDirContext|\.lookup\(|@Resource\(lookup'
rg -n --type java 'ObjectInputStream|readObject\(|readUnshared\(|XMLDecoder|enableDefaultTyping|new Yaml\('
rg -n --type java 'DocumentBuilderFactory|SAXParserFactory|XMLReader|TransformerFactory|SchemaFactory|Unmarshaller|XMLInputFactory'
rg -n --type java 'SpelExpressionParser|parseExpression|Ognl\.|MVEL|ELProcessor|ScriptEngineManager'
rg -n --type java '(executeQuery|prepareStatement|createQuery|createNativeQuery)\s*\(\s*"[^"]*"\s*\+'
rg -Un --type java '"\s*\n?\s*\+\s*[a-zA-Z_]'   # SQL concatenated across lines
```

That last re-run matters: Java wraps long SQL, so the single-line JDBC pattern misses most of it. This ripgrep build has **no PCRE2**, so lookarounds and backreferences fail — use Rust-regex syntax and piped `rg -v` stages instead.

---

## Exploitation

### Process execution

| API | Dangerous argument | Shell? |
| --- | --- | --- |
| `Runtime.exec(String)` | 1 | **No** — `StringTokenizer` split. Deprecated since Java 18 |
| `Runtime.exec(String[], String[], File)` | any element, env, cwd | No — tainted env or cwd is still dangerous |
| `new ProcessBuilder(String...)` / `(List<String>)` | any element | No, unless element 0 is a shell |
| `ProcessBuilder.environment().put(k, v)` | both | `LD_PRELOAD`, `BASH_ENV`, `PATH` are execution primitives |
| Commons Exec `CommandLine.parse(String)` | 1 | Tokenises; argument injection |

```java
// VULNERABLE — element 2 of a `sh -c` invocation is a full shell command,
// so anything after the filename runs as a separate command.
String file = request.getParameter("file");
Process p = new ProcessBuilder("/bin/sh", "-c",
        "gzip -9 /var/spool/" + file).start();

// SECURE — no shell, argv as separate elements, anchored allow-list, and
// "--" so a filename beginning with "-" cannot become a flag.
if (file == null || !file.matches("\\A[A-Za-z0-9_.-]{1,64}\\z")) {
    throw new IllegalArgumentException("bad filename");
}
Process q = new ProcessBuilder("gzip", "-9", "--", "/var/spool/" + file).start();
```

Both guards are required: without `--`, `-S.bak` is a `gzip` flag. Note also that `String.matches()` anchors implicitly while `Matcher.find()` does not — a classic cosmetic sanitiser. See [[OS-Command-Injection]].

### Reflection and dynamic class loading

Sinks: `Class.forName(String)` and `ClassLoader.loadClass(String)` (argument 1, runs static initialisers); `Constructor.newInstance` and `Method.invoke` when the member is chosen from a tainted name; `new URLClassLoader(URL[])`, which loads bytecode remotely if the URL is remote; `MethodHandles.Lookup.findVirtual`/`findStatic`.

The highest-value reflection finding in modern Java is rarely an explicit `Class.forName`; it is a **framework data binder** reaching reflective properties. That is the mechanism of **CVE-2022-22965** (published 1 April 2022; CVSS v3.1 base score 9.8), which NVD describes as affecting "a Spring MVC or Spring WebFlux application running on JDK 9+ … vulnerable to remote code execution (RCE) via data binding", noting the exploit "requires the application to run on Tomcat as a WAR deployment" while an executable-jar Spring Boot deployment "is not vulnerable to the exploit". Reproduce the deployment shape before claiming it. In review, an `@InitBinder` with no `setAllowedFields(...)` is the finding; the fix is an explicit allow-list plus `setDisallowedFields("class.*", "*.class.*", "*.classLoader.*")`.

### JNDI lookups

`javax.naming.Context.lookup(String)` is a sink because the directory server's response chooses which class the *client* instantiates. Sinks: `InitialContext.lookup`, `InitialDirContext.lookup`, `DirContext.search` (argument 1 the name, argument 2 the LDAP filter), `@Resource(lookup=)` configured from input, and any log-message interpolation reaching a lookup.

| Property | Default `false` since | OpenJDK issue |
| --- | --- | --- |
| `com.sun.jndi.rmi.object.trustURLCodebase` | JDK 8u121 (Jan 2017), 11 and later | JDK-8158997 |
| `com.sun.jndi.ldap.object.trustURLCodebase` | JDK 8u191 / 11.0.1 (16 Oct 2018) | JDK-8199177 |

Verified locally that neither property is set, so both take their secure defaults. Remote *codebase* loading is therefore off, but JNDI injection is **not** dead: the attack shifts to **local gadgets**, where the malicious server returns a serialized object or a reference to a factory class already on the victim's classpath. "We are on 8u191" is a raised bar, not a fix.

The canonical instance is **CVE-2021-44228** (Log4Shell; published 10 December 2021; CVSS v3.1 base score 10.0), affecting per NVD "Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1)", where "an attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers". Its lesson generalises far beyond Log4j: **a logging call became a sink**, so inventory any API that interpolates strings through a pluggable resolver. Detail in [[JNDI-Injection-and-Log4Shell]].

```java
// VULNERABLE — the lookup name comes from the request.
Object o = new InitialContext().lookup(request.getParameter("service"));

// SECURE — a request key selects a constant; input never becomes a JNDI name.
String name = SERVICES.get(request.getParameter("service"));   // Map of constants
if (name == null) { throw new IllegalArgumentException("unknown service"); }
Object o2 = new InitialContext().lookup(name);
```

### Deserialization

| Sink | Dangerous argument | Control |
| --- | --- | --- |
| `ObjectInputStream.readObject()` / `readUnshared()` | the stream | `setObjectInputFilter(...)` |
| `java.beans.XMLDecoder.readObject()` | the stream | **None** — executable by design; never use on untrusted input |
| Jackson `enableDefaultTyping()` / `@JsonTypeInfo(use = Id.CLASS)` | the JSON | Polymorphic type validator, or drop default typing |
| SnakeYAML `new Yaml().load(...)` | 1 | `new Yaml(new SafeConstructor(...))` |
| XStream, Kryo, Hessian, Commons-Lang `SerializationUtils` | the stream | Library-specific allow-lists |

`java.io.ObjectInputFilter` exists **since Java 9**, configured JVM-wide via `jdk.serialFilter`, per-stream in code, or through a factory under `jdk.serialFilterFactory`. Verified locally that the pattern syntax works and that **no filter is installed by default** — `ObjectInputFilter.Config.getSerialFilter()` and `System.getProperty("jdk.serialFilter")` both return `null`. That null default is why `readObject()` on untrusted bytes is a finding on its own merits.

```java
// VULNERABLE — attacker bytes drive object graph construction. Any gadget
// chain on the classpath executes during readObject(), before this
// application's code ever inspects the result.
try (ObjectInputStream ois = new ObjectInputStream(request.getInputStream())) {
    restore((Session) ois.readObject());
}

// SECURE — prefer a data-only format. Where native serialization cannot be
// removed, install an allow-list filter and cap depth and size.
try (ObjectInputStream ois = new ObjectInputStream(request.getInputStream())) {
    ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
            "com.example.session.Session;java.base/java.lang.String;"
          + "maxdepth=8;maxarray=256;maxbytes=16384;!*"));
    restore((Session) ois.readObject());
}
```

A filter is a mitigation, not a fix. Chain construction is in [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] and [[Insecure-Deserialization-Chains]]; the usual payload generator, `ysoserial`, is **not installed in this environment** — consult the upstream project documentation rather than remembered command lines. Base64-encoded Java serialized data begins `rO0AB`, the fastest way to spot one in a proxy log.

### XML parsers and their defaults

Every factory below has at least one unsafe default on at least one common JDK; the tainted argument is the XML document.

| Factory / API | Hardening that works |
| --- | --- |
| `DocumentBuilderFactory` | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` |
| `SAXParserFactory`, `XMLReader` | Same feature, plus `setXIncludeAware(false)` |
| `XMLInputFactory` (StAX) | `SUPPORT_DTD` and `IS_SUPPORTING_EXTERNAL_ENTITIES` both `false` |
| `TransformerFactory` | `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_STYLESHEET` both `""` |
| `SchemaFactory` / `Validator` | `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` both `""` |
| JAXB `Unmarshaller` | Unmarshal from an `XMLStreamReader` built by a hardened `XMLInputFactory` |

The vulnerable form is the bare `DocumentBuilderFactory.newInstance()` shown under **How It Works**, which disclosed a local file on the JDK tested. Its secure counterpart:

```java
// SECURE — refuse DOCTYPE outright; fails loudly and removes the
// entity-expansion denial-of-service surface too.
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
dbf.setXIncludeAware(false);
Document doc = dbf.newDocumentBuilder().parse(request.getInputStream());
```

Set all of them: the exact default varies by JDK vendor, JDK version, and whether a third-party Xerces sits ahead of the JDK's internal copy on the classpath. See [[XML-eXternal-entity(XXE)-Injection]].

### Expression-language evaluation

Expression languages are interpreters with reflective access to the object graph, which is why they collapse straight to code execution. Sinks: Spring `SpelExpressionParser.parseExpression(String)` then `getValue()`; `@Value("#{...}")` built from input; OGNL `Ognl.getValue` and Struts 2 tags; `MVEL.eval`; Commons JEXL `createExpression`; Jakarta EL `ELProcessor.eval`; Thymeleaf preprocessing `__${...}__`; and `ScriptEngineManager.getEngineByName(...).eval(String)`.

The Struts 2 case is the benchmark: **CVE-2017-5638** (published 11 March 2017; CVSS v3.1 base score 9.8). Per NVD, the Jakarta Multipart parser in "Apache Struts 2 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 has incorrect exception handling and error-message generation during file-upload attempts, which allows remote attackers to execute arbitrary commands via a crafted Content-Type, Content-Disposition, or Content-Length HTTP header". The lesson: the sink was an **error-message formatter**, reached from a header.

Scripting via `javax.script` needs a version check first. Nashorn was removed by **JEP 372, delivered in Java 15**, which dropped the `jdk.scripting.nashorn` and `jdk.scripting.nashorn.shell` modules and the `jjs` tool. Verified on JDK 25: `getEngineFactories()` returns an empty list and `getEngineByName("nashorn")` returns `null`, so this sink throws `NullPointerException` unless the application ships a standalone engine — check the lockfile before concluding it is either live or dead.

```java
// VULNERABLE — user expression evaluated with full reflective context.
Object result = new SpelExpressionParser()
        .parseExpression(request.getParameter("rule"))
        .getValue(new StandardEvaluationContext(order));

// SECURE — expressions are application-authored constants, user input is data,
// and SimpleEvaluationContext removes reflection, type references and beans.
Expression e = RULES.get(request.getParameter("rule"));   // Map of constants
if (e == null) { throw new IllegalArgumentException("unknown rule"); }
Object safe = e.getValue(
        SimpleEvaluationContext.forReadOnlyDataBinding().build(), order);
```

Template-engine equivalents are in [[Server-Side-Template-Injection(SSTI)]] and [[SSTI-in-Freemarker]].

### JDBC and JPA string concatenation

Sinks: `Statement.executeQuery/executeUpdate/execute(String)`; `Connection.prepareStatement(String)` — **the string**, not the bound values; `EntityManager.createQuery`/`createNativeQuery`; Hibernate `createQuery`/`createSQLQuery`; Spring `JdbcTemplate.query/update`; and MyBatis `${param}`, which interpolates where `#{param}` binds.

```java
// VULNERABLE — prepareStatement is present and completely irrelevant,
// because the injection already happened while building the string.
PreparedStatement ps = conn.prepareStatement(
        "SELECT * FROM users WHERE id = " + request.getParameter("id"));

// SECURE — placeholder for the value; identifier from a literal map, because
// JDBC cannot bind table or column names. SORTABLE maps keys to constants.
String column = SORTABLE.getOrDefault(request.getParameter("sort"), "name");
try (PreparedStatement q = conn.prepareStatement(
        "SELECT * FROM users WHERE id = ? ORDER BY " + column)) {
    q.setLong(1, Long.parseLong(request.getParameter("id")));
    try (ResultSet rs = q.executeQuery()) { /* ... */ }
}
```

`Long.parseLong` does real work: it throws on anything non-numeric, so it is a genuine taint break independent of the placeholder. See [[SQL-Injection(SQLi)]] and [[Second-Order-SQL-Injection]].

### Adjacent sinks worth the same pass

Path construction (`new File(base, name)`, `Paths.get`, `Path.resolve`) must be canonicalised with `toRealPath()` then checked with `startsWith`; `ZipEntry.getName()` used to build an output path is Zip Slip ([[Archive-Extraction-Attacks]]). Outbound fetchers need re-validation after every redirect ([[Server-Side-Request-Forgery]]). `DirContext.search` filters are [[LDAP-Injection-in-Web-Applications]]; JSP `<%= %>` is [[Cross-Site-Scripting(XSS)]].

---

## Impact

| Sink family | Direct outcome | Chain position |
| --- | --- | --- |
| `sh -c` command execution | OS commands as the app user | Terminal |
| `exec(String)` argument injection | Flags added to a fixed binary | Terminal if that binary can exec or write |
| Deserialization with a classpath gadget, `XMLDecoder` | Code execution during parsing | Terminal |
| JNDI lookup | Remote factory (old JVMs) or local gadget | Terminal to high |
| Expression-language evaluation | Reflective code execution | Terminal |
| XXE via unhardened parser | File read, SSRF, entity-expansion DoS | Foothold, often to credentials |
| JDBC concatenation | Data disclosure, authentication bypass | Foothold |
| Path construction, reflective data binding | Arbitrary read/write, property overwrite | Foothold to terminal |

---

## Detection

- **Treat parser factories as a code-search gate, not a taint problem.** Every `DocumentBuilderFactory.newInstance()` either has hardening within a few lines or is a finding — mechanically checkable, and it needs no source model.
- **Install a serialization filter globally and log its rejections.** `-Djdk.serialFilter` with a deny-heavy pattern makes every deserialization attempt observable. Rejections are a near-zero-false-positive attack indicator and reveal components quietly deserialising untrusted bytes.
- **Watch the wire signatures**, logging parameter and header *values* at the sink or none of this survives the request: `rO0AB` (base64 Java serialized data, stream magic `0xAC 0xED 0x00 0x05`); `${jndi:` in any logged field; OGNL or `#cmd=` in a `Content-Type`; `<!DOCTYPE` from clients that never send DTDs; `class.module.classLoader` in form parameters.
- **Inventory dependencies and JDK level**, since gadget availability sets deserialization severity and JDK level decides whether JNDI codebase loading, Nashorn and several parser defaults are live — see [[Dependency-and-SCA-Review]] and [[Patch-Diffing]].
- **Model the framework in static analysis**; rule packs know `getParameter` but rarely your binder or logging facade, and every undeclared source is a silent false negative ([[Static-Analysis-Rule-Authoring]]). Neither `semgrep` nor `codeql` is installed here — use the vendors' documentation for current syntax.

---

## Remediation

| Instead of | Use |
| --- | --- |
| `Runtime.exec(String)`, `sh -c "..." + input` | `ProcessBuilder(List<String>)` with argv elements, `--` before user operands, an anchored allow-list, no shell |
| `Class.forName(userString)`, unrestricted `WebDataBinder` | A map to a constant class; `setAllowedFields(...)` plus disallowed `class.*`, `*.class.*`, `*.classLoader.*` |
| `InitialContext.lookup(userString)` | A map to constant JNDI names; keep `trustURLCodebase` at its default `false` |
| `readObject()` on untrusted bytes (never `XMLDecoder` — no safe configuration exists) | A schema'd data-only format; failing that, `setObjectInputFilter` with an allow-list plus `maxdepth`/`maxarray`/`maxbytes`, in a signed envelope |
| Jackson `enableDefaultTyping()`, SnakeYAML `new Yaml().load` | A `PolymorphicTypeValidator` allow-list; `new Yaml(new SafeConstructor(new LoaderOptions()))` |
| Default `DocumentBuilderFactory`; SpEL `StandardEvaluationContext` | `disallow-doctype-decl` plus `FEATURE_SECURE_PROCESSING` and empty `ACCESS_EXTERNAL_*`; constant expressions with `SimpleEvaluationContext.forReadOnlyDataBinding()` |
| `"SELECT ... " + id`; `new File(base, userName)` | `PreparedStatement` placeholders with identifiers from a literal map (MyBatis `#{}` not `${}`); canonicalise then `startsWith` |

Harden the API **where it is constructed** — a factory configured once and used in twenty places is twenty findings otherwise. And prefer removing a capability over filtering input into it: a deserialization filter can be wrong, whereas a JSON schema for a DTO cannot execute anything.

---

## References

- [Runtime](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Runtime.html) — Oracle (`exec(String)` deprecation, `StringTokenizer` behaviour)
- [ObjectInputFilter](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/ObjectInputFilter.html) — Oracle (since Java 9; `jdk.serialFilter`, `jdk.serialFilterFactory`)
- [JEP 372: Remove the Nashorn JavaScript Engine](https://openjdk.org/jeps/372) — OpenJDK (delivered in Release 15)
- [Log4J, JNDI, LDAP: JDK Changes Archeology](https://gist.github.com/shipilev/cfbe09a31ac32f0cc51078db7898c797) — Aleksey Shipilev, OpenJDK (JDK-8158997, JDK-8199177)
- [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228), [CVE-2017-5638](https://nvd.nist.gov/vuln/detail/CVE-2017-5638), [CVE-2022-22965](https://nvd.nist.gov/vuln/detail/CVE-2022-22965) — NVD
- [XXE Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) and [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) cheat sheets — OWASP
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html) and [CWE-611](https://cwe.mitre.org/data/definitions/611.html) — MITRE

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Shell metacharacters do nothing at an `exec` sink | `Runtime.exec(String)` tokenises with `StringTokenizer` and spawns no shell. Reclassify as argument injection and hunt a flag on the target binary that executes or writes. |
| `FEATURE_SECURE_PROCESSING` reads `true` but XXE still works | Verified on the JDK tested: the default factory reports `true` and still resolves `file:` entities. Do not trust the getter; set `disallow-doctype-decl`. A third-party Xerces ahead of the JDK's parser also changes defaults. |
| Hardening applied but the entity silently becomes empty | `external-general-entities=false` or `setExpandEntityReferences(false)` neutralises without raising — not vulnerable, but detection is lost. |
| `ScriptEngineManager` `eval` throws `NullPointerException` | No engine registered; Nashorn was removed in Java 15 (JEP 372) and JDK 25 reports zero factories. Check the lockfile for a standalone engine. |
| Deserialization payload does nothing, or JNDI injection fails on 8u191+ | No classpath gadget, a serialization filter is installed, or remote codebase loading is off by default. Inventory the classpath and pivot to a local gadget. |
| `prepareStatement` present and injection still works | The string was concatenated before `prepareStatement` received it, or an identifier is interpolated. Values bind; identifiers never do. |
| SQL grep under-reports, or `rg: PCRE2 is not available` | Java wraps long SQL — re-run with `rg -U`. This ripgrep build lacks PCRE2, so `-P`, lookarounds and backreferences fail; use Rust-regex syntax or piped `rg -v` stages. |

---

## Related

- [[Source-to-Sink-Taint-Tracing]] — the tracing method these sinks terminate.
- [[Source-Code-Review-Methodology]] — the end-to-end white-box review workflow.
- [[PHP-Sink-Taxonomy]] — the same treatment for PHP, including wrappers and magic methods.
- [[Python-Sink-Taxonomy]] — Python sinks and its deserialization hazards.
- [[Node-JS-Sink-Taxonomy]] — Node.js sinks and dynamic `require`.
- [[DotNet-Sink-Taxonomy]] — .NET sinks and formatter-based deserialization.
- [[Framework-Specific-Review]] — where Spring, Struts and Jakarta EE hide their sources and binders.
- [[Dependency-and-SCA-Review]] — establishing whether a gadget chain exists on the classpath.
- [[Insecure-Deserialization-Chains]] — building the gadget chain a sink needs.
- [[JNDI-Injection-and-Log4Shell]] — exploitation detail for the JNDI family.
- [[XML-eXternal-entity(XXE)-Injection]] — exploitation detail for the parser family.
