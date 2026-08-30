# XML eXternal entity (XXE) Injection

- XML (eXtensible Markup Language) is a markup language used for storing and transporting data in a structured, machine-readable format. Unlike HTML, which defines the visual layout of documents, XML defines the data structure and semantics using tags that describe and organize data for easy interpretation and exchange between systems.

- XML External Entity (XXE) injection is a security vulnerability that occurs when an XML parser improperly processes external entities referenced in XML documents. An external entity is a type of entity defined outside the XML document, typically pointing to external files or URLs. Attackers exploit XXE by injecting malicious external entities that an XML parser processes, which can lead to unauthorized reading of local or remote files, server-side request forgery (SSRF), denial of service (DoS), and even remote code execution.

## Entities in XML

- **Internal Entities:** Defined and referenced within the same XML document using syntax like `<!ENTITY name "value">`.

- **External Entities:** Defined outside the XML document and referenced within, often using a system identifier like `<!ENTITY name SYSTEM "URI">`.


## Document Type Definition (DTD)

- DTD is a schema language that defines the structure and the allowable content of XML documents. It supports defining entities that can be reused in XML documents. These entities can be internal (defined inside the document) or external (referencing external resources). Attackers use DTDs to inject malicious external entities during XXE attacks.

### Example of an XXE Attack Payload

```xml
<!DOCTYPE doc [
  <!ENTITY phonebook SYSTEM "file:///path/to/phonebook.xml">
]>
<doc>
  <header>
    &phonebook;
  </header>
</doc>
```

> This example tries to include an external file from the server's file system into the XML response, potentially disclosing sensitive information.

## Types of XXE Attacks

- **Local File Inclusion:** Reading files from a server’s file system.

- **Server-Side Request Forgery (SSRF):** Making unauthorized requests to internal or external services.

- **Blind Attacks:** Exploiting indirect XXE to exfiltrate data.

- **Denial of Service (DoS):** Causing resource exhaustion by including large or recursive entities.

- **Remote Command Execution:** Execution of commands in some advanced exploitation scenarios.


## Prevention Measures

- Disable DTD and external entity processing in XML parsers.

- Use simpler data formats, such as JSON, when possible.

- Strictly validate and sanitize all XML input.

- Apply secure coding practices and keep libraries updated.

> This comprehensive overview shows how XML's structured data format can introduce risks if XML parsers do not properly handle external entities, making XXE a critical vulnerability to guard against in applications processing XML data.

> For more detailed reading and examples, consider the resource: [XXE by Vernjan on GitHub](https://github.com/vernjan/web-security-academy/blob/master/XXE.md)

## Generic XML Injection (WSTG-INPV-07)

Everything above this section is the XXE branch of a broader WSTG test case, **WSTG-INPV-07 (Testing for XML Injection)**. Its Discovery checklist lists external entities — the technique this note already covers in depth — as one bullet among several. The rest of that checklist is a separate skill from XXE: injecting XML metacharacters and tags to break or reshape a document's *structure*, without ever declaring an external entity. Where XXE abuses entity **resolution** (the parser fetches something it shouldn't), generic XML injection abuses **parsing and structure** directly (the parser builds a document the developer didn't intend).

### Where XML parsing sits in the app

Before injecting anything, identify where user input becomes part of an XML document rather than a value inside one: a SOAP/XML-RPC request body, a form field that is serialised server-side into an XML datastore, a config or profile import, or a stored XML document read back out later. Only input that reaches a *parser* — not merely a field that happens to contain XML-looking text — is in scope for this case.

### Malformed input probing

Submit these characters one at a time and watch how the application responds — a verbose parser error, a silent failure, or (worst case for the app) no error at all because the character reached the document unescaped:

| Character | What it breaks |
| --- | --- |
| `'` / `"` | Terminates an attribute value early — `<node attrib='foo''/>` is no longer well-formed |
| `<` / `>` | Opens or closes an element out of place — `foo<` alone is an invalid document |
| `<!--` / `-->` | An unterminated or prematurely-terminated comment swallows or exposes surrounding markup |
| `&` | Starts an entity reference; `&foo` with no defined entity and no trailing `;` is malformed |
| `<![CDATA[` / `]]>` | Injecting a premature `]]>` closes the CDATA section early and un-escapes whatever follows |

A verbose parser error that echoes the offending fragment is itself a finding: it confirms unescaped input reaches the parser, and it often discloses internal document structure for free.

### Tag injection

If the application assembles an XML node from several input fields without escaping, closing one element early lets an attacker open a sibling element instead. Illustrative shape, adapted from the WSTG's own example: a registration flow builds `<user><username>…</username><userid>500</userid><mail>…</mail></user>` from request parameters. A `mail` value such as

```text
foo@bar.com</mail><userid>0</userid><mail>foo@bar.com
```

closes the `mail` element early and injects a second `userid` node. If the code reading the document takes the *last* value for a repeated tag, the attacker's injected `userid` of `0` (often the admin account) wins — a privilege escalation achieved purely through document structure, no entity involved. Where a DTD constrains `userid` to a single occurrence and rejects the duplicate, the WSTG describes a further trick: inject a comment-opener in one field and a comment-closer in another so the legitimate node is commented out rather than duplicated, leaving only the injected one standing.

### CDATA abuse

`CDATA` sections tell the parser to treat their contents as literal text rather than markup — useful for smuggling characters past a filter. If application code strips tags like `<script>` before generating XML but later reassembles CDATA-escaped content into HTML, splitting a payload across a CDATA boundary can let the two halves recombine into a working tag once the CDATA delimiters themselves are stripped — an XML-structure bug surfacing as stored XSS. Test by injecting `]]>` anywhere CDATA content is accepted, and by splitting known-filtered strings across CDATA boundaries to see whether the filter or the parser runs first.

### Tools

- [wfuzz XML injection fuzz strings](https://github.com/xmendez/wfuzz/blob/master/wordlist/Injections/XML.txt) — the wordlist the WSTG itself points to for automated metacharacter and structural probing.
- Manual testing with a proxy's repeater (e.g. Burp Repeater) is usually sufficient once the XML-consuming parameter is identified — payloads are short, and the interesting signal is the parser's own error output.

### Source review

Where source is available, the parser APIs worth auditing directly: in Java, `DocumentBuilderFactory`, `SAXParser(Factory)`, `TransformerFactory`, `XMLInputFactory`, `SchemaFactory`, `EntityResolver`, `SAXReader`, and `org.dom4j`/Xerces classes; in C, libxml2's `xmlRead*`/`xmlCtxtRead*` family and libxerces-c's `XercesDOMParser`, `SAXParser`, `SAX2XMLReader`. Confirm the parser disallows external DTDs and external parameter entities regardless of whether structural injection alone is in scope — the same parser configuration governs both this section and the XXE techniques above.

### Denial of service is a separate note

Resource-exhaustion attacks against an XML parser — entity expansion / "billion laughs", quadratic blowup — are also reachable through this same case but are covered in full, with remediation and detection, in [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Billion-Laughs-Attack|Billion Laughs Attack]]. That note is not restated here.

## Related
- [[Server-Side-Request-Forgery]] — XXE explicitly names SSRF as an attack type; XXE external entities can trigger internal HTTP requests
- [[File-Inclusion-Vulnerability]] — XXE "Local File Inclusion" type and LFI use the identical `file://` URI mechanism
- [[Code-Injection]] — XXE can escalate to Remote Command Execution in advanced exploitation scenarios
- [[OWASP–Open-Worldwide-Application-Security-Project]] — XXE is an OWASP Top 10 vulnerability
- [[Web-Application-Penetration-Test]] — parent MOC
