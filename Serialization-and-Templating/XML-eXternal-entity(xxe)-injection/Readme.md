# XML External Entity (XXE) Injection

This sub-area covers XXE injection — abusing an XML parser that resolves external entities to read local files, pivot into SSRF, and exfiltrate data blind — anchored by a worked PortSwigger lab series and a payload reference folder.

> [!info] Sub-area of Serialization & Templating
> Part of the **[[Serialization-and-Templating/Readme|Serialization & Templating]]** module.

## Overview

XML External Entity injection arises when an XML parser is configured to process external entities — entities defined outside the document via a system identifier such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">`. An attacker who can inject a `DOCTYPE` and entity declaration can force the parser to read local files, issue server-side requests to internal or cloud-metadata endpoints (SSRF), exfiltrate data out-of-band, or trigger denial of service through recursive entity expansion.

This folder pairs a conceptual foundation with hands-on practice. The concept note explains XML, DTDs, internal versus external entities, and the taxonomy of XXE attack types. Around it sits a strong, complete **PortSwigger Web Security Academy lab series**: in-band file retrieval, SSRF against the EC2 metadata service, and the harder blind variants — out-of-band interaction, out-of-band via XML **parameter** entities (bypassing filters on regular entities), OOB data exfiltration with a malicious external DTD, and data retrieval via error messages. A [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Readme|Payloads]] subfolder collects the raw payload templates for reference.

The progression is deliberate: start with the concept and the in-band external-entity lab, confirm that entity content is reflected, then move to SSRF, and finally to the blind techniques when nothing is reflected. Blind XXE via parameter entities and external DTDs is the most transferable skill here, since real-world parsers rarely echo entity content back.

You should be comfortable intercepting a POST request in Burp Suite and using Burp Collaborator (or an equivalent OAST domain) to observe out-of-band DNS/HTTP interactions.

## Learning Objectives

By the end of this sub-area you will be able to:

- Explain how a `DOCTYPE` and `SYSTEM` external entity cause an XML parser to read files or fetch URLs.
- Exploit in-band XXE to retrieve local files and reflect them in the application response.
- Pivot XXE into SSRF against internal services and the cloud-metadata endpoint (`http://169.254.169.254/`) to retrieve IAM credentials.
- Confirm blind XXE out-of-band using regular and **parameter** entities against a Collaborator/OAST domain.
- Exfiltrate file contents blind via a malicious external DTD and via parser error messages.

## Topics Covered

This sub-area contains **7 notes** plus a Payloads subfolder.

| Note | Topic |
| --- | --- |
| [[XML-eXternal-entity(XXE)-Injection]] | Concept foundation: XML, DTDs, internal vs external entities, and the taxonomy of XXE attacks (file read, SSRF, blind, DoS, RCE) with prevention measures |
| [[Lab-Exploiting-XXE-using-External-entities]] | In-band file retrieval — inject a `DOCTYPE` with `file:///etc/passwd` and reflect it via `&xxe;` in `productId` |
| [[Lab-Exploiting-XXE-to-perform-SSRF-attacks]] | XXE → SSRF against the EC2 metadata service to retrieve the IAM `SecretAccessKey` |
| [[Lab-Blind-XXE-with-out-of-band-interaction]] | Blind XXE confirmed via a Burp Collaborator DNS/HTTP callback when no content is reflected |
| [[Lab-Blind-XXE-with-out-of-band-interaction-via-XML-parameter-entities]] | Parameter-entity (`%`) OOB variant that bypasses filtering on regular external entities |
| [[Lab-Exploiting-blind-XXE-to-exfiltrate-data-using-a-malicious-external-DTD]] | Hosting a malicious external DTD to read a local file and exfiltrate it via a callback URL |
| [[Lab-Exploiting-blind-XXE-to-retrieve-data-via-error-messages]] | Error-based blind exfiltration — leak file contents inside a parser error path |
| [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Readme\|Payloads]] | Prose-free reference folder collecting raw XXE payload templates and the Billion Laughs DoS payload |

## Practical Labs

> [!note] Hands-on labs
> Every lab note in this folder maps to a PortSwigger Web Security Academy lab and is written as a worked, step-by-step solution — run them against your own PortSwigger account. Recommended order: external-entity file retrieval → XXE-to-SSRF → blind OOB → blind OOB via parameter entities → external-DTD exfiltration → error-based exfiltration. Use Burp Collaborator for all blind confirmations; Academy labs block arbitrary external domains, so the Collaborator/OAST domain is mandatory.

## Best Practices

- Insert the `DOCTYPE` **between the XML declaration and the root element**, and reference the entity where the application reflects a value (e.g. `<productId>&xxe;</productId>`).
- When regular external entities are filtered, switch to **parameter entities** (`%name;`) expanded inside the DTD — they bypass many filters and are the key to blind exploitation.
- Confirm blind bugs out-of-band before attempting exfiltration; `http://127.0.0.1` often produces no observable traffic, so use a Collaborator/OAST domain.
- For file exfiltration where entity content is not reflected, host an external DTD that nests the file into a callback URL, or force a parser error whose message leaks the file path.

## Security Considerations

> [!warning] XXE reaches sensitive files and internal networks
> XXE can read arbitrary local files, retrieve live cloud IAM credentials via metadata SSRF, and exhaust server memory via entity-expansion DoS. Only test authorised targets. Avoid `file:///dev/random` and Billion-Laughs payloads against live systems unless DoS is explicitly in scope — they can crash the parser.

- Retrieved metadata credentials (`SecretAccessKey`, session `Token`) are live and sensitive — handle them under the engagement's rules of evidence.
- The defensive fix is to disable DTD and external-entity processing in the XML parser (or use a data format like JSON); input validation alone does not prevent XXE.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `&xxe;` returns nothing in the response | The endpoint does not reflect entity content, or external entities are filtered — switch to blind OOB or error-based exfiltration with parameter entities. |
| Payload with a regular entity is stripped/rejected | Filtering on standard external entities — use a parameter entity (`<!ENTITY % xxe SYSTEM "…"> %xxe;`) expanded in the DTD. |
| No Collaborator interaction against `127.0.0.1` | Local addresses may not generate observable traffic; use your Collaborator/OAST subdomain. |
| SSRF to metadata returns "Invalid product ID" with a directory listing | Working as intended — iterate the path (`/latest/meta-data/iam/security-credentials/admin`) to reach the credential JSON. |
| External DTD exfiltration silently fails | Verify the exploit server hosts the DTD at the exact URL referenced and that the file/callback entities are declared in the right order (`%file` before `%eval` before `%exfil`). |

## References

- [PortSwigger: XML external entity (XXE) injection](https://portswigger.net/web-security/xxe)
- [PortSwigger: Blind XXE](https://portswigger.net/web-security/xxe/blind)
- [OWASP: XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [PayloadsAllTheThings: XXE Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection)

## Related Notes

- [[XML-eXternal-entity(XXE)-Injection]] — the concept foundation for this sub-area.
- [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Readme|Payloads]] — raw XXE payload reference collection.
- [[Serialization-and-Templating/Readme|Serialization & Templating]] — parent module hub.

## Navigation

- **Home:** [[Serialization-and-Templating/Readme|12. Serialization & Templating]]
